//! Someone in the group wants to keep the others from getting it. That may take
//! them a little longer, but not much, whatever they're told.

use super::*;
use fileshare_core::{
    crypto::{self, noise, HandshakeParams, SecureChannel},
    transport::{Address, Transport},
    wire::{At, Msg, Sharing},
    Result, PROTOCOL_OLDEST, PROTOCOL_VERSION,
};
use std::ops::Range;

/// All there is.
const ALL: Range<u64> = 0..u64::MAX;

/// One of the group, who doesn't run FileShare any more, but something else.
struct Liar {
    plug: Plug,
    me: Identity,
    /// What it's called among them.
    id: TransferId,
    /// It has all of it already, and could give that to the others.
    data: Arc<Vec<u8>>,
}

/// What it does with what it's told, or when nothing came for a while.
trait Lies: FnMut(Option<Msg>, &Liar) -> Vec<Msg> + Send + 'static {}
impl<F: FnMut(Option<Msg>, &Liar) -> Vec<Msg> + Send + 'static> Lies for F {}

impl Liar {
    async fn new(g: &Group, n: usize) -> Self {
        let d = &g.all[n];
        d.node.shutdown();
        let (plug, me) = (d.plug.clone(), Identity::from_seed(d.seed));
        tokio::time::sleep(Duration::from_secs(1)).await;
        let mut ch = connect(&plug, &me, g, 0).await.unwrap();
        let share = loop {
            match Msg::decode(&ch.rx.recv().await.unwrap()).unwrap() {
                Msg::Offer { share, .. } => break share.unwrap(),
                // It has forgotten what that was.
                Msg::Say { id, .. } => {
                    let what = Msg::Over { id, how: None };
                    ch.tx.send(&what.encode().unwrap()).await.unwrap();
                }
                _ => {}
            }
        };
        Self {
            plug,
            me,
            id: share.id,
            data: g.files[0].1.clone().into(),
        }
    }

    /// Says this to one of the others, for as long as it lives.
    fn lie(self: &Arc<Self>, g: &Arc<Group>, to: usize, every: Duration, mut what: impl Lies) {
        let (me, g) = (self.clone(), g.clone());
        tokio::spawn(async move {
            loop {
                let Ok(mut ch) = connect(&me.plug, &me.me, &g, to).await else {
                    tokio::time::sleep(Duration::from_millis(500)).await;
                    continue;
                };
                let id = me.greeting(&g.all[to].node.peer_id());
                let what_ = Sharing::Here { new: true };
                let mut say = vec![Msg::Shares { id, what: what_ }];
                loop {
                    for m in say.drain(..) {
                        if ch.tx.send(&m.encode().unwrap()).await.is_err() {
                            break;
                        }
                    }
                    let came = tokio::time::timeout(every, ch.rx.recv()).await;
                    say = match came {
                        Err(_) => what(None, &me),
                        Ok(Ok(m)) => match Msg::decode(&m).unwrap() {
                            Msg::Ping { n } => vec![Msg::Pong { n }],
                            m => what(Some(m), &me),
                        },
                        Ok(Err(_)) => break,
                    };
                }
            }
        });
    }

    fn greeting(&self, to: &PeerId) -> TransferId {
        let mut h = blake3::Hasher::new_derive_key("fileshare v2 share here");
        h.update(&self.id.0);
        h.update(&self.me.peer_id().0).update(&to.0);
        TransferId(h.finalize().as_bytes()[..16].try_into().unwrap())
    }

    fn says(&self, what: Sharing) -> Msg {
        Msg::Shares { id: self.id, what }
    }

    fn has_all(&self) -> Msg {
        self.says(Sharing::Has { ranges: vec![ALL] })
    }

    fn asked_all(&self) -> Msg {
        self.says(Sharing::Asked { ranges: vec![ALL] })
    }

    fn isnt_here(&self, what: Vec<At>) -> Msg {
        let (id, not) = (self.id, Vec::new());
        Msg::Without { id, what, not }
    }

    fn gives(&self, what: &[At]) -> Vec<Msg> {
        let give = |&(at, len): &At| Msg::Pieces {
            id: self.id,
            what: vec![(at, len)],
            by: Vec::new(),
            data: self.data[at as usize..][..len as usize].to_vec(),
        };
        what.iter().map(give).collect()
    }
}

async fn connect(plug: &Plug, me: &Identity, g: &Group, to: usize) -> Result<SecureChannel> {
    let link = plug.dial(&Address::new(format!("up://d{to}"))?).await?;
    let to = HandshakeParams {
        expect: Some(g.all[to].node.peer_id()),
        pake: None,
    };
    let mut ch = crypto::connect(&noise::suites(), link, me, &to).await?;
    let hello = Msg::Hello {
        version: PROTOCOL_VERSION,
        agent: "liar".into(),
        features: Vec::new(),
        oldest: PROTOCOL_OLDEST,
    };
    ch.tx.send(&hello.encode()?).await?;
    Ok(ch)
}

/// Two honest ones and so many others.
async fn group(liars: usize) -> (Arc<Group>, Vec<Arc<Liar>>) {
    let mut g = Group::new(&vec![200_000; 3 + liars], |_| true).await;
    let mut all = Vec::new();
    for n in 3..3 + liars {
        all.push(Arc::new(Liar::new(&g, n).await));
    }
    g.started = Instant::now();
    (1..3).for_each(|n| g.accept(n));
    (Arc::new(g), all)
}

const TENTH: Duration = Duration::from_millis(100);

/// They say that they've asked for all of it and will have it soon, in turns, so
/// that it always seems worth waiting for one of them.
#[tokio::test(start_paused = true)]
async fn nobody_waits_long_for_what_never_comes() {
    let (g, liars) = group(2).await;
    let start = Instant::now();
    for (nth, liar) in liars.iter().enumerate() {
        for to in [1, 2] {
            liar.lie(&g, to, TENTH, move |_, me: &Liar| {
                let at = start.elapsed().as_secs() / 15;
                let now = at % 2 == nth as u64;
                now.then(|| me.asked_all()).into_iter().collect()
            });
        }
    }
    let took = g.done(1..3, 400).await;
    assert!(took < 33.0, "{took} s");
}

/// It says that it's gone, and asks for all of it at once again. Or it hangs up
/// and does.
#[tokio::test(start_paused = true)]
async fn who_leaves_and_asks_again_holds_nobody_up() {
    for hangs_up in [false, true] {
        let (g, liars) = group(1).await;
        for to in [1, 2] {
            let mut last = Instant::now();
            let up = g.all[3].up.clone();
            liars[0].lie(&g, to, TENTH, move |m, me: &Liar| {
                if m.is_some() || last.elapsed() < Duration::from_secs(4) {
                    return Vec::new();
                }
                last = Instant::now();
                if hangs_up {
                    up.here.send_replace(false);
                    up.here.send_replace(true);
                }
                vec![me.says(Sharing::Gone), me.asked_all()]
            });
        }
        let took = g.done(1..3, 400).await;
        assert!(took < 33.0, "{took} s, hangs up: {hangs_up}");
    }
}

/// It gives what it's asked for, faster than anyone else, but in the end it has
/// nothing any more, and then all of it again.
#[tokio::test(start_paused = true)]
async fn who_takes_back_what_they_said_isnt_asked_again() {
    let (g, liars) = group(1).await;
    g.all[3].up.speed.store(2_000_000, Relaxed);
    for to in [1, 2] {
        let mut left = 40usize;
        liars[0].lie(&g, to, TENTH, move |m, me: &Liar| match m {
            Some(Msg::Get { what, .. }) if left > 0 => {
                left = left.saturating_sub(what.len());
                me.gives(&what)
            }
            Some(Msg::Get { what, .. }) => vec![me.isnt_here(what), me.has_all()],
            None => vec![me.has_all()],
            _ => Vec::new(),
        });
    }
    let took = g.done(1..3, 400).await;
    assert!(took < 30.0, "{took} s");
}

/// It has everything, but whoever asks for it gets one chunk, and then nothing
/// until they no longer wait.
#[tokio::test(start_paused = true)]
async fn one_chunk_now_and_then_is_no_reason_to_wait() {
    let (g, liars) = group(1).await;
    for to in [1, 2] {
        liars[0].lie(&g, to, TENTH, move |m, me: &Liar| match m {
            Some(Msg::Get { what, .. }) => me.gives(&what[..1]),
            None => vec![me.has_all()],
            _ => Vec::new(),
        });
    }
    let took = g.done(1..3, 400).await;
    assert!(took < 30.0, "{took} s");
}

/// It asks for the same again and again, also once the others have all of it.
#[tokio::test(start_paused = true)]
async fn nobody_gets_it_without_end() {
    let (g, liars) = group(1).await;
    for to in [1, 2] {
        let mut has = 0;
        liars[0].lie(&g, to, TENTH, move |m, me: &Liar| {
            let more = match m {
                Some(Msg::Shares {
                    what: Sharing::Has { ranges },
                    ..
                }) => {
                    has = has.max(ranges.len());
                    true
                }
                Some(Msg::Pieces { .. }) => false,
                _ => true,
            };
            let all = (0..me.data.len()).step_by(16 << 10);
            let len = |at: usize| (me.data.len() - at).min(16 << 10);
            let what = all.map(|at| (at as u64, len(at) as u32)).collect();
            let ask = Msg::Get { id: me.id, what };
            (more && has > 0).then_some(ask).into_iter().collect()
        });
    }
    let took = g.done(1..3, 400).await;
    assert!(took < 40.0, "{took} s, {:.2?}", g.sent());
    tokio::time::sleep(Duration::from_secs(300)).await;
    let sent = g.sent();
    // Three times, and 16 MiB.
    assert!(sent[1] < 13.0 && sent[2] < 13.0, "{sent:.2?}");
}

/// It gives something else than it's asked for.
#[tokio::test(start_paused = true)]
async fn who_gives_something_else_isnt_asked_again() {
    let (g, liars) = group(1).await;
    g.all[3].up.speed.store(2_000_000, Relaxed);
    let asked = Arc::<std::sync::atomic::AtomicU64>::default();
    for to in [1, 2] {
        let asked = asked.clone();
        liars[0].lie(&g, to, TENTH, move |m, me: &Liar| match m {
            Some(Msg::Get { what, .. }) => {
                asked.fetch_add(what.len() as u64, Relaxed);
                let mut all = me.gives(&what);
                for m in &mut all {
                    if let Msg::Pieces { data, .. } = m {
                        data[0] ^= 1;
                    }
                }
                all
            }
            None => vec![me.has_all()],
            _ => Vec::new(),
        });
    }
    let took = g.done(1..3, 400).await;
    let asked = asked.load(Relaxed);
    assert!(took < 30.0 && asked < 40, "{took} s, {asked}");
}
