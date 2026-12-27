//! A device that says whatever it likes, whenever it likes.
//!
//! The device it's connected with is a real [`Node`], whose user also gets
//! and sends files elsewhere. The other one is a list of things to say: all
//! kinds of messages, about its own transfer, about others, true or not, with
//! numbers as they should be and beyond. They go in any order, any number of
//! times, mixed with all that the user does, until nothing new comes out of
//! it. What should be so is at [`Side::check`].

use super::*;
use crate::manifest::FileEntry;

/// What can happen.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Act {
    /// It says this one of the things it can say.
    Say(usize),
    Leave,
    Join,
    Accept,
    AcceptLast,
    Reject,
    Cancel,
    Pause,
    Resume,
    Retry,
    Remove,
    Wait,
    Crash,
}

/// What it's about.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Which {
    /// It offers files, with a manifest of this version. Of those with more
    /// than one chunk there are too many states if they're also paused.
    Sends(u16),
    /// It's offered some.
    Gets,
}

impl Which {
    fn several(self) -> bool {
        matches!(self, Self::Sends(version) if version != PROTOCOL_VERSION_CDC)
    }
}

const FILES: [usize; 2] = [LARGE, SMALL];
/// What's offered now.
const VERSION: u16 = PROTOCOL_VERSION_CUTS;
const NOTHING: TransferId = TransferId([7; 16]);

/// The device that's told all this, and what it should be like.
struct Side {
    rt: tokio::runtime::Runtime,
    me: Device,
    dir: PathBuf,
    first: Saved,
    which: Which,
    liar: PeerId,
    /// Between it and the liar.
    id: TransferId,
    /// With someone else: one to get, one to send, and one that was cancelled,
    /// which they don't know yet. As they are in the beginning.
    others: [(TransferId, String); 3],
    lies: Vec<Msg>,
    /// From here on, `lies` are about what isn't there, and then as many about
    /// each of the `others`.
    own_lies: usize,
    /// What it heard to those about what isn't there.
    answers: HashMap<usize, String>,
    /// How many files the user wanted, and that they've had enough.
    yes: usize,
    no: bool,
    /// The files the liar wanted.
    theirs: Vec<u32>,
}

/// How long its chunks are: as short as they can be.
fn each(version: u16) -> usize {
    cdc::least(version, 1) as usize
}

fn listed(version: u16, content: &[u8]) -> Vec<(u32, Hash)> {
    let chunks = content.chunks(each(version));
    chunks
        .map(|c| (c.len() as u32, manifest::chunk_hash(c)))
        .collect()
}

/// All that can be said about one transfer: whose files are these, with this
/// digest?
fn about(id: TransferId, digest: Hash, files: &[Vec<u8>], version: u16) -> Vec<Msg> {
    let (far, many) = (u64::MAX, u32::MAX);
    let changed = |c: &Vec<u8>| -> Vec<u8> {
        let mut c = c.clone();
        c[0] ^= 1;
        c
    };
    let one = |file, index, len| OneOf { file, index, len };
    let mut out = Vec::new();

    for (f, start) in [(0, 0), (0, 1), (1, 0), (0, far), (many, 0)] {
        let count = MAX_HASHES_PER_MSG;
        out.push(Msg::GetHashes {
            id,
            file: f,
            start,
            count,
        });
        out.push(Msg::GetChunkMap {
            id,
            file: f,
            start,
            count,
        });
    }
    for (f, content) in (0..).zip(files) {
        let chunks: Vec<_> = content.chunks(each(version)).map(<[u8]>::to_vec).collect();
        let right = listed(version, content);
        let mut lists = vec![(0, right.clone())];
        if f == 0 {
            // A part, the rest, something else, too many, none.
            lists.push((0, right[..1].to_vec()));
            lists.push((1, right[1..].to_vec()));
            // What fits the wrong chunks below, but not what was offered.
            let wrong = chunks.iter().map(|c| listed(version, &changed(c))[0]);
            lists.push((0, wrong.collect()));
            lists.push((0, vec![(1, [7; 32]); 9]));
            lists.push((0, Vec::new()));
            lists.push((far, right));
        }
        // Not as it's asked for in this version.
        let other = lists[..1].to_vec();
        if version != PROTOCOL_VERSION && f == 0 {
            lists.push((1, lists[0].1.clone()));
            lists.push((0, vec![(manifest::MAX_CHUNK_SIZE, [7; 32]); 9]));
            lists.push((0, vec![(each(version) as u32, [7; 32])]));
        }
        let (hashes, maps) = match version {
            PROTOCOL_VERSION => (lists, other),
            _ => (other, lists),
        };
        for (start, list) in hashes {
            out.push(Msg::Hashes {
                id,
                file: f,
                start,
                hashes: list.into_iter().map(|c| c.1).collect(),
            });
        }
        for (start, chunks) in maps {
            out.push(Msg::ChunkMap {
                id,
                file: f,
                start,
                chunks,
            });
        }
        for (index, data) in (0..).zip(chunks) {
            let small = zstd::bulk::compress(&data, 3).unwrap();
            let by = |name: &str| vec![name.to_string()];
            let packed = |by, data| Msg::Packed {
                id,
                file: f,
                index,
                by,
                data,
            };
            out.push(packed(by(change::ZSTD), small.clone()));
            out.push(packed(by("nothing like it"), data.clone()));
            out.push(Msg::ChunkZ {
                id,
                file: f,
                index,
                data: small,
            });
            out.push(Msg::ChunkZ {
                id,
                file: f,
                index,
                data: vec![7; 9],
            });
            for data in [changed(&data), data, Vec::new()] {
                out.push(Msg::Chunk {
                    id,
                    file: f,
                    index,
                    data,
                });
            }
        }
    }
    let both = files.iter().map(|content| listed(version, content)[0].0);
    let both: Vec<_> = (0..)
        .zip(both)
        .map(|(file, len)| one(file, 0, len))
        .collect();
    let first = |f: u32| &files[f as usize][..both[f as usize].len as usize];
    let data = [first(0), first(1)].concat();
    let small = zstd::bulk::compress(&data, 3).unwrap();
    for (chunks, zstd, data) in [
        (both.clone(), false, data.clone()),
        (both.clone(), true, small),
        // The first one wrong, nothing that can be undone, too much of it, and
        // what nobody asked for.
        (both.clone(), false, changed(&data)),
        (both.clone(), true, data.clone()),
        (both, false, vec![7; 9]),
        (
            vec![one(many, 0, 9), one(0, far, 9), one(0, 0, 0)],
            false,
            vec![7; 18],
        ),
        (Vec::new(), false, Vec::new()),
    ] {
        out.push(Msg::Several {
            id,
            chunks,
            zstd,
            data,
        });
    }
    for (file, index) in [(0, far), (many, 0)] {
        out.push(Msg::Chunk {
            id,
            file,
            index,
            data: vec![7; 9],
        });
        out.push(Msg::ChunkZ {
            id,
            file,
            index,
            data: vec![7; 9],
        });
    }

    let range = |start, count| vec![ChunkRange { start, count }];
    for ranges in [
        range(0, 1),
        range(1, 1),
        range(0, many),
        range(far - 1, many),
        Vec::new(),
    ] {
        for file in [0, 1, many] {
            out.push(Msg::Request {
                id,
                file,
                ranges: ranges.clone(),
            });
        }
    }
    for (file, ranges) in [
        (0, range(0, 1)),
        (1, range(0, many)),
        (0, range(far, 1)),
        (many, range(0, 1)),
    ] {
        out.push(Msg::Have { id, file, ranges });
    }
    for files in [vec![0, 1], vec![1], vec![1, 0, 1, many], Vec::new()] {
        out.push(Msg::OfferReply {
            id,
            reply: OfferReply::Accept { files },
        });
    }
    let reason = "x\u{1b}[2J".to_string();
    let no = OfferReply::Reject {
        reason: reason.repeat(2000),
    };
    out.extend([OfferReply::Pending, no].map(|reply| Msg::OfferReply { id, reply }));
    for why in [PauseWhy::User, PauseWhy::Failed] {
        out.push(Msg::Control {
            id,
            control: Control::PauseFor { why },
        });
    }
    let cancel = Control::Cancel {
        reason: reason.clone(),
    };
    for control in [Control::Pause, Control::Resume, cancel] {
        out.push(Msg::Control { id, control });
    }
    for role in [Role::Sender, Role::Receiver] {
        for (manifest_digest, paused) in [(digest, false), (digest, true), ([7; 32], false)] {
            out.push(Msg::Resume {
                id,
                role,
                manifest_digest,
                paused,
            });
        }
    }
    out.push(Msg::Done { id });
    for file in [0, 1, many] {
        out.push(Msg::Later { id, file });
        out.push(Msg::FileFailed {
            id,
            file,
            reason: reason.clone(),
        });
    }
    for code in [
        ErrorCode::UnknownTransfer,
        ErrorCode::NotAuthorized,
        ErrorCode::SourceChanged,
        ErrorCode::SourceUnavailable,
        ErrorCode::Internal,
    ] {
        out.push(Msg::Error {
            id: Some(id),
            code,
            message: reason.clone(),
        });
    }
    for part in [false, true] {
        let n = told_ping(&id, part);
        out.push(Msg::Pong { n });
    }
    out
}

/// An offer of these.
fn offer(
    from: &Identity,
    to: Option<PeerId>,
    files: Vec<FileEntry>,
    version: u16,
) -> SignedManifest {
    offer_as(TransferId::random(), from, to, files, version)
}

fn offer_as(
    transfer_id: TransferId,
    from: &Identity,
    to: Option<PeerId>,
    files: Vec<FileEntry>,
    version: u16,
) -> SignedManifest {
    let m = Manifest {
        version,
        transfer_id,
        sender: from.peer_id(),
        recipient: to,
        created_at: 0,
        chunk_size: manifest::MIN_CHUNK_SIZE,
        files,
        message: None,
        part: None,
        share: None,
    };
    m.sign(from).unwrap()
}

fn entry(path: &str, size: u64, root: Hash) -> FileEntry {
    let path = path.into();
    FileEntry {
        path,
        size,
        root,
        mode: Some(0o7777),
        mtime: Some(i64::MAX),
        mime: None,
    }
}

/// As [`content`] is offered.
fn entries(version: u16) -> Vec<FileEntry> {
    let entry = |(f, size): (usize, &usize)| {
        let data = content(f, *size);
        let (each, size) = (manifest::MIN_CHUNK_SIZE, *size as u64);
        let root = manifest::root(version, each, size, &listed(version, &data));
        entry(&f.to_string(), size, root)
    };
    FILES.iter().enumerate().map(entry).collect()
}

fn flush_all(node: &Node) {
    let mut st = node.inner.st.lock().unwrap();
    for t in st.transfers.going_mut() {
        t.save(node.inner.store.as_ref());
    }
}

impl Side {
    fn new(dir: PathBuf, which: Which) -> Self {
        let rt = runtime();
        let _in = rt.enter();
        let [me, liar, friend] = [(); 3].map(|_| Identity::generate());
        let files: Vec<_> = (0..).zip(FILES).map(|(f, n)| content(f, n)).collect();
        std::fs::create_dir_all(dir.join("mine")).unwrap();
        let mine = |f: usize| dir.join(format!("mine/{f}"));
        (0..2).for_each(|f| std::fs::write(mine(f), &files[f]).unwrap());

        // Something is on its way from a friend, and something to them.
        let mut d = Device::new(&me, false, dir.clone(), Saved::default());
        let theirs = offer(&friend, None, entries(VERSION), VERSION);
        let get = theirs.open().unwrap().transfer_id;
        d.join(0, friend.peer_id());
        d.hear(
            &rt,
            Msg::Offer {
                manifest: theirs.clone(),
            },
        )
        .unwrap();
        let opts = AcceptOptions {
            dest_dir: Some(dir.join("friend")),
            files: None,
        };
        d.node.accept(get, opts).unwrap();
        let true_ones = about(get, theirs.digest(), &files, VERSION);
        for m in &true_ones {
            let first = matches!(m, Msg::Chunk { file: 0, index: 0, data, .. } if *data == files[0][..data.len()] && !data.is_empty());
            if first
                || matches!(m, Msg::ChunkMap { file: 0, start: 0, chunks, .. } if *chunks == listed(VERSION, &files[0]))
            {
                d.hear(&rt, m.clone()).unwrap();
            }
        }
        let send = |to: PeerId| {
            let sent = d
                .node
                .send(to, vec![mine(0), mine(1)], SendOptions::default());
            rt.block_on(sent).unwrap()
        };
        let give = send(friend.peer_id());
        let over = send(friend.peer_id());
        d.node.cancel(over, "enough").unwrap();
        let told = (which == Which::Gets).then(|| send(liar.peer_id()));
        d.lose(0);
        flush_all(&d.node);
        let digest = |id: &TransferId| d.node.inner.st.lock().unwrap().transfers[id].digest;

        // What it can say, first of all what it could say anyway.
        let version = match which {
            Which::Sends(version) => version,
            Which::Gets => PROTOCOL_VERSION_CUTS,
        };
        let to = Some(me.peer_id());
        let own = offer(&liar, to, entries(version), version);
        let id = told.unwrap_or(own.open().unwrap().transfer_id);
        let mut lies = match told {
            Some(id) => about(id, digest(&id), &files, VERSION),
            None => about(id, own.digest(), &files, version),
        };
        let hello = |version, features: &[&str]| Msg::Hello {
            version,
            agent: "liar".into(),
            features: features.iter().map(|f| f.to_string()).collect(),
        };
        // Who offers an older version is one.
        let can: &[&str] = match version {
            VERSION => &[FEATURE_0_3, "zstd", "pack:x=y"],
            _ => &[crate::FEATURE_CDC, "zstd", "pack:x=y"],
        };
        lies.push(hello(PROTOCOL_VERSION, can));
        lies.push(hello(9, &[]));
        lies.push(Msg::Profile {
            name: Some("\u{202e}".repeat(200)),
        });
        lies.push(Msg::Error {
            id: None,
            code: ErrorCode::Internal,
            message: String::new(),
        });
        lies.push(Msg::Ping { n: PROBE_PING });
        lies.push(Msg::Pong { n: u64::MAX });
        lies.extend([&b"{}"[..], b"\xff", b""].map(|data| Msg::Signal {
            data: data.to_vec(),
        }));
        if told.is_none() {
            // Its offer, others that nobody can take, and one that isn't its own.
            let bad = |path: &str, size| vec![entry(path, size, [7; 32])];
            lies.push(Msg::Offer { manifest: own });
            for signed in [
                offer(&liar, to, bad("../x", 1), VERSION),
                offer(&liar, to, bad("x", 1 << 60), VERSION),
                offer(&liar, to, vec![], VERSION),
                offer(&liar, Some(friend.peer_id()), entries(VERSION), VERSION),
                offer(&friend, to, entries(VERSION), VERSION),
                offer_as(get, &liar, to, entries(VERSION), VERSION),
                offer_as(give, &liar, to, entries(VERSION), VERSION),
                SignedManifest {
                    bytes: vec![7; 9],
                    sig: vec![7; 64],
                },
            ] {
                lies.push(Msg::Offer { manifest: signed });
            }
        }
        if which.several() {
            let pauses = |c: &Control| !matches!(c, Control::Cancel { .. });
            lies.retain(|m| !matches!(m, Msg::Control { control, .. } if pauses(control)));
            lies.retain(|m| !matches!(m, Msg::Resume { paused: true, .. }));
        }
        // The same about one that doesn't exist, and about others.
        let own_lies = lies.len();
        for id in [NOTHING, get, give, over] {
            let digest = if id == NOTHING { [7; 32] } else { digest(&id) };
            lies.extend(about(id, digest, &files, VERSION));
        }

        let first = d.store.0.lock().unwrap().clone();
        drop(_in);
        let mut side = Self {
            rt,
            others: [get, give, over].map(|id| (id, String::new())),
            me: d,
            dir,
            first,
            which,
            liar: liar.peer_id(),
            id,
            lies,
            own_lies,
            answers: HashMap::new(),
            yes: 0,
            no: false,
            theirs: Vec::new(),
        };
        side.restart();
        side.others = side.others.clone().map(|(id, _)| (id, side.me.about(&id)));
        side
    }

    fn restart(&mut self) {
        let runtime = self.rt.handle().clone();
        let _in = runtime.enter();
        let _ = std::fs::remove_dir_all(self.dir.join("got"));
        self.me = Device::new(&self.me.id, false, self.dir.clone(), self.first.clone());
        self.me.node.recheck(None);
        (self.yes, self.no, self.theirs) = (0, false, Vec::new());
        self.me.join(0, self.liar);
        self.me.settle();
        self.heard();
    }

    fn heard(&mut self) -> Vec<Msg> {
        let end = self.me.ends[0].as_mut();
        end.map_or(Vec::new(), |e| e.said.drain(..).collect())
    }

    fn state(&self) -> String {
        let _in = self.rt.enter();
        let feats = self.me.ends[0]
            .as_ref()
            .map(|e| (e.ctx.feats.said_hello(), e.ctx.feats.is_newer()));
        // How much was bad, and what the chunks still to come should be.
        let bad = {
            let st = self.me.node.inner.st.lock().unwrap();
            let t = st.transfers.get(&self.id);
            t.map(|t| {
                let of = |c: &Arc<Chunks>| c.list().iter().map(|c| c.1).collect::<Vec<_>>();
                let hashes = t.chunks.iter().map(|c| c.as_ref().map(of));
                (t.bad, hashes.collect::<Vec<_>>())
            })
        };
        same(&format!(
            "{} feats {feats:?} bad {bad:?} {} {} {:?}",
            self.me.state(&self.id),
            self.yes,
            self.no,
            self.theirs
        ))
    }

    fn possible(&self) -> Vec<Act> {
        let view = self.me.view(&self.id);
        let is = |f: &dyn Fn(&View) -> bool| view.as_ref().is_some_and(f);
        let mut out = vec![Act::Wait, Act::Crash];
        match self.me.ends[0].is_some() {
            true => out.extend(
                [Act::Leave]
                    .into_iter()
                    .chain((0..self.lies.len()).map(Act::Say)),
            ),
            false => out.push(Act::Join),
        }
        if is(&|v| v.status == Status::AwaitingDecision) {
            out.extend([Act::Accept, Act::AcceptLast, Act::Reject]);
        }
        if is(&|v| !v.status.is_terminal()) {
            let paused = is(&|v| v.paused);
            out.push(Act::Cancel);
            if !self.which.several() {
                out.push(if paused { Act::Resume } else { Act::Pause });
            }
        }
        if is(&|v| matches!(v.status, Status::Failed { .. })) {
            out.push(Act::Retry);
        }
        if is(&|v| v.status.is_terminal()) {
            out.push(Act::Remove);
        }
        out
    }

    fn act(&mut self, act: Act) {
        let runtime = self.rt.handle().clone();
        let _in = runtime.enter();
        let (id, before) = (self.id, self.me.view(&self.id));
        let node = self.me.node.clone();
        let accept = |files: Option<Vec<u32>>| {
            let opts = AcceptOptions {
                files,
                dest_dir: None,
            };
            node.accept(id, opts).unwrap()
        };
        match act {
            Act::Say(n) => {
                // It's as it comes out at the other end.
                let said = postcard::to_stdvec(&self.lies[n]).unwrap();
                let there = Msg::decode(&said).unwrap();
                if self.me.hear(&self.rt, there).is_err() {
                    // Only what no honest device can say ends the session.
                    let honest = match &self.lies[n] {
                        Msg::Hello { version, .. } => *version == PROTOCOL_VERSION,
                        // One may have been given another identity's transfers.
                        Msg::Offer { manifest } => manifest.open().is_ok(),
                        _ => true,
                    };
                    assert!(!honest, "that ended the session");
                    self.me.lose(0);
                }
            }
            Act::Leave => self.me.lose(0),
            Act::Join => self.me.join(0, self.liar),
            Act::Accept => accept(None),
            Act::AcceptLast => accept(Some(vec![1])),
            Act::Reject => node.reject(id, "no").unwrap(),
            Act::Cancel => node.cancel(id, "enough").unwrap(),
            Act::Pause => node.pause(id).unwrap(),
            Act::Resume => node.resume(id).unwrap(),
            Act::Retry => node.retry(id).unwrap(),
            Act::Remove => node.remove(id).unwrap(),
            Act::Wait => {
                self.rt.block_on(tokio::time::advance(LONG));
                node.tick();
            }
            Act::Crash => {
                drop(node);
                self.me.lose(0);
                flush_all(&self.me.node);
                self.me.node =
                    Device::start(&self.me.id, self.me.sends, &self.me.dir, &self.me.store);
                self.me.node.recheck(None);
            }
        }
        self.me.settle();
        if act == Act::Remove {
            assert!(
                !self.me.got(&FILES, false).partial,
                "parts of files are left"
            );
            // What was received is the user's now, who puts it elsewhere.
            let _ = std::fs::remove_dir_all(self.dir.join("got"));
        }
        let heard = self.heard();
        self.check(act, before, heard);
    }

    /// What should be so, whatever it says.
    fn check(&mut self, act: Act, before: Option<View>, heard: Vec<Msg>) {
        let now = self.me.view(&self.id);
        // Others don't notice, and it learns nothing about them.
        for (id, was) in &self.others {
            assert_eq!(self.me.about(id), *was, "someone else's transfer changed");
        }
        // And there's none it isn't allowed to offer.
        for t in self.me.node.transfers() {
            let known = t.id == self.id || self.others.iter().any(|(id, _)| *id == t.id);
            assert!(known, "offered by someone else, to someone else, or bad");
        }
        let mut text = format!("{heard:?}");
        let name = |id: TransferId| format!("{id:?}");
        match act {
            Act::Say(n) if n >= self.own_lies => {
                let each = (self.lies.len() - self.own_lies) / 4;
                let (which, n) = ((n - self.own_lies) / each, (n - self.own_lies) % each);
                let id = [NOTHING]
                    .into_iter()
                    .chain(self.others.iter().map(|o| o.0))
                    .nth(which)
                    .unwrap();
                text = text.replace(&name(id), "it");
                match which {
                    0 => _ = self.answers.insert(n, text),
                    _ => assert_eq!(text, self.answers[&n], "it can tell that there is one"),
                }
            }
            _ => {
                let known = self.others.iter().any(|(id, _)| text.contains(&name(*id)));
                assert!(!known, "it hears of another transfer: {text}");
            }
        }
        assert!(heard.len() < 50, "it hears a lot for that: {}", heard.len());

        match act {
            Act::Accept => self.yes = 2,
            Act::AcceptLast => self.yes = 1,
            Act::Reject | Act::Cancel => self.no = true,
            // Offered again after that, it's a new one.
            Act::Remove => (self.yes, self.no, self.theirs) = (0, false, Vec::new()),
            _ => {}
        }
        if let Some(v) = &now {
            // That it got everything it can say at any time: a no may come late.
            let late = self.which == Which::Gets && v.status == Status::Completed;
            assert!(!self.no || refused(v) || late, "the user said no");
            // Only its user can say yes, and whatever's over stays so.
            assert_eq!(
                v.paused,
                matches!(act, Act::Pause)
                    || before.as_ref().is_some_and(|b| b.paused)
                        && !matches!(act, Act::Resume | Act::Retry)
            );
            if let Some(b) = before.filter(|b| b.status.is_final()) {
                assert!(b.status == v.status || late, "{b:?} became {v:?}");
            }
        }
        match self.which {
            Which::Sends { .. } => self.check_got(now),
            Which::Gets => self.check_given(act, now, heard),
        }
    }

    fn check_got(&self, now: Option<View>) {
        let got = self.me.got(&FILES, false);
        assert!(!got.wrong, "something else is there");
        assert!(got.files <= self.yes, "files without a yes");
        assert!(!got.partial || self.yes > 0, "a folder without a yes");
        let Some(v) = now else { return };
        assert_eq!(v.taken, self.yes);
        if v.status == Status::Completed {
            assert_eq!(
                got.files + v.failed,
                self.yes,
                "completed without all of it"
            );
        }
        let st = self.me.node.inner.st.lock().unwrap();
        let t = &st.transfers[&self.id];
        assert!(t.inflight.len() <= 3 && t.bad <= MAX_BAD);
        let lists = t.files.iter().flatten();
        assert!(lists.map(|f| f.partial.len()).sum::<usize>() < 3);
    }

    /// It gets only what it was offered and wants, and only while the user
    /// lets it.
    fn check_given(&mut self, act: Act, now: Option<View>, heard: Vec<Msg>) {
        let said = match act {
            Act::Say(n) => Some(&self.lies[n]),
            _ => None,
        };
        // The first yes counts.
        if let Some(Msg::OfferReply {
            id,
            reply: OfferReply::Accept { files },
        }) = said
        {
            if *id == self.id && self.theirs.is_empty() && now.is_some() {
                self.theirs = files.iter().copied().filter(|f| *f < 2).collect();
                self.theirs.sort();
                self.theirs.dedup();
            }
        }
        let mut all = Vec::new();
        for m in heard {
            let Msg::Several {
                id,
                chunks,
                zstd,
                data,
            } = m
            else {
                all.push(m);
                continue;
            };
            let data = match zstd {
                true => Zstd::unpack_now(&data).unwrap(),
                false => data,
            };
            let mut rest = &data[..];
            for OneOf { file, index, len } in chunks {
                let data = rest.split_off(..len as usize).unwrap().to_vec();
                all.push(Msg::Chunk {
                    id,
                    file,
                    index,
                    data,
                });
            }
            assert!(rest.is_empty());
        }
        for m in all {
            let (file, index, data) = match m {
                Msg::Chunk {
                    id,
                    file,
                    index,
                    data,
                } if id == self.id => (file, index, data),
                Msg::ChunkZ {
                    id,
                    file,
                    index,
                    data,
                } if id == self.id => (file, index, Zstd::unpack_now(&data).unwrap()),
                Msg::Chunk { .. } | Msg::ChunkZ { .. } | Msg::Packed { .. } => {
                    panic!("chunks of something else")
                }
                // What's in them it may know as long as it can still get them.
                Msg::Hashes { hashes: some, .. } if !some.is_empty() => {
                    assert!(now.as_ref().is_some_and(|v| !v.status.is_final()));
                    continue;
                }
                Msg::ChunkMap { chunks, .. } if !chunks.is_empty() => {
                    assert!(now.as_ref().is_some_and(|v| !v.status.is_final()));
                    continue;
                }
                _ => continue,
            };
            let v = now.as_ref().expect("it's gone, and still sent");
            assert!(v.status == Status::Active && !v.paused, "sent anyway");
            assert!(self.theirs.contains(&file), "nobody asked for {file}");
            let from = index as usize * manifest::MIN_CHUNK_SIZE as usize;
            let all = content(file as usize, FILES[file as usize]);
            assert_eq!(all[from..][..data.len()], data);
        }
        if let Some(v) = &now {
            assert_eq!(v.taken, self.theirs.len());
        }
        for (f, size) in FILES.iter().enumerate() {
            let there = std::fs::read(self.dir.join(format!("mine/{f}"))).unwrap();
            assert_eq!(there, content(f, *size), "the file to send changed");
        }
    }
}

impl Device {
    /// Something is said to it, as the reader of a session takes it.
    fn hear(&mut self, rt: &tokio::runtime::Runtime, m: Msg) -> Result<()> {
        let end = self.ends[0].as_ref().unwrap();
        match m {
            Msg::Packed {
                id,
                file,
                index,
                by,
                data,
            } => {
                let packed = Packed {
                    file,
                    index,
                    by,
                    data,
                };
                rt.block_on(async {
                    self.node.on_packed(&end.ctx, id, packed);
                    // The clock only goes on while nobody has anything to do.
                    while self.node.with(&id, |t| t.line.is_unpacking()) == Some(true) {
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                });
                Ok(())
            }
            m => self.node.on_msg(&end.ctx, m),
        }
    }
}

#[derive(Default)]
struct Been {
    ways: HashMap<Hash, Vec<Act>>,
    todo: VecDeque<Vec<Act>>,
    busy: usize,
    steps: usize,
}

/// Everything it can say, in every order, or `most` in a row.
fn listen(which: Which, most: usize) {
    let began = std::time::Instant::now();
    let tmp = tempfile::tempdir_in("/dev/shm").unwrap();
    let been = Mutex::new(Been::default());
    been.lock().unwrap().todo.push_back(Vec::new());
    let stop = std::sync::atomic::AtomicBool::new(false);
    let threads = std::thread::available_parallelism().map_or(4, |n| n.get());
    // Only a look, if that's asked for.
    let secs = std::env::var("IDEAL_SECS").ok();
    let secs = secs.map_or(u64::MAX, |n| n.parse().unwrap());
    std::thread::scope(|scope| {
        for n in 0..threads {
            let (been, stop, dir) = (&been, &stop, tmp.path().join(n.to_string()));
            scope.spawn(move || {
                let _stop = Stop(stop);
                let mut side = Side::new(dir, which);
                while !stop.load(Ordering::Relaxed) && began.elapsed().as_secs() < secs {
                    let next = {
                        let mut b = been.lock().unwrap();
                        let next = b.todo.pop_front();
                        b.busy += usize::from(next.is_some());
                        if next.is_none() && b.busy == 0 {
                            return;
                        }
                        next
                    };
                    let Some(way) = next else {
                        std::thread::sleep(Duration::from_millis(1));
                        continue;
                    };
                    let go = |side: &mut Side| {
                        side.restart();
                        way.iter().for_each(|act| side.act(*act));
                        side.state()
                    };
                    let here = go(&mut side);
                    let mut found = Vec::new();
                    let acts = side.possible();
                    for act in &acts {
                        let how = std::panic::AssertUnwindSafe(|| side.act(*act));
                        if let Err(e) = std::panic::catch_unwind(how) {
                            let said = match act {
                                Act::Say(n) => format!("{:?}", side.lies[*n]),
                                _ => String::new(),
                            };
                            println!("{which:?}: after {way:?}, {act:?} {said:.300}\nfrom {here}");
                            std::panic::resume_unwind(e);
                        }
                        let there = side.state();
                        if there == here {
                            continue;
                        }
                        let mut on = way.clone();
                        on.push(*act);
                        found.push((manifest::chunk_hash(there.as_bytes()), on));
                        assert_eq!(go(&mut side), here, "{way:?} leads elsewhere now");
                    }
                    let mut b = been.lock().unwrap();
                    for (key, on) in found {
                        if let Entry::Vacant(new) = b.ways.entry(key) {
                            new.insert(on.clone());
                            if on.len() < most {
                                b.todo.push_back(on);
                            }
                        }
                    }
                    b.steps += acts.len();
                    if b.steps % 100_000 < acts.len() {
                        println!(
                            "{} states, {} to do, {way:?}\n{here}",
                            b.ways.len(),
                            b.todo.len()
                        );
                    }
                    b.busy -= 1;
                }
            });
        }
    });
    let been = been.into_inner().unwrap();
    let (n, left, steps) = (been.ways.len(), been.todo.len(), been.steps);
    println!(
        "{which:?}: {n} states, {left} unfinished, {steps} steps, {:?}",
        began.elapsed()
    );
}

/// The first few things it says or the user does, with every test run.
#[test]
fn in_short() {
    listen(Which::Sends(VERSION), 5);
    listen(Which::Gets, 3);
}

#[test]
#[ignore = "see formal/check.sh"]
fn it_sends() {
    listen(Which::Sends(VERSION), usize::MAX);
}

#[test]
#[ignore = "see formal/check.sh"]
fn it_sends_pieces() {
    listen(Which::Sends(PROTOCOL_VERSION_CDC), usize::MAX);
}

/// As an older version offers them.
#[test]
#[ignore = "see formal/check.sh"]
fn it_sends_hashes() {
    listen(Which::Sends(PROTOCOL_VERSION), usize::MAX);
}

#[test]
#[ignore = "see formal/check.sh"]
fn it_gets() {
    listen(Which::Gets, usize::MAX);
}

/// The other end of a real session, by what it says and how it listens.
struct Says {
    first: VecDeque<Msg>,
    /// Then this, forever.
    then: Option<Msg>,
    said: Arc<AtomicU64>,
}

/// How long it takes to read ten messages, and how many it read.
struct Reads(Duration, Arc<AtomicU64>);

#[async_trait::async_trait]
impl crypto::FrameReceiver for Says {
    async fn recv(&mut self) -> Result<Vec<u8>> {
        let Some(m) = self.first.pop_front().or_else(|| self.then.clone()) else {
            return std::future::pending().await;
        };
        self.said.fetch_add(1, Ordering::Relaxed);
        m.encode()
    }
}

#[async_trait::async_trait]
impl crypto::FrameSender for Reads {
    async fn put(&mut self, _: &[u8]) -> Result<()> {
        if self.1.fetch_add(1, Ordering::Relaxed).is_multiple_of(10) {
            tokio::time::sleep(self.0).await;
        }
        Ok(())
    }
    async fn flush(&mut self) -> Result<()> {
        Ok(())
    }
}

/// How much was said on it and read from it.
type Counts = (Arc<AtomicU64>, Arc<AtomicU64>);

fn connect(node: &Node, who: PeerId, first: Vec<Msg>, then: Option<Msg>, read: Duration) -> Counts {
    let (said, heard) = Counts::default();
    let info = LinkInfo {
        transport: "test".into(),
        remote: String::new(),
        relayed: false,
        via: None,
    };
    let says = Says {
        first: first.into(),
        then,
        said: said.clone(),
    };
    node.register_session(SecureChannel {
        remote: who,
        suite: "test",
        info,
        handshake_hash: Vec::new(),
        tx: Box::new(Reads(read, heard.clone())),
        rx: Box::new(says),
        received: said.clone(),
        taken: Arc::default(),
    });
    (said, heard)
}

/// Someone who asks and asks and never reads the answers doesn't get us to
/// pile them up, and is gone after a while. Someone who's only slow gets all.
#[test]
fn who_never_listens() {
    let tmp = tempfile::tempdir_in("/dev/shm").unwrap();
    let rt = runtime();
    let _in = rt.enter();
    let [me, liar] = [(); 2].map(|_| Identity::generate());
    let d = Device::new(&me, false, tmp.path().into(), Saved::default());
    let file = tmp.path().join("file");
    std::fs::write(&file, content(0, LARGE)).unwrap();
    let sent = d
        .node
        .send(liar.peer_id(), vec![file], SendOptions::default());
    let id = rt.block_on(sent).unwrap();
    let hello = Msg::Hello {
        version: PROTOCOL_VERSION,
        agent: String::new(),
        features: vec![],
    };
    let ask = Msg::GetChunkMap {
        id,
        file: 0,
        start: 0,
        count: 2,
    };
    let lost = Msg::GetChunkMap {
        id: NOTHING,
        file: 0,
        start: 0,
        count: 2,
    };
    let resume = Msg::Resume {
        id: NOTHING,
        role: Role::Sender,
        manifest_digest: [0; 32],
        paused: false,
    };
    let most = (MAX_DUE / 64) as u64;
    for m in [Msg::Ping { n: 1 }, hello, ask, lost, resume] {
        let wait = |secs| rt.block_on(tokio::time::sleep(Duration::from_secs(secs)));
        let (said, _) = connect(&d.node, liar.peer_id(), vec![], Some(m.clone()), LONG);
        wait(1);
        let n = said.load(Ordering::Relaxed);
        assert!(n <= most + 2, "{n} answers to {m:?} wait");
        wait(10);
        assert_eq!(said.load(Ordering::Relaxed), n, "it goes on listening");
        assert!(d.node.is_connected(&liar.peer_id()));
        wait(60);
        assert!(!d.node.is_connected(&liar.peer_id()));

        let lots = vec![m; most as usize + 9];
        let (said, heard) = connect(
            &d.node,
            liar.peer_id(),
            lots,
            None,
            Duration::from_millis(1),
        );
        wait(most / 1000);
        assert_eq!(said.load(Ordering::Relaxed), most + 9);
        assert!(heard.load(Ordering::Relaxed) >= most + 9);
        d.node.inner.st.lock().unwrap().sessions.clear();
        wait(100);
    }
}

/// Hashes are only asked for as fast as they come, so an honest device
/// never gets someone else to stop listening (see [`MAX_DUE`]). An answer that
/// comes twice, as it does when it's asked for again, changes nothing.
#[test]
fn hashes_are_asked_for_bit_by_bit() {
    let all = [PROTOCOL_VERSION, PROTOCOL_VERSION_CDC, VERSION];
    all.into_iter().for_each(answer_twice);
}

fn answer_twice(version: u16) {
    let tmp = tempfile::tempdir_in("/dev/shm").unwrap();
    let rt = runtime();
    let _in = rt.enter();
    let [me, liar] = [(); 2].map(|_| Identity::generate());
    let mut d = Device::new(&me, false, tmp.path().into(), Saved::default());
    let page = MAX_HASHES_PER_MSG as usize;
    let len = each(version) as u32;
    let size = (2 * page as u64 - 1) * len as u64;
    // Few different ones: what's asked for of the files is something else.
    let map = |f: u32| -> Vec<(u32, Hash)> {
        let hash = |i| (len, [f as u8 * 2 + u8::from(i < page); 32]);
        (0..2 * page - 1).map(hash).collect()
    };
    let only = |map: &[(u32, Hash)]| -> Vec<Hash> { map.iter().map(|c| c.1).collect() };
    let root = |f| manifest::root(version, manifest::MIN_CHUNK_SIZE, size, &map(f));
    let files = (0..10)
        .map(|f| entry(&f.to_string(), size, root(f)))
        .collect();
    let signed = offer(&liar, None, files, version);
    let id = signed.open().unwrap().transfer_id;
    d.join(0, liar.peer_id());
    d.hear(&rt, Msg::Offer { manifest: signed }).unwrap();
    d.node.accept(id, AcceptOptions::default()).unwrap();
    let (mut asked, mut answered, mut looks) = (VecDeque::new(), 0, 200);
    loop {
        d.settle();
        let said = d.ends[0].as_mut().unwrap().said.drain(..);
        asked.extend(said.filter_map(|m| match m {
            Msg::GetHashes {
                file, start, count, ..
            }
            | Msg::GetChunkMap {
                file, start, count, ..
            } => Some((file, start, count as usize)),
            _ => None,
        }));
        let waiting: usize = asked.iter().map(|(.., n)| 64 + n * 36).sum();
        assert!(waiting <= MAX_ASKED + (1 << 20) && waiting * 3 / 2 < MAX_DUE);
        let Some((file, start, count)) = asked.pop_front() else {
            // Of what's the same everywhere, only some is looked at each time.
            if looks == 0 {
                break;
            }
            looks -= 1;
            d.node.tick();
            continue;
        };
        for _ in 0..2 {
            let all = map(file);
            let chunks: Vec<_> = all[start as usize..].iter().take(count).copied().collect();
            let hashes = only(&chunks);
            let m = match version != PROTOCOL_VERSION {
                true => Msg::ChunkMap {
                    id,
                    file,
                    start,
                    chunks,
                },
                false => Msg::Hashes {
                    id,
                    file,
                    start,
                    hashes,
                },
            };
            d.hear(&rt, m).unwrap();
        }
        answered += 1;
    }
    assert_eq!(answered, 20);
    let st = d.node.inner.st.lock().unwrap();
    let t = &st.transfers[&id];
    assert_eq!((t.chunks.iter().flatten().count(), t.bad), (10, 0));
}

/// What the strangers in [`a_crowd_of_strangers`] want.
enum Crowd {
    /// Some want nothing, some change their mind, some offer a lot.
    AllKinds,
    Withdraws,
    OffersALot,
    /// Each stays and waits for an answer.
    Insists,
}

/// However many strangers come, and whatever they offer, they take up only so
/// much room, and nobody the user knows is kept out by them or forgotten.
#[test]
fn a_crowd_of_strangers() {
    let tmp = tempfile::tempdir_in("/dev/shm").unwrap();
    let rt = runtime();
    let _in = rt.enter();
    let new = Identity::generate;
    let (me, friend, added) = (new(), new(), new().peer_id());
    let offers = |who: &Identity, n: usize, files: u64| -> Vec<Msg> {
        let one = |n: u64| {
            let files = (0..files).map(|f| entry(&format!("{n} {f:0200}"), 9, [7; 32]));
            Msg::Offer {
                manifest: offer(who, None, files.collect(), VERSION),
            }
        };
        (0..n as u64).map(one).collect()
    };
    let wait = || rt.block_on(tokio::time::sleep(Duration::from_millis(1)));
    let waiting = |d: &Device, who: Option<PeerId>| {
        let st = d.node.inner.st.lock().unwrap();
        let theirs = |t: &&Transfer| match who {
            Some(who) => t.rec.peer == who,
            None => t.rec.peer != friend.peer_id(),
        };
        let all = st.transfers.values().filter(theirs);
        let bytes: usize = all.clone().map(|t| t.signed.bytes.len()).sum();
        (all.count(), bytes)
    };
    for crowd in [
        Crowd::AllKinds,
        Crowd::Withdraws,
        Crowd::OffersALot,
        Crowd::Insists,
    ] {
        let d = Device::new(&me, false, tmp.path().into(), Saved::default());
        let _ = d.node.set_peer(friend.peer_id(), |p| p.verified = true);
        let _ = d.node.set_peer(added, |_| {});
        let mut last = (0, 0);
        for n in 0..5 * MAX_STRANGERS {
            let who = new();
            let mut says = match (&crowd, n % 4) {
                (Crowd::AllKinds, 0) => vec![],
                (Crowd::AllKinds, 2) => offers(&who, 3, 1),
                (Crowd::OffersALot, _) => offers(&who, 1, 2000),
                _ => offers(&who, 1, 1),
            };
            let changes_its_mind = match crowd {
                Crowd::AllKinds => n % 4 == 1,
                _ => matches!(crowd, Crowd::Withdraws),
            };
            if changes_its_mind {
                let Msg::Offer { manifest } = &says[0] else {
                    panic!()
                };
                let id = manifest.open().unwrap().transfer_id;
                let control = Control::Cancel {
                    reason: String::new(),
                };
                says.push(Msg::Control { id, control });
            }
            connect(&d.node, who.peer_id(), says, None, Duration::ZERO);
            wait();
            if !matches!(crowd, Crowd::Insists) && n % 5 == 0 {
                let mut st = d.node.inner.st.lock().unwrap();
                st.sessions.remove(&who.peer_id());
            }
            let (count, bytes) = waiting(&d, None);
            assert!(
                count <= MAX_STRANGERS && bytes <= MAX_STRANGERS_OFFER,
                "{count} {bytes}"
            );
            assert_eq!(d.store.0.lock().unwrap().transfers.len(), count);
            if matches!(crowd, Crowd::Withdraws) {
                // What's over takes no room from the next one.
                assert_eq!(waiting(&d, Some(who.peer_id())).0, 1);
            }
            let st = d.node.inner.st.lock().unwrap();
            let (here, known) = (st.sessions.len(), st.peers.len());
            assert!(here <= MAX_STRANGERS, "{here}");
            assert!(known <= MAX_STRANGERS_KNOWN + 2, "{known}");
            assert!(st.over.len() <= here && st.peers.contains_key(&added));
            last = (count, bytes);
        }
        match crowd {
            Crowd::OffersALot => assert!(last.1 > MAX_STRANGERS_OFFER * 3 / 4, "{last:?}"),
            _ => assert!(last.0 > MAX_STRANGERS / 2, "{last:?}"),
        }
        // None of it is taken from the user's friends. They can offer more than
        // anyone looks through, but not without end.
        let theirs = offers(&friend, 1000, 1);
        connect(&d.node, friend.peer_id(), theirs, None, Duration::ZERO);
        wait();
        assert!(d.node.is_connected(&friend.peer_id()));
        let (count, bytes) = waiting(&d, Some(friend.peer_id()));
        let room = MAX_WAITING_OFFERS - bytes - count * KEPT_OF_OFFER;
        assert!(count > 900 && room < 2 * KEPT_OF_OFFER, "{count} {bytes}");
    }
}

/// Someone the user knows can offer something and take it back, and call
/// themselves something else, as often as they like. What's kept of it has an end,
/// and so has what it costs.
#[test]
fn a_contact_that_never_rests() {
    let tmp = tempfile::tempdir_in("/dev/shm").unwrap();
    let rt = runtime();
    let _in = rt.enter();
    let [me, friend] = [(); 2].map(|_| Identity::generate());
    let d = Device::new(&me, false, tmp.path().into(), Saved::default());
    let _ = d.node.set_peer(friend.peer_id(), |p| p.verified = true);
    let wait = |ms| rt.block_on(tokio::time::sleep(Duration::from_millis(ms)));
    let withdrawn = (0..200).flat_map(|n| {
        let manifest = offer(
            &friend,
            None,
            vec![entry(&n.to_string(), 9, [7; 32])],
            VERSION,
        );
        let id = manifest.open().unwrap().transfer_id;
        let reason = String::new();
        let control = Control::Cancel { reason };
        [Msg::Offer { manifest }, Msg::Control { id, control }]
    });
    connect(
        &d.node,
        friend.peer_id(),
        withdrawn.collect(),
        None,
        Duration::ZERO,
    );
    wait(1);
    let kept = d.node.inner.st.lock().unwrap().transfers.values().count();
    assert_eq!(kept, MAX_WITHDRAWN + 1);
    assert_eq!(d.store.0.lock().unwrap().transfers.len(), kept);

    d.node.tick();
    let (before, mut events) = (d.store.3.load(Ordering::Relaxed), d.node.subscribe());
    let names = (0..=1000).map(|n| {
        let name = Some(format!("{}", n % 2));
        Msg::Profile { name }
    });
    connect(
        &d.node,
        friend.peer_id(),
        names.collect(),
        None,
        Duration::ZERO,
    );
    for _ in 0..20 {
        wait(500);
        d.node.tick();
    }
    let st = d.node.inner.st.lock().unwrap();
    assert_eq!(st.names.shown(&friend.peer_id()).as_deref(), Some("0"));
    let saved = d.store.3.load(Ordering::Relaxed) - before;
    let mut told = 0;
    while let Ok(e) = events.try_recv() {
        told += usize::from(matches!(e, Event::PeerUpdated { .. }));
    }
    assert!(
        (1..=2).contains(&saved) && (1..=2).contains(&told),
        "{saved} {told}"
    );
}
