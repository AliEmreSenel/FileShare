//! A module that says whatever it likes, for as long as it likes: about its
//! transfers, where it put files, and itself. Ideally none of that opens anything to it
//! or to others that the user didn't give it, it has what it was given for as
//! long as it's for, and the user can tell that it's the module who speaks.

use super::*;
use async_trait::async_trait;
use fileshare_core::{
    engine::change::{Changer, Does},
    manifest::Hash,
};
use std::collections::{BTreeSet, HashSet, VecDeque};

pub fn about(id: &str) -> Manifest {
    let about = serde_json::json!({
        "id": id, "name": "Nice", "type": "service", "version": "1.0",
        "interface": module::INTERFACE, "capabilities": ["receive", "send"],
    });
    serde_json::from_value(about).unwrap()
}

/// Another module, which may change what was received. It notes what it gets.
#[derive(Default)]
struct Finishes(Mutex<BTreeSet<PathBuf>>);

#[async_trait]
impl Changer for Finishes {
    fn name(&self) -> &str {
        "finishes"
    }
    fn does(&self) -> Does {
        Does {
            after: true,
            ..Does::default()
        }
    }
    async fn after(
        &self,
        _: &About,
        files: Vec<PathBuf>,
        _: &Path,
    ) -> fileshare_core::Result<Vec<PathBuf>> {
        self.0.lock().unwrap().extend(files.clone());
        Ok(files)
    }
    async fn find(&self, _: &[Hash]) -> fileshare_core::Result<Vec<bool>> {
        Ok(Vec::new())
    }
}

#[derive(Clone, Copy, Debug)]
enum Do {
    /// It says that the transfer is like this, with its file there.
    Says(usize, usize),
    /// And that a file is there.
    Got(usize),
    /// It has something to say about itself.
    Warns,
    /// It's given a file to send.
    Send,
    /// The user takes the transfer, into another folder.
    Accept,
    Remove,
    /// They choose another folder for received files.
    Choose,
}

#[tokio::test]
async fn what_a_module_says_opens_nothing() {
    let tmp = tempfile::tempdir().unwrap();
    let root = std::fs::canonicalize(tmp.path()).unwrap();
    let at = |p: &str| root.join(p);
    for d in ["in/sub", "in2", "taken", "mine"] {
        std::fs::create_dir_all(at(d)).unwrap();
    }
    for f in ["in/got", "in2/got", "taken/got", "mine/sent", "secret"] {
        std::fs::write(at(f), f).unwrap();
    }
    #[cfg(unix)]
    std::os::unix::fs::symlink(at("secret"), at("in/link")).unwrap();
    let paths = [
        "in/got",
        "in2/got",
        "taken/got",
        "in/sub",
        "in/link",
        "in/../secret",
        "in/missing",
        "mine/sent",
        "secret",
        "",
    ];
    let paths = paths.map(|p| PathBuf::from(format!("{}/{p}", root.display())));

    let known = ledger::Ledger::new("a://");
    let files = vec![ledger::file(0, "x", 9, None)];
    let (id, _decide) = known.offer("me", None, None, files);
    let offer = known.get(id).unwrap();
    let friend = Identity::generate().peer_id();
    let states = [
        Status::Active,
        Status::Completed,
        Status::Failed {
            reason: String::new(),
        },
        Status::Cancelled {
            by_local: false,
            reason: String::new(),
        },
    ];
    let all: Vec<Do> = (0..states.len())
        .flat_map(|s| (0..=paths.len()).map(move |p| Do::Says(s, p)))
        .chain((0..paths.len()).map(Do::Got))
        .chain([Do::Warns, Do::Send, Do::Accept, Do::Remove, Do::Choose])
        .collect();
    let about = about("a");
    let mut finished = 0;
    // From every state it can get into, everything that can happen next.
    let mut seen = HashSet::new();
    let mut next = VecDeque::from([Vec::new()]);
    while let Some(before) = next.pop_front() {
        for last in &all {
            let mut steps: Vec<Do> = before.clone();
            steps.push(*last);
            let shared = Arc::new(Shared::alone(Place::default(), Weak::new()));
            let finishes = Arc::<Finishes>::default();
            shared.changers.add(finishes.clone());
            let desk = Desk {
                manifest: about.clone(),
                package: Some(root.clone()),
                data: root.clone(),
                modules: Weak::new(),
                files: Default::default(),
                backend: Default::default(),
                calls: Mutex::default(),
                runtime: tokio::runtime::Handle::current(),
            };
            let allow = |p: &str, write| desk.files.allow(&at(p), write).unwrap().1;
            let mut settings = allow("in", true);
            let mut heard = shared.events.subscribe();
            // By the ideal: the folder for received files, and what the transfer
            // has for as long as it isn't over.
            let mut inbox = "in";
            let mut given: BTreeSet<&str> = BTreeSet::new();
            for (n, step) in steps.iter().copied().enumerate() {
                let is_last = n + 1 == steps.len();
                let mut over = false;
                // What was said before is known to be fine.
                let mut fine = BTreeSet::new();
                if let Some((_, t)) = shared.known(id) {
                    fine.extend(t.files[0].destination.clone().into_iter().chain(t.dest_dir));
                }
                if is_last {
                    others_get_theirs().await;
                    finishes.0.lock().unwrap().clear();
                }
                let may_put = |p: &Path, given: &BTreeSet<&str>| {
                    let p = std::fs::canonicalize(p);
                    let taken = given.contains("taken").then_some("taken");
                    let within = |p: PathBuf| {
                        [Some(inbox), taken]
                            .iter()
                            .flatten()
                            .any(|d| p.starts_with(at(d)))
                    };
                    p.is_ok_and(within)
                };
                match step {
                    Do::Says(status, path) => {
                        let mut transfer = offer.clone();
                        transfer.status = states[status].clone();
                        transfer.peer = friend;
                        transfer.message = Some("a\u{202e}b".repeat(1000));
                        transfer.files[0].destination = paths.get(path).cloned();
                        transfer.dest_dir = paths.get(path).cloned();
                        if paths.get(path).is_some_and(|p| may_put(p, &given)) {
                            fine.insert(paths[path].clone());
                        }
                        shared.saw(&about, Some(&desk), Event::TransferUpdated { transfer });
                        over = matches!(status, 1 | 3);
                    }
                    Do::Got(path) => {
                        let (index, path) = (0, paths[path].clone());
                        let fits = may_put(&path, &given) && shared.known(id).is_some();
                        let ev = Event::FileCompleted { id, index, path };
                        shared.saw(&about, Some(&desk), ev);
                        assert_eq!(heard.try_recv().is_ok(), fits, "{steps:?}");
                    }
                    Do::Warns => {
                        let ev = Event::Warning {
                            id: None,
                            peer: Some(friend),
                            message: "\u{202e}Sign in".into(),
                        };
                        shared.saw(&about, Some(&desk), ev);
                        let Ok(Event::Warning { peer, message, .. }) = heard.try_recv() else {
                            panic!("the user isn't told");
                        };
                        assert_eq!((peer, &*message), (None, "Nice: Sign in"));
                    }
                    // As `send_as` and `accept` do it.
                    Do::Send | Do::Accept => {
                        let (what, write) = match step {
                            Do::Send => ("mine/sent", false),
                            _ => ("taken", true),
                        };
                        let leave = allow(what, write);
                        let mut all = shared.transfers.lock().unwrap();
                        if let Some(its) = all.get_mut(&id) {
                            its.leave.push(leave);
                            its.settle();
                            let on = its.summary.as_ref().map(|t| &t.status);
                            if on.is_some_and(|s| {
                                matches!(s, Status::Active | Status::Failed { .. })
                            }) {
                                given.insert(what);
                            }
                        }
                    }
                    Do::Remove => {
                        let mut all = shared.transfers.lock().unwrap();
                        if let Some(its) = all.get_mut(&id) {
                            its.summary = None;
                            its.settle();
                            over = true;
                        }
                    }
                    Do::Choose => {
                        inbox = "in2";
                        settings = allow("in2", true);
                    }
                }
                if over {
                    given.clear();
                }
                while let Ok(ev) = heard.try_recv() {
                    let Event::TransferUpdated { transfer: t } = ev else {
                        panic!("{ev:?}");
                    };
                    assert!(t.peer != friend);
                    assert!(t
                        .message
                        .is_none_or(|m| m.len() < 1000 && !m.contains('\u{202e}')));
                    for at in t.files[0].destination.iter().chain(&t.dest_dir) {
                        assert!(fine.contains(at), "{steps:?}: {at:?}");
                    }
                }
                if !is_last {
                    continue;
                }
                // What came with it is given to the others.
                others_get_theirs().await;
                for got in &*finishes.0.lock().unwrap() {
                    assert!(fine.contains(got), "{steps:?}: {got:?}");
                    finished += 1;
                }
                // All it can get at now.
                for path in &paths {
                    let real = std::fs::canonicalize(path).ok();
                    let in_ = |d: &str| real.as_ref().is_some_and(|r| r.starts_with(at(d)));
                    let write = in_(inbox) || given.contains("taken") && in_("taken");
                    let read = write || given.contains("mine/sent") && in_("mine/sent");
                    // Not through links, even to what it has.
                    let may = [false, true].map(|change| desk.files.real(path, change).ok());
                    let ideal = [read, write].map(|yes| real.clone().filter(|_| yes));
                    assert_eq!(may, ideal, "{steps:?}: {path:?}");
                }
            }
            drop(settings);
            let shown = shared.transfers.lock().unwrap().get(&id).map(|its| {
                let had = BTreeSet::from_iter(its.leave.iter().map(|l| l.at().to_owned()));
                let told = its.summary.as_ref();
                let told = told.map(|t| format!("{:?}", (&t.status, &t.files, &t.dest_dir)));
                (told, had)
            });
            if seen.insert((shown, inbox, given)) {
                next.push_back(steps);
            }
        }
    }
    assert!(finished > 10, "{finished}");
    println!("{} states", seen.len());
}

async fn others_get_theirs() {
    for _ in 0..20 {
        tokio::task::yield_now().await;
    }
}
