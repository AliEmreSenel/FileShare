//! Transfers that FileShare 0.2 has saved. What was over is in the list as before. What wasn't can't
//! go on, as both sides speak otherwise now, but for what hadn't been offered yet.

use super::*;
use crate::engine::{list::List, rules::End};

#[derive(Deserialize)]
enum Role {
    Sender,
    Receiver,
}

#[derive(Deserialize)]
struct Old {
    id: TransferId,
    role: Role,
    peer: PeerId,
    status: serde_json::Value,
    #[serde(default, with = "path::option")]
    dest_dir: Option<PathBuf>,
    accepted: Vec<u32>,
    finished: Vec<Option<path::One>>,
    created_at: u64,
    updated_at: u64,
    #[serde(default)]
    removed: bool,
}

#[derive(Deserialize)]
pub(crate) struct Signed {
    bytes: Vec<u8>,
    _sig: Vec<u8>,
}

impl Signed {
    /// Which transfer it is, and how many files it has.
    pub(crate) fn about(&self) -> Option<(TransferId, u64)> {
        let (of, _) = postcard::take_from_bytes::<Manifest>(&self.bytes).ok()?;
        Some((of.id, of.files.len() as u64))
    }
}

#[derive(Deserialize)]
struct Manifest {
    _version: u16,
    id: TransferId,
    _sender: PeerId,
    _recipient: Option<PeerId>,
    _created_at: u64,
    _chunk_size: u32,
    files: Vec<File>,
    message: Option<String>,
}

#[derive(Deserialize)]
struct File {
    path: String,
    size: u64,
    _root: [u8; 32],
    mode: Option<u32>,
    mtime: Option<i64>,
    _mime: Option<String>,
}

/// Save it as it is now. Nothing if it isn't one, or was off the list.
pub(super) fn take_over(store: &FsStore, dir: &Path) -> Result<Option<Record>> {
    let [rec, manifest] = [RECORD, "manifest.bin"].map(|name| read_opt(&dir.join(name)));
    let (Some(rec), Some(manifest)) = (rec?, manifest?) else {
        return Ok(None);
    };
    let old: Old = from_json(&rec)?;
    let manifest: Signed = postcard::from_bytes(&manifest)?;
    let (manifest, _) = postcard::take_from_bytes::<Manifest>(&manifest.bytes)?;
    if old.removed {
        return Ok(None);
    }
    let sends = matches!(old.role, Role::Sender);
    let mut rec = Record::new(old.id, old.peer, Deal::give());
    let was = |name: &str| old.status == name || old.status.get(name).is_some();
    let end = match () {
        () if was("Completed") => End::Complete,
        () if was("Rejected") => End::Declined,
        () if was("Cancelled") => End::Cancelled,
        () => {
            let why = "It was started by an older version of FileShare: send it again.";
            rec.why = Some(why.into());
            End::Cancelled
        }
    };
    rec.created_at = old.created_at;
    rec.updated_at = old.updated_at;
    rec.note = manifest.message;
    rec.dest = old.dest_dir;
    rec.staged = !sends;
    let files = manifest.files.into_iter().enumerate();
    let mut files: Vec<_> = files
        .map(|(i, f)| {
            let entry = Entry {
                path: f.path,
                size: f.size,
                mtime: f.mtime,
                mode: f.mode,
            };
            let wanted = sends || old.accepted.contains(&(i as u32));
            (entry, wanted, old.finished.get(i).cloned().flatten())
        })
        .collect();
    files.sort_by(|(a, ..), (b, ..)| a.path.split('/').cmp(b.path.split('/')));
    let mut list = List::new(store.list(&rec.id))?;
    let mut got = Got::default();
    for (n, (entry, wanted, at)) in (0..).zip(files) {
        let one = n..n + 1;
        if !wanted {
            got.choice.skip.insert(one.clone());
        }
        if let Some(path::One(at)) = at {
            got.placed.insert(one);
            if rec.dest.as_ref().map(|d| d.join(&entry.path)) != Some(at.clone()) {
                got.names.insert(n, path::One(at));
            }
            rec.done = (rec.done.0 + 1, rec.done.1 + entry.size);
        }
        if rec.first.len() < crate::engine::FIRST_FILES {
            rec.first.push(entry.clone());
        }
        list.push(entry)?;
    }
    list.save()?;
    (rec.files, rec.bytes) = (list.files(), list.bytes());
    if sends && end == End::Complete {
        rec.done = (rec.files, rec.bytes);
    }
    rec.deal = Deal::ended(sends, end);
    store.save_got(&rec.id, &got)?;
    store.save(&rec)?;
    // Last: until then it's done once more.
    let rest = std::fs::read_dir(dir)?.flatten();
    let old = |name: &str| {
        ["chunkmap", "hashes", "bitmap"]
            .iter()
            .any(|p| name.starts_with(p))
    };
    let rest = rest.filter(|f| f.file_name().to_str().is_some_and(old));
    rest.for_each(|f| _ = std::fs::remove_file(f.path()));
    std::fs::remove_file(dir.join("manifest.bin"))?;
    Ok(Some(rec))
}

#[derive(Deserialize)]
struct Unsent {
    id: TransferId,
    peer: PeerId,
    #[serde(with = "path::all")]
    paths: Vec<PathBuf>,
    message: Option<String>,
    created_at: u64,
    #[serde(default)]
    modules: Option<Vec<String>>,
}

/// Those whose files were still being read: that can start again.
pub(super) fn unsent(store: &FsStore) -> Vec<Record> {
    let dir = store.root.join("sending");
    let all = std::fs::read_dir(&dir).into_iter().flatten().flatten();
    let one = |f: std::fs::DirEntry| {
        let old: Unsent = from_json(&std::fs::read(f.path()).ok()?).ok()?;
        let mut rec = Record::new(old.id, old.peer, Deal::give());
        rec.paths = old.paths;
        rec.note = old.message;
        rec.created_at = old.created_at;
        rec.modules = old.modules;
        store.save(&rec).ok()?;
        let _ = std::fs::remove_file(f.path());
        Some(rec)
    };
    all.filter_map(one).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// As FileShare 0.2 saved them on the receiving side: one that's done but for a file that wasn't
    /// wanted, where another had to get another name, and one that wasn't answered yet.
    #[test]
    fn what_was_saved_before_is_still_in_the_list() {
        let dir = tempfile::tempdir().unwrap();
        let store = FsStore::open(dir.path()).unwrap();
        let old = [
            (
                "d336b8f3a1c786e2db245eec11a6786c",
                include_bytes!("old/done.json").as_slice(),
                include_bytes!("old/done.bin").as_slice(),
            ),
            (
                "7361c757991cb6f3fb92cfe5f206b6b8",
                include_bytes!("old/open.json"),
                include_bytes!("old/open.bin"),
            ),
        ];
        for (id, record, manifest) in old {
            let at = dir.path().join("transfers").join(id);
            std::fs::create_dir_all(&at).unwrap();
            std::fs::write(at.join(RECORD), record).unwrap();
            std::fs::write(at.join("manifest.bin"), manifest).unwrap();
        }
        // The second time they're as they are now.
        for _ in 0..2 {
            let mut all = store.load_all().unwrap();
            all.sort_by_key(|rec| rec.deal.end() != Some(End::Complete));
            let [done, open] = &all[..] else {
                panic!("{all:?}")
            };
            assert_eq!(done.deal.end(), Some(End::Complete));
            assert_eq!((done.note.as_deref(), done.files), (Some("hello"), 3));
            assert_eq!(done.done, (2, 15));
            let list = List::open(store.list(&done.id), Some(3)).unwrap();
            let paths: Vec<_> = list
                .some(0..3, 3)
                .unwrap()
                .into_iter()
                .map(|of| of.entry.path)
                .collect();
            assert_eq!(paths, ["a.txt", "photos/one.txt", "photos/two.txt"]);
            let got = store.load_got(&done.id).unwrap();
            assert_eq!(got.names[&0].0, Path::new("/home/me/got/a (1).txt"));
            assert!(got.placed.has(1) && got.choice.skip.has(2) && !got.names.contains_key(&1));
            assert_eq!(open.deal.end(), Some(End::Cancelled));
            assert!(open.why.as_ref().unwrap().contains("older version"));
        }
    }
}
