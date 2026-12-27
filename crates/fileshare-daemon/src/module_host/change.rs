//! Modules that change files or keep parts of them, as the engine has its own.

use super::{files, Chosen, Live, Shared};
use async_trait::async_trait;
use fileshare_core::{
    engine::{
        change::{self, About, Changer, Changers, Does, Piece, SourceFile, MADE},
        list::Entry,
        walk::Walk,
    },
    manifest::{Hash, TransferId},
    wire::Role,
    Error, Result,
};
use fileshare_ipc::{
    methods,
    module::{self, chunks, doors, ChunkCall, Finish, Named, Opened, Prepare, Stream},
    Backend, IpcError, SendParams, TransferIdParams,
};
use serde::{de::DeserializeOwned, Serialize};
use std::{
    collections::{HashMap, HashSet},
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{sync::Mutex, time::timeout};

/// How long whole files may take.
const FILES_WITHIN: Duration = Duration::from_secs(24 * 3600);
const CHUNK_WITHIN: Duration = Duration::from_secs(60);

pub struct Changing {
    id: String,
    does: Does,
    live: Arc<Live>,
    chosen: Chosen,
    opened: Opened,
    /// Not there if the last call went wrong halfway.
    chunks: Mutex<Option<Stream>>,
}

/// The module has something to do for a transfer for as long as this is there.
struct InUse<'a>(&'a Live);

impl<'a> InUse<'a> {
    fn new(live: &'a Live) -> Self {
        live.uses.lock().unwrap().now += 1;
        Self(live)
    }
}

impl Drop for InUse<'_> {
    fn drop(&mut self) {
        let mut uses = self.0.uses.lock().unwrap();
        uses.now -= 1;
        uses.last = Some(Instant::now());
    }
}

/// It takes part for as long as this is there.
pub struct TakesPart(Arc<Changers>, String);

impl Drop for TakesPart {
    fn drop(&mut self) {
        self.0.remove(&self.1);
    }
}

impl Changing {
    /// Have a module take part, if it changes anything.
    pub async fn start(
        shared: &Shared,
        id: &str,
        does: Does,
        live: Arc<Live>,
        chosen: Chosen,
    ) -> fileshare_ipc::Result<Option<TakesPart>> {
        if does == Does::default() {
            return Ok(None);
        }
        let (opened, stream) = match does.pack || does.keep {
            true => open(&live).await.map(|(o, s)| (o, Some(s)))?,
            false => Default::default(),
        };
        shared.changers.add(Arc::new(Self {
            id: id.into(),
            does,
            live,
            chosen,
            opened,
            chunks: Mutex::new(stream),
        }));
        Ok(Some(TakesPart(shared.changers.clone(), id.into())))
    }

    async fn ask(&self, call: ChunkCall, data: &[u8]) -> Result<Option<Vec<u8>>> {
        let _busy = InUse::new(&self.live);
        let mut held = self.chunks.lock().await;
        // The whole transfer depends on it: once more before that fails.
        let mut answer = self.ask_once(&mut held, &call, data).await;
        if answer.is_err() {
            answer = self.ask_once(&mut held, &call, data).await;
        }
        answer?.map_err(Error::Other)
    }

    async fn ask_once(
        &self,
        held: &mut Option<Stream>,
        call: &ChunkCall,
        data: &[u8],
    ) -> Result<std::result::Result<Option<Vec<u8>>, String>> {
        let mut stream = match held.take() {
            Some(stream) => stream,
            None => open(&self.live).await.map_err(error)?.1,
        };
        let answer = timeout(CHUNK_WITHIN, chunks::ask(&mut stream, call, data)).await;
        let answer = answer.map_err(|_| Error::Other("it doesn't answer".into()))??;
        *held = Some(stream);
        Ok(answer)
    }

    /// Have it do what takes as long as it takes. It's told if nobody waits
    /// for that anymore.
    async fn work<R: DeserializeOwned>(
        &self,
        id: TransferId,
        method: &str,
        params: impl Serialize,
    ) -> Result<R> {
        let _busy = InUse::new(&self.live);
        let mut waiting = Waiting(Some((self.live.clone(), id)));
        let done = self.live.call_within(FILES_WITHIN, method, params).await;
        waiting.0 = None;
        done.map_err(error)
    }
}

struct Waiting(Option<(Arc<Live>, TransferId)>);

impl Drop for Waiting {
    fn drop(&mut self) {
        if let Some((live, id)) = self.0.take() {
            tokio::spawn(async move {
                let _ = live
                    .call::<bool>(methods::CANCEL, TransferIdParams { id })
                    .await;
            });
        }
    }
}

async fn open(live: &Live) -> fileshare_ipc::Result<(Opened, Stream)> {
    let (door, arrival) = doors::expect();
    let opened = live.call(module::CHUNKS, door).await?;
    Ok((opened, arrival.come().await?))
}

fn error(e: IpcError) -> Error {
    match e {
        IpcError::Rpc { message, .. } => Error::Other(message),
        IpcError::Closed => Error::Other("it stopped".into()),
        IpcError::Timeout => Error::Other("it doesn't answer".into()),
        e => Error::Other(e.to_string()),
    }
}

#[async_trait]
impl Changer for Changing {
    fn name(&self) -> &str {
        &self.id
    }
    fn does(&self) -> Does {
        self.does
    }
    fn always(&self) -> bool {
        self.chosen.read().unwrap().always
    }
    fn order(&self) -> i32 {
        self.opened.order
    }
    fn says(&self) -> String {
        self.opened.says.clone()
    }

    async fn before(
        &self,
        about: &About,
        files: Vec<SourceFile>,
        out: &Path,
    ) -> Result<Vec<SourceFile>> {
        // Where each is, by how the module sees it.
        let (names, from): (Vec<_>, Vec<_>) = files.into_iter().map(|f| (f.rel, f.path)).unzip();
        let (seen, _leave) = (self.live.give_all(from.clone(), false).await).map_err(error)?;
        let real: HashMap<_, _> = seen.iter().cloned().zip(from).collect();
        let given = names.into_iter().zip(seen);
        let given = given.map(|(name, path)| Named { name, path }).collect();
        let (at, _may) = self.live.give(out, true).map_err(error)?;
        let what = Prepare {
            about: about.clone(),
            files: given,
            out: at,
        };
        let new: Vec<Named> = self.work(about.id, module::PREPARE, what).await?;
        let back = |f: Named| SourceFile {
            path: (real.get(&f.path).cloned()).unwrap_or_else(|| files::outside(&f.path)),
            rel: f.name,
        };
        Ok(new.into_iter().map(back).collect())
    }

    async fn after(&self, about: &About, files: Vec<PathBuf>, out: &Path) -> Result<Vec<PathBuf>> {
        let (given, _leave) = (self.live.give_all(files.clone(), true).await).map_err(error)?;
        let real: HashMap<_, _> = given.iter().cloned().zip(files).collect();
        let (at, _may) = self.live.give(out, true).map_err(error)?;
        let what = Finish {
            about: about.clone(),
            files: given,
            out: at,
        };
        let new: Vec<PathBuf> = self.work(about.id, module::FINISH, what).await?;
        let back = |f: &PathBuf| (real.get(f).cloned()).unwrap_or_else(|| files::outside(f));
        Ok(new.iter().map(back).collect())
    }

    async fn begin(&self, about: &About) -> Result<bool> {
        // It may be busy with another one's files. If it hangs, it's stopped.
        let within = if self.live.is_busy() {
            FILES_WITHIN
        } else {
            Duration::from_secs(30)
        };
        let begun = self.live.call_within(within, module::BEGIN, about);
        begun.await.map_err(error)
    }
    async fn pack(&self, piece: &Piece, data: &[u8]) -> Result<Option<Vec<u8>>> {
        self.ask(ChunkCall::Pack(piece.clone()), data).await
    }
    async fn unpack(&self, piece: &Piece, data: &[u8]) -> Result<Vec<u8>> {
        let chunk = self.ask(ChunkCall::Unpack(piece.clone()), data).await?;
        chunk.ok_or_else(|| Error::Other("it gave nothing back".into()))
    }
    async fn find(&self, chunks: &[Hash]) -> Result<Vec<bool>> {
        let found = self.ask(ChunkCall::Find, &chunks.concat()).await?;
        Ok(found.into_iter().flatten().map(|b| b == 1).collect())
    }
    async fn read(&self, chunk: &Hash) -> Result<Option<Vec<u8>>> {
        self.ask(ChunkCall::Read, chunk).await
    }
    async fn stored(&self, file: &Path, chunks: &[(u64, u32, Hash)]) -> Result<()> {
        let (path, _may) = self.live.give(file, false).map_err(error)?;
        let what = ChunkCall::Stored { path };
        self.ask(what, &chunks::list(chunks)).await.map(drop)
    }
}

/// A folder of files made for a transfer, there for as long as this is.
pub struct Made(PathBuf);

impl Drop for Made {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
        // The one they're all in, after the last.
        let _ = self.0.parent().map(std::fs::remove_dir);
    }
}

impl Made {
    /// Delete it once the transfer is over.
    pub fn delete_after(self, id: TransferId, backend: Arc<dyn Backend>) {
        tokio::spawn(async move {
            let mut goes = true;
            while goes {
                tokio::time::sleep(Duration::from_secs(2)).await;
                let t = backend.transfers_get(id).await;
                goes = t.is_ok_and(|t| !t.status.is_final());
            }
            drop(self);
        });
    }
}

/// Have the chosen changers change files before a module sends them: what to
/// send instead.
pub async fn change_first(
    changers: &Changers,
    p: &SendParams,
    downloads: &Path,
) -> fileshare_ipc::Result<(Vec<PathBuf>, Option<Made>)> {
    let mut chosen = Vec::new();
    for name in p.modules.clone().unwrap_or_else(|| changers.usual()) {
        let missing = || IpcError::NotFound(format!("The module {name:?} isn't running."));
        let c = changers.get(&name).ok_or_else(missing)?;
        if c.does().before {
            chosen.push(c);
        }
    }
    if chosen.is_empty() {
        return Ok((p.paths.clone(), None));
    }
    let mut about = About {
        id: TransferId::random(),
        role: Role::Sender,
        peer: None,
        files: Vec::new(),
        theirs: None,
    };
    let given = all_in(&p.paths)?;
    let made = Made(downloads.join(MADE).join(about.id.to_string()));
    let mut files = given.clone();
    for c in chosen {
        files = change::before(&*c, &mut about, files, &made.0).await?;
    }
    let same = |(a, b): (&SourceFile, &SourceFile)| a.path == b.path && a.rel == b.rel;
    if files.len() == given.len() && files.iter().zip(&given).all(same) {
        return Ok((p.paths.clone(), None));
    }
    let to = made.0.join("files");
    let paths = tokio::task::spawn_blocking(move || lay_out(&files, &to)).await;
    Ok((paths.map_err(std::io::Error::other)??, Some(made)))
}

fn all_in(paths: &[PathBuf]) -> Result<Vec<SourceFile>> {
    let all = Walk::new(paths)?.rest()?.into_iter();
    let source = |(entry, path): (Entry, _)| SourceFile {
        path,
        rel: entry.path,
    };
    Ok(all.map(source).collect())
}

/// Paths that stand for these files, with the names they're to have.
fn lay_out(files: &[SourceFile], to: &Path) -> std::io::Result<Vec<PathBuf>> {
    let (mut all, mut tops) = (Vec::new(), HashSet::new());
    for f in files {
        if f.path.file_name().and_then(|n| n.to_str()) == Some(&f.rel) {
            all.push(f.path.clone());
            continue;
        }
        let at = f.rel.split('/').fold(to.to_path_buf(), |at, n| at.join(n));
        if let Some(parent) = at.parent() {
            std::fs::create_dir_all(parent)?;
        }
        // On another disk there's no way around a copy.
        std::fs::hard_link(&f.path, &at).or_else(|_| std::fs::copy(&f.path, &at).map(drop))?;
        let top = to.join(f.rel.split('/').next().unwrap_or_default());
        if tops.insert(top.clone()) {
            all.push(top);
        }
    }
    Ok(all)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn changed_files_have_the_names_they_should() {
        let tmp = tempfile::tempdir().unwrap();
        let file = |at: &str, rel: &str| {
            let path = tmp.path().join(at);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, at).unwrap();
            let rel = rel.into();
            SourceFile { path, rel }
        };
        let files = [
            file("a.txt", "a.txt"),
            file("out/1", "b.txt"),
            file("dir/x", "dir/x"),
            file("out/2", "dir/sub/y"),
        ];
        let to = tmp.path().join("to");
        let paths = lay_out(&files, &to).unwrap();
        let there = [files[0].path.clone(), to.join("b.txt"), to.join("dir")];
        assert_eq!(paths, there);
        let of = |f: &SourceFile| (f.rel.clone(), std::fs::read(&f.path).unwrap());
        let mut now: Vec<_> = all_in(&paths).unwrap().iter().map(of).collect();
        let mut then: Vec<_> = files.iter().map(of).collect();
        now.sort();
        then.sort();
        assert_eq!(now, then);
    }
}
