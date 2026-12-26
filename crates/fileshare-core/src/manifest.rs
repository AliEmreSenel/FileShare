//! Signed transfer manifests and content hashing.
//!
//! A manifest lists exactly what the receiver will get: every relative path,
//! size, and a BLAKE3 *root* committing to the hash of every chunk. The
//! sender signs it with its device key. Because the receiver authenticates
//! the sender's key out-of-band (fingerprint/SAS, PAKE code, QR, or pinned
//! contact), no server, relay or network attacker can substitute content or
//! hashes: every byte written to disk is verified against a chunk hash, and
//! every chunk hash against the signed root.

use crate::{id::PeerId, Error, Identity, Result};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, HashSet},
    ffi::OsStr,
    fmt,
    hash::{Hash as _, Hasher},
    io::Read,
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering},
};

mod sources;
pub use sources::{collect_sources, Found, Place, SourceFile, Sources};

pub const DEFAULT_CHUNK_SIZE: u32 = 256 * 1024;
pub const MIN_CHUNK_SIZE: u32 = 4 * 1024;
pub const MAX_CHUNK_SIZE: u32 = 1024 * 1024;
/// Most chunks of all files together: 128 TiB in the largest ones. Progress and
/// hashes of all of them have to fit into memory.
pub const MAX_CHUNKS: u64 = 1 << 27;
pub const MAX_PATH_BYTES: usize = 4096;
pub const MAX_COMPONENT_BYTES: usize = 255;
pub const MAX_MESSAGE_BYTES: usize = 4096;
/// Largest encoded manifest: an offer is one message, with a signature.
pub const MAX_MANIFEST_BYTES: usize = crate::wire::MAX_MESSAGE - 1024;

const SIG_CONTEXT: &[u8] = b"fileshare v2 manifest\0";

pub type Hash = [u8; 32];

/// Random 128-bit transfer identifier.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct TransferId(pub [u8; 16]);

crate::id::fixed_id_serde!(TransferId, 16);

impl TransferId {
    fn from_bytes(b: [u8; 16]) -> Self {
        Self(b)
    }
    pub fn random() -> Self {
        let mut b = [0u8; 16];
        getrandom::fill(&mut b).expect("OS randomness unavailable");
        Self(b)
    }
}

impl fmt::Display for TransferId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&data_encoding::HEXLOWER.encode(&self.0))
    }
}
impl fmt::Debug for TransferId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "TransferId({self})")
    }
}
impl std::str::FromStr for TransferId {
    type Err = Error;
    fn from_str(s: &str) -> Result<Self> {
        let v = data_encoding::HEXLOWER_PERMISSIVE
            .decode(s.as_bytes())
            .map_err(|_| Error::malformed("transfer id is not hex"))?;
        Ok(Self(v.try_into().map_err(|_| {
            Error::malformed("transfer id must be 16 bytes")
        })?))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileEntry {
    /// Relative path using `/` separators. Validated by [`validate_rel_path`].
    pub path: String,
    pub size: u64,
    /// BLAKE3 root over this file's chunk hashes (see [`file_root`]).
    pub root: Hash,
    /// Unix permission bits (only the 0o777 part is honoured, never setuid).
    pub mode: Option<u32>,
    /// Modification time, seconds since the Unix epoch.
    pub mtime: Option<i64>,
    /// Advisory MIME type for display only; never used for decisions.
    pub mime: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Manifest {
    pub version: u16,
    pub transfer_id: TransferId,
    pub sender: PeerId,
    /// If set, only this peer may accept the transfer.
    pub recipient: Option<PeerId>,
    pub created_at: u64,
    pub chunk_size: u32,
    pub files: Vec<FileEntry>,
    /// Optional free-form note from the sender, shown to the receiver.
    pub message: Option<String>,
    /// Of a transfer in parts, which one this is. It comes after the rest of
    /// the list, where older versions don't look: to them each part is a
    /// transfer of its own.
    #[serde(skip)]
    pub part: Option<Part>,
}

/// A transfer with more files than fit into one offer goes in parts. Each is a
/// transfer like any other, and the next is offered once all of it is there.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Part {
    /// The id of the first, under which all are shown.
    pub first: TransferId,
    /// How many there were before this one.
    pub nth: u32,
    /// The files of all parts together and their bytes, as they were counted
    /// at the start.
    pub files: u64,
    pub bytes: u64,
    /// The last one. How many files were gone by the time it was their turn.
    pub last: Option<u64>,
}

impl Part {
    /// The id of the one that has so many before it.
    pub fn id(first: TransferId, nth: u32) -> TransferId {
        if nth == 0 {
            return first;
        }
        let mut h = blake3::Hasher::new_derive_key("fileshare v2 part");
        h.update(&first.0);
        h.update(&nth.to_le_bytes());
        let id = h.finalize();
        TransferId(id.as_bytes()[..16].try_into().unwrap())
    }

    pub fn next(&self) -> Option<TransferId> {
        let nth = self.nth.checked_add(1).filter(|_| self.last.is_none())?;
        Some(Self::id(self.first, nth))
    }

    pub fn before(&self) -> Option<TransferId> {
        let nth = self.nth.checked_sub(1)?;
        Some(Self::id(self.first, nth))
    }
}

impl Manifest {
    pub fn total_size(&self) -> u64 {
        self.files.iter().map(|f| f.size).sum()
    }

    pub fn chunk_count(&self, file: usize) -> u64 {
        chunk_count(self.files[file].size, self.chunk_size)
    }

    /// Length of a given chunk.
    pub fn chunk_len(&self, file: usize, index: u64) -> u32 {
        chunk_len(self.files[file].size, self.chunk_size, index)
    }

    /// Structural validation applied to every manifest that is received.
    pub fn validate(&self) -> Result<()> {
        if self.version != crate::PROTOCOL_VERSION && self.version != crate::PROTOCOL_VERSION_CDC {
            return Err(Error::Unsupported(format!(
                "manifest version {}",
                self.version
            )));
        }
        if !(MIN_CHUNK_SIZE..=MAX_CHUNK_SIZE).contains(&self.chunk_size) {
            return Err(Error::malformed("chunk size out of range"));
        }
        if self.files.is_empty() {
            return Err(Error::malformed("no files"));
        }
        let part = self.part.as_ref();
        if part.is_some_and(|p| Part::id(p.first, p.nth) != self.transfer_id) {
            return Err(Error::malformed("part of another transfer"));
        }
        if self
            .message
            .as_ref()
            .is_some_and(|m| m.len() > MAX_MESSAGE_BYTES)
        {
            return Err(Error::malformed("message too long"));
        }
        let mut chunks: u64 = 0;
        for f in &self.files {
            validate_rel_path(&f.path)?;
            chunks += chunk_count(f.size, self.chunk_size);
            if chunks > MAX_CHUNKS {
                return Err(Error::malformed("more data than one transfer can have"));
            }
            let mime = f.mime.as_deref().unwrap_or_default();
            if mime.len() > 255 || mime.contains(hidden) {
                return Err(Error::malformed("bad mime type"));
            }
        }
        apart(&self.files)
    }

    pub fn sign(&self, identity: &Identity) -> Result<SignedManifest> {
        if identity.peer_id() != self.sender {
            return Err(Error::Auth(
                "manifest sender is not the signing identity".into(),
            ));
        }
        let mut bytes = postcard::to_stdvec(self)?;
        if let Some(part) = &self.part {
            bytes.extend(postcard::to_stdvec(part)?);
        }
        if bytes.len() > MAX_MANIFEST_BYTES {
            return Err(too_many_files(self.files.len()));
        }
        let sig = identity.sign(&signing_input(&bytes));
        Ok(SignedManifest {
            bytes,
            sig: sig.to_vec(),
        })
    }
}

/// A manifest exactly as signed. The canonical bytes travel on the wire, so
/// verification never depends on re-serialisation being deterministic.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedManifest {
    pub bytes: Vec<u8>,
    pub sig: Vec<u8>,
}

impl SignedManifest {
    /// [`open`](Self::open) it, and check that all in it can be received.
    pub fn verify(&self) -> Result<Manifest> {
        let m = self.open()?;
        m.validate()?;
        Ok(m)
    }

    /// Decode, and check the signature against the embedded sender.
    pub fn open(&self) -> Result<Manifest> {
        if self.bytes.len() > MAX_MANIFEST_BYTES {
            return Err(Error::malformed("manifest too large"));
        }
        let (mut m, rest) = postcard::take_from_bytes::<Manifest>(&self.bytes)?;
        if !rest.is_empty() {
            m.part = Some(postcard::from_bytes(rest)?);
        }
        let sig: [u8; 64] = self
            .sig
            .as_slice()
            .try_into()
            .map_err(|_| Error::malformed("signature must be 64 bytes"))?;
        m.sender.verify(&signing_input(&self.bytes), &sig)?;
        Ok(m)
    }

    /// Hash identifying this exact manifest (used in resume tokens).
    pub fn digest(&self) -> Hash {
        *blake3::hash(&self.bytes).as_bytes()
    }
}

/// Whether all of them can be there: no path twice, and no file that's also a
/// folder ("a" and "a/b"). Some systems don't tell upper from lower case.
fn apart(files: &[FileEntry]) -> Result<()> {
    // With what ends a name before all else, a folder's come right after it.
    let key = |f: &FileEntry| f.path.to_lowercase().replace('/', "\0");
    let mut all: Vec<_> = files.iter().map(|f| (key(f), &f.path)).collect();
    all.sort_unstable();
    for two in all.windows(2) {
        let ((a, path), (b, _)) = (&two[0], &two[1]);
        match b.strip_prefix(a.as_str()) {
            Some("") => return Err(Error::malformed(format!("duplicate path {path}"))),
            Some(rest) if rest.starts_with('\0') => {
                let why = format!("{path} is both file and directory");
                return Err(Error::malformed(why));
            }
            _ => {}
        }
    }
    Ok(())
}

fn too_many_files(n: usize) -> Error {
    Error::Other(format!("the list of {n} files is too long for an offer"))
}

fn signing_input(bytes: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(SIG_CONTEXT.len() + bytes.len());
    v.extend_from_slice(SIG_CONTEXT);
    v.extend_from_slice(bytes);
    v
}

pub fn chunk_count(size: u64, chunk_size: u32) -> u64 {
    size.div_ceil(chunk_size as u64)
}

/// The chunk size to send this much with: `usual`, or for terabytes a larger
/// one, so that their hashes take less than a gigabyte.
pub fn chunk_size_for(total: u64, usual: u32) -> u32 {
    let mut size = usual;
    while size < MAX_CHUNK_SIZE && total / size as u64 > MAX_CHUNKS / 8 {
        size *= 2;
    }
    size.min(MAX_CHUNK_SIZE)
}

pub fn chunk_len(size: u64, chunk_size: u32, index: u64) -> u32 {
    let start = index * chunk_size as u64;
    debug_assert!(start < size || (size == 0 && index == 0));
    (size - start).min(chunk_size as u64) as u32
}

pub fn chunk_hash(data: &[u8]) -> Hash {
    let mut h = blake3::Hasher::new_derive_key("fileshare v2 chunk");
    h.update(data);
    *h.finalize().as_bytes()
}

/// Root committing to (chunk size, file size, every chunk hash in order).
pub fn file_root(chunk_size: u32, size: u64, hashes: &[Hash]) -> Hash {
    let mut h = blake3::Hasher::new_derive_key("fileshare v2 root");
    h.update(&chunk_size.to_le_bytes());
    h.update(&size.to_le_bytes());
    for c in hashes {
        h.update(c);
    }
    *h.finalize().as_bytes()
}

/// How far hashing files has got, readable while it runs, and a way to
/// stop it.
#[derive(Debug, Default)]
pub struct HashProgress {
    /// Bytes read so far, all files together.
    pub bytes: AtomicU64,
    /// Files finished; also the index of the one being read.
    pub files_done: AtomicU32,
    /// Set to stop: reading fails with [`Error::Cancelled`].
    pub cancel: AtomicBool,
}

/// Counts what goes through a reader, and stops it when cancelled.
struct Counting<'a, R> {
    inner: R,
    progress: &'a HashProgress,
}

impl<R: Read> Read for Counting<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.progress.cancel.load(Ordering::Relaxed) {
            return Err(std::io::Error::other(CANCELLED));
        }
        let n = self.inner.read(buf)?;
        self.progress.bytes.fetch_add(n as u64, Ordering::Relaxed);
        crate::engine::activity::meter().add(crate::engine::activity::Io::DiskRead, n);
        Ok(n)
    }
}

const CANCELLED: &str = "stopped while hashing";

fn cancelled_or(e: std::io::Error) -> Error {
    if e.kind() == std::io::ErrorKind::Other && e.to_string() == CANCELLED {
        Error::Cancelled("stopped while preparing".into())
    } else {
        e.into()
    }
}

/// Hash a file on disk, returning (size, root, chunk hashes).
pub fn hash_file(path: &Path, chunk_size: u32) -> Result<(u64, Hash, Vec<Hash>)> {
    hash_file_with(path, chunk_size, &HashProgress::default())
}

/// [`hash_file`], reporting into `progress`.
pub fn hash_file_with(
    path: &Path,
    chunk_size: u32,
    progress: &HashProgress,
) -> Result<(u64, Hash, Vec<Hash>)> {
    let mut f = Counting {
        inner: std::fs::File::open(path)?,
        progress,
    };
    let mut buf = vec![0u8; chunk_size as usize];
    let mut hashes = Vec::new();
    let mut size = 0u64;
    loop {
        let n = read_full(&mut f, &mut buf).map_err(cancelled_or)?;
        if n == 0 {
            break;
        }
        hashes.push(chunk_hash(&buf[..n]));
        size += n as u64;
        if n < buf.len() {
            break;
        }
    }
    Ok((size, file_root(chunk_size, size, &hashes), hashes))
}

pub(crate) fn read_full(r: &mut impl Read, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut n = 0;
    while n < buf.len() {
        match r.read(&mut buf[n..]) {
            Ok(0) => break,
            Ok(k) => n += k,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(n)
}

/// Not seen itself, but in what's around it: some characters make a name look
/// like another one, `gpj.exe` like `exe.jpg`.
pub fn hidden(c: char) -> bool {
    c.is_control() || matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
}

/// What someone else wrote, fit to show.
pub fn shown_text(text: &str) -> String {
    text.chars().filter(|c| *c == '\n' || !hidden(*c)).collect()
}

/// What someone else calls their device, fit to show.
pub fn shown_name(name: &str) -> Option<String> {
    let name: String = name.chars().filter(|c| !hidden(*c)).take(64).collect();
    Some(name.trim().to_string()).filter(|n| !n.is_empty())
}

/// A file's name with `mark` before its extension, and as much of the start as
/// fits into `max` bytes.
pub fn shorten(name: &str, mark: &str, max: usize) -> String {
    let dot = name.rfind('.').filter(|at| *at > 0);
    // Whatever comes after the last dot of a long name needn't be one.
    let at = dot.filter(|at| name.len() - at <= 32).unwrap_or(name.len());
    let (stem, ext) = name.split_at(at);
    let mut end = stem.len().min(max.saturating_sub(mark.len() + ext.len()));
    while !stem.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}{mark}{ext}", &stem[..end])
}

/// Not in the names some system can store.
fn reserved(c: char) -> bool {
    hidden(c) || matches!(c, '\\' | ':' | '<' | '>' | '"' | '|' | '?' | '*')
}

/// Names that are taken, in a few bytes each: there can be millions in a folder.
type Names = HashSet<u64>;

/// This name, or one like it that every system can store.
pub fn storable(name: &str) -> String {
    let mut name = name.to_string();
    if validate_rel_path(&name).is_err() {
        name = name.replace(reserved, "_");
        name = shorten(&name, "", MAX_COMPONENT_BYTES - 1);
        if name.ends_with([' ', '.']) {
            name.pop();
            name.push('_');
        }
        // A device's name on Windows.
        if validate_rel_path(&name).is_err() {
            name.insert(0, '_');
        }
    }
    name
}

/// The name a file or folder is sent under: its own, or one like it that every
/// system can store and that nothing in `taken`, the ones next to it, has.
fn sent_name(name: &OsStr, taken: &mut Names) -> String {
    let name = storable(&name.to_string_lossy());
    // Some systems don't tell upper from lower case.
    let mut free = |n: &str| {
        let mut h = std::hash::DefaultHasher::new();
        n.to_lowercase().hash(&mut h);
        taken.insert(h.finish())
    };
    if free(&name) {
        return name;
    }
    let nth = |i: u64| shorten(&name, &format!(" ({i})"), MAX_COMPONENT_BYTES);
    (1..).map(nth).find(|n| free(n)).unwrap()
}

/// Reject anything that could escape the destination directory or misbehave
/// on any supported OS. Applied to every received path.
pub fn validate_rel_path(p: &str) -> Result<()> {
    let bad = |why: &str| Err(Error::malformed(format!("unsafe path {p:?}: {why}")));
    if p.is_empty() || p.len() > MAX_PATH_BYTES {
        return bad("length");
    }
    if p.starts_with('/') || p.contains('\\') || p.contains('\0') {
        return bad("absolute or contains \\ or NUL");
    }
    for comp in p.split('/') {
        if comp.is_empty() || comp == "." || comp == ".." {
            return bad("empty, . or .. component");
        }
        if comp.len() > MAX_COMPONENT_BYTES {
            return bad("component too long");
        }
        if comp.chars().any(reserved) {
            return bad("reserved character");
        }
        if comp.ends_with(' ') || comp.ends_with('.') {
            return bad("trailing dot or space");
        }
        // Windows has devices by these names, whatever follows them.
        let stem = comp.split('.').next().unwrap_or("").trim_end();
        let stem = stem.to_ascii_uppercase();
        let numbered = stem.strip_prefix("COM").or(stem.strip_prefix("LPT"));
        let numbered = numbered.is_some_and(|n| {
            let mut n = n.chars();
            matches!(
                (n.next(), n.next()),
                (Some('1'..='9' | '¹' | '²' | '³'), None)
            )
        });
        if numbered || ["CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"].contains(&&*stem) {
            return bad("reserved device name");
        }
    }
    Ok(())
}

/// Why a file that was picked can't be sent.
pub(crate) fn not_sendable(path: &Path, e: std::io::Error) -> Error {
    let path = path.display();
    match e.kind() {
        std::io::ErrorKind::NotFound => {
            Error::NotFound(format!("{path} (it was moved or deleted)"))
        }
        std::io::ErrorKind::PermissionDenied => {
            Error::Other(format!("FileShare isn't allowed to read {path}."))
        }
        _ => Error::Other(format!("{path} can't be read: {e}")),
    }
}

/// Join a validated relative path onto `base`.
pub fn safe_join(base: &Path, rel: &str) -> Result<PathBuf> {
    validate_rel_path(rel)?;
    let mut out = base.to_path_buf();
    for comp in rel.split('/') {
        out.push(comp);
    }
    Ok(out)
}

/// Build (and hash) a manifest for the given sources.
pub fn build_manifest(
    identity: &Identity,
    sources: &[SourceFile],
    recipient: Option<PeerId>,
    chunk_size: u32,
    message: Option<String>,
) -> Result<(Manifest, Vec<Vec<Hash>>)> {
    build_manifest_with(
        identity,
        sources,
        recipient,
        chunk_size,
        message,
        &HashProgress::default(),
    )
}

/// [`build_manifest`], reporting into `progress`.
pub fn build_manifest_with(
    identity: &Identity,
    sources: &[SourceFile],
    recipient: Option<PeerId>,
    chunk_size: u32,
    message: Option<String>,
    progress: &HashProgress,
) -> Result<(Manifest, Vec<Vec<Hash>>)> {
    let hash = |path: &Path| hash_file_with(path, chunk_size, progress);
    let version = crate::PROTOCOL_VERSION;
    let mut m = Manifest::new(identity, version, recipient, chunk_size, message);
    let hashes = m.add(sources, progress, None, hash)?;
    m.validate()?;
    Ok((m, hashes))
}

/// Build (and FastCDC-chunk) a `v3` manifest for the given sources.
pub fn build_cdc_manifest(
    identity: &Identity,
    sources: &[SourceFile],
    recipient: Option<PeerId>,
    message: Option<String>,
) -> Result<(Manifest, Vec<Vec<(u32, Hash)>>)> {
    build_cdc_manifest_with(
        identity,
        sources,
        recipient,
        message,
        &HashProgress::default(),
    )
}

/// [`build_cdc_manifest`], reporting into `progress`.
pub fn build_cdc_manifest_with(
    identity: &Identity,
    sources: &[SourceFile],
    recipient: Option<PeerId>,
    message: Option<String>,
    progress: &HashProgress,
) -> Result<(Manifest, Vec<Vec<(u32, Hash)>>)> {
    let (version, size) = (crate::PROTOCOL_VERSION_CDC, crate::cdc::CDC_MAX_SIZE);
    let mut m = Manifest::new(identity, version, recipient, size, message);
    let chunks = m.add(sources, progress, None, |path| cut_file(path, progress))?;
    m.validate()?;
    Ok((m, chunks))
}

/// As [`hash_file_with`], in chunks that depend on the content.
pub fn cut_file(path: &Path, progress: &HashProgress) -> Result<(u64, Hash, Vec<(u32, Hash)>)> {
    let f = Counting {
        inner: std::fs::File::open(path)?,
        progress,
    };
    let descs = crate::cdc::chunk_reader(
        f,
        crate::cdc::CDC_MIN_SIZE as usize,
        crate::cdc::CDC_AVG_SIZE as usize,
        crate::cdc::CDC_MAX_SIZE as usize,
    )
    .map_err(cancelled_or)?;
    let size: u64 = descs.iter().map(|c| c.len as u64).sum();
    let root = crate::cdc::cdc_file_root(&descs);
    let pairs = descs.into_iter().map(|c| (c.len, c.hash)).collect();
    Ok((size, root, pairs))
}

impl Manifest {
    /// One without files yet.
    pub fn new(
        identity: &Identity,
        version: u16,
        recipient: Option<PeerId>,
        chunk_size: u32,
        message: Option<String>,
    ) -> Self {
        Self {
            version,
            transfer_id: TransferId::random(),
            sender: identity.peer_id(),
            recipient,
            created_at: crate::store::now_secs(),
            chunk_size,
            files: Vec::new(),
            message,
            part: None,
        }
    }

    /// Read and `hash` these files, and list them. If there's a place for them,
    /// `unread` are those that can't be, and why: they're listed too, for the
    /// receiver to know of them, but nothing can be sent of them.
    pub fn add<H: Default>(
        &mut self,
        sources: &[SourceFile],
        progress: &HashProgress,
        mut unread: Option<&mut BTreeMap<u32, String>>,
        hash: impl Fn(&Path) -> Result<(u64, Hash, H)>,
    ) -> Result<Vec<H>> {
        self.files.reserve(sources.len());
        let mut all = Vec::with_capacity(sources.len());
        for s in sources {
            let meta = std::fs::metadata(&s.path);
            let read = match &meta {
                Ok(_) => hash(&s.path),
                Err(e) => Err(std::io::Error::new(e.kind(), e.to_string()).into()),
            };
            let meta = meta.ok();
            let (size, root, hashes) = match (read, &mut unread) {
                (Ok(read), _) => read,
                (Err(Error::Io(e)), Some(unread)) => {
                    unread.insert(self.files.len() as u32, unreadable(&s.path, &e));
                    // One without content would need nothing, and be complete.
                    let size = meta.as_ref().map_or(1, |m| m.len().max(1));
                    (size, Hash::default(), H::default())
                }
                (Err(e), _) => return Err(e),
            };
            progress.files_done.fetch_add(1, Ordering::Relaxed);
            #[cfg(unix)]
            let mode = {
                use std::os::unix::fs::PermissionsExt;
                meta.as_ref().map(|m| m.permissions().mode() & 0o777)
            };
            #[cfg(not(unix))]
            let mode = None;
            let mtime = meta
                .and_then(|m| m.modified().ok())
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_secs() as i64);
            self.files.push(FileEntry {
                path: s.rel.clone(),
                size,
                root,
                mode,
                mtime,
                mime: None,
            });
            all.push(hashes);
        }
        Ok(all)
    }
}

/// Why a file can't be sent, for the receiver too.
pub fn unreadable(path: &Path, e: &std::io::Error) -> String {
    let name = path.file_name().unwrap_or(path.as_os_str());
    let name = name.to_string_lossy();
    match e.kind() {
        std::io::ErrorKind::NotFound => {
            format!("{name} was moved or deleted on the sending device, so it can't be sent.")
        }
        _ => format!("{name} can't be read on the sending device: {e}."),
    }
}

/// What's proven of the above: see `formal/README.md`.
#[cfg(kani)]
mod proofs {
    use super::*;

    /// The chunks of a file follow each other without a gap, none is empty or
    /// too long, and the last one ends where the file does.
    fn chunks_are_all_of_the_file(size: u64, chunk_size: u32) {
        let index: u64 = kani::any();
        let count = chunk_count(size, chunk_size);
        assert_eq!(count == 0, size == 0);
        kani::assume(index < count);
        let len = chunk_len(size, chunk_size, index);
        assert!(len > 0 && len <= chunk_size);
        let end = index * chunk_size as u64 + len as u64;
        if index + 1 == count {
            assert_eq!(end, size);
        } else {
            assert_eq!(len, chunk_size);
            assert!(end < size);
        }
    }

    /// Of a file of any size, in the chunks FileShare makes.
    #[kani::proof]
    fn chunks_fit_any_file() {
        chunks_are_all_of_the_file(kani::any(), DEFAULT_CHUNK_SIZE);
        chunks_are_all_of_the_file(kani::any(), MIN_CHUNK_SIZE);
        chunks_are_all_of_the_file(kani::any(), MAX_CHUNK_SIZE);
    }

    /// In chunks of any size that's accepted, which is hard to prove: of files
    /// of up to 64 KiB.
    #[kani::proof]
    #[kani::solver(kissat)]
    fn any_chunks_fit_small_files() {
        let (size, chunk_size): (u16, u32) = kani::any();
        kani::assume((MIN_CHUNK_SIZE..=MAX_CHUNK_SIZE).contains(&chunk_size));
        chunks_are_all_of_the_file(size as u64, chunk_size);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_name_can_be_sent() {
        let dir = tempfile::tempdir().unwrap();
        let make = |path: &str| {
            let at = dir.path().join(path);
            std::fs::create_dir_all(at.parent().unwrap()).unwrap();
            std::fs::write(&at, path).unwrap();
            at
        };
        let (one, other) = (make("a/IMG_1.jpg"), make("b/IMG_1.jpg"));
        make("c/album/IMG_1.jpg");
        make("d/album/IMG_1.jpg");
        let mut picked = vec![one.clone(), other, one];
        picked.extend(["c/album", "d/album"].map(|p| dir.path().join(p)));
        let names = |picked: &[PathBuf]| -> Vec<String> {
            let all = collect_sources(picked).unwrap();
            for f in &all {
                validate_rel_path(&f.rel).unwrap();
            }
            all.into_iter().map(|f| f.rel).collect()
        };
        assert_eq!(
            names(&picked),
            [
                "IMG_1.jpg",
                "IMG_1 (1).jpg",
                "album/IMG_1.jpg",
                "album (1)/IMG_1.jpg"
            ]
        );

        #[cfg(unix)]
        {
            use std::os::unix::{ffi::OsStrExt, net::UnixListener};
            for name in [
                "12:30?.png",
                "12_30_.png",
                "CON.txt",
                "back\\slash",
                "dot.",
                "line\nbreak",
            ] {
                make(&format!("odd/{name}"));
            }
            let odd = dir.path().join("odd");
            std::fs::write(odd.join(OsStr::from_bytes(b"caf\xe9")), "").unwrap();
            assert_eq!(
                names(std::slice::from_ref(&odd)),
                [
                    "odd/12_30_.png",
                    "odd/12_30_ (1).png",
                    "odd/_CON.txt",
                    "odd/back_slash",
                    "odd/caf\u{fffd}",
                    "odd/dot_",
                    "odd/line_break",
                ]
            );
            let socket = dir.path().join("socket");
            let _it = UnixListener::bind(&socket).unwrap();
            assert!(collect_sources(&[socket]).is_err());
        }
    }

    #[test]
    fn rejects_traversal_and_reserved() {
        for p in [
            "",
            "/etc/passwd",
            "../x",
            "a/../b",
            "a//b",
            "./a",
            "a\\b",
            "C:x",
            "con",
            "a/NUL.txt",
            "a/b.",
            "x\0y",
            "a/ ",
            "a\nb",
            "a\u{202e}gpj.exe",
            "Nul .txt",
            "lpt³",
        ] {
            assert!(validate_rel_path(p).is_err(), "{p:?} accepted");
        }
        for p in [
            "a",
            "a/b/c.txt",
            "日本/ファイル.txt",
            ".hidden",
            "a b/c",
            "com/lpt10",
            "console",
        ] {
            validate_rel_path(p).unwrap();
        }
    }

    /// Every name of up to 6 characters, of all kinds that the check tells
    /// apart: an accepted one is in the folder, wherever this runs.
    #[test]
    fn no_accepted_name_leaves_its_folder() {
        let base = Path::new("base");
        let mut accepted = 0;
        let mut names = vec![String::new()];
        for _ in 0..6 {
            let longer =
                |n: &String| ['a', 'é', '.', '/', '\\', ':', ' ', '\0'].map(|c| format!("{n}{c}"));
            names = names.iter().flat_map(longer).collect();
            for name in &names {
                let Ok(path) = safe_join(base, name) else {
                    continue;
                };
                accepted += 1;
                let inside = path.strip_prefix(base).unwrap();
                let parts: Vec<_> = inside.components().collect();
                assert_eq!(parts.len(), name.split('/').count(), "{name:?}");
                let plain = |c| matches!(c, &std::path::Component::Normal(_));
                assert!(parts.iter().all(plain), "{name:?}");
            }
        }
        assert!(accepted > 1000, "{accepted}");
    }

    #[test]
    fn signed_manifest_detects_tampering() {
        let id = Identity::generate();
        let m = Manifest {
            version: crate::PROTOCOL_VERSION,
            transfer_id: TransferId::random(),
            sender: id.peer_id(),
            recipient: None,
            created_at: 0,
            chunk_size: DEFAULT_CHUNK_SIZE,
            files: vec![FileEntry {
                path: "a.txt".into(),
                size: 3,
                root: file_root(DEFAULT_CHUNK_SIZE, 3, &[chunk_hash(b"abc")]),
                mode: None,
                mtime: None,
                mime: None,
            }],
            message: None,
            part: None,
        };
        let s = m.sign(&id).unwrap();
        assert_eq!(s.verify().unwrap(), m);
        // A relay flipping any byte of the manifest must be detected.
        for i in 0..s.bytes.len() {
            let mut t = s.clone();
            t.bytes[i] ^= 1;
            assert!(t.verify().is_err(), "flip at {i} undetected");
        }
        // Re-signing with another key changes the sender, which the engine
        // checks against the authenticated session peer.
        let other = Identity::generate();
        assert!(m.sign(&other).is_err());
    }

    #[test]
    fn duplicate_and_file_dir_conflicts() {
        let id = Identity::generate();
        let mk = |paths: &[&str]| Manifest {
            version: crate::PROTOCOL_VERSION,
            transfer_id: TransferId::random(),
            sender: id.peer_id(),
            recipient: None,
            created_at: 0,
            chunk_size: DEFAULT_CHUNK_SIZE,
            files: paths
                .iter()
                .map(|p| FileEntry {
                    path: p.to_string(),
                    size: 0,
                    root: [0; 32],
                    mode: None,
                    mtime: None,
                    mime: None,
                })
                .collect(),
            message: None,
            part: None,
        };
        // Any four of these, in any order: ideally no two are the same, and none
        // is a folder that another is in, whatever the case.
        let all = [
            "a", "A", "a-b", "a/b", "A/B/c", "a/b/C", "a b/c", "ab", "É", "é/x",
        ];
        let clash = |a: &str, b: &str| {
            let (a, b) = (a.to_lowercase(), b.to_lowercase());
            a == b || a.starts_with(&format!("{b}/")) || b.starts_with(&format!("{a}/"))
        };
        for n in 0..all.len().pow(4) {
            let some = [0, 1, 2, 3].map(|i| all[n / all.len().pow(i) % all.len()]);
            for k in 1..=4 {
                let some = &some[..k];
                let clashes = (0..k).any(|i| (0..i).any(|j| clash(some[i], some[j])));
                assert_eq!(mk(some).validate().is_err(), clashes, "{some:?}");
            }
        }
    }

    /// As many files as go into a part fit into an offer, whatever they are.
    #[test]
    fn a_part_is_an_offer_that_can_arrive() {
        let id = Identity::generate();
        for name in [1, 10, 200, 1000] {
            let rel = |n: usize| format!("{n:0name$}");
            let file = |n| FileEntry {
                path: rel(n),
                size: u64::MAX,
                root: [7; 32],
                mode: Some(0o777),
                mtime: Some(i64::MAX),
                mime: None,
            };
            let mut room = crate::engine::NodeConfig::new("", "").part_list;
            let mut files = Vec::new();
            while let Some(left) = room.checked_sub(sources::listed(&rel(files.len()))) {
                room = left;
                files.push(file(files.len()));
            }
            let first = TransferId([7; 16]);
            let (n, list) = (files.len(), rel(0).len() * files.len());
            let version = crate::PROTOCOL_VERSION_CDC;
            let note = Some("x".repeat(MAX_MESSAGE_BYTES));
            let mut m = Manifest::new(&id, version, Some(id.peer_id()), u32::MAX, note);
            m.transfer_id = Part::id(first, u32::MAX);
            m.files = files;
            m.part = Some(Part {
                first,
                nth: u32::MAX,
                files: u64::MAX,
                bytes: u64::MAX,
                last: Some(u64::MAX),
            });
            let manifest = m.sign(&id).unwrap();
            assert_eq!(manifest.open().unwrap(), m);
            // There isn't much room left over.
            assert!(
                manifest.bytes.len() > (MAX_MANIFEST_BYTES - list) * 4 / 5 + list,
                "{name}"
            );
            assert!(crate::wire::Msg::Offer { manifest }.encode().is_ok());
            println!("{n} files with names of {name} letters");
        }
    }

    /// Only the parts of a transfer have its ids, and older versions take each
    /// for a transfer.
    #[test]
    fn parts_belong_together() {
        let id = Identity::generate();
        let first = TransferId([7; 16]);
        let mut m = Manifest::new(&id, crate::PROTOCOL_VERSION, None, MIN_CHUNK_SIZE, None);
        m.files.push(FileEntry {
            path: "a".into(),
            size: 0,
            root: [0; 32],
            mode: None,
            mtime: None,
            mime: None,
        });
        m.transfer_id = first;
        let alone = m.sign(&id).unwrap();
        let part = |nth, last| Part {
            first,
            nth,
            files: 3,
            bytes: 0,
            last,
        };
        m.part = Some(part(0, None));
        m.validate().unwrap();
        let signed = m.sign(&id).unwrap();
        assert!(signed.bytes.starts_with(&alone.bytes) && signed.bytes != alone.bytes);
        let older: Manifest = postcard::from_bytes(&signed.bytes).unwrap();
        assert_eq!(Some(older), alone.verify().ok());
        m.part = Some(part(1, None));
        assert!(m.validate().is_err());
        m.transfer_id = part(0, None).next().unwrap();
        m.validate().unwrap();
        assert_eq!(m.sign(&id).unwrap().verify().unwrap(), m);
        assert_eq!(part(1, None).before(), Some(first));
        assert_eq!(part(1, None).next(), part(3, None).before());
        assert_eq!(
            (part(0, None).before(), part(5, Some(0)).next()),
            (None, None)
        );
        assert_eq!(part(u32::MAX, None).next(), None);
    }

    /// A file that claims to be larger than any would take all the memory.
    #[test]
    fn sizes_have_an_end() {
        let m = |sizes: &[u64]| Manifest {
            version: crate::PROTOCOL_VERSION,
            transfer_id: TransferId([7; 16]),
            sender: Identity::generate().peer_id(),
            recipient: None,
            created_at: 0,
            chunk_size: MIN_CHUNK_SIZE,
            files: sizes
                .iter()
                .enumerate()
                .map(|(n, size)| FileEntry {
                    path: n.to_string(),
                    size: *size,
                    root: [0; 32],
                    mode: None,
                    mtime: None,
                    mime: None,
                })
                .collect(),
            message: None,
            part: None,
        };
        let mut hides = m(&[1]);
        for (mime, good) in [("text/plain", true), ("a\u{1b}[2J", false)] {
            hides.files[0].mime = Some(mime.into());
            assert_eq!(hides.validate().is_ok(), good, "{mime:?}");
        }
        let most = MAX_CHUNKS * MIN_CHUNK_SIZE as u64;
        m(&[most]).validate().unwrap();
        m(&[most - 1, 0]).validate().unwrap();
        for bad in [
            &[most + 1][..],
            &[most, 1],
            &[u64::MAX, u64::MAX],
            &[1, u64::MAX],
        ] {
            assert!(m(bad).validate().is_err(), "{bad:?}");
        }
    }

    #[test]
    fn chunk_math() {
        let most = MAX_CHUNKS * MAX_CHUNK_SIZE as u64;
        for (total, size) in [(0, 1), (4 << 40, 1), (4 << 41, 2), (most, 4), (u64::MAX, 4)] {
            let usual = DEFAULT_CHUNK_SIZE;
            assert_eq!(chunk_size_for(total, usual), size * usual, "{total}");
        }
        assert_eq!(chunk_count(0, 4096), 0);
        assert_eq!(chunk_count(1, 4096), 1);
        assert_eq!(chunk_count(4096, 4096), 1);
        assert_eq!(chunk_count(4097, 4096), 2);
        assert_eq!(chunk_len(4097, 4096, 1), 1);
    }
}
