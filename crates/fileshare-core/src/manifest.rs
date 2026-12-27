//! Signed transfer manifests and content hashing.
//!
//! A manifest lists exactly what the receiver will get: every relative path,
//! size, and a BLAKE3 *root* committing to the hash of every chunk. The
//! sender signs it with its device key. Because the receiver authenticates
//! the sender's key out-of-band (fingerprint/SAS, PAKE code, QR, or pinned
//! contact), no server, relay or network attacker can substitute content or
//! hashes: every byte written to disk is verified against a chunk hash, and
//! every chunk hash against the signed root.

use crate::{
    cdc::{self, Chunks},
    engine::fsio::{at_once, on_all_processors},
    id::PeerId,
    Error, Identity, Result, PROTOCOL_VERSION, PROTOCOL_VERSION_CDC, PROTOCOL_VERSION_CUTS,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, HashSet},
    ffi::OsStr,
    fmt,
    fs::Metadata,
    hash::{Hash as _, Hasher},
    path::{Path, PathBuf},
    sync::{
        atomic::Ordering::{self, Relaxed},
        Arc, Mutex,
    },
};
use unicode_security::confusable_detection::skeleton;

mod hashing;
mod sources;
pub(crate) use hashing::read_full;
pub use hashing::{hash_file, HashProgress, Hashed, Shared};
use sources::in_use;
pub use sources::{collect_sources, Found, Passed, Place, SourceFile, Sources, Unread};

/// A file no longer than this is a single chunk.
pub const DEFAULT_CHUNK_SIZE: u32 = 256 * 1024;
pub const MIN_CHUNK_SIZE: u32 = 4 * 1024;
pub const MAX_CHUNK_SIZE: u32 = 1024 * 1024;
/// Most chunks of all files together: 128 TiB in the largest ones. Their hashes
/// have to fit into memory.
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
    /// BLAKE3 hash over the list of this file's chunks (see [`root`]).
    pub root: Hash,
    /// Unix permission bits (only the 0o777 part is honoured, never setuid).
    pub mode: Option<u32>,
    /// Modification time, seconds since the Unix epoch.
    pub mtime: Option<i64>,
    /// Advisory MIME type for display only; never used for decisions.
    pub mime: Option<String>,
}

/// Instead of a root: this file couldn't be read when it was offered. It's
/// listed for the receiver to know of it.
const UNREAD: Hash = [0; 32];

impl FileEntry {
    pub fn is_unread(&self) -> bool {
        self.root == UNREAD
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Manifest {
    pub version: u16,
    pub transfer_id: TransferId,
    pub sender: PeerId,
    /// If set, only this peer may accept the transfer.
    pub recipient: Option<PeerId>,
    pub created_at: u64,
    /// A file no longer than this is a single chunk. In version 2 all chunks but
    /// the last one are this long.
    pub chunk_size: u32,
    pub files: Vec<FileEntry>,
    /// Optional free-form note from the sender, shown to the receiver.
    pub message: Option<String>,
    /// Of a transfer in parts, which one this is. It comes after the rest of
    /// the list, where older versions don't look: to them each part is a
    /// transfer of its own.
    #[serde(skip)]
    pub part: Option<Part>,
    /// Set if others are sent the same files. It comes after that.
    #[serde(skip)]
    pub share: Option<Share>,
}

/// Several people are sent the same files at once, and all have agreed to pass
/// on to each other what they have. So nobody has to send all of it to everyone.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Share {
    /// Random, and the same for all of them.
    pub id: TransferId,
    /// Everyone it's sent to.
    pub with: Vec<PeerId>,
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

    /// What it's called among those who are sent the same: only the same files,
    /// cut into the same chunks, have the same name.
    pub fn shared(&self) -> Option<TransferId> {
        let share = self.share.as_ref()?;
        let files = (&share.id, self.version, self.chunk_size, &self.files);
        let mut h = blake3::Hasher::new_derive_key("fileshare v2 share");
        h.update(&postcard::to_stdvec(&files).ok()?);
        let id = h.finalize();
        Some(TransferId(id.as_bytes()[..16].try_into().unwrap()))
    }

    /// The chunks of a file, if nobody has to be asked for them.
    pub fn known(&self, file: usize) -> Option<Chunks> {
        let FileEntry { size, root, .. } = self.files[file];
        let alone = self.version == PROTOCOL_VERSION_CUTS && size <= self.chunk_size as u64;
        match size {
            0 => Some(Chunks::default()),
            _ if alone => Some(Chunks::new(vec![(size as u32, root)])),
            _ => None,
        }
    }

    /// The most chunks that a file can have.
    pub fn most_chunks(&self, file: usize) -> u64 {
        cdc::most(self.version, self.chunk_size, self.files[file].size)
    }

    /// Whether that's what it's cut into.
    pub fn is_list_of(&self, file: usize, chunks: &Chunks) -> bool {
        self.checks_list_of(file)(chunks)
    }

    /// The same, for later: of millions that takes a while.
    pub fn checks_list_of(&self, file: usize) -> impl Fn(&Chunks) -> bool + Send + 'static {
        let FileEntry { size, root, .. } = self.files[file];
        let (version, each) = (self.version, self.chunk_size);
        move |chunks| {
            let right = || self::root(version, each, size, chunks.list()) == root;
            chunks.bytes() == size && (size == 0 || right())
        }
    }

    /// Version 2 says only what chunks hash to: these are those from `start` on.
    /// None if there aren't so many.
    pub fn equal(&self, file: usize, start: u64, hashes: Vec<Hash>) -> Option<Vec<(u32, Hash)>> {
        let (size, each) = (self.files[file].size, self.chunk_size);
        let end = start.checked_add(hashes.len() as u64)?;
        let all = (start..).zip(hashes);
        let all = || all.map(|(i, h)| (chunk_len(size, each, i), h)).collect();
        (end <= chunk_count(size, each)).then(all)
    }

    /// Structural validation applied to every manifest that is received.
    pub fn validate(&self) -> Result<()> {
        let versions = PROTOCOL_VERSION..=PROTOCOL_VERSION_CUTS;
        if !versions.contains(&self.version) {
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
        for (n, f) in self.files.iter().enumerate() {
            validate_rel_path(&f.path)?;
            chunks = chunks.saturating_add(self.most_chunks(n));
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
        if self.part.is_some() || self.share.is_some() {
            bytes.extend(postcard::to_stdvec(&(&self.part, &self.share))?);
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
            (m.part, m.share) = postcard::from_bytes(rest)?;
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

/// What stands for a file in an offer: it leaves no doubt about any of its chunks.
/// In version 4, one that's a single chunk is that chunk's hash.
pub fn root(version: u16, chunk_size: u32, size: u64, chunks: &[(u32, Hash)]) -> Hash {
    match (version, chunks) {
        (PROTOCOL_VERSION, _) => {
            let hashes: Vec<Hash> = chunks.iter().map(|c| c.1).collect();
            file_root(chunk_size, size, &hashes)
        }
        (PROTOCOL_VERSION_CDC, _) => cdc::cdc_file_root(chunks),
        (_, [(_, hash)]) if size <= chunk_size as u64 => *hash,
        _ => {
            let mut h = blake3::Hasher::new_derive_key("fileshare v4 file");
            h.update(&size.to_le_bytes());
            for (len, hash) in chunks {
                h.update(&len.to_le_bytes());
                h.update(hash);
            }
            *h.finalize().as_bytes()
        }
    }
}

/// Root committing to (chunk size, file size, every chunk hash in order).
fn file_root(chunk_size: u32, size: u64, hashes: &[Hash]) -> Hash {
    let mut h = blake3::Hasher::new_derive_key("fileshare v2 root");
    h.update(&chunk_size.to_le_bytes());
    h.update(&size.to_le_bytes());
    for c in hashes {
        h.update(c);
    }
    *h.finalize().as_bytes()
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

/// Letters to Unicode, but there's nothing to see.
fn blank(c: char) -> bool {
    matches!(c, '\u{115f}' | '\u{1160}' | '\u{3164}' | '\u{ffa0}')
}

/// What someone else calls their device, fit to show.
pub fn shown_name(name: &str) -> Option<String> {
    let seen = |c: &char| !hidden(*c) && !blank(*c);
    let name: String = name.chars().filter(seen).take(64).collect();
    Some(name.trim().to_string()).filter(|n| !n.is_empty())
}

/// What's seen of a name at a glance, as it is and all in small letters: two look
/// alike if either is the same.
pub fn seen_name(name: &str) -> [String; 2] {
    // What a letter looks like may have a small one that looks like another.
    let small = |s: &str| -> String { skeleton(s).flat_map(char::to_lowercase).collect() };
    [name.into(), name.to_lowercase()].map(|name| {
        let seen = small(&small(&name)).replace('i', "l");
        let seen: String = seen
            .chars()
            .filter(|c| c.is_alphanumeric() && !blank(*c))
            .collect();
        match seen.is_empty() {
            true => name,
            false => seen,
        }
    })
}

/// What tells someone from others with the same name.
pub fn name_mark(peer: &PeerId) -> String {
    format!(" ({})", &peer.fingerprint()[..4])
}

/// What they're called, if `shown` is that and [`name_mark`].
pub fn without_mark<'a>(shown: &'a str, peer: &PeerId) -> Option<&'a str> {
    shown.strip_suffix(&*name_mark(peer))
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
pub(crate) type Names = HashSet<u64>;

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
pub(crate) fn sent_name(name: &OsStr, taken: &mut Names) -> String {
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

/// Join a validated relative path onto `base`.
pub fn safe_join(base: &Path, rel: &str) -> Result<PathBuf> {
    validate_rel_path(rel)?;
    let mut out = base.to_path_buf();
    for comp in rel.split('/') {
        out.push(comp);
    }
    Ok(out)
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
            share: None,
        }
    }

    /// Read and `hash` these files, and list them. If there's a place for them,
    /// `unread` are those that can't be, and why: they're listed too, for the
    /// receiver to know of them, but nothing can be sent of them. That's only for
    /// those that nobody waits for: that `passes`.
    pub fn add(
        &mut self,
        sources: &[SourceFile],
        progress: &HashProgress,
        mut unread: Option<Unreadable>,
        hash: impl Fn(&Path, &Metadata) -> Result<Hashed> + Sync,
    ) -> Result<Vec<Arc<Chunks>>> {
        self.files.reserve(sources.len());
        let mut all = Vec::with_capacity(sources.len());
        // Nothing is sent if one can't be read, so then the others needn't be.
        let (all_of_them, stopped) = (unread.is_none(), Mutex::new(None));
        let stopped_by = || stopped.lock().unwrap_or_else(|e| e.into_inner());
        let read = |(s, meta): &(&SourceFile, std::io::Result<Metadata>)| {
            if stopped_by().is_some() {
                return Err(Error::Closed);
            }
            let read = match meta {
                Ok(meta) => hash(&s.path, meta),
                Err(e) => Err(std::io::Error::new(e.kind(), e.to_string()).into()),
            };
            progress.files_done.fetch_add(1, Ordering::Relaxed);
            read.map_err(|e| match e {
                Error::Io(e) if all_of_them => {
                    stopped_by().get_or_insert(Error::Unreadable(s.path.clone(), e));
                    Error::Closed
                }
                e => e,
            })
        };
        let is_large = |m: &Metadata| m.len() >= crate::cdc::LITTLE as u64;
        let nth = std::cell::Cell::new(0);
        let found = sources.chunks(1024).flat_map(|some| {
            // Whether a large one can be read is best known before the others are.
            let metas = at_once(some, |s| {
                let meta = std::fs::metadata(&s.path)?;
                if all_of_them && is_large(&meta) {
                    open(&s.path)?;
                }
                Ok(meta)
            });
            let from = nth.replace(nth.get() + some.len());
            let some: Vec<_> = some.iter().zip(metas).collect();
            // Of small files, many are read at once, and of others as many as
            // there are processors. A large one keeps all of these busy.
            let is = |(_, meta): &(_, std::io::Result<Metadata>)| match meta {
                Ok(m) if is_large(m) => 2,
                Ok(m) if m.len() >= 1 << 20 => 1,
                _ => 0,
            };
            let mut found: Vec<_> = some.iter().map(|_| None).collect();
            for kind in 0..3 {
                let these: Vec<_> = (0..some.len()).filter(|n| is(&some[*n]) == kind).collect();
                let read = |n: &usize| read(&some[*n]);
                let done = match kind {
                    0 => at_once(&these, read),
                    1 => on_all_processors(&these, read),
                    _ => {
                        let at = |n: &usize| progress.at.store((from + n) as u32 + 1, Relaxed);
                        let one = |n: &usize| (at(n), read(n)).1;
                        let all = these.iter().map(one).collect();
                        progress.at.store(0, Relaxed);
                        all
                    }
                };
                for (n, done) in these.into_iter().zip(done) {
                    found[n] = Some(done);
                }
            }
            some.into_iter().zip(found.into_iter().flatten())
        });
        for ((s, meta), read) in found {
            let meta = meta.ok();
            let (size, root, chunks) = match (read, &mut unread) {
                (Ok(read), _) => read,
                (Err(Error::Io(e)), Some((unread, passes))) if passes(&s.path, &e) => {
                    let why = not_sent(&unreadable(&s.path, &e));
                    unread.insert(self.files.len() as u32, why);
                    // One without content would need nothing, and be complete.
                    let size = meta.as_ref().map_or(1, |m| m.len().max(1));
                    (size, UNREAD, Arc::default())
                }
                (Err(Error::Io(e)), _) => return Err(Error::Unreadable(s.path.clone(), e)),
                (Err(e), _) => return Err(stopped_by().take().unwrap_or(e)),
            };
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
            all.push(chunks);
        }
        Ok(all)
    }
}

/// Which of the files can't be read, and why, and whether that's so whoever
/// waits.
pub type Unreadable<'a> = (
    &'a mut BTreeMap<u32, String>,
    &'a dyn Fn(&Path, &std::io::Error) -> bool,
);

/// Open a file to send. By now it may be something else: a pipe would keep us
/// waiting for ever.
pub fn open(path: &Path) -> std::io::Result<std::fs::File> {
    if !std::fs::metadata(path)?.is_file() {
        let e = std::io::ErrorKind::UnexpectedEof;
        return Err(std::io::Error::new(e, "it isn't a file any more"));
    }
    std::fs::File::open(path)
}

/// For both users.
pub fn not_sent(why: &str) -> String {
    format!("On the sending device, {why}, so it can't be sent.")
}

/// Also where that is, for whoever can do something about it.
pub fn unreadable_at(path: &Path, e: &std::io::Error) -> String {
    let why = unreadable(path, e);
    match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => format!("In {}, {why}", dir.display()),
        _ => why,
    }
}

/// Why a file can't be read.
pub fn unreadable(path: &Path, e: &std::io::Error) -> String {
    let name = path.file_name().unwrap_or(path.as_os_str());
    let name = name.to_string_lossy();
    match e.kind() {
        std::io::ErrorKind::NotFound => {
            format!("{name} was moved or deleted")
        }
        _ if in_use(e) => {
            format!("{name} is in use by another program")
        }
        _ if path.is_dir() => {
            format!("the files in {name} can't be read")
        }
        _ => format!("{name} can't be read ({e})"),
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
    fn what_looks_the_same_is_the_same_name() {
        let alike = |a: &str, b: &str| {
            let b = seen_name(b);
            seen_name(a).iter().any(|a| b.contains(a))
        };
        for (name, like) in [
            ("Bob\u{3164}", "Bob"),
            ("\u{115f}Bob", "Bob"),
            (" b\u{ffa0}ob ", "Bob"),
            ("BOB\u{200b}", "Bob"),
            // Cyrillic, Greek, and other alphabets.
            ("Воb", "Bob"),
            ("Маrtіn", "MARTIN"),
            ("Κeνin", "Kevin"),
            ("ＢＯＢ", "Bob"),
            ("𝐁𝐨𝐛", "Bob"),
            ("ɑnn", "Ann"),
            ("B0b", "BOB"),
            ("AIi", "Ali"),
            ("ALİ", "ali"),
            ("Alı", "Ali"),
            ("A1i", "Ali"),
            ("Jose\u{301}", "José"),
            ("Amold", "Arnold"),
            ("ΝΙΚΟΣ", "Νικος"),
            ("АННА", "Анна"),
        ] {
            assert!(alike(name, like), "{name:?} {:?}", seen_name(name));
        }
        let others = [
            "Bob", "Rob", "Bo", "Ann", "Анна", "Αννα", "Ena", "Eva", "山田", "山本", "👍", "👎",
        ];
        for one in others {
            let same: Vec<_> = others.iter().filter(|o| alike(one, o)).collect();
            assert_eq!(same, [&one]);
        }
        assert_eq!(shown_name("Bob\u{3164}").as_deref(), Some("Bob"));
        assert_eq!(shown_name("\u{3164}"), None);
        let peer = crate::Identity::from_seed([1; 32]).peer_id();
        let marked = format!("Bob{}", name_mark(&peer));
        assert_eq!(without_mark(&marked, &peer), Some("Bob"));
        assert_eq!(without_mark("Bob", &peer), None);
    }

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

    /// However they're read, they're listed as they were picked.
    #[test]
    fn files_stay_in_order() {
        let dir = tempfile::tempdir().unwrap();
        let sizes = [
            0,
            9 << 20,
            3 << 20,
            10,
            2 << 20,
            8 << 20,
            5,
            1 << 20,
            30 << 20,
        ];
        let file = |(n, size): (usize, &u64)| {
            let path = dir.path().join(n.to_string());
            std::fs::File::create(&path)
                .unwrap()
                .set_len(*size)
                .unwrap();
            SourceFile {
                path,
                rel: n.to_string(),
            }
        };
        let all: Vec<_> = sizes.iter().enumerate().map(file).collect();
        let id = Identity::generate();
        let mut m = Manifest::new(&id, crate::PROTOCOL_VERSION, None, 1 << 20, None);
        let root = |path: &Path| *blake3::hash(path.as_os_str().as_encoded_bytes()).as_bytes();
        let hash = |path: &Path, meta: &Metadata| Ok((meta.len(), root(path), Arc::default()));
        m.add(&all, &Default::default(), None, hash).unwrap();
        assert_eq!(m.files.len(), sizes.len());
        for ((f, s), size) in m.files.iter().zip(&all).zip(sizes) {
            assert!((&f.path, f.size, f.root) == (&s.rel, size, root(&s.path)));
        }
    }

    /// Nothing is sent without it, so nobody waits for the large ones first.
    #[test]
    fn one_that_cant_be_read_is_told_at_once() {
        let dir = tempfile::tempdir().unwrap();
        let file = |name: &str, size: u64| {
            let path = dir.path().join(name);
            std::fs::File::create(&path).unwrap().set_len(size).unwrap();
            SourceFile {
                path,
                rel: name.into(),
            }
        };
        let all = [
            file("film", 9 << 20),
            file("gone", 5),
            file("song", 5),
            file("closed", 9 << 20),
        ];
        let id = Identity::generate();
        let add = |all: &[SourceFile], unread| {
            let read = Mutex::new(Vec::new());
            let progress = HashProgress::default();
            let hash = |path: &Path, meta: &Metadata| {
                let at = progress.at.load(Ordering::Relaxed);
                let name = path.file_name().unwrap().to_str().unwrap().to_string();
                read.lock().unwrap().push((name, at));
                std::fs::read(path)?;
                Ok((meta.len(), UNREAD, Arc::default()))
            };
            let mut m = Manifest::new(&id, crate::PROTOCOL_VERSION, None, 1 << 20, None);
            let done = m.add(all, &progress, unread, hash);
            let why = done.err().map(|e| e.to_string());
            (read.into_inner().unwrap(), why)
        };
        let name = |s: &str, at| (s.to_string(), at);
        let (read, why) = add(&all, None);
        assert_eq!(
            (read[2..].to_vec(), why),
            (vec![name("film", 1), name("closed", 4)], None)
        );
        std::fs::remove_file(&all[1].path).unwrap();
        let (read, why) = add(&all, None);
        assert_eq!(read, [], "one that's gone");
        assert!(why.unwrap().contains("gone was moved or deleted"));
        // Nobody waits for these: all others are sent.
        let (mut unread, passes) = (BTreeMap::new(), |_: &Path, _: &std::io::Error| true);
        let (read, why) = add(&all, Some((&mut unread, &passes)));
        assert_eq!((read.len(), why, unread.len()), (3, None, 1));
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
            share: None,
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
            share: None,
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
            share: None,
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
        assert_eq!(chunk_count(0, 4096), 0);
        assert_eq!(chunk_count(1, 4096), 1);
        assert_eq!(chunk_count(4096, 4096), 1);
        assert_eq!(chunk_count(4097, 4096), 2);
        assert_eq!(chunk_len(4097, 4096, 1), 1);
    }
}
