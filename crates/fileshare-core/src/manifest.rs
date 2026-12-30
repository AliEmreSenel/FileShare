//! What a transfer's files are called and made of: names that every system can
//! store and that never lead out of the folder they're saved in, and the hash of
//! each piece, by which every byte is checked before it's written.

use crate::{id::PeerId, Error, Result};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashSet,
    ffi::OsStr,
    fmt,
    hash::{Hash as _, Hasher},
    path::{Path, PathBuf},
};
use unicode_security::confusable_detection::skeleton;

/// A file no longer than this is a single piece.
pub const DEFAULT_CHUNK_SIZE: u32 = 256 * 1024;
pub const MAX_CHUNK_SIZE: u32 = 1024 * 1024;
pub const MAX_PATH_BYTES: usize = 4096;
pub const MAX_COMPONENT_BYTES: usize = 255;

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

/// Several people are sent the same files at once, and all have agreed to pass
/// on to each other what they have. So nobody has to send all of it to everyone.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Share {
    /// Random, and the same for all of them.
    pub id: TransferId,
    /// Everyone it's sent to.
    pub with: Vec<PeerId>,
}

impl Share {
    pub(crate) fn size(&self) -> usize {
        size_of_val(&self.with[..])
    }
}

pub fn chunk_hash(data: &[u8]) -> Hash {
    let mut h = blake3::Hasher::new_derive_key("fileshare v2 chunk");
    h.update(data);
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
    match p.split('/').find_map(unfit) {
        Some(why) => bad(why),
        None => Ok(()),
    }
}

/// Why some system can't store a file or folder by this name, or takes it for something else.
fn unfit(name: &str) -> Option<&'static str> {
    if name.is_empty() || name == "." || name == ".." {
        return Some("empty, . or .. component");
    }
    if name.len() > MAX_COMPONENT_BYTES {
        return Some("component too long");
    }
    if name.chars().any(reserved) {
        return Some("reserved character");
    }
    if name.ends_with(' ') || name.ends_with('.') {
        return Some("trailing dot or space");
    }
    // Windows has devices by these names, whatever follows them.
    let stem = name.split('.').next().unwrap_or("").trim_end();
    let stem = stem.to_ascii_uppercase();
    let numbered = stem.strip_prefix("COM").or(stem.strip_prefix("LPT"));
    let numbered = numbered.is_some_and(|n| {
        let mut n = n.chars();
        matches!(
            (n.next(), n.next()),
            (Some('1'..='9' | '¹' | '²' | '³'), None)
        )
    });
    let device = numbered || ["CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"].contains(&&*stem);
    device.then_some("reserved device name")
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

/// Open a file to send. By now it may be something else: a pipe would keep us
/// waiting for ever.
pub fn open(path: &Path) -> std::io::Result<std::fs::File> {
    if !std::fs::metadata(path)?.is_file() {
        let e = std::io::ErrorKind::UnexpectedEof;
        return Err(std::io::Error::new(e, "it isn't a file any more"));
    }
    std::fs::File::open(path)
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

/// Another program keeps everyone else from reading it.
pub fn in_use(e: &std::io::Error) -> bool {
    // ERROR_SHARING_VIOLATION and ERROR_LOCK_VIOLATION.
    cfg!(windows) && matches!(e.raw_os_error(), Some(32 | 33))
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
}

#[cfg(kani)]
pub(crate) mod proofs {
    use super::*;

    /// Any text of up to so many letters. Others than these are never more than letters to a disk.
    pub fn text<const N: usize>() -> &'static str {
        let all: &'static [u8; N] = Box::leak(Box::new(kani::any()));
        let len = kani::any_where(|n| *n <= N);
        for n in 0..N {
            kani::assume(n >= len || all[n] < 128);
        }
        unsafe { std::str::from_utf8_unchecked(&all[..len]) }
    }

    /// The same as the standard library's, which looks at several at once.
    pub fn first(letter: u8, of: &[u8]) -> Option<usize> {
        let mut n = 0;
        while n < of.len() {
            if of[n] == letter {
                return Some(n);
            }
            n += 1;
        }
        None
    }

    fn nothing(_: fmt::Arguments<'_>) -> String {
        String::new()
    }

    /// Windows drops spaces and dots at the end, takes what's after a colon for something else, and
    /// has devices by some names in every folder, whatever follows them.
    fn is_plain(name: &[u8]) -> bool {
        let mut end = first(b'.', name).unwrap_or(name.len());
        while end > 0 && name[end - 1] == b' ' {
            end -= 1;
        }
        let mut stem = [0; 6];
        for n in 0..end.min(6) {
            stem[n] = name[n].to_ascii_lowercase();
        }
        let device = match (end, &stem) {
            (3, b"con\0\0\0" | b"prn\0\0\0" | b"aux\0\0\0" | b"nul\0\0\0") => true,
            (4, [b'c', b'o', b'm', b'1'..=b'9', ..]) => true,
            (4, [b'l', b'p', b't', b'1'..=b'9', ..]) => true,
            (end, stem) => end == 6 && stem == b"conin$",
        };
        !device && !matches!(name, [.., b' ' | b'.']) && first(b':', name).is_none()
    }

    /// Whatever a name is that's taken, for every system it's one in this folder, and only that.
    fn is_one(name: &[u8]) -> bool {
        let no = |letter| first(letter, name).is_none();
        no(b'/') && no(b'\\') && no(0) && is_plain(name)
    }

    #[kani::proof]
    #[kani::unwind(8)]
    #[kani::stub(core::slice::memchr::memchr, first)]
    fn a_name_is_the_same_everywhere() {
        let name = text::<6>();
        // They're cut there.
        kani::assume(first(b'/', name.as_bytes()).is_none());
        let fits = unfit(name).is_none();
        assert!(!fits || is_one(name.as_bytes()) && is_unfit(name).is_none());
        kani::cover!(fits && name.len() == 6, "it's taken");
        kani::cover!(
            !fits && !is_plain(name.as_bytes()),
            "it's something else on Windows"
        );
    }

    /// These at least aren't taken.
    fn is_unfit(name: &str) -> Option<&'static str> {
        matches!(name.as_bytes(), b"" | b"." | b"..").then_some("")
    }

    /// What was added to the folder.
    static mut ADDED: ([u8; 8], usize) = ([0; 8], 0);

    /// The real one goes elsewhere if that's not just a name. If it is, it's added.
    fn push<P: AsRef<Path>>(_: &mut PathBuf, name: P) {
        let name = name.as_ref().as_os_str().as_encoded_bytes();
        assert!(!matches!(name, b"" | b"." | b"..") && first(b'/', name).is_none());
        let (all, len) = unsafe { &mut *std::ptr::addr_of_mut!(ADDED) };
        all[*len] = b'/';
        for n in 0..name.len() {
            all[*len + 1 + n] = name[n];
        }
        *len += 1 + name.len();
    }

    /// Whatever someone sends, it's in the folder: under the name that it has there, and nowhere else.
    #[kani::proof]
    #[kani::unwind(6)]
    #[kani::stub(core::slice::memchr::memchr, first)]
    #[kani::stub(unfit, is_unfit)]
    #[kani::stub(std::path::PathBuf::push, push)]
    #[kani::stub(std::fmt::format, nothing)]
    fn it_stays_in_its_folder() {
        let path = text::<4>();
        let joined = safe_join(Path::new("b"), path);
        if joined.is_ok() {
            let (added, len) = unsafe { ADDED };
            assert!(added[0] == b'/' && len == path.len() + 1);
            let n: usize = kani::any();
            assert!(n >= path.len() || added[n + 1] == path.as_bytes()[n]);
            kani::cover!(path.starts_with("a/"), "it may be in a folder of its own");
        }
        std::mem::forget(joined);
    }
}
