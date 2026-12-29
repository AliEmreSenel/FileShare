//! A whole transfer, from any state there can be to the next, by the code that really does it: nothing
//! leads anywhere else. So whatever happens in whatever order, all states there will ever be are
//! those that are [`valid`].
//!
//! It's about one file and one byte in it that nothing is said of, so it holds for all of them,
//! however many there are. All other files and bytes, whatever others send, and what comes of what's
//! done on the disk may be anything.

use super::{
    asked::{ServeReq, What},
    change::Packed,
    deal::{Folder, Transfer},
    get::{self, Choice, Get, Piece, Where, Write},
    give::is_answer,
    line,
    list::{self, Entry, List, Listed},
    paths::Lane,
    pieces::{self, Pieces},
    ranges::{self, Ranges},
    rules::{Says, Waits},
    shares, small,
    staged::{Found, Kept},
    take::Asks,
};
use crate::{
    id::PeerId,
    manifest::{Hash, TransferId},
    store::{path, FsStore, Record},
    wire::{At, Msg, Not, Region, Why},
    Error,
};
use std::{
    cmp::PartialEq as Same,
    io::{self, ErrorKind},
    mem::{ManuallyDrop, MaybeUninit},
    ops::Range,
    path::{Path, PathBuf},
    ptr::addr_of,
    time::Duration,
};
use tokio::time::Instant;

/// The file, all of its bytes and one of them. And how many files and bytes there are.
pub(super) struct One {
    pub file: u64,
    pub byte: u64,
    pub bytes: Range<u64>,
    pub files: u64,
    pub all: u64,
}

static mut ONE: One = One {
    file: 0,
    byte: 0,
    bytes: 0..0,
    files: 0,
    all: 0,
};

pub(super) fn one() -> &'static One {
    unsafe { &*addr_of!(ONE) }
}

/// No list has more bytes than that.
const MOST: u64 = 1 << 60;

pub(super) fn any_one() {
    one_of(kani::any, MOST);
}

/// The same with small numbers, where only their order matters.
pub(super) fn any_small_one() {
    one_of(small_number, 1 << 7);
}

pub(super) fn small_number() -> u64 {
    kani::any::<u8>().into()
}

fn one_of(number: fn() -> u64, most: u64) {
    let it = One {
        file: number(),
        byte: number(),
        bytes: number()..number(),
        files: number(),
        all: number(),
    };
    let Range { start, end } = it.bytes;
    kani::assume(it.file < it.files && it.files < most);
    kani::assume(start <= end && end <= it.all && it.all < most);
    kani::assume((it.file > 0 || start == 0) && (it.file + 1 < it.files || end == it.all));
    // One without anything in it has none.
    kani::assume(start <= it.byte && it.byte < end || start == end && it.byte >= most);
    unsafe { ONE = it }
}

/// Whether other pieces of the file may be known: what's so for the one with the byte is so for all.
static mut OTHERS: bool = false;

pub(super) fn any_others() {
    unsafe { OTHERS = kani::any() };
}

/// Whether this may be one of the others.
pub(super) fn others<H>(p: &Piece<H>) -> bool {
    let (it, end) = (one(), p.at.saturating_add(p.len.into()));
    let within = it.bytes.start <= p.at && end <= it.bytes.end && p.start == it.bytes.start;
    let apart = end <= it.bytes.start || it.bytes.end <= p.at;
    let its = p.file == it.file && within && unsafe { OTHERS };
    let sound = p.start <= p.at && end < MOST;
    sound && !pieces::known::covers(p) && (its || p.file != it.file && apart)
}

/// Whatever is in the memory.
pub(super) fn anything<T>() -> T {
    unsafe { MaybeUninit::uninit().assume_init() }
}

pub(super) fn now() -> Instant {
    let at: (u64, u32) = (kani::any(), kani::any());
    kani::assume(at.0 < 1 << 40 && at.1 < 1_000_000_000);
    unsafe { std::mem::transmute([at.0, u64::from(at.1)]) }
}

pub(super) fn elapsed(_: &Instant) -> Duration {
    Duration::new(kani::any_where(|s| *s < 1 << 40), 0)
}

fn text(_: std::fmt::Arguments<'_>) -> String {
    String::from(".")
}

fn now_secs() -> u64 {
    kani::any_where(|at| *at < 1 << 40)
}

fn is_full(_: &io::Error) -> bool {
    kani::any()
}

fn why_only(_: &io::Error, _: bool) -> Option<&'static str> {
    kani::any::<bool>().then_some("")
}

/// Whatever of it may be left out.
fn only_asked(_: &Transfer, what: Vec<At>, data: Vec<u8>, _: &line::Full) -> (Vec<At>, Vec<u8>) {
    match kani::any() {
        true => (what, data),
        false => (Vec::new(), data),
    }
}

/// In place of [`list::known`]'s. No step looks at when a file was changed or who may read it, and if
/// that's unknown, it takes much more to prove anything: whether there's a file at all is noted there.
fn its(index: u64, bytes: Range<u64>) -> Listed {
    let entry = Entry {
        path: String::new(),
        size: bytes.end - bytes.start,
        mtime: None,
        mode: None,
    };
    let start = bytes.start;
    Listed {
        index,
        start,
        entry,
    }
}

/// Only names depend on that.
fn place_of(_: &Transfer, _: &Listed) -> Option<PathBuf> {
    None
}

fn waited(_: &crate::drives::Drives) -> Vec<PathBuf> {
    Vec::new()
}

fn staging_dir(t: &Transfer) -> Option<PathBuf> {
    t.rec.dest.as_ref().map(|_| PathBuf::new())
}

/// What others are doing that ends with something being said to the transfer.
#[derive(Clone, Copy, kani::Arbitrary)]
struct Jobs {
    /// The piece with the byte in it is being written, or waits for that. Or it's looked for here.
    writes: bool,
    seeks: bool,
    /// The file is all there for good, and being moved to its place.
    moves: bool,
    /// Its folder is looked at. Or its list is being made safe.
    looks: bool,
    lists: bool,
    /// Its file is among those that are looked for.
    begun: bool,
    /// The byte counts as safe in what was saved last.
    saved: bool,
}

type Any = (ManuallyDrop<Transfer>, Jobs);

/// The one that the byte is in.
fn piece() -> Piece {
    let bytes = get::known::window_of(one().byte);
    let piece = Piece {
        at: kani::any(),
        file: one().file,
        start: one().bytes.start,
        ..anything()
    };
    kani::assume(piece.at >= bytes.start && piece.at <= one().byte && piece.at < MOST);
    let end = piece.at + u64::from(piece.len);
    kani::assume(end > one().byte && end <= bytes.end);
    piece
}

fn write(piece: Piece) -> Write {
    Write {
        piece,
        to: small::Arc::any(),
        copied: kani::any(),
    }
}

/// What was asked about: files as they are, or a part of a large one.
fn region() -> Region {
    let region = Region {
        files: anything(),
        bytes: anything(),
    };
    kani::assume(is_region(&region));
    region
}

fn is_region(r: &Region) -> bool {
    let it = one();
    let sound = r.files.start < r.files.end && r.bytes.start < r.bytes.end && r.bytes.end < MOST;
    let large = it.bytes.end - it.bytes.start > get::WINDOW;
    let its = match r.files.contains(&it.file) {
        true if large => {
            let window =
                get::known::window_of(r.bytes.start.clamp(it.bytes.start, it.bytes.end - 1));
            r.files.end - r.files.start == 1 && r.bytes == window
        }
        true => r.bytes.start <= it.bytes.start && it.bytes.end <= r.bytes.end,
        false => r.bytes.end <= it.bytes.start || it.bytes.end <= r.bytes.start,
    };
    sound && its && r.files.end <= it.files
}

/// Any there is, while it's received.
fn any() -> Any {
    let all = some();
    kani::assume(all.0.takes());
    kani::assume(is_valid(&all));
    // What's so for any byte of a file is so for all of them.
    let there = get::known::is_done(&all.0.get).0 || is_moving(&all.0) || all.1.moves;
    kani::assume(!there || get::known::is_safe(&all.0.get));
    unsafe { OTHERS = !is_done(&all) };
    unsafe { WAS = Some((writes(&all.0), all.0.get.pieces.turn)) };
    all
}

/// When the piece with the byte is written, if it's being written. And which turn it is.
static mut WAS: Option<(Option<u64>, u64)> = None;

fn writes(t: &Transfer) -> Option<u64> {
    let its = pieces::known::its(&t.get.pieces);
    let its = its.filter(|(_, place)| *place == Where::Writing);
    its.map(|(piece, _)| piece.turn)
}

/// In place of [`Transfer::save`].
fn saves(t: &mut Transfer, _: &FsStore) -> crate::Result<()> {
    if kani::any() {
        return Err(Error::Closed);
    }
    unsafe { SAVED = Some(ranges::known::has_byte(&t.get.got.safe)) };
    t.get.changed = false;
    Ok(())
}

/// What was saved of the byte, if something was.
static mut SAVED: Option<bool> = None;

/// Nothing is asked of it: see the last one.
fn store() -> &'static FsStore {
    static mut STORE: MaybeUninit<FsStore> = MaybeUninit::uninit();
    unsafe { &*addr_of!(STORE).cast() }
}

/// How far the byte is.
#[derive(Clone, Copy, Debug, PartialEq, PartialOrd)]
enum Stage {
    Unknown,
    /// It's asked about, or about to be looked for here, or waits for its turn.
    Asked,
    Sought,
    Waits,
    Comes,
    Written,
    Here,
    Safe,
    Placed,
}

fn stage(all: &Any) -> Stage {
    let (get, of) = (&all.0.get, one());
    let (placed, left) = get::known::is_done(get);
    if placed || left || ranges::known::has_file(&get.got.choice.skip) {
        return Stage::Placed;
    }
    if ranges::known::has_byte(&get.got.safe) {
        return Stage::Safe;
    }
    if get::known::is_here(get).0 {
        return Stage::Here;
    }
    match pieces::known::its(&get.pieces) {
        Some((_, Where::Seeking)) => Stage::Sought,
        Some((_, Where::Todo | Where::Twin)) => Stage::Waits,
        Some((_, Where::Asked)) => Stage::Comes,
        Some((_, Where::Writing)) => Stage::Written,
        None if get::known::is_unsought(get).0 => Stage::Unknown,
        None => Stage::Asked,
    }
}

/// The same after something that worked: it's as far as before, at least.
fn check_on(before: Stage, all: &Any) {
    check(all);
    assert!(stage(all) >= before, "what worked takes something back");
}

/// There's a place for what comes: see `accept_inner`.
fn has_room((t, _): &Any) -> bool {
    t.folder == Folder::There && t.rec.dest.is_some()
}

/// Nothing is on its way, and nobody is about to say anything.
fn is_quiet((t, jobs): &Any) -> bool {
    let Jobs {
        writes,
        seeks,
        moves,
        looks,
        lists,
        ..
    } = *jobs;
    let done = !(writes || seeks || moves || looks || lists);
    done && t.regions.is_empty() && t.inflight.is_empty() && line::known::is_idle(&t.line)
}

/// One with anything in it.
fn some() -> Any {
    any_one();
    let of = one();
    let known = kani::any::<bool>() && !of.bytes.is_empty();
    let known = known.then(|| (piece(), kani::any()));
    let at = known.map(|(piece, _)| piece.at);
    let its = |is: bool| at.filter(|_| is);
    let region = || Region {
        files: anything(),
        bytes: anything(),
    };
    let some = [region(), region()];
    kani::assume(some[0] != some[1]);
    let asked = |r| get::known::maybe(|| (r, anything()));
    let [a, b] = some;
    let (a, b) = (asked(a), asked(b));
    let regions = small::HashMap::of([a, b, None]);
    let mut rec = Record::new(TransferId([0; 16]), PeerId([0; 32]), kani::any());
    (rec.listed, rec.there, rec.staged) = kani::any();
    (rec.files, rec.bytes) = (one().files, one().all);
    rec.dest = get::known::maybe(PathBuf::new);
    let t = Transfer {
        rec,
        list: Some(list::known::any()),
        pages: kani::any(),
        pages_asked: kani::any(),
        page_from: None,
        give: anything(),
        get: get::known::any(known),
        folder: kani::any(),
        looking: kani::any(),
        look_at: kani::any::<bool>().then(now),
        looked: kani::any_where(|n| *n < 1 << 30),
        regions,
        inflight: line::known::asked(its(kani::any())),
        line: line::known::line(its(kani::any())),
        keeping: kani::any(),
        news: ranges::known::any(),
        stalls: kani::any(),
        turn: None,
        had: kani::any(),
        bucket: Default::default(),
        wire_bytes: 0,
        raw_bytes: 0,
        copied: ranges::known::any(),
        last_progress: None,
        untold: kani::any(),
        stale: kani::any(),
        save_at: None,
        chain: None,
        anew: 0,
        agreeing: false,
        begun: Default::default(),
        begins: anything(),
        handing: false,
        handed: 0,
        resent: false,
        unwanted: kani::any(),
        anyway: kani::any(),
        swarm: None,
    };
    let t = ManuallyDrop::new(t);
    (t, kani::any())
}

/// Nothing more of the file has to come.
fn is_done((t, jobs): &Any) -> bool {
    let (placed, left) = get::known::is_done(&t.get);
    let skipped = ranges::known::has_file(&t.get.got.choice.skip);
    placed || left || skipped || jobs.moves || is_moving(t) || t.get.ready.contains(&one().file)
}

/// What's so at any time while it's received.
fn valid(all: &Any) -> [bool; 18] {
    let (t, jobs) = all;
    let (get, of) = (&t.get, one());
    let known = pieces::known::its(&get.pieces);
    let regions = t.regions.each();
    let asked = |byte: bool| {
        let is = |r: &Region| r.files.contains(&of.file) && (!byte || r.bytes.contains(&of.byte));
        regions
            .iter()
            .fold(false, |any, one| any | one.is_some_and(|(r, _)| is(r)))
    };
    let some = !of.bytes.is_empty();
    let (unsought, some_is) = get::known::is_unsought(get);
    let (here, every) = get::known::is_here(get);
    let (placed, left) = get::known::is_done(get);
    let wanted = !placed && !left;
    // Not now, or not at all, as long as nobody says something else.
    let out = get::known::is_held(get) || ranges::known::has_file(&get.got.choice.skip);
    let (ready, moving) = (
        get.ready.contains(&of.file),
        get.got.moving.contains_key(&of.file),
    );
    let (open, its, fresh) = get::known::is_open(get);
    let (unsafe_ones, within) = get::known::is_fresh(get);
    let safe = ranges::known::has_byte(&get.got.safe);
    let place = known.map(|(_, place)| place);
    let asks = known.is_some_and(|(piece, _)| {
        line::known::is_asked(&t.inflight, piece.at) || line::known::is_unpacked(&t.line, piece.at)
    });
    // Until it's looked at what was saved, nobody relies on anything else.
    let new = t.folder == Folder::New;
    let there = t.folder == Folder::There;
    [
        new || !(wanted && some && !here) || unsought || !out && (asked(true) || known.is_some()),
        new || !(wanted && every) || ready || some_is || !out && asked(false),
        place != Some(Where::Asked) || asks,
        place != Some(Where::Seeking) || jobs.seeks,
        new || place != Some(Where::Writing) || jobs.writes,
        !ready || every && open && its && !placed && !left,
        !(here && some) || placed || left || safe || fresh,
        !(safe && some) || here,
        within && (!(fresh && some) || here && !placed && !safe),
        !(placed && some) || safe && every && !unsafe_ones,
        !(there && moving && !jobs.moves) && !(jobs.moves && !t.keeping),
        !(jobs.moves || moving) || !placed && every && (safe || !some) && !unsafe_ones,
        t.looking == (jobs.looks || jobs.lists)
            && !(jobs.looks && t.keeping)
            && !(jobs.begun && (placed || !jobs.looks))
            && !(jobs.looks && moving && !jobs.begun && wanted),
        known.is_none() || !is_done(all) && !here,
        get::known::is_by_parts(get),
        regions
            .iter()
            .fold(true, |all, one| all & one.is_none_or(|(r, _)| is_region(r))),
        known.is_none_or(|(piece, place)| {
            let its = piece.at..piece.at + u64::from(piece.len);
            let bytes = get::known::window_of(of.byte);
            let within = bytes.start <= its.start && its.end <= bytes.end;
            within && (place != Where::Writing || piece.turn <= get.pieces.turn)
        }),
        new || !jobs.saved || safe || !there && get.changed,
    ]
}

fn is_valid(all: &Any) -> bool {
    let [a, b, c, d, e, f, g, h, i, j, k, l, m, n, o, p, q, r] = valid(all);
    let some = a && b && c && d && e && f && g && h && i;
    some && j && k && l && m && n && o && p && q && r
}

/// It's still so.
fn check(all: &Any) {
    kani::cover!(true, "it can get this far");
    let [a, b, c, d, e, f, g, h, i, j, k, l, m, n, o, p, q, r] = valid(all);
    assert!(
        a,
        "a missing byte is to be asked about, or was, or it's known what it belongs to"
    );
    assert!(
        b,
        "a file that's all here is ready for its place, or is about to be"
    );
    assert!(c, "a piece that was asked for is on its way");
    assert!(d, "one that's looked for is really looked for");
    assert!(e, "one that's written is really written");
    assert!(
        f,
        "a file that's ready is all here, and not in its place yet"
    );
    assert!(g, "what isn't safe is to be made safe");
    assert!(h, "what's safe is here");
    assert!(i, "what's to be made safe is here, and was asked for");
    assert!(j, "what has its place is there for good");
    assert!(k, "a file that's being moved really is");
    assert!(l, "only what's there for good is moved");
    assert!(
        m,
        "nothing is moved while someone looks, and what may have been is looked for"
    );
    assert!(n, "a byte is only in one piece, and in none if it's here");
    assert!(o, "small files are asked about at once");
    assert!(
        p,
        "what's asked about is some files, or a part of a large one"
    );
    assert!(q, "a piece is part of what it was asked about with");
    assert!(
        r,
        "what isn't safe any more is saved as that before it comes again"
    );
    if let Some((wrote, turn)) = unsafe { WAS } {
        let (now, last) = (writes(&all.0), all.0.get.pieces.turn);
        assert!(turn <= last);
        let older = wrote.filter(|_| all.1.writes && now != wrote);
        assert!(
            older.is_none_or(|older| older < last),
            "something older could be written over what comes now"
        );
    }
}

/// Proofs that take for granted what's proven elsewhere of the sets, the pieces and the list, and
/// that don't depend on the time or on what's said to the user.
macro_rules! step {
    ($(#[$about:meta])* fn $name:ident() $what:block) => {
        $(#[$about])*
        #[kani::proof]
        #[kani::unwind(4)]
        #[kani::stub(Ranges::insert, crate::engine::ranges::known::insert)]
        #[kani::stub(Ranges::remove, crate::engine::ranges::known::remove)]
        #[kani::stub(Ranges::has, crate::engine::ranges::known::has)]
        #[kani::stub(Ranges::has_all, crate::engine::ranges::known::has_all)]
        #[kani::stub(Ranges::has_some, crate::engine::ranges::known::has_some)]
        #[kani::stub(Ranges::next, crate::engine::ranges::known::next)]
        #[kani::stub(Ranges::next_missing, crate::engine::ranges::known::next_missing)]
        #[kani::stub(Ranges::count, crate::engine::ranges::known::count)]
        #[kani::stub(Ranges::without, crate::engine::ranges::known::without)]
        #[kani::stub(Ranges::is_empty, crate::engine::ranges::known::is_empty)]
        #[kani::stub(
            crate::engine::ranges::first_in_none,
            crate::engine::ranges::known::first_in_none
        )]
        #[kani::stub(Pieces::place, crate::engine::pieces::known::place)]
        #[kani::stub(Pieces::last_in, crate::engine::pieces::known::last_in)]
        #[kani::stub(Pieces::len, crate::engine::pieces::known::len)]
        #[kani::stub(Pieces::is_empty, crate::engine::pieces::known::is_empty)]
        #[kani::stub(Pieces::waiting, crate::engine::pieces::known::waiting)]
        #[kani::stub(Pieces::add, crate::engine::pieces::known::add)]
        #[kani::stub(Pieces::put, crate::engine::pieces::known::put)]
        #[kani::stub(Pieces::done, crate::engine::pieces::known::done)]
        #[kani::stub(Pieces::forget, crate::engine::pieces::known::forget)]
        #[kani::stub(Pieces::forget_all, crate::engine::pieces::known::forget_all)]
        #[kani::stub(Pieces::comes, crate::engine::pieces::known::comes)]
        #[kani::stub(Pieces::is_written, crate::engine::pieces::known::is_written)]
        #[kani::stub(Get::next_files, crate::engine::get::known::next_files)]
        #[kani::stub(crate::engine::get::next_window, crate::engine::get::known::next_window)]
        #[kani::stub(Get::wanted, crate::engine::get::known::wanted)]
        #[kani::stub(Get::bytes, crate::engine::get::known::count)]
        #[kani::stub(Get::files, crate::engine::get::known::count)]
        #[kani::stub(Get::holds, crate::engine::get::known::count)]
        #[kani::stub(List::files, crate::engine::list::known::files)]
        #[kani::stub(List::bytes, crate::engine::list::known::bytes)]
        #[kani::stub(List::start, crate::engine::list::known::start)]
        #[kani::stub(List::get, crate::engine::list::known::get)]
        #[kani::stub(List::span, crate::engine::list::known::span)]
        #[kani::stub(List::at, crate::engine::list::known::at)]
        #[kani::stub(List::some, crate::engine::list::known::some)]
        #[kani::stub(crate::engine::list::known::its, crate::engine::whole::its)]
        #[kani::stub(crate::engine::get::Open::staged, crate::engine::get::known::staged)]
        #[kani::stub(Transfer::only_asked, crate::engine::whole::only_asked)]
        #[kani::stub(Transfer::save, crate::engine::whole::saves)]
        #[kani::stub(Transfer::place_of, crate::engine::whole::place_of)]
        #[kani::stub(crate::drives::Drives::waited, crate::engine::whole::waited)]
        #[kani::stub(Transfer::staging_dir, staging_dir)]
        #[kani::stub(tokio::time::Instant::now, now)]
        #[kani::stub(tokio::time::Instant::elapsed, elapsed)]
        #[kani::stub(crate::store::now_secs, now_secs)]
        #[kani::stub(crate::engine::fsio::is_storage_full, crate::engine::whole::is_full)]
        #[kani::stub(crate::engine::take::why_only, crate::engine::whole::why_only)]
        #[kani::stub(std::fmt::format, text)]
        fn $name() $what
    };
}

/// So there's always something to do for a file that isn't in its place: each of these is what the
/// steps below begin with.
step! {
    fn something_is_left_to_do() {
        let all = any();
        kani::assume(is_quiet(&all) && all.0.folder == Folder::There);
        let (get, of) = (&all.0.get, one());
        // If any of its bytes is missing, it's about one of those.
        let (here, every) = get::known::is_here(get);
        kani::assume(!here || every);
        let (placed, left) = get::known::is_done(get);
        let skipped = ranges::known::has_file(&get.got.choice.skip);
        let place = pieces::known::its(&get.pieces).map(|(_, place)| place);
        let asks = get::known::is_unsought(get).1;
        let comes = matches!(place, Some(Where::Todo | Where::Twin));
        let ready = get.ready.contains(&of.file);
        assert!(placed || left || skipped || asks || comes || ready);
        kani::cover!(placed, "it has its place");
        kani::cover!(left || skipped, "nobody wants it");
        kani::cover!(asks && place.is_none() && !here, "nothing is known of it");
        kani::cover!(place == Some(Where::Todo), "it can be asked for");
        kani::cover!(place == Some(Where::Twin), "it comes with another one");
        kani::cover!(ready, "it's all here");
    }
}

step! {
    /// Nothing is under way, so nothing ends that would wake it. Then the loop does something about it
    /// once it's time, or says what it waits for, or asks for more. Or it has everything.
    fn someone_wakes_it() {
        let mut all = any();
        kani::assume(is_quiet(&all) && !all.0.keeping && all.0.rec.deal.mine.n < MOST);
        let t = &mut all.0;
        t.line = Default::default();
        let at = t.look_at.unwrap_or_else(now);
        if t.next_step(at).is_some() {
            kani::cover!(t.folder == Folder::There, "it's made safe, or looked for");
            kani::cover!(t.folder == Folder::New, "it's looked at");
            return;
        }
        let paused = t.rec.deal.mine.waits.has(Waits::PAUSED);
        if paused || !t.rec.listed {
            // The loop asks for the next pages.
            assert!(paused || !t.is_listed());
            kani::cover!(paused, "its user has to go on");
            kani::cover!(!paused, "more of the list has to come");
            return;
        }
        assert!(t.folder == Folder::There);
        t.settles();
        if !t.takes() {
            kani::cover!(true, "it has everything");
            return;
        }
        let deal = t.rec.deal;
        let get = &t.get;
        let out = !get::known::is_wanted(get) || get::known::is_held(get);
        if deal.mine.waits.has(Waits::FILES) {
            assert!(out, "it waits for others although this one could come");
            assert!(t.rec.why.is_some());
            kani::cover!(true, "nothing is left but what can't be had");
        } else if !deal.mine.waits.any() && !deal.theirs.waits.any() {
            // That's when the loop asks for more.
            assert!(t.is_moving() && t.load() == 0 && t.regions.is_empty());
            let known = pieces::known::its(&get.pieces).map(|(_, place)| place);
            let asks = get::known::is_unsought(get).1 || known.is_some();
            let (here, every) = get::known::is_here(get);
            // If any of its bytes is missing, it's about one of those.
            assert!(out || asks || here && !every);
            kani::cover!(!out, "there's more to ask for");
        }
    }
}

fn asks_what_they_are(_: &mut Transfer, _: &mut [Lane], _: &mut Asks) -> crate::Result<()> {
    panic!("it's asked what the files are made of")
}

fn asks_for_some(
    _: &mut Transfer,
    _: &PeerId,
    _: (usize, u64),
    _: Instant,
) -> (get::Few<At>, bool) {
    panic!("some of it is asked for")
}

fn asks_once_more(_: &mut Transfer, _: Instant, _: (PeerId, &mut [Lane]), _: &mut [Vec<At>]) {
    panic!("some of it is asked for again")
}

step! {
    /// Nobody has said yes, or it's over by now, also because its sender was blocked. Then nothing that
    /// the other side says makes it one that's wanted, nor anything that goes on by itself. And
    /// nothing is asked for, whoever else could give it.
    #[kani::stub(Transfer::learns, asks_what_they_are)]
    #[kani::stub(Transfer::next_pieces, asks_for_some)]
    #[kani::stub(Transfer::rescue, asks_once_more)]
    fn nothing_comes_without_a_yes() {
        let mut all = some();
        let t = &mut all.0;
        kani::assume(!t.sends() && !t.takes());
        let was = t.rec.deal;
        match kani::any::<u8>() {
            0 => _ = t.rec.deal.hear(kani::any(), kani::any()),
            1 => t.rec.deal.over(kani::any()),
            2 => t.tries_all(),
            3 => _ = t.settles(),
            4 => t.wants(),
            5 => t.lost_track(Error::Closed),
            6 => {
                let files: Range<u64> = kani::any()..kani::any();
                kani::assume(files.start <= files.end);
                _ = t.not_these(&[Not { files, why: why(), said: kani::any() }]);
            }
            // It's saved, and FileShare starts again.
            _ => {
                let got = std::mem::take(&mut t.get.got);
                t.is_new(got);
            }
        }
        assert!(!t.takes());
        kani::cover!(t.is_offer(), "it's still an offer");
        kani::cover!(was.end().is_none() && !t.is_open(), "they took it back");
        kani::cover!(was.mine.says == Says::Takes, "it was wanted once");
        t.folder = Folder::There;
        let whose = PeerId([kani::any(); 32]);
        let cfg: ManuallyDrop<super::NodeConfig> = anything();
        let asks = t.asks(&cfg, whose, &mut [lane()], None, kani::any());
        assert!(asks.is_ok_and(|asks| asks.said.is_empty()));
    }
}

impl Transfer {
    /// Nothing goes on with it.
    fn is_new(&mut self, got: get::Got) {
        self.get = Get::new(got, small::Arc::any());
        self.regions = small::HashMap::of([None, None, None]);
        self.inflight = line::known::asked(None);
        self.line = Default::default();
        (self.keeping, self.looking) = (false, false);
        unsafe { WAS = None };
    }
}

const NOTHING: Jobs = Jobs {
    writes: false,
    seeks: false,
    moves: false,
    looks: false,
    lists: false,
    begun: false,
    saved: false,
};

step! {
    /// Someone wants some of its files: nothing is there yet.
    fn it_begins() {
        let mut all = some();
        kani::assume(all.0.takes());
        all.0.is_new(Default::default());
        all.0.folder = Folder::There;
        all.1 = NOTHING;
        let some = ranges::known::any;
        // Nothing comes of it otherwise.
        kani::assume(all.0.choose(Choice { skip: some(), high: some(), low: some() }).is_ok());
        check(&all);
        kani::cover!(stage(&all) == Stage::Unknown, "it's wanted");
        kani::cover!(stage(&all) == Stage::Placed, "it isn't");
    }
}

step! {
    /// FileShare starts again, whenever it ended: nothing is left but what was saved.
    fn it_starts_again() {
        let mut all = any();
        let got = std::mem::take(&mut all.0.get.got);
        all.0.is_new(got);
        all.0.folder = Folder::New;
        all.1 = Jobs { saved: kani::any(), ..NOTHING };
        check(&all);
        kani::cover!(stage(&all) == Stage::Unknown, "it has to come again");
        kani::cover!(stage(&all) == Stage::Safe && is_moving(&all.0), "it may have been moved");
    }
}

step! {
    /// A piece is asked for.
    fn it_is_asked_for() {
        let mut all = any();
        let before = stage(&all);
        let what: (u64, u32) = (kani::any(), kani::any());
        // Only those that wait are.
        let its = pieces::known::its(&all.0.get.pieces);
        kani::assume(its.is_none_or(|(p, place)| p.at != what.0 || place == Where::Todo));
        all.0.asks_for(now(), (PeerId([0; 32]), &mut lane()), what);
        check_on(before, &all);
        let its = before == Stage::Waits && what.0 == its_place(&all);
        assert!(!its || stage(&all) == Stage::Comes);
        kani::cover!(its, "it's this one");
        kani::cover!(before == Stage::Comes, "it's another one");
    }
}

step! {
    /// It didn't come from who was asked last.
    fn it_does_not_come() {
        let mut all = any();
        let before = stage(&all);
        all.0.comes_not(kani::any(), kani::any());
        check(&all);
        kani::cover!(before == Stage::Comes && stage(&all) == Stage::Waits, "it's this one");
        kani::cover!(before == Stage::Comes && stage(&all) == before, "it's another one");
    }
}

step! {
    /// A session ends.
    fn a_session_ends() {
        let mut all = any();
        let before = stage(&all);
        let gone: u64 = kani::any();
        all.0.nothing_comes(|sess| sess == gone);
        check(&all);
        let now = stage(&all);
        kani::cover!(before == Stage::Comes && now == Stage::Waits, "it was asked for there");
        kani::cover!(before == Stage::Asked && now == Stage::Unknown, "it was asked about there");
        kani::cover!(before == Stage::Asked && now == before, "it was asked about elsewhere");
    }
}

step! {
    /// Nobody here has it: it has to be sent.
    fn it_is_not_found_here() {
        let mut all = any();
        let before = stage(&all);
        let what = [Piece { at: kani::any(), ..anything() }];
        all.0.not_here(&what);
        let its = before == Stage::Sought && what[0].at == its_place(&all);
        all.1.seeks &= !its;
        check_on(before, &all);
        assert!(!its || stage(&all) == Stage::Waits);
        kani::cover!(its, "it's this one");
    }
}

step! {
    /// It's tried once more to get what couldn't be had.
    fn all_is_tried_again() {
        let mut all = any();
        let held = get::known::is_held(&all.0.get);
        all.0.tries_all();
        check(&all);
        assert!(!get::known::is_held(&all.0.get));
        kani::cover!(held && stage(&all) == Stage::Unknown, "it's asked about once more");
    }
}

step! {
    /// It goes on without what can't be had.
    fn it_goes_on_without_some() {
        let mut all = any();
        let list = list::known::any();
        let held = get::known::is_held(&all.0.get) && stage(&all) < Stage::Placed;
        let done = all.0.get.leave_held(&list);
        all.0.wants();
        check(&all);
        // Or it's tried again.
        assert!(!held || done.is_err() || stage(&all) == Stage::Placed);
        kani::cover!(held && done.is_ok(), "it goes on without this one");
        kani::cover!(held && done.is_err(), "nobody knows which they are");
    }
}

/// What comes of reading the list the first time, if that's set. After that it may be anything. These are
/// all there are, and each by itself is much less to prove.
static mut FIRST: Option<u8> = None;
const WORKS: u8 = 0;
const FAILS: u8 = 1;
const DAMAGED: u8 = 2;

/// In place of [`list::known`]'s.
fn fails() -> crate::Result<()> {
    match unsafe { FIRST.take() }.unwrap_or_else(kani::any) {
        WORKS => Ok(()),
        FAILS => Err(Error::Io(ErrorKind::NotFound.into())),
        _ => Err(Error::Closed),
    }
}

/// So many pieces are said to be what some files are made of. More are as good as one: what it's about
/// is in one of them at most, and nothing is said of others.
fn knows(count: usize, first: u8) {
    unsafe { FIRST = Some(first) };
    let mut all = any();
    // There's room for three.
    kani::assume(all.0.get.open.len() < 2);
    let of = asked_about(&all);
    let gone = ranges::known::any();
    kani::assume(!ranges::known::has_file(&gone) || is_settled(&all));
    let wrong = |all: &Any| (all.0.get.open.get(&of.files.start)).map_or(0, |open| open.wrong);
    let before = (stage(&all), wrong(&all));
    let new = all.0.knows(&of, cuts(count), &gone);
    let failed = new.is_err();
    let is = match new {
        Ok(new) => seeks(&mut all, new),
        Err(e) => {
            all.0.lost_track(e);
            false
        }
    };
    check(&all);
    // What makes no sense is asked again, but not for ever.
    let right = !failed && wrong(&all) == before.1;
    assert!(!right || stage(&all) >= before.0);
    let (wrong, held) = (!right && !failed, get::known::is_held(&all.0.get));
    kani::cover!(first != WORKS || right, "it can be so");
    kani::cover!(first != WORKS || count == 0 || is, "it's looked for");
    kani::cover!(first == FAILS || wrong, "it can't be so");
    kani::cover!(first == FAILS || wrong && held, "it's never so");
    kani::cover!(failed, "nobody knows which files those are");
}

/// These are looked for from now on. Whether the byte is in one of them.
fn seeks(all: &mut Any, new: get::Few<Piece>) -> bool {
    let its = its_place(all);
    let is = |p: &Option<Piece>| p.is_some_and(|p| p.at == its);
    let [a, b, c] = new.each();
    let is = is(a) || is(b) || is(c);
    all.1.seeks |= is;
    std::mem::forget(new);
    is
}

/// The list can be read.
pub(super) fn reads() -> crate::Result<()> {
    Ok(())
}

/// Whoever was asked says what it's made of, in so many pieces: then it's known which one the byte is
/// in. Of several files that's one after the other, and here it's about one of them.
fn learns(count: usize) {
    unsafe { pieces::known::AS_BEFORE = true };
    let mut all = any();
    // There's room for three.
    kani::assume(all.0.folder == Folder::There && all.0.get.open.len() < 2);
    let (it, of, id) = (one(), asked_about(&all), all.0.rec.id);
    kani::assume(of.files.contains(&it.file) && of.bytes.contains(&it.byte));
    let its = Region {
        files: it.file..it.file + 1,
        bytes: of.bytes.start.max(it.bytes.start)..of.bytes.end.min(it.bytes.end),
    };
    let (cuts, not) = (cuts(count), Vec::new());
    let answer = Msg::Cuts {
        id,
        of: its.clone(),
        cuts,
        not,
    };
    let what = What::Cuts(its);
    kani::assume(is_answer(&ServeReq { id, what }, &answer));
    let Msg::Cuts { cuts, .. } = answer else {
        unreachable!()
    };
    let before = stage(&all);
    let new = all.0.knows(&of, cuts, &Ranges::default());
    let Ok(new) = new else {
        panic!("what's right is refused")
    };
    let is = seeks(&mut all, new);
    check_on(before, &all);
    let held = get::known::is_held(&all.0.get);
    assert!(held || stage(&all) >= Stage::Sought);
    kani::cover!(before == Stage::Asked && is, "it's looked for");
    kani::cover!(
        stage(&all) == Stage::Waits && !is,
        "another one with the same content comes"
    );
    kani::cover!(before == Stage::Here, "it's here already");
}

step! {
    #[kani::stub(crate::engine::list::known::fails, reads)]
    fn it_is_known_what_they_are() { learns(1) }
}
step! {
    #[kani::stub(crate::engine::list::known::fails, reads)]
    fn it_is_known_what_they_are_made_of() { learns(3) }
}

step! {
    #[kani::stub(crate::engine::list::known::fails, fails)]
    fn it_is_told_that_they_are_nothing() { knows(0, WORKS) }
}
step! {
    #[kani::stub(crate::engine::list::known::fails, fails)]
    fn it_is_told_what_they_are() { knows(1, WORKS) }
}
step! {
    #[kani::stub(crate::engine::list::known::fails, fails)]
    fn it_is_told_what_they_are_made_of() { knows(3, WORKS) }
}
// Then nobody looks at what was said.
step! {
    #[kani::stub(crate::engine::list::known::fails, fails)]
    fn it_is_told_and_the_disk_fails() { knows(0, FAILS) }
}
step! {
    #[kani::stub(crate::engine::list::known::fails, fails)]
    fn it_is_told_and_the_list_is_damaged() { knows(0, DAMAGED) }
}

/// Something that it was asked about.
fn asked_about((t, _): &Any) -> Region {
    let of = region();
    kani::assume(t.regions.contains_key(&of));
    of
}

/// Nobody has to say what it's made of.
fn is_settled(all: &Any) -> bool {
    let get = &all.0.get;
    let (placed, left) = get::known::is_done(get);
    let (here, every) = get::known::is_here(get);
    let unsought = get::known::is_unsought(get);
    let ready = get.ready.contains(&one().file);
    let done = one().bytes.is_empty() || here || unsought.0;
    all.0.folder == Folder::New || placed || left || done && (!every || ready || unsought.1)
}

step! {
    /// It can't be said now what they are.
    fn it_is_told_later() {
        let mut all = any();
        let of = asked_about(&all);
        if let Err(e) = all.0.asks_later(&of) {
            all.0.lost_track(e);
        }
        check(&all);
        let its = of.files.contains(&one().file);
        kani::cover!(its && stage(&all) == Stage::Unknown, "it's asked again");
    }
}

step! {
    /// Some of them aren't there any more.
    fn some_are_gone() {
        let mut all = any();
        let files: Range<u64> = kani::any()..kani::any();
        kani::assume(files.start <= files.end);
        let not = [Not { files, why: why(), said: kani::any() }];
        let before = stage(&all);
        let gone = all.0.not_these(&not);
        let is = gone.as_ref().is_ok_and(ranges::known::has_file);
        assert!(!is || is_settled(&all));
        let is = is && before < Stage::Here;
        let held = get::known::is_held(&all.0.get);
        kani::cover!(is && held, "it's this one");
        kani::cover!(is && before < Stage::Here && stage(&all) == Stage::Placed, "it goes on without");
        kani::cover!(is && !held && stage(&all) < Stage::Placed, "it may be there again by now");
        kani::cover!(gone.is_err(), "nobody knows which they are");
        if let Err(e) = gone {
            all.0.lost_track(e);
        }
        check(&all);
    }
}

fn cuts(n: usize) -> Vec<(u32, Hash)> {
    let one = || (kani::any_where(|len| *len > 0), anything());
    match n {
        0 => Vec::new(),
        1 => vec![one()],
        2 => vec![one(), one()],
        _ => vec![one(), one(), one()],
    }
}

/// What's in so many places is found here.
fn finds(places: usize) {
    unsafe { pieces::known::PLACES = places };
    let mut all = any();
    let before = stage(&all);
    // There's room for three.
    kani::assume(places < 2 || all.0.get.open.len() < 2);
    let (at, len): (u64, u32) = kani::any();
    let its = pieces::known::its(&all.0.get.pieces);
    let its = its.is_some_and(|(piece, _)| (piece.at, piece.len) == (at, len));
    let to = all.0.finds(at, len);
    let written = is_among(its_place(&all), &to);
    all.1.writes |= written;
    std::mem::forget(to);
    check_on(before, &all);
    let sought = before == Stage::Sought && its;
    assert!(!sought || !has_room(&all) || stage(&all) == Stage::Written);
    kani::cover!(places == 0 || written && sought, "it's this one");
    kani::cover!(
        places < 2 || written && !its,
        "another one has the same content"
    );
    kani::cover!(places > 0 || sought, "there's no place for it");
}

step! { fn what_nobody_wants_is_found() { finds(0) } }
step! { fn it_is_found() { finds(1) } }
step! { fn it_is_found_for_two() { finds(2) } }

fn is_among(at: u64, to: &[Write]) -> bool {
    let is = |n: usize| to.get(n).is_some_and(|w| w.piece.at == at);
    is(0) || is(1)
}

/// Something came, asked for or not, that's to be in so many places. Of what comes together one piece
/// after the other is a step of its own.
fn comes(places: usize) {
    unsafe { pieces::known::PLACES = places };
    let mut all = any();
    let before = stage(&all);
    // There's room for three.
    kani::assume(places < 2 || all.0.get.open.len() < 2);
    let (at, len) = kani::any();
    if kani::any() {
        // It has been changed back.
        _ = all.0.line.is_unpacked(&at, &line::known::goes());
    }
    let answer = Msg::Pieces {
        id: all.0.rec.id,
        what: vec![(at, len)],
        by: vec![String::new()],
        data: vec![],
    };
    let its = pieces::known::its(&all.0.get.pieces);
    let is_right = its.is_some_and(|(piece, _)| {
        let what = What::Piece((piece.at, piece.len));
        is_answer(
            &ServeReq {
                id: all.0.rec.id,
                what,
            },
            &answer,
        )
    });
    let to = all.0.expects_one(at, len);
    let its = its_place(&all);
    let written = is_among(its, &to);
    all.1.writes |= written;
    std::mem::forget(to);
    // Unless it's too short or long, or there's no place for it.
    check(&all);
    assert!(at == its && !written || stage(&all) >= before);
    let asked = before == Stage::Comes && at == its;
    let right = asked && is_right && has_room(&all);
    assert!(!right || stage(&all) == Stage::Written);
    kani::cover!(places == 0 || right, "it's what was asked for");
    kani::cover!(
        places < 2 || written && at != its,
        "another one has the same content"
    );
    kani::cover!(
        places > 0 || asked && stage(&all) == Stage::Waits,
        "it isn't"
    );
}

step! { fn what_nobody_wants_comes() { comes(0) } }
step! { fn it_comes() { comes(1) } }
step! { fn it_comes_for_two() { comes(2) } }

step! {
    /// What came has to be changed back.
    fn something_comes_packed() {
        let mut all = any();
        let packed = Packed { at: kani::any(), by: Vec::new(), data: Vec::new() };
        let full = line::known::full(all.0.load());
        let before = stage(&all);
        let its = before == Stage::Comes && packed.at.0 == its_place(&all);
        all.0.comes_packed(packed, &full);
        check(&all);
        kani::cover!(its && stage(&all) == before, "it's changed back");
        kani::cover!(its && stage(&all) == Stage::Waits, "there's no room for it");
    }
}

step! {
    /// It can't be changed back.
    fn it_stays_packed() {
        let mut all = any();
        let before = stage(&all);
        all.0.stays_packed(kani::any(), &line::known::goes());
        check(&all);
        kani::cover!(before == Stage::Comes && stage(&all) == Stage::Waits, "it's this one");
    }
}

/// What became of a piece that was to be written.
fn wrote(how: Option<io::Result<()>>) {
    let mut all = any();
    let kind = how.as_ref().map(|how| how.as_ref().err().map(|e| e.kind()));
    let known = pieces::known::its(&all.0.get.pieces);
    let piece = match known {
        Some((piece, _)) if kani::any() => piece,
        _ => anything(),
    };
    kani::assume(piece.start <= piece.at && piece.at < MOST);
    let done = known.is_some_and(|(its, _)| pieces::known::is_same(&its, &piece));
    let right = matches!(how, Some(Ok(()))) && pieces::known::covers(&piece);
    let had = get::known::is_here(&all.0.get).0;
    let to = small::Arc::any();
    let w = Write {
        piece,
        to,
        copied: kani::any(),
    };
    // Nobody closed it meanwhile.
    let (open, before) = (get::known::is_to(&all.0.get, &w.to), stage(&all));
    let out = all.0.wrote([(w, how)], kani::any(), kani::any());
    std::mem::forget(out);
    all.1.writes &= !done;
    check(&all);
    let (its, now) = (before == Stage::Written && done, stage(&all));
    let is_open = open && has_room(&all);
    assert!(!(its && right && is_open) || now >= Stage::Here);
    let (waits, held) = (
        its && now == Stage::Waits,
        its && get::known::is_held(&all.0.get),
    );
    let (written, wrong) = (kind == Some(None), kind.is_none());
    let gone = kind == Some(Some(ErrorKind::NotFound));
    let late = kind == Some(Some(ErrorKind::Interrupted));
    let fails = !written && !wrong && !gone && !late;
    kani::cover!(!written || its && now >= Stage::Here, "it's here");
    kani::cover!(!written || waits, "it was closed meanwhile");
    kani::cover!(
        !wrong || its && now == Stage::Unknown,
        "it isn't what they said"
    );
    kani::cover!(!wrong || waits, "it isn't what someone else has");
    kani::cover!(!wrong || held, "it's never what they said");
    kani::cover!(
        !gone || waits && all.0.folder == Folder::Unknown,
        "it's looked at"
    );
    kani::cover!(
        !fails || waits && all.0.folder == Folder::There,
        "it can wait"
    );
    kani::cover!(!fails || held, "it's only this file");
    kani::cover!(!late || waits, "it's asked for again");
    // Only what's right is ever taken for being here, and what's here stays.
    let has = get::known::is_here(&all.0.get).0;
    assert!(has == had || has && right);
}

step! {
    /// One of the others sent something else than what was asked for: the sender has nothing to do with
    /// that, and nobody goes without the file because of it.
    fn others_send_something_else() {
        let mut all = any();
        let known = pieces::known::its(&all.0.get.pieces);
        kani::assume(known.is_some_and(|(_, place)| place == Where::Writing));
        let piece = known.unwrap().0;
        let says = |t: &Transfer| {
            let wrong = t.get.open.get(&one().file).map(|open| open.wrong);
            (t.rec.deal, get::known::is_done(&t.get), get::known::is_held(&t.get), wrong)
        };
        let before = says(&all.0);
        let w = Write { piece, to: small::Arc::any(), copied: kani::any() };
        let out = all.0.wrote([(w, None)], kani::any(), true);
        assert!(out.said.is_none());
        std::mem::forget(out);
        all.1.writes = false;
        check(&all);
        assert!(says(&all.0) == before);
        let place = pieces::known::its(&all.0.get.pieces).map(|(_, place)| place);
        assert!(place == Some(Where::Todo), "it's asked for again");
    }
}

/// Two of the others.
const WHO: [PeerId; 2] = [PeerId([1; 32]), PeerId([2; 32])];

/// The first of them says or does something. Only what was asked of them on their own session isn't on
/// its way any more, and waits for someone else. All that's here, what the user and the sender
/// said, and what's known of the other one stays as it is.
fn another(does: impl FnOnce(&mut Transfer, u64)) {
    let mut all = any();
    let theirs: u64 = kani::any();
    let t = &mut all.0;
    // Only the sender is asked what files are made of.
    let asked = t.regions.values();
    kani::assume(asked.fold(true, |all, asked| all & (asked.sess != theirs)));
    t.swarm = Some(shares::proofs::with_others(WHO));
    let at = pieces::known::its(&t.get.pieces).map(|(piece, _)| piece.at);
    let asked = |t: &Transfer| at.and_then(|at| t.inflight.get(&at).map(|of| of.sess));
    let says = |t: &Transfer| {
        let other = t.swarm.as_ref().map(|s| shares::proofs::knows(s, &WHO[1]));
        let done = get::known::is_done(&t.get);
        (
            t.rec.deal,
            done,
            get::known::is_held(&t.get),
            t.folder,
            other,
        )
    };
    let (before, was, on) = (says(t), stage(&all), asked(&all.0));
    does(&mut all.0, theirs);
    check(&all);
    assert!(says(&all.0) == before);
    let (is, now) = (stage(&all), asked(&all.0));
    let gone = (is, now) != (was, on);
    if gone {
        assert!(on == Some(theirs) && now.is_none());
        assert!(is == was || was == Stage::Comes && is == Stage::Waits);
    }
    kani::cover!(gone, "it was asked of them");
    kani::cover!(!gone && now.is_some(), "it was asked of someone else");
    std::mem::forget(all.0.swarm.take());
}

step! {
    /// They don't have some of it any more.
    #[kani::stub(<PeerId as Same>::eq, crate::engine::shares::proofs::is_who)]
    fn another_does_not_have_it() {
        another(|t, on| t.they_lost(&WHO[0], on, &[kani::any()]));
    }
}

step! {
    /// They're gone, take no part any more, or sent something else.
    #[kani::stub(<PeerId as Same>::eq, crate::engine::shares::proofs::is_who)]
    fn another_is_gone() {
        another(|t, on| t.nothing_comes(|sess| sess == on));
    }
}

step! { fn it_is_written() { wrote(Some(Ok(()))) } }
step! { fn it_is_something_else() { wrote(None) } }
step! { fn it_cannot_be_written() { wrote(Some(Err(ErrorKind::Other.into()))) } }
step! { fn its_folder_is_not_there() { wrote(Some(Err(ErrorKind::NotFound.into()))) } }
step! {
    /// Something newer was written before it.
    fn it_comes_too_late_to_be_written() { wrote(Some(Err(ErrorKind::Interrupted.into()))) }
}

/// It doesn't go on for now, when something waits to be written, or nothing does.
fn stops(waits: bool) {
    let mut all = any();
    if waits {
        let known = pieces::known::its(&all.0.get.pieces).map(|(piece, _)| piece);
        let its = known.filter(|_| kani::any());
        // It isn't being written yet.
        all.1.writes &= its.is_none();
        let one = its.unwrap_or_else(anything);
        // Or it's another one, or from an earlier turn: what's written already isn't taken once more.
        let is = known.is_some_and(|known| pieces::known::is_same(&known, &one));
        kani::assume(its.is_some() || !is);
        line::known::waits(&mut all.0.line, write(one));
    }
    let before = stage(&all);
    all.0.nothing_waits();
    check(&all);
    let its = if waits { Stage::Written } else { Stage::Comes };
    kani::cover!(
        before == its && stage(&all) == Stage::Waits,
        "it's this one"
    );
}

step! { fn it_stops() { stops(false) } }
step! { fn it_stops_before_some_is_written() { stops(true) } }

step! {
    /// What's here is made safe from now on.
    fn it_is_made_safe() {
        let mut all = any();
        let before = stage(&all);
        let some = all.0.starts_keeping(kani::any(), kani::any());
        kani::cover!(some.is_some(), "there's something");
        kani::cover!(some.is_none(), "there's nothing");
        std::mem::forget(some);
        check_on(before, &all);
    }
}

/// What became of making it safe. How far the byte was, and how it is now.
fn kept(how: Result<io::Result<Vec<u64>>, String>) -> (Stage, Any) {
    let mut all = any();
    kani::assume(all.0.keeping && !all.1.moves);
    let what = |how| {
        let to = small::Arc::any();
        let (file, count, lost) = kani::any();
        [Kept {
            file,
            to,
            count,
            lost,
            how,
        }]
    };
    let (safe, before) = (matches!(&how, Ok(Ok(lost)) if lost.is_empty()), stage(&all));
    let how = how.map(what);
    // Nothing came of this one meanwhile, and all of it was made safe.
    let its = how.as_ref().is_ok_and(|[k]| {
        let is = get::known::unsafe_parts(&all.0.get);
        k.file == one().file && is.is_some_and(|(_, n, lost)| lost == k.lost && n <= k.count)
    });
    let whole = all.0.kept(how);
    let moves = whole.first() == Some(&one().file);
    all.1.moves |= moves;
    std::mem::forget(whole);
    check(&all);
    let (now, ready) = (stage(&all), all.0.get.ready.contains(&one().file));
    let right = safe && its && all.0.folder == Folder::There;
    // There's nothing to make safe of an empty one.
    let some = !one().bytes.is_empty();
    assert!(!(right && some) || before < Stage::Here || now >= Stage::Safe);
    assert!(!right || !ready || moves, "nobody moves it");
    (before, all)
}

fn loses(first: u8) -> (Stage, Any) {
    unsafe { FIRST = Some(first) };
    kept(Ok(Ok(vec![kani::any_where(|at| *at < MOST)])))
}

step! {
    fn it_is_safe() {
        let (before, all) = kept(Ok(Ok(Vec::new())));
        kani::cover!(before == Stage::Here && stage(&all) == Stage::Safe);
        kani::cover!(all.1.moves, "it can be moved");
    }
}
step! {
    #[kani::stub(crate::engine::list::known::fails, fails)]
    fn some_of_it_is_lost() {
        let (before, all) = loses(WORKS);
        kani::cover!(before == Stage::Here && stage(&all) < before, "it has to come again");
    }
}
step! {
    #[kani::stub(crate::engine::list::known::fails, fails)]
    fn some_of_it_is_lost_and_the_disk_fails() {
        let (_, all) = loses(FAILS);
        kani::cover!(all.0.folder == Folder::New, "nobody knows what it was");
    }
}
step! {
    #[kani::stub(crate::engine::list::known::fails, fails)]
    fn some_of_it_is_lost_and_the_list_is_damaged() {
        let (_, all) = loses(DAMAGED);
        kani::cover!(all.0.folder == Folder::New, "nobody knows what it was");
    }
}
step! {
    fn it_cannot_be_made_safe() {
        let (before, all) = kept(Ok(Err(ErrorKind::Other.into())));
        kani::cover!(before == Stage::Here && stage(&all) < before, "it has to come again");
        kani::cover!(all.0.rec.deal.mine.waits.has(Waits::PLACE), "it waits for its folder");
    }
}
step! {
    fn it_is_not_there_any_more() {
        let (_, all) = kept(Ok(Err(ErrorKind::NotFound.into())));
        kani::cover!(all.0.folder == Folder::Unknown, "it's looked at");
    }
}
step! {
    fn its_list_cannot_be_made_safe() {
        let (_, all) = kept(Err(String::new()));
        kani::cover!(all.0.folder == Folder::New, "it's started over");
    }
}

step! {
    /// It's noted where a file goes.
    fn it_is_being_moved() {
        let mut all = any();
        let before = stage(&all);
        let file = kani::any();
        kani::assume(file != one().file || all.1.moves);
        all.0.get.got.moving.insert(file, path::One(PathBuf::new()));
        check_on(before, &all);
        kani::cover!(file == one().file, "it's this one");
    }
}

step! {
    /// All that was to be moved is in its place, or isn't.
    fn it_is_moved() {
        let mut all = any();
        let before = stage(&all);
        kani::assume(all.0.keeping);
        all.0.keeping = false;
        if all.1.moves {
            let (of, moved) = (its_entry(), kani::any());
            assert!(!get::known::is_done(&all.0.get).0, "it had its place already");
            match moved {
                true => all.0.has_place(&of, &PathBuf::new()),
                false => all.0.has_no_place(of.index),
            }
            all.1.moves = false;
            assert!(!moved || stage(&all) == Stage::Placed);
            kani::cover!(moved, "it has its place");
            kani::cover!(!moved, "it's still where it was");
        }
        check_on(before, &all);
    }
}

/// A file can't be moved to its place.
fn not_moved(why: ErrorKind) {
    let mut all = any();
    let (before, file) = (stage(&all), kani::any());
    let there = all.0.folder == Folder::There;
    let done = all.0.not_saved(file, why.into(), true);
    kani::cover!(done.is_err(), "nobody knows which it is");
    if done.is_err() {
        all.0.lost_track(Error::Closed);
    }
    check(&all);
    let held = get::known::is_held(&all.0.get) && before < Stage::Placed;
    kani::cover!(held && file == one().file, "it's only this one");
    let looks = there && all.0.folder == Folder::Unknown;
    let gone = why == ErrorKind::NotFound;
    kani::cover!(!gone || looks, "it's looked at");
    kani::cover!(
        gone || all.0.rec.deal.mine.waits.has(Waits::PLACE),
        "all of them wait"
    );
}

step! { fn it_cannot_be_moved() { not_moved(ErrorKind::Other) } }
step! { fn it_is_not_there_to_be_moved() { not_moved(ErrorKind::NotFound) } }

step! {
    /// Everything has its place, or nothing more comes.
    fn it_is_settled() {
        let mut all = any();
        let before = all.0.rec.deal.mine.waits.has(Waits::FILES);
        all.0.settles();
        if all.0.takes() {
            check(&all);
            let waits = all.0.rec.deal.mine.waits.has(Waits::FILES);
            kani::cover!(!before && waits, "the rest can't be had");
            kani::cover!(!waits, "something is still to come");
            return;
        }
        kani::cover!(true, "it has everything");
        // It says that it has everything: so it does.
        let (placed, left) = get::known::is_done(&all.0.get);
        let skipped = ranges::known::has_file(&all.0.get.got.choice.skip);
        assert!(all.0.rec.deal.mine.says == Says::Has);
        assert!(placed || left || skipped, "a file that's wanted isn't there");
        let safe = ranges::known::has_byte(&all.0.get.got.safe);
        assert!(!placed || one().bytes.is_empty() || safe, "some of it isn't there");
        assert!(!all.0.get.got.moving.contains_key(&one().file));
    }
}

step! {
    /// All that's left can't be had now: it waits, and says why. That's of a single file: whether there's
    /// another one is what's proven of [`ranges::first_in_none`].
    fn it_waits_for_what_cannot_be_had() {
        unsafe { pieces::known::ALONE = true };
        let mut all = any();
        kani::assume(is_quiet(&all) && all.0.rec.listed && !all.0.keeping);
        let get = &mut all.0.get;
        kani::assume(one().files == 1 && get::known::is_held(get) && get::known::is_wanted(get));
        kani::assume(get.pieces.is_empty() && get.ready.is_empty() && get.got.moving.is_empty());
        // Both are noted together: see `Get::hold`. If there's something to say, it's never nothing.
        let what = get::known::maybe(|| String::from("."));
        get.held = get::Held::of([Some((0, (1, why(), what))), None, None]);
        all.0.settles();
        check(&all);
        assert!(all.0.rec.deal.mine.waits.has(Waits::FILES));
        let why = all.0.rec.why.take();
        assert!(why.is_some_and(|why| !why.is_empty()), "nobody knows why");
    }
}

step! {
    /// What's known of it could be wrong: only what was saved counts.
    fn it_starts_over() {
        let mut all = any();
        kani::assume(all.0.folder == Folder::New);
        all.0.starts_over();
        check(&all);
        kani::cover!(all.0.folder == Folder::Unknown, "it's looked at next");
        kani::cover!(all.0.folder == Folder::New, "nobody knows what there should be");
    }
}

step! {
    /// Someone looks whether its folder is there.
    fn it_is_looked_for() { looks(Folder::Unknown) }
}

step! {
    /// It was there the last time, but something can't be written.
    fn it_is_looked_for_again() { looks(Folder::There) }
}

/// If nobody knows what there should be, it has just been started over.
fn looks(folder: Folder) {
    let mut all = any();
    kani::assume(all.0.folder == folder);
    all.0.folder = folder;
    let look = all.0.looks();
    if let Some(look) = &look {
        all.1.looks = true;
        let is = |it: &Option<(u64, u64)>| it.is_some_and(|(file, _)| file == one().file);
        let [a, b, c] = look.begun.each();
        all.1.begun = is(a) || is(b) || is(c);
    }
    kani::cover!(look.is_some() && !all.1.begun, "none of it is here yet");
    kani::cover!(all.1.begun, "some of it should be there");
    kani::cover!(
        all.0.folder == Folder::New,
        "nobody knows what there should be"
    );
    std::mem::forget(look);
    check(&all);
}

fn is_moving(t: &Transfer) -> bool {
    t.get.got.moving.contains_key(&one().file)
}

/// What came of that.
fn looked(tried: io::Result<()>) {
    let mut all = any();
    kani::assume(all.1.looks);
    // It's about this file, or another one.
    let file = kani::any_where(|file| *file < one().files);
    let is_ours = file == one().file;
    kani::assume(is_ours == all.1.begun);
    let maybe = |some: bool| kani::any::<bool>() && some;
    let placed = maybe(!is_ours || is_moving(&all.0)).then_some(file);
    let part = maybe(true).then(|| (file, kani::any()));
    let found = Found {
        folder: kani::any(),
        within: kani::any(),
        parts: small::BTreeMap::of([part, None, None]),
        placed: small::BTreeSet::of([placed, None, None]),
    };
    let away = maybe(true).then(PathBuf::new);
    let begun = get::Begun::one(Some((file, kani::any())));
    let (before, right) = (stage(&all), tried.is_ok());
    let was = get::known::is_done(&all.0.get).0;
    let done = all.0.looked((found, begun), tried, away, store());
    all.1.saved = unsafe { SAVED }.unwrap_or(all.1.saved);
    let twice = was && is_ours && !done.is_empty();
    assert!(!twice, "it had its place already");
    std::mem::forget(done);
    (all.1.looks, all.1.lists, all.1.begun) = Default::default();
    check(&all);
    let (now, there) = (stage(&all), all.0.folder == Folder::There);
    let (here, moved) = (
        before >= Stage::Here,
        before < Stage::Placed && now == Stage::Placed,
    );
    kani::cover!(!right || there && here && now == before, "it's there");
    kani::cover!(!right || there && here && now < before, "it isn't");
    kani::cover!(!right || moved, "it's in its place");
    kani::cover!(
        right || all.0.rec.deal.mine.waits.has(Waits::PLACE),
        "it waits for its folder"
    );
}

step! { fn it_is_looked_at() { looked(Ok(())) } }
step! { fn it_cannot_be_looked_at() { looked(Err(ErrorKind::Other.into())) } }

step! {
    /// The user wants others of its files.
    fn others_are_wanted() {
        let mut all = any();
        let some = ranges::known::any;
        let choice = Choice { skip: some(), high: some(), low: some() };
        let before = stage(&all);
        let done = all.0.choose(choice);
        check(&all);
        let now = stage(&all);
        kani::cover!(before < Stage::Placed && now == Stage::Placed, "it isn't wanted any more");
        kani::cover!(before == Stage::Placed && now == Stage::Unknown, "it's wanted now");
        kani::cover!(done.is_err() && now == before, "nobody knows which they are");
    }
}

fn its_entry() -> Listed {
    its(one().file, one().bytes.clone())
}

/// Another one may be asked too.
fn lane() -> Lane {
    let few = || kani::any_where(|n| *n < 1 << 50);
    Lane {
        benched: kani::any(),
        chunks: few() as _,
        queued: few(),
        rate: None,
        recent: 0.0,
        careful: false,
        silent: false,
        was_idle: false,
        ..anything()
    }
}

// ----- how it begins, its list, and how it ends -------------------------------------

step! {
    /// Its user says yes, or it's taken by itself. Only some of the list may be here, and someone may
    /// still make that safe.
    fn it_is_accepted() {
        let mut all = some();
        let t = &mut all.0;
        kani::assume(!t.sends());
        t.is_new(Default::default());
        all.1 = Jobs { lists: kani::any(), ..NOTHING };
        t.looking = all.1.lists;
        let (offer, open, says) = (t.is_offer(), t.is_open(), t.rec.deal);
        let files = get::known::maybe(ranges::known::any);
        let done = t.accepts(files.as_ref(), PathBuf::new(), kani::any(), &Default::default());
        if done.is_err() {
            assert!(all.0.rec.deal == says);
            kani::cover!(offer, "none is wanted, or nobody knows which those are");
            kani::cover!(!offer && open, "it was answered already");
            return;
        }
        assert!(offer && all.0.takes());
        check(&all);
        let wanted = files.is_none_or(|files| ranges::known::has_file(&files));
        assert!(stage(&all) == if wanted { Stage::Unknown } else { Stage::Placed });
        kani::cover!(wanted, "it's wanted");
        kani::cover!(!wanted, "it isn't");
        kani::cover!(all.0.looking, "its list isn't safe yet");
    }
}

step! {
    /// All of the list came, and was made safe or not. What isn't wanted of it is only known now.
    fn all_of_its_list_is_here() {
        let mut all = any();
        kani::assume(all.1.lists && !all.1.looks);
        let (before, listed) = (stage(&all), all.0.is_listed());
        all.0.has_list(if kani::any() { Ok(()) } else { Err(ErrorKind::Other.into()) });
        all.1.lists = false;
        assert!(!all.0.looking);
        check(&all);
        let lost = all.0.folder == Folder::New;
        assert!(lost || stage(&all) >= before && (all.0.rec.listed || !listed));
        kani::cover!(!lost && before == Stage::Comes, "it's on its way");
        kani::cover!(!lost && before == Stage::Placed, "it's all here, or isn't wanted");
        kani::cover!(lost, "nobody knows what's in it");
    }
}

/// So many files and bytes come after those that are in the list.
fn more_comes() {
    let more = || kani::any_where(|n: &u64| *n < MOST);
    unsafe {
        ONE.files += more();
        ONE.all += more();
    }
}

step! {
    /// More of the list comes. That changes nothing for the files that were in it.
    fn more_of_its_list_comes() {
        let all = any();
        let (before, files) = (stage(&all), one().files);
        more_comes();
        check_on(before, &all);
        kani::cover!(files < one().files && before == Stage::Placed, "it's all here");
        kani::cover!(files < one().files && before == Stage::Comes, "it's on its way");
    }
}

/// Nothing is said of this file, or done with it. Nor was it saved that some of it is safe: the list is
/// saved first ([`Node::keep`], [`Transfer::keeps_more`]).
fn is_unknown((t, jobs): &Any) -> bool {
    let is = |r: &Region| r.files.end <= one().files && r.bytes.end <= one().all && is_region(r);
    let [a, b, c] = t.regions.each();
    let is = |asked: Option<&(Region, _)>| asked.is_none_or(|(r, _)| is(r));
    let Jobs {
        writes,
        seeks,
        moves,
        begun,
        saved,
        ..
    } = *jobs;
    is(a)
        && is(b)
        && is(c)
        && get::known::is_unknown(&t.get)
        && !(writes || seeks || moves || begun || saved)
}

/// One of a file that isn't in the list yet: only what comes before it is.
fn without_it() -> Any {
    let mut all = some();
    let (files, bytes) = (kani::any_where(|n| *n <= one().file), kani::any());
    kani::assume(bytes <= one().bytes.start && (files > 0 || bytes == 0));
    unsafe { (ONE.files, ONE.all) = (files, bytes) };
    (all.0.rec.files, all.0.rec.bytes) = (kani::any(), kani::any());
    kani::assume(all.0.takes() && is_unknown(&all));
    let Jobs { looks, lists, .. } = all.1;
    kani::assume(all.0.looking == (looks || lists) && !(looks && all.0.keeping));
    all
}

step! {
    /// It's in the page that comes: it's asked about as any other, unless its user had said that they
    /// don't want it.
    fn it_comes_into_the_list() {
        let all = without_it();
        // The page may end with it, or go on.
        unsafe { (ONE.files, ONE.all) = (one().file + 1, one().bytes.end) };
        more_comes();
        check(&all);
        kani::cover!(stage(&all) == Stage::Unknown, "it's wanted");
        kani::cover!(stage(&all) == Stage::Placed, "it isn't");
    }
}

/// Whatever is done with those that are in the list: nothing is said of one that isn't. That's what
/// the last one begins with.
fn it_stays_unknown(does: impl FnOnce(&mut Any) -> crate::Result<()>) {
    let mut all = without_it();
    // There's room for three.
    kani::assume(all.0.get.open.len() < 2);
    if let Err(e) = does(&mut all) {
        all.0.lost_track(e);
    }
    all.1.saved = unsafe { SAVED }.unwrap_or(all.1.saved);
    assert!(is_unknown(&all), "something is said of what nobody knows");
}

/// One that's in it.
fn one_listed() -> (u64, Piece) {
    let piece: Piece = Piece {
        at: kani::any(),
        file: kani::any(),
        start: kani::any(),
        ..anything()
    };
    kani::assume(piece.file < one().files && piece.start <= piece.at && piece.at < one().all);
    kani::assume(u64::from(piece.len) <= one().all - piece.at);
    (piece.file, piece)
}

step! {
    fn it_stays_unknown_if_others_are_asked_about() {
        it_stays_unknown(|all| {
            let mut out = Asks::default();
            let done = all.0.asks_about_next(&[lane()], &mut out).map(|_| ());
            kani::cover!(done.is_ok() && !out.said.is_empty(), "others are");
            std::mem::forget(out);
            done
        });
    }
}

/// What others are made of is said, and it's read what they are.
fn knows_others(count: usize, first: u8) {
    unsafe { FIRST = Some(first) };
    it_stays_unknown(|all| {
        let of = asked_about(all);
        let new = all.0.knows(&of, cuts(count), &ranges::known::any())?;
        kani::cover!(first == DAMAGED || !new.is_empty(), "others are");
        std::mem::forget(new);
        Ok(())
    });
}

step! {
    #[kani::stub(crate::engine::list::known::fails, fails)]
    fn it_stays_unknown_if_others_are_known() { knows_others(1, WORKS) }
}
step! {
    /// Then nobody looks at what was said.
    #[kani::stub(crate::engine::list::known::fails, fails)]
    fn it_stays_unknown_if_others_cannot_be_known() { knows_others(0, DAMAGED) }
}

/// Whatever can become of one that's to be written.
fn any_how() -> Option<io::Result<()>> {
    match kani::any() {
        0u8 => Some(Ok(())),
        1 => Some(Err(ErrorKind::Other.into())),
        2 => Some(Err(ErrorKind::NotFound.into())),
        3 => Some(Err(ErrorKind::Interrupted.into())),
        _ => None,
    }
}

fn writes_others(how: Option<io::Result<()>>) {
    it_stays_unknown(|all| {
        let out = all
            .0
            .wrote([(write(one_listed().1), how)], kani::any(), kani::any());
        kani::cover!(all.0.folder == Folder::There, "others are");
        std::mem::forget(out);
        Ok(())
    });
}

step! { fn it_stays_unknown_if_others_are_written() { writes_others(Some(Ok(()))) } }
step! { fn it_stays_unknown_if_others_are_wrong() { writes_others(None) } }
step! {
    fn it_stays_unknown_if_others_cannot_be_written() {
        let kinds = [ErrorKind::Other, ErrorKind::NotFound, ErrorKind::Interrupted];
        writes_others(Some(Err(kinds[kani::any_where(|n: &usize| *n < 3)].into())))
    }
}

step! {
    fn it_stays_unknown_if_others_come() {
        it_stays_unknown(|all| {
            let to = all.0.expects_one(kani::any(), kani::any());
            kani::cover!(!to.is_empty(), "others do");
            std::mem::forget(to);
            Ok(())
        });
    }
}
step! {
    fn it_stays_unknown_if_others_are_found() {
        it_stays_unknown(|all| {
            let to = all.0.finds(kani::any(), kani::any());
            kani::cover!(!to.is_empty(), "others are");
            std::mem::forget(to);
            Ok(())
        });
    }
}
step! {
    fn it_stays_unknown_if_others_do_not_come() {
        it_stays_unknown(|all| {
            let gone: u64 = kani::any();
            match kani::any() {
                0u8 => all.0.nothing_comes(|sess| sess == gone),
                1 => all.0.comes_not(gone, kani::any()),
                2 => all.0.not_here(&[one_listed().1]),
                3 => all.0.asks_for(now(), (PeerId([0; 32]), &mut lane()), kani::any()),
                4 => all.0.tries_all(),
                _ => all.0.rests(),
            }
            kani::cover!(all.0.regions.is_empty(), "nobody is asked any more");
            Ok(())
        });
    }
}

step! {
    fn it_stays_unknown_if_others_are_moved() {
        it_stays_unknown(|all| {
            let of = List::get(&list::known::any(), one_listed().0)?;
            all.0.has_place(&of, &PathBuf::new());
            kani::cover!(true, "others are");
            Ok(())
        });
    }
}

fn keeps_others(how: io::Result<Vec<u64>>) {
    it_stays_unknown(|all| {
        let (count, lost) = kani::any();
        let (file, to) = (one_listed().0, small::Arc::any());
        let kept = Kept {
            file,
            to,
            count,
            lost,
            how,
        };
        std::mem::forget(all.0.kept(Ok([kept])));
        kani::cover!(all.0.folder == Folder::There, "others are");
        Ok(())
    });
}

step! {
    fn it_stays_unknown_if_others_are_kept() { keeps_others(Ok(Vec::new())) }
}
step! {
    fn it_stays_unknown_if_others_are_lost() { keeps_others(Ok(Vec::from([kani::any()]))) }
}
step! {
    fn it_stays_unknown_if_others_cannot_be_kept() {
        keeps_others(Err(ErrorKind::Other.into()))
    }
}

step! {
    fn it_stays_unknown_if_others_are_looked_for() {
        it_stays_unknown(|all| {
            let file = one_listed().0;
            let some = || get::known::maybe(|| file);
            let found = Found {
                folder: kani::any(),
                within: kani::any(),
                parts: small::BTreeMap::of([some().map(|file| (file, kani::any())), None, None]),
                placed: small::BTreeSet::of([some(), None, None]),
            };
            let begun = get::Begun::one(Some((file, kani::any())));
            std::mem::forget(all.0.looked((found, begun), Ok(()), None, store()));
            kani::cover!(all.0.folder == Folder::There, "others are");
            Ok(())
        });
    }
}

step! {
    fn it_stays_unknown_if_others_are_gone() {
        it_stays_unknown(|all| {
            let files: Range<u64> = kani::any()..kani::any();
            kani::assume(files.start <= files.end);
            let not = [Not { files, why: why(), said: kani::any() }];
            let gone = all.0.not_these(&not).map(|_| ());
            kani::cover!(gone.is_ok(), "others are");
            gone
        });
    }
}

step! {
    fn it_stays_unknown_if_others_are_chosen() {
        it_stays_unknown(|all| {
            let some = ranges::known::any;
            let done = all.0.choose(Choice { skip: some(), high: some(), low: some() });
            kani::cover!(done.is_ok(), "others are");
            done
        });
    }
}

step! {
    fn it_stays_unknown_if_it_goes_on_without_others() {
        it_stays_unknown(|all| {
            let done = all.0.get.leave_held(&list::known::any());
            kani::cover!(done.is_ok(), "it does");
            done
        });
    }
}

step! {
    fn it_stays_unknown_if_others_are_started_over() {
        it_stays_unknown(|all| {
            all.0.starts_over();
            kani::cover!(all.0.folder == Folder::Unknown, "they are");
            Ok(())
        });
    }
}

step! {
    /// It waits, or is paused: nothing of it is open, so its drive can be taken out.
    fn it_rests() {
        let mut all = any();
        let before = stage(&all);
        all.0.rests();
        check_on(before, &all);
        kani::cover!(before == Stage::Here && !all.0.keeping, "it isn't safe yet");
    }
}

/// Someone was making it safe when FileShare ended.
static mut BUSY: bool = false;
/// Whether what's in the list is there after a crash.
static mut LISTED: bool = false;

/// In place of [`list::sync`].
fn is_synced(_: &Path) -> io::Result<()> {
    unsafe { LISTED = kani::any() };
    match unsafe { LISTED } {
        true => Ok(()),
        false => Err(ErrorKind::Other.into()),
    }
}

/// In place of what the disk does with a single file. If some of it was lost, it may have said that to
/// someone else. That it names what was lost is what [`loses`] is about.
fn keeps(all: Vec<super::staged::Unsafe>) -> Vec<Kept> {
    assert!(!unsafe { BUSY }, "it isn't known what the disk said last");
    assert!(
        unsafe { LISTED },
        "after a crash nobody may know what it is"
    );
    let of = all.first().unwrap();
    let kept = Kept {
        file: of.file,
        count: of.pieces.len(),
        to: of.to.clone(),
        lost: of.lost,
        how: match kani::any() {
            0u8 => Ok(Vec::new()),
            1 => Err(ErrorKind::NotFound.into()),
            _ => Err(ErrorKind::Other.into()),
        },
    };
    std::mem::forget(all);
    Vec::from([kept])
}

step! {
    /// FileShare ends, and makes some more of what's here safe. Once that's all, or it can't, it starts
    /// again with what's safe by then.
    #[kani::stub(crate::engine::staged::keep, crate::engine::whole::keeps)]
    #[kani::stub(crate::engine::list::sync, is_synced)]
    fn fileshare_ends() {
        let mut all = any();
        // One at a time.
        kani::assume(all.0.get.open.len() < 2);
        let (before, busy) = (stage(&all), all.0.keeping);
        unsafe { (BUSY, LISTED) = (busy, all.0.rec.listed) };
        let more = all.0.keeps_more();
        let after = stage(&all);
        if !more {
            let got = std::mem::take(&mut all.0.get.got);
            all.0.is_new(got);
            (all.0.folder, all.1) = (Folder::New, Jobs { saved: kani::any(), ..NOTHING });
        }
        check(&all);
        kani::cover!(before == Stage::Here && more && after == Stage::Safe, "it's safe");
        kani::cover!(before == Stage::Here && after < before, "it's lost");
        kani::cover!(before == Stage::Here && busy && !more, "someone else was at it");
    }
}

// ----- what comes once it's over ----------------------------------------------------

/// What's so once it has ended, although who was at it may not be done yet.
fn is_ended((t, jobs): &Any) -> bool {
    let safe = one().bytes.is_empty() || ranges::known::has_byte(&t.get.got.safe);
    let to_come = t.keeping && !get::known::is_done(&t.get).0 && (t.unwanted || safe);
    let quiet = t.regions.is_empty() && t.inflight.is_empty();
    !t.sends() && !t.is_open() && quiet && (!jobs.moves || to_come)
}

/// It ends like this while it's received. One that nobody has said yes to has nothing yet.
fn it_ends(how: impl FnOnce(&mut Transfer)) {
    let mut all = any();
    let was = all.0.keeping;
    how(&mut all.0);
    kani::assume(!all.0.is_open());
    all.0.ends();
    assert!(is_ended(&all), "something still goes on");
    kani::cover!(all.1.moves || was, "someone is still at it");
}

step! {
    /// Its user doesn't want it any more, or not even what's here of it.
    #[kani::stub(Transfer::placed_at, nothing_there)]
    fn its_user_ends_it() {
        it_ends(|t| {
            let delete = kani::any();
            assert!(t.cancels(delete).is_ok());
            assert!(!delete || has(t) == (false, false, false));
            kani::cover!(delete, "it's to be deleted");
        });
    }
}

/// Which files are to be deleted then isn't what this is about.
fn nothing_there(_: &Transfer) -> Vec<(Listed, PathBuf)> {
    Vec::new()
}

step! {
    /// The other side ends it, or can't know of it any more. Or it has everything.
    fn it_ends_by_itself() {
        it_ends(|t| match kani::any() {
            0u8 => _ = t.rec.deal.hear(kani::any(), kani::any()),
            1 => t.rec.deal.over(kani::any()),
            _ => _ = t.settles(),
        });
    }
}

/// One that has ended: see the last two.
fn over() -> Any {
    let all = some();
    kani::assume(is_ended(&all));
    all
}

/// What's said to be here of it: the byte, whether that's safe, and whether the file has its place.
fn has(t: &Transfer) -> (bool, bool, bool) {
    let safe = ranges::known::has_byte(&t.get.got.safe);
    let (placed, _) = get::known::is_done(&t.get);
    (get::known::is_here(&t.get).0, safe, placed)
}

/// Whatever comes of what was begun before that: nothing more of it is here, or goes on.
fn nothing_comes_of(does: impl Fn(&mut Any)) {
    let mut all = over();
    let before = has(&all.0);
    let was = all.0.rec.deal;
    // Every way there is, one after the other: then the prover need not look at what isn't done.
    let mut ended = |mine, theirs: Option<Says>| {
        kani::assume(mine == was.mine.says && theirs.is_none_or(|says| says == was.theirs.says));
        let deal = &mut all.0.rec.deal;
        (deal.sends, deal.mine.says) = (false, mine);
        if let Some(says) = theirs {
            deal.theirs.says = says;
        }
        does(&mut all);
        assert!(has(&all.0) == before, "something comes after it's over");
        assert!(!all.0.is_open() && !all.0.takes());
        kani::cover!(before.0, "some of it was here");
    };
    match kani::any() {
        0u8 => ended(Says::Has, None),
        1 => ended(Says::No, None),
        2 => ended(Says::Stops, None),
        3 => ended(Says::Thinks, Some(Says::Stops)),
        _ => ended(Says::Takes, Some(Says::Stops)),
    }
}

step! {
    fn nothing_is_written_once_it_is_over() {
        nothing_comes_of(|all| {
            let piece = pieces::known::its(&all.0.get.pieces).map(|(piece, _)| piece);
            let w = write(piece.unwrap_or_else(anything));
            let out = all.0.wrote([(w, any_how())], kani::any(), kani::any());
            assert!(out.said.is_none());
            std::mem::forget(out);
        });
    }
}

step! {
    fn nothing_is_safe_once_it_is_over() {
        nothing_comes_of(|all| {
            let (file, count, lost) = kani::any();
            let how = if kani::any() { Ok(Vec::new()) } else { Err(ErrorKind::Other.into()) };
            let kept = Kept { file, to: small::Arc::any(), count, lost, how };
            let whole = all.0.kept(Ok([kept]));
            assert!(whole.is_empty(), "it's moved after it's over");
            assert!(!all.0.keeping);
        });
    }
}

step! {
    fn nothing_is_found_once_it_is_over() {
        nothing_comes_of(|all| {
            let file = kani::any_where(|file| *file < one().files);
            let found = Found {
                folder: kani::any(),
                within: kani::any(),
                parts: small::BTreeMap::of([Some((file, kani::any())), None, None]),
                placed: small::BTreeSet::of([Some(file), None, None]),
            };
            let begun = get::Begun::one(Some((file, kani::any())));
            let done = all.0.looked((found, begun), Ok(()), None, store());
            assert!(done.is_empty() && !all.0.looking);
            all.0.has_list(Ok(()));
            assert!(!all.0.looking);
        });
    }
}

step! {
    /// It's on its way to its place when it ends. If it gets there it has it, unless its user wants
    /// nothing of it: then it's only deleted.
    fn it_gets_its_place_once_it_is_over() {
        let mut all = over();
        kani::assume(all.1.moves);
        let (before, unwanted) = (has(&all.0), all.0.unwanted);
        assert!(all.0.keeping, "nobody waits for it");
        assert!(!before.2, "it has its place already");
        if kani::any() {
            all.0.has_no_place(one().file);
            assert!(!has(&all.0).2);
            return;
        }
        all.0.has_place(&its_entry(), &PathBuf::new());
        assert!(has(&all.0) == (before.0, before.1, !unwanted));
        assert!(unwanted || one().bytes.is_empty() || before.1, "it isn't all there");
        kani::cover!(unwanted, "it's to be deleted");
        kani::cover!(!unwanted, "it stays");
    }
}

step! {
    /// All that's left of it is what's shown, once nobody is at it any more.
    fn it_is_let_go() {
        let mut all = over();
        kani::assume(all.0.is_over());
        assert!(!all.0.keeping, "a file is still on its way");
        // Nothing is sent of one that's received.
        unsafe { std::ptr::write(&mut all.0.give, Default::default()) };
        let before = has(&all.0);
        all.0.let_go();
        assert!(has(&all.0) == before && all.0.list.is_none());
        assert!(all.0.regions.is_empty() && all.0.inflight.is_empty());
        kani::cover!(before.2, "it has its place");
    }
}

// ----- what comes late, or not from whom it was asked --------------------------------

step! {
    /// It can't be noted where it's going: it stays where it is.
    fn it_cannot_be_noted_where_it_goes() {
        let mut all = any();
        kani::assume(all.1.moves);
        all.0.has_no_place(one().file);
        all.0.lost_track(Error::Closed);
        (all.0.keeping, all.1.moves) = (false, false);
        check(&all);
        assert!(!is_moving(&all.0));
    }
}

step! {
    /// More of a file came while some of it was being made safe: only what was there then is safe.
    fn what_came_meanwhile_is_not_safe_yet() {
        let mut all = any();
        kani::assume(all.0.keeping && !all.1.moves);
        let of = one().file;
        let (first, last) = (get::known::span(), get::known::span());
        let has = |s: &super::staged::Span| {
            let at = one().bytes.start + s.at;
            (at..at + u64::from(s.len)).contains(&one().byte)
        };
        let count = kani::any_where(|n| *n <= 2);
        let its = [first.clone(), last.clone()].map(|s| has(&s));
        kani::assume(its[0] != its[1]);
        get::known::has_two(&mut all.0.get, [first, last]);
        let is = get::known::unsafe_parts(&all.0.get);
        let Some((.., lost)) = is else { return };
        kani::assume(is_valid(&all));
        let (before, was) = (stage(&all), ranges::known::has_byte(&all.0.get.got.safe));
        let to = small::Arc::any();
        let whole = all.0.kept(Ok([Kept { file: of, to, count, lost, how: Ok(Vec::new()) }]));
        assert!(!whole.contains(&of) || count == 2, "it's moved before all of it is safe");
        std::mem::forget(whole);
        let safe = ranges::known::has_byte(&all.0.get.got.safe);
        // Or the disk with the list fails.
        let lost = all.0.folder == Folder::New;
        assert!(!safe || was || its[0] && count > 0 || its[1] && count == 2);
        kani::cover!(before == Stage::Here && its[1] && !safe && !lost, "it came later");
        kani::cover!(before == Stage::Here && its[1] && safe, "it was there then");
    }
}

/// What's the first that someone makes safe of the file, and how often some was lost before.
fn first(t: &Transfer) -> Option<(u64, u32, u32)> {
    let (first, _, lost) = get::known::unsafe_parts(&t.get)?;
    first.map(|first| (first.at, first.len, lost))
}

/// Something happens while someone makes it safe. What they were given is still the first there is of
/// it after that, so nothing else is taken for being safe: see the last one.
fn stays_first(does: impl FnOnce(&mut Any)) {
    let mut all = any();
    kani::assume(all.0.keeping && !all.1.moves && all.0.get.open.len() < 2);
    let before = first(&all.0);
    kani::assume(before.is_some());
    does(&mut all);
    let (now, left) = (first(&all.0), get::known::is_done(&all.0.get).1);
    assert!(now == before || now.is_none() && left);
    kani::cover!(now.is_some(), "it's still to be made safe");
}

/// More of it is written, or can't be.
fn stays_first_after(how: Option<io::Result<()>>) {
    stays_first(|all| {
        let piece = pieces::known::its(&all.0.get.pieces).map(|(piece, _)| piece);
        let w = write(piece.unwrap_or_else(anything));
        std::mem::forget(all.0.wrote([(w, how)], kani::any(), kani::any()));
    });
}

step! {
    fn what_is_made_safe_stays_first_if_more_is_written() { stays_first_after(Some(Ok(()))) }
}
step! {
    fn what_is_made_safe_stays_first_if_more_is_damaged() { stays_first_after(None) }
}
step! {
    fn what_is_made_safe_stays_first_if_more_cannot_be_written() {
        stays_first_after(Some(Err(ErrorKind::Other.into())))
    }
}
step! {
    fn what_is_made_safe_stays_first_if_its_folder_is_gone() {
        stays_first_after(Some(Err(ErrorKind::NotFound.into())))
    }
}

step! {
    fn what_is_made_safe_stays_first_if_others_are_wanted() {
        stays_first(|all| {
            let some = ranges::known::any;
            _ = all.0.choose(Choice { skip: some(), high: some(), low: some() });
        });
    }
}
step! {
    fn what_is_made_safe_stays_first_if_it_goes_on_without_some() {
        stays_first(|all| {
            let done = all.0.get.leave_held(&list::known::any());
            kani::cover!(get::known::is_done(&all.0.get).1 && done.is_ok(), "it's this one");
        });
    }
}
step! {
    /// Nobody looks for it, or starts it over, until that's done.
    fn what_is_made_safe_stays_first_if_it_waits() {
        stays_first(|all| {
            let was = all.0.folder;
            all.0.nothing_waits();
            all.0.rests();
            assert!(all.0.looks().is_none() && all.0.folder == was);
            kani::cover!(was == Folder::New, "it's to be started over");
        });
    }
}

step! {
    /// One of the others sends it.
    #[kani::stub(<PeerId as Same>::eq, crate::engine::shares::proofs::is_who)]
    fn another_sends_it() {
        let mut all = any();
        all.0.swarm = Some(shares::proofs::with_others(WHO));
        let (before, its) = (stage(&all), its_place(&all));
        let (at, len) = kani::any();
        let full = line::known::full(all.0.load());
        let came = all.0.comes(Some(WHO[0]), vec![(at, len)], Vec::new(), &full, None);
        let is = |came: &line::Came| came.expected.first().is_some_and(|(.., to)| is_among(its, to));
        let waits = line::known::waiting(&all.0.line);
        let written = came.as_ref().is_some_and(is) || waits.is_some_and(is);
        all.1.writes |= written;
        kani::cover!(written && came.is_some(), "it's written");
        kani::cover!(written && waits.is_some(), "it waits for that");
        std::mem::forget(came);
        check(&all);
        assert!(at == its && !written || stage(&all) >= before);
        std::mem::forget(all.0.swarm.take());
    }
}

/// What came with it isn't written: nothing is left behind because of that. If the list can't be read
/// they're all given up, as one by itself is.
fn wrote_after(how: Option<io::Result<()>>) {
    let mut all = any();
    // There's room for three.
    kani::assume(all.0.get.open.len() < 2);
    let known = pieces::known::its(&all.0.get.pieces);
    kani::assume(known.is_some_and(|(_, place)| place == Where::Writing));
    let (its, other) = (known.unwrap().0, one_listed().1);
    // None is empty: see `Get::known`.
    kani::assume(other.file != one().file && others(&other) && other.len > 0);
    let its = Write {
        copied: false,
        ..write(its)
    };
    let open = get::known::is_to(&all.0.get, &its.to);
    let both = [(write(other), how), (its, Some(Ok(())))];
    std::mem::forget(all.0.wrote(both, kani::any(), kani::any()));
    all.1.writes = false;
    check(&all);
    assert!(!open || stage(&all) >= Stage::Here);
    kani::cover!(open, "it's here, although the first one failed");
}

step! {
    #[kani::stub(crate::engine::list::known::fails, reads)]
    fn it_is_written_after_a_damaged_one() { wrote_after(None) }
}
step! {
    #[kani::stub(crate::engine::list::known::fails, reads)]
    fn it_is_written_after_one_that_cannot_be() { wrote_after(Some(Err(ErrorKind::Other.into()))) }
}
step! {
    #[kani::stub(crate::engine::list::known::fails, reads)]
    fn it_is_written_after_one_whose_folder_is_gone() {
        wrote_after(Some(Err(ErrorKind::NotFound.into())))
    }
}

/// Something is wrong with another one that's made safe together with it. That changes nothing of
/// this one, and the next is looked at: what's said of it counts as if it were alone.
fn kept_after(how: io::Result<Vec<u64>>) {
    any_one();
    let mut it = ManuallyDrop::new(get::known::any(None));
    let is = |it: &get::Get| {
        let safe = ranges::known::has_byte(&it.got.safe);
        let ready = it.ready.contains(&one().file);
        let fresh = get::known::unsafe_parts(it);
        let fresh = fresh.map(|(first, n, lost)| (first.map(|s| (s.at, s.len)), n, lost));
        (get::known::is_here(it), safe, ready, fresh)
    };
    let before = is(&it);
    let (to, count, lost) = (small::Arc::any(), kani::any(), kani::any());
    let kept = Kept {
        file: kani::any_where(|file| *file != one().file && *file < one().files),
        to,
        count,
        lost,
        how,
    };
    let done = ManuallyDrop::new(it.kept([kept], &list::known::any()));
    assert!(done.is_ok(), "nobody looks at the next one");
    assert!(is(&it) == before);
    kani::cover!(done.as_ref().is_ok_and(|done| done.lost), "it's lost");
    kani::cover!(before.3.is_some() && before.2, "this one can be moved then");
}

step! {
    #[kani::stub(crate::engine::list::known::fails, reads)]
    fn it_is_safe_after_one_that_is_lost() { kept_after(Ok(Vec::from([kani::any()]))) }
}
step! {
    #[kani::stub(crate::engine::list::known::fails, reads)]
    fn it_is_safe_after_one_that_cannot_be() { kept_after(Err(ErrorKind::Other.into())) }
}

step! {
    /// Two of what was asked for don't come, as is said on the session that they were asked on.
    fn two_do_not_come() {
        let mut all = any();
        let before = stage(&all);
        let (sess, what): (u64, [At; 2]) = kani::any();
        all.0.hears_without(sess, &what, &[]);
        check(&all);
        let is = before == Stage::Comes && stage(&all) == Stage::Waits;
        assert!(is || stage(&all) == before);
        kani::cover!(is && what[1].0 == its_place(&all) && what[0].0 != what[1].0, "it's the last");
    }
}

step! {
    /// What the next files are made of is asked about, as long as there are any.
    fn it_asks_about_files() {
        let mut all = any();
        let (is, held) = (get::known::is_unsought(&all.0.get).1, get::known::is_held(&all.0.get));
        let (mut out, before) = (Asks::default(), stage(&all));
        let next = all.0.asks_about_next(&[lane()], &mut out);
        let more = !matches!(next, Ok(None));
        let its = |of: &Region| of.files.contains(&one().file);
        let asks = |of: &Region| its(of) && of.bytes.contains(&one().byte);
        let whole = |of: &Region| its(of) && of.bytes.is_empty();
        let of = |what: &dyn Fn(&Region) -> bool| matches!(&next, Ok(Some(of)) if what(of));
        // Whatever is asked about wasn't before, and is from now on. That no part of a large one is
        // asked about twice is what's proven of [`get::next_window`].
        let (now, ready) = (stage(&all), all.0.get.ready.contains(&one().file));
        let large = one().bytes.end - one().bytes.start > get::WINDOW;
        assert!(!of(&asks) || (before != Stage::Asked || large) && now > Stage::Unknown);
        assert!(!of(&whole) || now > Stage::Unknown);
        assert!(!of(&whole) || ready || !get::known::is_here(&all.0.get).1);
        assert!(!of(&asks) || out.said.len() == 1, "nobody is asked");
        kani::cover!(of(&asks), "it's asked about");
        kani::cover!(of(&whole) && ready, "it's all here");
        kani::cover!(of(&whole) && !ready, "all of it was asked about");
        kani::cover!(!more, "nothing is left to ask about");
        kani::cover!(next.is_err(), "nobody knows which they are");
        if next.is_err() {
            all.0.lost_track(Error::Closed);
        }
        std::mem::forget((next, out));
        check(&all);
        let (placed, left) = get::known::is_done(&all.0.get);
        let skipped = ranges::known::has_file(&all.0.get.got.choice.skip);
        assert!(more || !is || placed || left || skipped || held, "nobody asks about it");
    }
}

/// It's asked for once more over another path, as it's late, and both answer in the end, in any order:
/// with it, or that they can't. Whatever they say, it's written or it's asked for again.
fn both_answer(gives: [bool; 2]) {
    let mut all = any();
    let its = pieces::known::its(&all.0.get.pieces);
    let unpacked = line::known::is_unpacked(&all.0.line, its_place(&all));
    kani::assume(stage(&all) == Stage::Comes && !unpacked);
    let piece = its.unwrap().0;
    let on = |t: &Transfer| t.inflight.get(&piece.at).map(|c| c.sess);
    let mut lanes = [lane(), lane()];
    let who = [lanes[0].sess, lanes[1].sess];
    kani::assume(on(&all.0) == Some(who[0]) && who[0] != who[1]);
    all.0.asks_for(
        now(),
        (PeerId([0; 32]), &mut lanes[1]),
        (piece.at, piece.len),
    );
    check(&all);
    assert!(on(&all.0) == Some(who[1]) && stage(&all) == Stage::Comes);
    let first = usize::from(kani::any::<bool>());
    for (i, n) in [first, 1 - first].into_iter().enumerate() {
        if !gives[n] {
            all.0.comes_not(who[n], piece.at);
        } else {
            // It's to be written once: if the first one's is, there's no place for the second.
            unsafe { pieces::known::PLACES = usize::from(i == 0 || !gives[0] || !gives[1]) };
            let to = all.0.expects_one(piece.at, piece.len);
            all.1.writes |= is_among(piece.at, &to);
            std::mem::forget(to);
        }
        check(&all);
        // Who was asked first can't take it back.
        let waits = n == 0 && first == 0 && !gives[0];
        assert!(!waits || stage(&all) == Stage::Comes);
    }
    let some = (gives[0] || gives[1]) && has_room(&all);
    assert!(
        !some || stage(&all) == Stage::Written,
        "it came for nothing"
    );
    assert!(
        some || stage(&all) == Stage::Waits,
        "nobody asks for it again"
    );
    kani::cover!(first == 1, "who was asked last is the first to answer");
    kani::cover!(!gives[0] && !gives[1] || some, "it's written");
}

step! { fn both_say_no() { both_answer([false, false]) } }
step! { fn who_is_late_sends_it() { both_answer([true, false]) } }
step! { fn who_is_asked_last_sends_it() { both_answer([false, true]) } }
step! { fn both_send_it() { both_answer([true, true]) } }

fn why() -> Why {
    let all = [
        Why::Away,
        Why::Gone,
        Why::Unreadable,
        Why::Changed,
        Why::Left,
        Why::Unsaved,
    ];
    all[kani::any_where::<usize, _>(|n| *n < all.len())]
}

fn its_place((t, _): &Any) -> u64 {
    let known = pieces::known::its(&t.get.pieces);
    known.map_or(u64::MAX, |(piece, _)| piece.at)
}

/// In place of [`staged`](super::staged): nothing is done here, as what comes of it may be anything.
pub(super) mod disk {
    use crate::{
        drives::Drives,
        engine::{
            get::{known::maybe, Fresh, Moving},
            small::{Arc, BTreeMap, BTreeSet},
        },
        manifest::Hash,
    };
    use std::{
        io,
        path::{Path, PathBuf},
        sync::{atomic::AtomicBool, Arc as Std},
    };

    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct Span {
        pub at: u64,
        pub len: u32,
        pub hash: Hash,
    }

    pub struct Staging {
        pub over: AtomicBool,
        pub made: AtomicBool,
        pub there: AtomicBool,
        pub drives: Std<Drives>,
    }

    /// Any there can be.
    impl Default for Staging {
        fn default() -> Self {
            let [over, made, there] = kani::any::<[bool; 3]>().map(AtomicBool::new);
            Self {
                over,
                made,
                there,
                drives: Default::default(),
            }
        }
    }

    impl Staging {
        pub fn on(_: &Std<Drives>) -> Arc<Self> {
            Arc::default()
        }
    }

    pub struct Volume;

    /// Which one it is.
    #[derive(Debug, Default)]
    pub struct Staged;

    impl Staged {
        pub fn new(_: PathBuf, _: bool, _: Arc<Staging>) -> Self {
            Self
        }

        pub fn volume(&self) -> Option<Arc<Volume>> {
            maybe(Arc::any)
        }

        pub fn write(&self, _: &[u8], _: u64, _: u64) -> io::Result<()> {
            unreachable!()
        }
    }

    pub struct Unsafe {
        pub file: u64,
        pub to: Arc<Staged>,
        pub pieces: Fresh,
        pub again: AtomicBool,
        pub volume: Option<Arc<Volume>>,
        pub whole: Option<u64>,
        pub lost: u32,
    }

    #[derive(Debug)]
    pub struct Kept {
        pub file: u64,
        pub to: Arc<Staged>,
        pub count: usize,
        pub lost: u32,
        pub how: io::Result<Vec<u64>>,
    }

    #[derive(Debug)]
    pub struct Found {
        pub folder: bool,
        pub within: bool,
        pub parts: BTreeMap<u64, u64>,
        pub placed: BTreeSet<u64>,
    }

    impl Found {
        pub fn at(_: &Drives, _: &Path, _: &Moving) -> Self {
            unreachable!()
        }
    }

    pub fn part_name(_: u64) -> String {
        String::new()
    }

    pub fn keep(_: Vec<Unsafe>) -> Vec<Kept> {
        unreachable!()
    }
}
