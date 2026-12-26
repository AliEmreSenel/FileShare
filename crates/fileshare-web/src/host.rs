//! What the program and the page tell each other: numbered messages, and
//! connections that the page has on the program's behalf ([`Wire`]).
//! `apps/desktop/src/web/messages.ts` has the same numbers.

use bytes::Bytes;
use std::{
    collections::HashMap,
    sync::{
        atomic::{AtomicU32, AtomicUsize, Ordering},
        Arc, Mutex,
    },
};
use tokio::sync::{mpsc, Semaphore};

/// To the page. The ones that name a wire have its number as `id`.
#[derive(Clone, Copy)]
#[repr(u32)]
pub enum Out {
    /// FileShare is up, or a text says why not.
    Started = 0,
    /// To the call `id`.
    Answer = 1,
    Refusal = 2,
    Event = 3,
    Notify = 4,
    /// A WebSocket to the URL that follows.
    OpenSocket = 10,
    /// A WebRTC connection, with the servers that follow.
    MakePeer = 11,
    Text = 12,
    Binary = 13,
    Close = 14,
    /// Something about a WebRTC connection, answered with [`In::Answer`].
    Ask = 15,
}

/// From the page.
mod from {
    pub const START: u32 = 0;
    pub const CALL: u32 = 1;
    pub const OPENED: u32 = 10;
    pub const TEXT: u32 = 12;
    pub const BINARY: u32 = 13;
    pub const ANSWER: u32 = 15;
    /// So many bytes are on their way, and make room for others.
    pub const SENT: u32 = 16;
}

#[link(wasm_import_module = "fileshare")]
extern "C" {
    fn post(kind: u32, id: u32, data: *const u8, len: usize);
}

pub fn tell(kind: Out, id: u32, data: &[u8]) {
    // SAFETY: the page only reads what it's given, before this returns.
    unsafe { post(kind as u32, id, data.as_ptr(), data.len()) }
}

/// Room for what the page wants to tell, which it hands over with [`hear`].
#[no_mangle]
extern "C" fn fileshare_room(len: usize) -> *mut u8 {
    Box::into_raw(vec![0u8; len].into_boxed_slice()).cast()
}

/// Must not wait for anything: the thread it's called on has to stay free for
/// the page.
#[no_mangle]
extern "C" fn fileshare_hear(kind: u32, id: u32, data: *mut u8, len: usize) {
    // SAFETY: from `fileshare_room`, with the same length, and once.
    let data = unsafe { Box::from_raw(std::ptr::slice_from_raw_parts_mut(data, len)) };
    match kind {
        from::START => crate::start(&data),
        from::CALL => crate::call(id, &data),
        _ => {
            let mut all = WIRES.lock().unwrap();
            let Some(end) = all.as_ref().and_then(|all| all.get(&id)) else {
                return;
            };
            let heard = match kind {
                from::OPENED => Heard::Opened(data.first() == Some(&1)),
                from::TEXT => Heard::Text(String::from_utf8_lossy(&data).into_owned()),
                from::BINARY => Heard::Binary(data.into_vec().into()),
                from::ANSWER => Heard::Answer(data.into_vec().into()),
                from::SENT => {
                    let len = u32::from_le_bytes(data[..4].try_into().unwrap_or_default());
                    end.room.add_permits(len as usize);
                    return;
                }
                // Closed.
                _ => {
                    end.room.close();
                    all.as_mut().and_then(|all| all.remove(&id));
                    return;
                }
            };
            let waiting = heard.len() + end.waiting.fetch_add(heard.len(), Ordering::Relaxed);
            if waiting > MAX_WAITING || end.heard.send(heard).is_err() {
                all.as_mut().and_then(|all| all.remove(&id));
                // The page's end would take more for ever.
                tell(Out::Close, id, &[]);
            }
        }
    }
}

/// More than this unread, and the other side doesn't stop: it's cut off. The
/// browser takes what comes, whether it's wanted yet or not.
const MAX_WAITING: usize = 64 << 20;

pub enum Heard {
    /// Whether it goes through a relay.
    Opened(bool),
    Text(String),
    Binary(Bytes),
    /// To [`Out::Ask`].
    Answer(Bytes),
}

impl Heard {
    fn len(&self) -> usize {
        match self {
            Self::Opened(_) => 0,
            Self::Text(t) => t.len(),
            Self::Binary(b) | Self::Answer(b) => b.len(),
        }
    }
}

struct End {
    heard: mpsc::UnboundedSender<Heard>,
    waiting: Arc<AtomicUsize>,
    room: Arc<Semaphore>,
}

static WIRES: Mutex<Option<HashMap<u32, End>>> = Mutex::new(None);

/// A connection of the page's. It's closed when this is dropped.
pub struct Wire {
    pub ear: Ear,
    pub mouth: Mouth,
}

/// What comes in.
pub struct Ear {
    heard: mpsc::UnboundedReceiver<Heard>,
    waiting: Arc<AtomicUsize>,
}

/// What goes out.
pub struct Mouth {
    id: u32,
    room: Arc<Semaphore>,
    buffer: usize,
}

impl Wire {
    /// `buffer` is how much may be on its way at once.
    pub fn open(kind: Out, about: &[u8], buffer: usize) -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(1);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let (tx, heard) = mpsc::unbounded_channel();
        let (waiting, room) = (Arc::default(), Arc::new(Semaphore::new(buffer)));
        let end = End {
            heard: tx,
            waiting: Arc::clone(&waiting),
            room: room.clone(),
        };
        let mut all = WIRES.lock().unwrap();
        all.get_or_insert_default().insert(id, end);
        drop(all);
        tell(kind, id, about);
        Self {
            ear: Ear { heard, waiting },
            mouth: Mouth { id, room, buffer },
        }
    }
}

impl Ear {
    /// `None` once the connection is over.
    pub async fn hear(&mut self) -> Option<Heard> {
        let heard = self.heard.recv().await?;
        self.waiting.fetch_sub(heard.len(), Ordering::Relaxed);
        Some(heard)
    }
}

impl Mouth {
    /// Waits for room. Whether the connection is still there.
    #[must_use]
    pub async fn say(&self, kind: Out, data: &[u8]) -> bool {
        // What's larger than the buffer has it to itself.
        let len = data.len().min(self.buffer) as u32;
        let Ok(room) = self.room.acquire_many(len).await else {
            return false;
        };
        room.forget();
        tell(kind, self.id, data);
        true
    }

    /// Wait until all of it is on its way.
    pub async fn flushed(&self) {
        let _ = self.room.acquire_many(self.buffer as u32).await;
    }

    pub fn ask(&self, what: &[u8]) {
        tell(Out::Ask, self.id, what);
    }

    pub fn close(&self) {
        let mut all = WIRES.lock().unwrap();
        // Unless the page did.
        if all.as_mut().and_then(|all| all.remove(&self.id)).is_some() {
            tell(Out::Close, self.id, &[]);
        }
    }
}

impl Drop for Mouth {
    fn drop(&mut self) {
        self.close();
    }
}
