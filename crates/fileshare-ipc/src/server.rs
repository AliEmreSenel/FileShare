//! Local IPC JSON-RPC 2.0 server (Unix domain socket + Windows named pipe).

#[cfg(any(unix, windows))]
use crate::endpoint::Endpoint;
use crate::{
    backend::{dispatch_inner, Backend},
    error::{codes, IpcError, Result},
    protocol::{methods, RpcId, RpcNotification, RpcRequest, RpcResponse},
};
use async_trait::async_trait;
use fileshare_core::engine::Event;
use serde::Serialize;
use std::sync::Arc;
use tokio::{
    io::{AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader},
    sync::{broadcast, mpsc, watch, OwnedSemaphorePermit, Semaphore},
};

/// A list of transfers can have hundreds of thousands of files, and here only the
/// user's own programs say anything.
pub const MAX_IPC_LINE_BYTES: usize = 512 * 1024 * 1024;
const MAX_CONCURRENT_REQUESTS_PER_CONN: usize = 64;
/// What may wait for a program that doesn't read, in bytes.
const MAX_WAITING: usize = 16 * 1024 * 1024;

/// What a connection is told, in this order.
#[derive(Clone)]
struct Out {
    lines: mpsc::UnboundedSender<(String, OwnedSemaphorePermit)>,
    room: Arc<Semaphore>,
}

impl Out {
    fn new() -> (
        Self,
        mpsc::UnboundedReceiver<(String, OwnedSemaphorePermit)>,
    ) {
        let (lines, waiting) = mpsc::unbounded_channel();
        let room = Arc::new(Semaphore::new(MAX_WAITING));
        (Self { lines, room }, waiting)
    }

    /// Waits while there's too much already. Whether it's still connected.
    async fn say(&self, what: &impl Serialize) -> bool {
        let Ok(line) = serde_json::to_string(what) else {
            return true;
        };
        let size = line.len().min(MAX_WAITING) as u32;
        match self.room.clone().acquire_many_owned(size).await {
            Ok(room) => self.lines.send((line, room)).is_ok(),
            Err(_) => false,
        }
    }

    /// These events, for as long as it's connected. What happens while there's
    /// too much already isn't kept for them: they're told that they missed it.
    async fn tell(&self, mut events: broadcast::Receiver<Event>) {
        // Not before there's room for more, or it would miss the next at once.
        let gap = async || {
            let half = self.room.acquire_many(MAX_WAITING as u32 / 2).await;
            drop(half);
            self.say(&RpcNotification::event(Event::Missed)).await
        };
        let mut missed = false;
        loop {
            let event = tokio::select! {
                told = gap(), if missed => {
                    if !told {
                        return;
                    }
                    missed = false;
                    continue;
                }
                event = Event::next(&mut events) => event,
            };
            let Some(event) = event else { return };
            if missed {
                continue;
            }
            let event = RpcNotification::event(event);
            tokio::select! {
                biased;
                said = self.say(&event) => if !said {
                    return;
                },
                () = std::future::ready(()) => missed = true,
            }
        }
    }
}

/// Read a single `\n`-terminated line up to `max_bytes`. Returns `Ok(None)` on clean EOF.
pub(crate) async fn read_line_limited<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
) -> Result<Option<String>> {
    let mut buf = Vec::new();
    loop {
        let avail = reader.fill_buf().await?;
        if avail.is_empty() {
            if buf.is_empty() {
                return Ok(None);
            }
            break;
        }
        if let Some(pos) = avail.iter().position(|&b| b == b'\n') {
            if buf.len() + pos + 1 > max_bytes {
                return Err(IpcError::Protocol("IPC message exceeds size limit".into()));
            }
            buf.extend_from_slice(&avail[..pos]);
            reader.consume(pos + 1);
            break;
        } else {
            if buf.len() + avail.len() > max_bytes {
                return Err(IpcError::Protocol("IPC message exceeds size limit".into()));
            }
            let len = avail.len();
            buf.extend_from_slice(avail);
            reader.consume(len);
        }
    }
    if buf.last() == Some(&b'\r') {
        buf.pop();
    }
    String::from_utf8(buf)
        .map(Some)
        .map_err(|_| IpcError::Protocol("non-UTF8 IPC frame".into()))
}

#[cfg(any(unix, windows))]
pub struct IpcServer {
    endpoint: Endpoint,
    backend: Arc<dyn Backend>,
    #[cfg(unix)]
    listener: tokio::net::UnixListener,
    #[cfg(unix)]
    socket_path: std::path::PathBuf,
    #[cfg(windows)]
    first_pipe: tokio::net::windows::named_pipe::NamedPipeServer,
    #[cfg(windows)]
    pipe_name: String,
}

#[cfg(unix)]
struct SocketCleanup(std::path::PathBuf);

#[cfg(unix)]
impl Drop for SocketCleanup {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

#[cfg(any(unix, windows))]
impl IpcServer {
    pub async fn bind(endpoint: Endpoint, backend: Arc<dyn Backend>) -> Result<Self> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;

            let path = match &endpoint {
                Endpoint::Unix(p) => p.clone(),
                Endpoint::Pipe(p) => {
                    return Err(IpcError::InvalidParams(format!(
                        "named pipe endpoint {p:?} is not supported on Unix"
                    )));
                }
            };
            if path.as_os_str().len() > crate::endpoint::MAX_UNIX_SOCKET_PATH {
                return Err(IpcError::InvalidParams(format!(
                    "socket path {} is longer than {} bytes; pass a shorter --socket path",
                    path.display(),
                    crate::endpoint::MAX_UNIX_SOCKET_PATH
                )));
            }
            if let Some(parent) = path.parent() {
                // One that's there may be for others too.
                if !parent.exists() {
                    std::fs::create_dir_all(parent)?;
                    let private = std::fs::Permissions::from_mode(0o700);
                    let _ = std::fs::set_permissions(parent, private);
                }
            }
            if path.exists() {
                let alive = tokio::time::timeout(
                    std::time::Duration::from_millis(200),
                    tokio::net::UnixStream::connect(&path),
                )
                .await
                .is_ok_and(|r| r.is_ok());
                if alive {
                    return Err(IpcError::AlreadyRunning(path.display().to_string()));
                }
                std::fs::remove_file(&path)?;
            }
            let listener = tokio::net::UnixListener::bind(&path)?;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
            Ok(Self {
                endpoint,
                backend,
                listener,
                socket_path: path,
            })
        }

        #[cfg(windows)]
        {
            let pipe_name = match &endpoint {
                Endpoint::Pipe(p) => p.clone(),
                Endpoint::Unix(p) => {
                    return Err(IpcError::InvalidParams(format!(
                        "unix socket endpoint {} is not supported on Windows",
                        p.display()
                    )));
                }
            };
            let first_pipe = create_owner_only_pipe(&pipe_name, true)?;
            Ok(Self {
                endpoint,
                backend,
                first_pipe,
                pipe_name,
            })
        }
    }

    pub fn endpoint(&self) -> &Endpoint {
        &self.endpoint
    }

    /// Run the IPC accept loop until `shutdown` transitions to `true`.
    pub async fn serve(self, mut shutdown: watch::Receiver<bool>) -> Result<()> {
        #[cfg(unix)]
        {
            let _cleanup = SocketCleanup(self.socket_path);
            let listener = self.listener;
            let backend = self.backend;
            let mut conns = tokio::task::JoinSet::new();
            loop {
                if *shutdown.borrow() {
                    break;
                }
                let accepted = tokio::select! {
                    _ = shutdown.changed() => break,
                    res = listener.accept() => res,
                };
                match accepted {
                    Ok((stream, _addr)) => {
                        if !check_peer_cred(&stream) {
                            continue;
                        }
                        let b = backend.clone();
                        let s = shutdown.clone();
                        conns.spawn(async move {
                            if let Err(e) = serve_stream(stream, b, s).await {
                                tracing::debug!("IPC client disconnected: {e}");
                            }
                        });
                        while conns.try_join_next().is_some() {}
                    }
                    Err(e) => {
                        tracing::warn!("IPC accept error: {e}");
                        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                    }
                }
            }
            let _ = tokio::time::timeout(std::time::Duration::from_millis(500), async {
                while conns.join_next().await.is_some() {}
            })
            .await;
            Ok(())
        }

        #[cfg(windows)]
        {
            let mut server = self.first_pipe;
            let pipe_name = self.pipe_name;
            let backend = self.backend;
            let mut conns = tokio::task::JoinSet::new();
            loop {
                if *shutdown.borrow() {
                    break;
                }
                let connected = tokio::select! {
                    _ = shutdown.changed() => break,
                    res = server.connect() => res,
                };
                match connected {
                    Ok(()) => {
                        let client = server;
                        server = create_owner_only_pipe(&pipe_name, false)?;
                        let b = backend.clone();
                        let s = shutdown.clone();
                        conns.spawn(async move {
                            if let Err(e) = serve_stream(client, b, s).await {
                                tracing::debug!("IPC pipe client disconnected: {e}");
                            }
                        });
                        while conns.try_join_next().is_some() {}
                    }
                    Err(e) => {
                        tracing::warn!("IPC pipe accept error: {e}");
                        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                    }
                }
            }
            let _ = tokio::time::timeout(std::time::Duration::from_millis(500), async {
                while conns.join_next().await.is_some() {}
            })
            .await;
            Ok(())
        }
    }
}

#[cfg(unix)]
fn check_peer_cred(stream: &tokio::net::UnixStream) -> bool {
    #[cfg(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd"
    ))]
    {
        match stream.peer_cred() {
            Ok(cred) => {
                let my_uid = unsafe { libc::geteuid() } as u32;
                if cred.uid() != my_uid {
                    tracing::warn!(
                        peer_uid = cred.uid(),
                        my_uid,
                        "rejected IPC connection from another user"
                    );
                    return false;
                }
            }
            Err(e) => {
                tracing::warn!("failed to inspect IPC peer credentials: {e}");
                return false;
            }
        }
    }
    let _ = stream;
    true
}

/// What a connection serves: a [`Backend`], or a module.
#[async_trait]
pub(crate) trait Service: Send + Sync + 'static {
    async fn subscribe(&self) -> Result<broadcast::Receiver<Event>>;
    async fn dispatch(&self, req: &RpcRequest) -> Result<serde_json::Value>;
}

#[async_trait]
impl Service for dyn Backend {
    async fn subscribe(&self) -> Result<broadcast::Receiver<Event>> {
        Backend::subscribe(self).await
    }
    async fn dispatch(&self, req: &RpcRequest) -> Result<serde_json::Value> {
        dispatch_inner(self, req).await
    }
}

pub(crate) async fn serve_stream<S, B>(
    stream: S,
    backend: Arc<B>,
    mut shutdown: watch::Receiver<bool>,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    B: Service + ?Sized,
{
    let (rd, mut wr) = tokio::io::split(stream);
    let mut reader = BufReader::new(rd);
    let (out, mut waiting) = Out::new();

    let writer = tokio::spawn(async move {
        while let Some((line, _room)) = waiting.recv().await {
            if wr.write_all(line.as_bytes()).await.is_err() {
                break;
            }
            if wr.write_all(b"\n").await.is_err() {
                break;
            }
            if wr.flush().await.is_err() {
                break;
            }
        }
    });

    let inflight = Arc::new(Semaphore::new(MAX_CONCURRENT_REQUESTS_PER_CONN));
    let mut event_task: Option<tokio::task::JoinHandle<()>> = None;

    loop {
        let line = tokio::select! {
            _ = shutdown.changed() => break,
            res = read_line_limited(&mut reader, MAX_IPC_LINE_BYTES) => match res? {
                Some(l) => l,
                None => break,
            }
        };

        if line.trim().is_empty() {
            continue;
        }

        let req: RpcRequest = match serde_json::from_str(&line) {
            Ok(r) => r,
            Err(e) => {
                let id = extract_partial_id(&line).unwrap_or(RpcId::Int(0));
                let resp = RpcResponse::err(id, codes::PARSE_ERROR, e.to_string());
                out.say(&resp).await;
                continue;
            }
        };

        if req.jsonrpc != "2.0" {
            let resp = RpcResponse::err(
                req.id,
                codes::INVALID_REQUEST,
                "jsonrpc field must be \"2.0\"",
            );
            out.say(&resp).await;
            continue;
        }

        if req.method == methods::SUBSCRIBE {
            if event_task.is_none() {
                match backend.subscribe().await {
                    Ok(rx) => {
                        let tx = out.clone();
                        let mut ev_shut = shutdown.clone();
                        event_task = Some(tokio::spawn(async move {
                            tokio::select! {
                                _ = ev_shut.changed() => {}
                                () = tx.tell(rx) => {}
                            }
                        }));
                        let resp = RpcResponse::ok(req.id, serde_json::Value::Bool(true));
                        out.say(&resp).await;
                    }
                    Err(e) => {
                        let (code, message) = e.to_rpc_code_and_message();
                        let resp = RpcResponse::err(req.id, code, message);
                        out.say(&resp).await;
                    }
                }
            } else {
                let resp = RpcResponse::ok(req.id, serde_json::Value::Bool(true));
                out.say(&resp).await;
            }
            continue;
        }

        let Ok(permit) = inflight.clone().acquire_owned().await else {
            break;
        };
        let b = backend.clone();
        let tx = out.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let resp = match b.dispatch(&req).await {
                Ok(val) => RpcResponse::ok(req.id, val),
                Err(e) => {
                    let (code, message) = e.to_rpc_code_and_message();
                    RpcResponse::err(req.id, code, message)
                }
            };
            tx.say(&resp).await;
        });
    }

    if let Some(t) = event_task {
        t.abort();
    }
    // Wait briefly for in-flight RPCs (such as `shutdown`) to enqueue their response.
    let _ = tokio::time::timeout(
        std::time::Duration::from_millis(300),
        inflight.acquire_many(MAX_CONCURRENT_REQUESTS_PER_CONN as u32),
    )
    .await;
    drop(out);
    let _ = writer.await;
    Ok(())
}

fn extract_partial_id(line: &str) -> Option<RpcId> {
    let v: serde_json::Value = serde_json::from_str(line).ok()?;
    serde_json::from_value(v.get("id")?.clone()).ok()
}

/// Create a pipe instance that only the creating user (pipe owner) and
/// SYSTEM can open, and that rejects remote (SMB) clients. The default DACL
/// would grant read access to Everyone.
#[cfg(windows)]
fn create_owner_only_pipe(
    name: &str,
    first: bool,
) -> std::io::Result<tokio::net::windows::named_pipe::NamedPipeServer> {
    use tokio::net::windows::named_pipe::ServerOptions;
    use windows_sys::Win32::{
        Foundation::LocalFree,
        Security::{
            Authorization::{
                ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
            },
            PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES,
        },
    };
    // Protected DACL: GENERIC_ALL for SYSTEM and the owner, nothing else.
    let sddl: Vec<u16> = "D:P(A;;GA;;;SY)(A;;GA;;;OW)\0".encode_utf16().collect();
    let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    // SAFETY: `sddl` is NUL-terminated UTF-16; `sd` receives a LocalAlloc'd
    // descriptor that we free below.
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 {
        return Err(std::io::Error::last_os_error());
    }
    let mut sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd,
        bInheritHandle: 0,
    };
    // SAFETY: `sa` and the descriptor it points to outlive the call.
    let res = unsafe {
        ServerOptions::new()
            .first_pipe_instance(first)
            .reject_remote_clients(true)
            .create_with_security_attributes_raw(
                name,
                &mut sa as *mut SECURITY_ATTRIBUTES as *mut std::ffi::c_void,
            )
    };
    // SAFETY: `sd` was allocated by ConvertStringSecurityDescriptor...W.
    unsafe { LocalFree(sd as _) };
    res
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    /// An event can have every file of a large transfer.
    #[tokio::test]
    async fn what_waits_is_limited_by_its_size() {
        let (out, mut waiting) = Out::new();
        let half = "x".repeat(MAX_WAITING / 2);
        assert!(out.say(&half).await);
        let next = || tokio::time::timeout(Duration::from_millis(20), out.say(&half));
        assert!(next().await.is_err());
        drop(waiting.recv().await);
        assert!(next().await.unwrap());
        drop(waiting.recv().await);
        // Whatever its size, one gets through.
        assert!(out.say(&half.repeat(3)).await);
        assert!(next().await.is_err());
        drop(waiting);
        assert!(!out.say(&half).await);
    }

    /// What it can't take isn't kept for it, and it hears that there was more.
    #[tokio::test]
    async fn who_doesnt_read_holds_nothing_up() {
        let (out, mut waiting) = Out::new();
        let (tell, events) = broadcast::channel(10_000);
        let task = tokio::spawn(async move { out.tell(events).await });
        let event = || Event::Warning {
            id: None,
            peer: None,
            message: "x".repeat(MAX_WAITING / 4),
        };
        for _ in 0..10 {
            tell.send(event()).unwrap();
            tokio::task::yield_now().await;
        }
        while !tell.is_empty() {
            tokio::task::yield_now().await;
        }
        let mut next = async || waiting.recv().await.unwrap().0;
        for _ in 0..3 {
            assert!(next().await.contains("xx"));
        }
        assert!(next().await.contains("missed"));
        tell.send(event()).unwrap();
        assert!(next().await.contains("xx"));
        drop(tell);
        task.await.unwrap();
    }
}
