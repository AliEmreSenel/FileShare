//! How connections are taken in.

use axum::serve::Listener;
use std::{
    future::Future,
    io,
    net::SocketAddr,
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::{TcpListener, TcpStream},
    time::{sleep, Instant, Sleep},
};

/// How long a connection may be silent, in both directions. The one of a device
/// is asked for a sign of life more often than that.
const SILENCE: Duration = Duration::from_secs(120);

/// Takes connections in, and ends those that nothing goes over: anyone could
/// open them until there's no room for more.
pub struct Alive(pub TcpListener);

impl Listener for Alive {
    type Io = Conn;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Conn, SocketAddr) {
        let (tcp, from) = Listener::accept(&mut self.0).await;
        let conn = Conn {
            tcp,
            last: Instant::now(),
            silent: Box::pin(sleep(SILENCE)),
        };
        (conn, from)
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.0.local_addr()
    }
}

pub struct Conn {
    pub tcp: TcpStream,
    /// When something last went over it.
    last: Instant,
    silent: Pin<Box<Sleep>>,
}

impl Conn {
    fn tcp(&mut self) -> Pin<&mut TcpStream> {
        Pin::new(&mut self.tcp)
    }

    /// What came of it, and whether that has taken too long.
    fn since<T>(&mut self, cx: &mut Context<'_>, done: Poll<io::Result<T>>) -> Poll<io::Result<T>> {
        if done.is_ready() {
            self.last = Instant::now();
            return done;
        }
        while self.silent.as_mut().poll(cx).is_ready() {
            let until = self.last + SILENCE;
            if until <= Instant::now() {
                return Poll::Ready(Err(io::ErrorKind::TimedOut.into()));
            }
            self.silent.as_mut().reset(until);
        }
        Poll::Pending
    }
}

impl AsyncRead for Conn {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let done = self.tcp().poll_read(cx, buf);
        self.since(cx, done)
    }
}

impl AsyncWrite for Conn {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let done = self.tcp().poll_write(cx, data);
        self.since(cx, done)
    }
    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let done = self.tcp().poll_write_vectored(cx, data);
        self.since(cx, done)
    }
    fn is_write_vectored(&self) -> bool {
        self.tcp.is_write_vectored()
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.tcp().poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.tcp().poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// Whatever it's used for, it lasts as long as something goes over it.
    #[tokio::test]
    async fn only_silent_ones_end() {
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let at = tcp.local_addr().unwrap();
        let mut listener = Alive(tcp);
        for talks in [true, false] {
            let mut client = TcpStream::connect(at).await.unwrap();
            let (mut conn, _) = listener.accept().await;
            tokio::time::pause();
            let mut one = [0];
            for _ in 0..if talks { 5 } else { 0 } {
                assert!(tokio::time::timeout(SILENCE / 2, conn.read_exact(&mut one))
                    .await
                    .is_err());
                conn.write_all(b"a").await.unwrap();
                tokio::time::timeout(SILENCE / 3, conn.read_exact(&mut one))
                    .await
                    .unwrap_err();
                client.write_all(b"b").await.unwrap();
                conn.read_exact(&mut one).await.unwrap();
            }
            let start = Instant::now();
            let e = conn.read_exact(&mut one).await.unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::TimedOut);
            assert!(start.elapsed().abs_diff(SILENCE) < Duration::from_secs(1));
            tokio::time::resume();
        }
    }
}
