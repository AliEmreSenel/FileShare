//! Connections to servers: the browser's WebSockets.

use crate::host::{Ear, Heard, Out, Wire};
use fileshare_core::{Error, Result};
use fileshare_rendezvous::{
    open::BoxHubStream,
    proto::{ClientMsg, HubFrame, HubTransportError, Pulse},
};
use futures::{future::BoxFuture, sink, stream, Sink, Stream};
use std::{
    pin::Pin,
    task::{Context, Poll},
};

const BUFFER: usize = 1 << 20;

pub fn open(url: String) -> BoxFuture<'static, Result<BoxHubStream>> {
    Box::pin(async move {
        let mut wire = Wire::open(Out::OpenSocket, url.as_bytes(), BUFFER);
        match wire.ear.hear().await {
            Some(Heard::Opened(_)) => {}
            _ => {
                let why = format!("can't connect to {url}");
                return Err(Error::Io(std::io::Error::new(
                    std::io::ErrorKind::ConnectionRefused,
                    why,
                )));
            }
        }
        let frames = stream::unfold((wire.ear, Pulse::default()), next);
        let send = sink::unfold(wire.mouth, |mouth, frame| async move {
            let there = match frame {
                HubFrame::Text(text) => mouth.say(Out::Text, text.as_bytes()).await,
                HubFrame::Binary(data) => mouth.say(Out::Binary, &data).await,
                // A page can't send pings. This is short, and gets an answer
                // that nobody waits for.
                HubFrame::Ping => {
                    let ask = ClientMsg::RelayUsage { id: 0 }.encode_json();
                    let ask = ask.map_err(|e| HubTransportError(e.to_string()))?;
                    mouth.say(Out::Text, ask.as_bytes()).await
                }
            };
            let gone = || HubTransportError("the connection is closed".into());
            there.then_some(mouth).ok_or_else(gone)
        });
        Ok(Box::pin(Both(Box::pin(frames), Box::pin(send))) as BoxHubStream)
    })
}

type Frame = std::result::Result<HubFrame, HubTransportError>;

async fn next((mut ear, mut pulse): (Ear, Pulse)) -> Option<(Frame, (Ear, Pulse))> {
    let heard = tokio::select! {
        heard = ear.hear() => heard?,
        ping = std::future::poll_fn(|cx| pulse.poll(cx)) => return Some((ping?, (ear, pulse))),
    };
    pulse.heard();
    let frame = match heard {
        Heard::Text(text) => HubFrame::Text(text),
        Heard::Binary(data) => HubFrame::Binary(data.to_vec()),
        _ => return None,
    };
    Some((Ok(frame), (ear, pulse)))
}

/// One for each direction.
struct Both<A: ?Sized, B: ?Sized>(Pin<Box<A>>, Pin<Box<B>>);

impl<A: Stream + ?Sized, B: ?Sized> Stream for Both<A, B> {
    type Item = A::Item;
    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<A::Item>> {
        self.0.as_mut().poll_next(cx)
    }
}

type Went = std::result::Result<(), HubTransportError>;

impl<A: ?Sized, B> Sink<HubFrame> for Both<A, B>
where
    B: Sink<HubFrame, Error = HubTransportError> + ?Sized,
{
    type Error = HubTransportError;
    fn poll_ready(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Went> {
        self.1.as_mut().poll_ready(cx)
    }
    fn start_send(mut self: Pin<&mut Self>, frame: HubFrame) -> Went {
        self.1.as_mut().start_send(frame)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Went> {
        self.1.as_mut().poll_flush(cx)
    }
    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Went> {
        self.1.as_mut().poll_close(cx)
    }
}
