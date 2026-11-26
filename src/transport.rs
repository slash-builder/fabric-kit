//! Transport abstraction for the fabric client (QR-7).
//!
//! The protocol core is transport-agnostic: it works over any pair of
//! [`TransportTx`] / [`TransportRx`] halves carrying one encoded `Envelope` per
//! frame. v0 ships the **WebSocket-to-hub** transport (the portable path per
//! ADR-0001/0002); the DeviceNix local-daemon (`AF_UNIX`) transport slots in
//! later behind the same traits. Tests drive the core with in-memory mock
//! halves.

use async_trait::async_trait;
use futures_util::stream::{SplitSink, SplitStream};
use futures_util::{SinkExt, StreamExt};
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::Message as WsMessage;
use tokio_tungstenite::{connect_async_with_config, MaybeTlsStream, WebSocketStream};

use crate::error::FabricError;

/// The write half: send one encoded envelope frame.
#[async_trait]
pub trait TransportTx: Send {
    async fn send(&mut self, frame: Vec<u8>) -> Result<(), FabricError>;
}

/// The read half: receive the next envelope frame. `None` = clean close.
#[async_trait]
pub trait TransportRx: Send {
    async fn recv(&mut self) -> Option<Result<Vec<u8>, FabricError>>;
}

type WsStream = WebSocketStream<MaybeTlsStream<TcpStream>>;

/// Connect the WebSocket transport to a hub (e.g. `ws://127.0.0.1:8080/v1`).
pub async fn ws_connect(
    url: &str,
) -> Result<(Box<dyn TransportTx>, Box<dyn TransportRx>), FabricError> {
    // TCP_NODELAY: small request/response frames otherwise wait on Nagle's algorithm and the peer's delayed ACK (about 40 ms per call measured through
    // the hub on 2026-11-25).
    let (ws, _response) = connect_async_with_config(url, None, true)
        .await
        .map_err(|e| FabricError::Transport(e.to_string()))?;
    let (sink, stream) = ws.split();
    Ok((Box::new(WsTx { sink }), Box::new(WsRx { stream })))
}

struct WsTx {
    sink: SplitSink<WsStream, WsMessage>,
}

#[async_trait]
impl TransportTx for WsTx {
    async fn send(&mut self, frame: Vec<u8>) -> Result<(), FabricError> {
        self.sink
            .send(WsMessage::Binary(frame))
            .await
            .map_err(|e| FabricError::Transport(e.to_string()))
    }
}

struct WsRx {
    stream: SplitStream<WsStream>,
}

#[async_trait]
impl TransportRx for WsRx {
    async fn recv(&mut self) -> Option<Result<Vec<u8>, FabricError>> {
        loop {
            match self.stream.next().await? {
                Ok(WsMessage::Binary(b)) => return Some(Ok(b)),
                Ok(WsMessage::Ping(_)) | Ok(WsMessage::Pong(_)) => continue,
                Ok(WsMessage::Close(_)) => return None,
                Ok(_) => continue, // text/other frames are not part of the wire
                Err(e) => return Some(Err(FabricError::Transport(e.to_string()))),
            }
        }
    }
}
