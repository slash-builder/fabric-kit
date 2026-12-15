//! Transport abstraction for the fabric client.
//!
//! The protocol core is transport-agnostic: it works over any pair of
//! [`TransportTx`] / [`TransportRx`] halves carrying one encoded `Envelope` per
//! frame. v0 ships the **WebSocket-to-hub** transport (the portable path per
//! ADR-0001/0002); a local-daemon (`AF_UNIX`) transport slots in
//! later behind the same traits. Tests drive the core with in-memory mock
//! halves.

use async_trait::async_trait;
use futures_util::stream::{SplitSink, SplitStream};
use futures_util::{SinkExt, StreamExt};
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::Message as WsMessage;
use tokio_tungstenite::{
    connect_async_tls_with_config, Connector, MaybeTlsStream, WebSocketStream,
};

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
///
/// # Security
///
/// Use `wss://`. A `ws://` URL is accepted for any host here, and everything sent over it (the Hello and any bearer
/// token included) is unencrypted: keep it to loopback and development. See "Transport security" in `SECURITY.md`.
pub async fn ws_connect(
    url: &str,
) -> Result<(Box<dyn TransportTx>, Box<dyn TransportRx>), FabricError> {
    // TCP_NODELAY: small request/response frames otherwise wait on Nagle's algorithm and the peer's delayed ACK (about 40 ms per call measured through
    // the hub on 2026-11-25).
    // The TLS configuration is built here, not left to tokio-tungstenite: its default calls rustls 0.23's
    // `ClientConfig::builder()`, which panics when the process has no unambiguous default crypto provider (for
    // example a consumer that also enables `aws-lc-rs`). Same trust as before: the bundled Mozilla web roots.
    let (ws, _response) = connect_async_tls_with_config(
        url,
        None,
        true,
        Some(Connector::Rustls(crate::hub_tls::web_roots_client_config())),
    )
    .await
    .map_err(|e| FabricError::Transport(e.to_string()))?;
    let (sink, stream) = ws.split();
    Ok((Box::new(WsTx { sink }), Box::new(WsRx { stream })))
}

/// Connect the WebSocket transport, trusting **only** `trust`'s pinned household
/// CAs for a `wss://` hub (see [`crate::hub_tls`]). `None` is [`ws_connect`]
/// (public web roots for `wss://`). With `Some`, a `ws://` URL is refused: pins
/// mean TLS, and there is no fallback to the web roots.
pub async fn ws_connect_with_trust(
    url: &str,
    trust: Option<&crate::hub_tls::HubTrust>,
) -> Result<(Box<dyn TransportTx>, Box<dyn TransportRx>), FabricError> {
    let Some(trust) = trust else {
        return ws_connect(url).await;
    };
    if !url.starts_with("wss://") {
        return Err(FabricError::Transport(
            "a hub with pinned CAs must be reached over wss://".into(),
        ));
    }
    let (ws, _response) = connect_async_tls_with_config(
        url,
        None,
        true,
        Some(Connector::Rustls(trust.client_config())),
    )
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
            .send(WsMessage::Binary(frame.into()))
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
                Ok(WsMessage::Binary(b)) => return Some(Ok(b.into())),
                Ok(WsMessage::Ping(_)) | Ok(WsMessage::Pong(_)) => continue,
                Ok(WsMessage::Close(_)) => return None,
                Ok(_) => continue, // text/other frames are not part of the wire
                Err(e) => return Some(Err(FabricError::Transport(e.to_string()))),
            }
        }
    }
}
