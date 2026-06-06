//! The agent's Dart-facing API (QR-8): connect, session facts, publish,
//! subscribe-as-stream. Thin glue — all protocol logic lives in fabric-kit.

use std::sync::Arc;

use anyhow::Result;
use flutter_rust_bridge::frb;

use crate::frb_generated::StreamSink;

use fabric_kit::{FabricClient, WireDirection};

/// Session facts surfaced to the UI after Hello.
pub struct SessionSummary {
    pub session_id: String,
    pub account_id: String,
    pub server_time_ms: i64,
    /// Other devices on the account that were online at Hello.
    pub online_devices: Vec<String>,
}

/// A delivery surfaced to the UI.
pub struct DeliveryEvent {
    pub topic: String,
    pub message_id: String,
    pub sender_device_id: String,
    pub server_time_ms: i64,
    /// v0 payloads are plaintext; decoded lossily for display.
    pub text: String,
}

/// Acknowledgement of a publish.
pub struct PublishAck {
    pub message_id: String,
    pub server_time_ms: i64,
}

/// One envelope crossing the wire (QR-9 debug log; metadata only).
pub struct WireLogEvent {
    /// "out" or "in".
    pub direction: String,
    /// Wire type name, e.g. "TPublish", "RHello", "DDeliver".
    pub kind: String,
    pub tag: u32,
    pub time_ms: i64,
}

/// An opaque handle to a connected fabric client.
#[frb(opaque)]
pub struct Agent {
    client: Arc<FabricClient>,
}

/// Connect to a hub and complete the Version/Hello handshake.
pub async fn agent_connect(url: String, bearer_token: String, device_id: String) -> Result<Agent> {
    let client = FabricClient::connect(&url, &bearer_token, &device_id).await?;
    Ok(Agent {
        client: Arc::new(client),
    })
}

impl Agent {
    /// Facts about this session.
    #[frb(sync)]
    pub fn session(&self) -> SessionSummary {
        let s = self.client.session();
        SessionSummary {
            session_id: s.session_id.clone(),
            account_id: s.account_id.clone(),
            server_time_ms: s.server_time_ms,
            online_devices: s
                .devices
                .iter()
                .filter(|d| d.online)
                .map(|d| d.device_id.clone())
                .collect(),
        }
    }

    /// Publish a text payload to a topic.
    pub async fn publish_text(&self, topic: String, text: String) -> Result<PublishAck> {
        let receipt = self
            .client
            .publish(&topic, text.into_bytes(), Some("text".to_string()))
            .await?;
        Ok(PublishAck {
            message_id: receipt.message_id,
            server_time_ms: receipt.server_time_ms,
        })
    }

    /// Stream wire metadata — every T/R/D in and out — for the debug pane's
    /// envelope log (QR-9). Replays the handshake, then follows live traffic.
    pub async fn wire_log(&self, sink: StreamSink<WireLogEvent>) -> Result<()> {
        let mut tap = self.client.wire_events();
        tokio::spawn(async move {
            while let Some(event) = tap.next().await {
                let log_event = WireLogEvent {
                    direction: match event.direction {
                        WireDirection::Outbound => "out".to_string(),
                        WireDirection::Inbound => "in".to_string(),
                    },
                    kind: event.kind.to_string(),
                    tag: event.tag,
                    time_ms: event.time_ms,
                };
                if sink.add(log_event).is_err() {
                    break; // Dart side closed the stream
                }
            }
        });
        Ok(())
    }

    /// Subscribe to a topic; deliveries flow to Dart as a Stream.
    pub async fn subscribe(&self, topic: String, sink: StreamSink<DeliveryEvent>) -> Result<()> {
        let mut sub = self.client.subscribe(&topic).await?;
        tokio::spawn(async move {
            while let Some(d) = sub.next().await {
                let event = DeliveryEvent {
                    topic: d.topic,
                    message_id: d.message_id,
                    sender_device_id: d.sender_device_id,
                    server_time_ms: d.server_time_ms,
                    text: String::from_utf8_lossy(&d.payload).to_string(),
                };
                if sink.add(event).is_err() {
                    break; // Dart side closed the stream
                }
            }
            // Stream ends when the connection closes.
        });
        Ok(())
    }
}
