//! A fake transport with a lossy mode and a reliable mode, to show what the
//! channel choice buys. It does not model SCTP; it models the two *contracts*:
//! the `hearth-media` channel may drop and reorder messages, the `tunnel-data`
//! channel delivers every message once, in order. Real WebRTC is not involved
//! (see the report's UNVERIFIED list).

use stream_kit::channel::{choose_from_answer, TunnelChannel};
use stream_kit::tunnel::{BodyCheck, BodyMismatch, TunnelResponseHead, END};

#[derive(Clone, Debug, PartialEq)]
enum Frame {
    Head(TunnelResponseHead),
    Chunk(Vec<u8>),
    End,
}

/// What the receiving side of a channel gets for the frames sent in `sent`.
trait Link {
    fn deliver(&self, sent: Vec<Frame>) -> Vec<Frame>;
}

struct Reliable;
impl Link for Reliable {
    fn deliver(&self, sent: Vec<Frame>) -> Vec<Frame> {
        sent
    }
}

/// Drops the frame at `drop_at` (a body chunk) and/or swaps two neighbours.
struct Lossy {
    drop_at: Option<usize>,
    swap: Option<(usize, usize)>,
}
impl Link for Lossy {
    fn deliver(&self, mut sent: Vec<Frame>) -> Vec<Frame> {
        if let Some((a, b)) = self.swap {
            sent.swap(a, b);
        }
        if let Some(i) = self.drop_at {
            sent.remove(i);
        }
        sent
    }
}

fn link_for(channel: TunnelChannel, lossy: Lossy) -> Box<dyn Link> {
    match channel {
        TunnelChannel::Reliable => Box::new(Reliable),
        TunnelChannel::Legacy => Box::new(lossy),
    }
}

fn response(chunks: &[&[u8]]) -> (Vec<Frame>, Vec<u8>) {
    let body: Vec<u8> = chunks.concat();
    let head = TunnelResponseHead {
        status: 200,
        headers: vec![("content-length".into(), body.len().to_string())],
    };
    let mut frames = vec![Frame::Head(head)];
    frames.extend(chunks.iter().map(|c| Frame::Chunk(c.to_vec())));
    frames.push(Frame::End);
    (frames, body)
}

/// A minimal receiver: the same accounting Courier's client does.
fn receive(frames: Vec<Frame>) -> Result<Vec<u8>, BodyMismatch> {
    let mut check = None;
    let mut body = Vec::new();
    for f in frames {
        match f {
            Frame::Head(h) => check = Some(BodyCheck::for_head(&h)),
            Frame::Chunk(c) => {
                check.as_mut().expect("head first").add(c.len())?;
                body.extend_from_slice(&c);
            }
            Frame::End => {
                check.as_ref().expect("head first").finish()?;
                return Ok(body);
            }
        }
    }
    Ok(body)
}

const CHUNKS: [&[u8]; 4] = [b"aaaa", b"bbbbbb", b"cc", b"dddddddd"];

#[test]
fn a_negotiated_reliable_channel_delivers_the_body_intact_despite_the_loss_model() {
    let choice = choose_from_answer(1, Some(1));
    let (frames, body) = response(&CHUNKS);
    // The same "loss" that corrupts the legacy channel is applied to the link,
    // and the reliable contract ignores it.
    let link = link_for(
        choice.channel,
        Lossy {
            drop_at: Some(2),
            swap: Some((1, 3)),
        },
    );
    assert_eq!(receive(link.deliver(frames)).unwrap(), body);
}

#[test]
fn a_dropped_chunk_on_the_legacy_channel_is_detected_not_returned_as_complete() {
    let choice = choose_from_answer(1, None); // old gateway: falls back
    assert_eq!(choice.channel, TunnelChannel::Legacy);
    let (frames, _) = response(&CHUNKS);
    let link = link_for(
        choice.channel,
        Lossy {
            drop_at: Some(2),
            swap: None,
        },
    );
    assert!(matches!(
        receive(link.deliver(frames)),
        Err(BodyMismatch::Short { expected: 20, .. })
    ));
}

#[test]
fn the_end_sentinel_overtaking_the_last_chunk_is_detected() {
    let (frames, _) = response(&CHUNKS);
    let n = frames.len();
    let link = Lossy {
        drop_at: None,
        swap: Some((n - 2, n - 1)), // END before the last chunk
    };
    assert!(receive(link.deliver(frames)).is_err());
    assert_eq!(END, "end");
}

#[test]
fn swapped_body_chunks_are_not_detectable_by_length_which_is_why_the_channel_matters() {
    // Documents the limit of BodyCheck: only the byte count is accounted.
    let (frames, body) = response(&CHUNKS);
    let link = Lossy {
        drop_at: None,
        swap: Some((1, 2)),
    };
    let got = receive(link.deliver(frames)).expect("length matches, so no error");
    assert_eq!(got.len(), body.len());
    assert_ne!(got, body, "silently corrupted");
}
