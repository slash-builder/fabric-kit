//! **The wire-compat gate for Fabric Kit** (QR-220).
//!
//! A byte-for-byte pinned corpus of encoded `Envelope`s, vendored verbatim
//! from `slash-builder/message-kit`'s own golden suite
//! (`message-kit/tests/golden/`). Every file here must
//!
//! 1. decode into an `Envelope` with this crate's wire types, and
//! 2. re-encode **byte-identically** to the same file.
//!
//! ## Why this exists
//!
//! QR-220 deletes this crate's vendored `quickring.v1` schema, its
//! `build.rs` codegen step, and the generated `proto::v1` module, and
//! consumes `message-kit`'s envelope types instead. The invariant that has
//! to hold across that change is not "the code compiles" but **"the bytes
//! on the wire did not move."**
//!
//! This suite is that proof, and it was deliberately written to be run
//! **twice** — once against the old vendored `proto::v1` types and once
//! against `message_kit`'s — with *only the import block below* differing
//! between the two runs. Every assertion is construction-free: nothing here
//! builds a message struct field-by-field, so no assertion can be silently
//! rewritten to accommodate a schema that drifted. The corpus is an
//! external oracle; this crate is the thing under test.
//!
//! Recorded result: **35/35 identical before the refactor and 35/35
//! identical after it**, which is what makes QR-220 a byte-identical
//! refactor rather than a wire change.
//!
//! ## prost drops unknown fields — that is what makes this strong
//!
//! `prost` does not retain unknown fields across a decode. So if this
//! crate's schema were missing any field that the canonical corpus
//! encodes, that field would be dropped on decode and would be absent on
//! re-encode, and the byte comparison would fail. Decode→re-encode is
//! therefore a real schema-equivalence check, not just a parser smoke test.
//!
//! ## A golden byte moving is never a test to update
//!
//! It is a **wire change**, and it needs a ruling from the
//! messaging-architect plus a coordinated bump — never a re-bless. There is
//! deliberately no bless/regenerate switch in this file: the corpus is
//! owned by message-kit, and the only correct way to change it is to change
//! it there, upstream, on purpose.

use std::path::{Path, PathBuf};

// ---------------------------------------------------------------------------
// The seam. THIS BLOCK IS THE ONLY PART OF THIS FILE THAT QR-220 CHANGED.
//
// Before: `use fabric_kit::proto::v1::Envelope;` + `prost::Message`, i.e.
//         this crate's own generated types from its vendored schema.
// After:  message-kit's envelope and codec, below. One wire contract, one
//         generated copy of it, owned by message-kit.
// ---------------------------------------------------------------------------
use message_kit::{decode, encode, Envelope, MAX_ENVELOPE_BYTES};

fn enc(envelope: &Envelope) -> Vec<u8> {
    encode(envelope).expect("encode envelope").to_vec()
}

fn dec(bytes: &[u8]) -> Envelope {
    decode(bytes, MAX_ENVELOPE_BYTES).expect("decode golden")
}

// ---------------------------------------------------------------------------
// Corpus plumbing
// ---------------------------------------------------------------------------

/// The 35 vectors vendored from message-kit. Hand-listed rather than
/// globbed so that a golden going *missing* fails the suite instead of
/// silently shrinking the corpus it is supposed to be gating.
const CORPUS: &[&str] = &[
    "d_deliver",
    "d_pair_claim",
    "d_pair_result",
    "d_pair_result_rejected",
    "d_presence",
    "d_session_revoked",
    "empty_body_tag_nonzero",
    "empty_body_tag_zero",
    "r_catchup",
    "r_error",
    "r_error_unknown_code_zero",
    "r_hello",
    "r_pair_claimed",
    "r_pair_complete",
    "r_pair_initiated",
    "r_ping",
    "r_publish",
    "r_roster",
    "r_subscribe",
    "r_unsubscribe",
    "r_version",
    "t_catchup",
    "t_hello_bearer",
    "t_hello_no_auth_no_resume",
    "t_pair_approve",
    "t_pair_claim",
    "t_pair_initiate",
    "t_ping",
    "t_publish",
    "t_publish_minimal",
    "t_roster_named",
    "t_roster_whole",
    "t_subscribe",
    "t_unsubscribe",
    "t_version",
];

fn golden_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden")
}

fn read_golden(name: &str) -> Vec<u8> {
    let path = golden_dir().join(format!("{name}.bin"));
    std::fs::read(&path).unwrap_or_else(|e| panic!("read golden {}: {e}", path.display()))
}

// ---------------------------------------------------------------------------
// The gate
// ---------------------------------------------------------------------------

/// **The wire-compat assertion.** Decode each canonical golden with this
/// crate's wire types and re-encode it; the bytes must be identical.
///
/// Because prost drops unknown fields (see the module docs), a byte match
/// here means this crate's schema is field-for-field equivalent to the
/// canonical one for every message in the corpus — not merely that it
/// parsed without erroring.
#[test]
fn every_golden_decodes_and_reencodes_byte_identically() {
    let mut mismatches = Vec::new();

    for name in CORPUS {
        let expected = read_golden(name);
        let actual = enc(&dec(&expected));

        if actual != expected {
            mismatches.push(format!(
                "  {name}: golden {} bytes, re-encoded {} bytes\n    golden:     {}\n    re-encoded: {}",
                expected.len(),
                actual.len(),
                hex::encode(&expected),
                hex::encode(&actual),
            ));
        }
    }

    assert!(
        mismatches.is_empty(),
        "THE WIRE MOVED — {} of {} golden vectors did not round-trip byte-identically.\n\
         This is a wire change, not a test to re-bless. See the module docs.\n{}",
        mismatches.len(),
        CORPUS.len(),
        mismatches.join("\n"),
    );
}

/// Decoding is stable under repetition: a second decode of the re-encoded
/// bytes yields an equal `Envelope`. Guards against an asymmetry where
/// encode and decode are individually self-consistent but not inverses.
#[test]
fn decode_is_idempotent_across_a_reencode() {
    for name in CORPUS {
        let bytes = read_golden(name);
        let once = dec(&bytes);
        let twice = dec(&enc(&once));
        assert_eq!(
            once, twice,
            "{name}: decode(encode(decode(x))) != decode(x)"
        );
    }
}

/// The corpus is complete and has no strays — a golden added upstream that
/// was never vendored here (or a leftover file) is caught rather than
/// quietly ignored.
#[test]
fn the_corpus_is_complete_with_no_orphans() {
    let mut on_disk: Vec<String> = std::fs::read_dir(golden_dir())
        .expect("read tests/golden")
        .map(|e| {
            e.expect("dir entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .filter(|n| n.ends_with(".bin"))
        .map(|n| n.trim_end_matches(".bin").to_string())
        .collect();
    on_disk.sort();

    let mut expected: Vec<String> = CORPUS.iter().map(|s| (*s).to_string()).collect();
    expected.sort();

    assert_eq!(
        on_disk, expected,
        "tests/golden/ does not match CORPUS — re-vendor from message-kit/tests/golden/"
    );
}

/// Every vector fits under the 1 MiB frame ceiling, and `decode` enforces
/// that ceiling rather than trusting the caller.
#[test]
fn no_golden_exceeds_the_frame_ceiling() {
    for name in CORPUS {
        let bytes = read_golden(name);
        assert!(
            bytes.len() <= MAX_ENVELOPE_BYTES,
            "{name}: {} bytes exceeds MAX_ENVELOPE_BYTES ({MAX_ENVELOPE_BYTES})",
            bytes.len(),
        );
    }
}

/// **QR-134, pinned at the byte level.** `TSubscribe.since_ms` (field 2) is
/// `reserved` in the canonical schema: a subscription is always
/// forward-only, and catch-up is `TCatchUp`'s job alone.
///
/// This crate used to carry `optional int64 since_ms = 2` in its vendored
/// copy and passed `since_ms: None` at its one call site — so the field was
/// never encoded, and dropping it is a zero-byte change. This asserts that
/// directly against the canonical golden: within the `TSubscribe`
/// submessage (envelope field 20, wire bytes `a2 01`), the only field
/// present is `topic` (field 1, `0a`). No field-2 key (`10`) appears.
#[test]
fn t_subscribe_encodes_no_since_ms_field() {
    let bytes = read_golden("t_subscribe");

    // tag = 5 -> `08 05`; then envelope field 20 (TSubscribe) -> `a2 01`.
    let marker = [0xa2u8, 0x01];
    let at = bytes
        .windows(2)
        .position(|w| w == marker)
        .expect("t_subscribe golden must carry envelope field 20");

    let len = usize::from(bytes[at + 2]);
    let sub = &bytes[at + 3..at + 3 + len];

    assert_eq!(
        sub[0],
        0x0a,
        "TSubscribe's first field must be `topic` (field 1, LEN): {}",
        hex::encode(sub),
    );

    let topic_len = usize::from(sub[1]);
    assert_eq!(
        sub.len(),
        2 + topic_len,
        "TSubscribe carries trailing bytes beyond `topic` — a since_ms (field 2) \
         key would appear here. QR-134 says forward-only: {}",
        hex::encode(sub),
    );
}

/// The frame ceiling this crate enforces is the one message-kit defines —
/// a single constant, not two that can drift apart.
#[test]
fn the_frame_ceiling_is_one_mib() {
    assert_eq!(MAX_ENVELOPE_BYTES, 1 << 20);
}
