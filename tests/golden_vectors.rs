//! **The wire-compat gate for Fabric Kit**.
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
//! The move to message-kit deletes this crate's vendored `quickring.v1` schema, its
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
//! identical after it**, which is what makes the move a byte-identical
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
//! ## What the round-trip alone does *not* catch, and the pin that does
//!
//! Decode→re-encode is deliberately **value-blind**: it compares the
//! re-encoding against the same bytes it decoded, not against an
//! independent expectation. Corrupt `t_ping.bin`'s tag byte from `04` to
//! `09` and the round-trip still passes — `08 09 72 02 08 01` is a
//! perfectly valid envelope that re-encodes to itself. That is the correct
//! behaviour for a *schema*-equivalence check, but it means the round-trip
//! cannot notice a golden that was edited, truncated, or mis-vendored.
//!
//! This was verified rather than assumed: the byte flip above was actually
//! performed against this suite, and it passed 6/6. So the round-trip is
//! paired with [`the_corpus_matches_its_pinned_hashes`], which holds a
//! SHA-256 per vector. The round-trip proves *this crate agrees with the
//! corpus*; the pin proves *the corpus is still the canonical corpus*.
//! Neither is sufficient alone, and the gap between them is exactly where a
//! silently re-blessed golden would have lived.
//!
//! ## A golden byte moving is never a test to update
//!
//! It is a **wire change**, and it needs a ruling from the
//! the maintainer plus a coordinated bump — never a re-bless. There is
//! deliberately no bless/regenerate switch in this file: the corpus is
//! owned by message-kit, and the only correct way to change it is to change
//! it there, upstream, on purpose — then re-vendor here and update the
//! pinned hashes in the same commit, so the two moves are visible together
//! in review.

use std::path::{Path, PathBuf};

// ---------------------------------------------------------------------------
// The seam. THIS BLOCK IS THE ONLY PART OF THIS FILE THAT THE MOVE TO MESSAGE-KIT CHANGED.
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

/// **Pinned at the byte level.** `TSubscribe.since_ms` (field 2) is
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
         key would appear here. The schema says forward-only: {}",
        hex::encode(sub),
    );
}

/// SHA-256 of every vendored vector, pinned. Closes the gap the round-trip
/// leaves open (see the module docs): the round-trip proves this crate
/// agrees with the corpus, and this proves the corpus is still the
/// canonical one and was not edited, truncated, or mis-vendored.
///
/// These are the hashes of `slash-builder/message-kit`'s
/// `tests/golden/*.bin` as vendored here. Changing one is a wire change and
/// needs a the maintainer ruling — not a re-bless.
const PINNED_SHA256: &[(&str, &str)] = &[
    (
        "d_deliver",
        "caa3cc06982813c0e9b7d1ed570bcb81ddbb16cb8625bfd4ef771cb73f4e8cfe",
    ),
    (
        "d_pair_claim",
        "7c37f54992b2ba9c8c1d6d9ea8471b2624e681d664b73e398d00fb8afb08c6d9",
    ),
    (
        "d_pair_result",
        "969356128691916608dace09889e9d37a3fb5d8832db902ce1c7f904ee60df2f",
    ),
    (
        "d_pair_result_rejected",
        "8ee092b573cc8d8375758402afc058a5bc363af7db9c1ac7c06c63475066fc4f",
    ),
    (
        "d_presence",
        "c06ac65b51e6b0198193ee20c8049c06556cb0c47931e6cdb06b0489970843a1",
    ),
    (
        "d_session_revoked",
        "76fe9cf83467daba2663472336ddb5052b2b736d8bd364475c4d3e59489defdd",
    ),
    (
        "empty_body_tag_nonzero",
        "aa814a994f3d5119f34cb07e11dfc09d4e8ba08c37fa6fff67df87213fc87ff3",
    ),
    (
        "empty_body_tag_zero",
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    ),
    (
        "r_catchup",
        "169e516c5c051fae6f1ff078ddd4e8b78336c788252791106b65e9d5759bf0b2",
    ),
    (
        "r_error",
        "aa4366c1fd37f0533725a7f5a286b1aedef728ed53221df0d94ea8999de1163a",
    ),
    (
        "r_error_unknown_code_zero",
        "172eada50868aedf30fbbf0f7687b650676ded9ed83deabd7fcac77704d146b7",
    ),
    (
        "r_hello",
        "83ff790baa5633299e1fe5361273c2725f429df5638ef58fdb88c56b0b80a5f1",
    ),
    (
        "r_pair_claimed",
        "3c11d9ca2b2b070a6649a37aaad5a675ba684ce771ce1214856655dc60d27de5",
    ),
    (
        "r_pair_complete",
        "44a3a55ca4843c334dc3c6e24211de25f84019f86d34305f7ba36a23bda56ea0",
    ),
    (
        "r_pair_initiated",
        "e58041e64623c2b2e83bd97a15ab145e76a419b5bbfed8e1f5908c03bc618d02",
    ),
    (
        "r_ping",
        "31bce698a19d4a7e6bf98698d94feb25346e566985242e66592e3f9e6b551cfe",
    ),
    (
        "r_publish",
        "20d4c9d2312f3ca8eda8de1f41c08621460c77792a9d0cc5cc2a4f7400ac9888",
    ),
    (
        "r_roster",
        "1e4361219051a1f6ef33e77d42651162e4fe560b09d213237104ed0508d8d473",
    ),
    (
        "r_subscribe",
        "76e8d2f966f29773f891a55c572f04c69f646cfd3f3c639e135395b480673b2a",
    ),
    (
        "r_unsubscribe",
        "433f01c3e9034d3982216e0ac3690f5e28786ec191c25cff9746bcbee45c8e00",
    ),
    (
        "r_version",
        "14cb867e5e450a8beead82694f28523c9c28380f47e24a84eac06e28dd16fc83",
    ),
    (
        "t_catchup",
        "36cbb1a15f914121a9d416221aa6c1fd2fd7b124a89cd2a6d4bc1c3db0a072f5",
    ),
    (
        "t_hello_bearer",
        "3fa572bb0215da7029f31a49d8ab2df2a96efe63e71d668b783b1129eb21db5d",
    ),
    (
        "t_hello_no_auth_no_resume",
        "f3537920889aaba1328d62cf96faecd7df3adcd3a9a507f4812005591b200eac",
    ),
    (
        "t_pair_approve",
        "5e059704665df6530b27b0a93dd45dd3eae66dabe74e6a42df26d2e86d32082e",
    ),
    (
        "t_pair_claim",
        "18ba2aaf0a24dba2d9b050c29f7df8f61c0ffbd9a96aa3e2b07f5f21133c649b",
    ),
    (
        "t_pair_initiate",
        "80167dea2153ef6ba73d2c2c39a62ee7f6c426c68707f9e471739bd54e72af9f",
    ),
    (
        "t_ping",
        "8f5db92cfe2dbb6999d96088eba73b306d85b8743079e24f1bbdbc60400ea17f",
    ),
    (
        "t_publish",
        "9beb3dd603a05a9573fa73ebb0e83927406bbfcbdf1a78986c1fc5a50b8a7278",
    ),
    (
        "t_publish_minimal",
        "028a18cdb1dee92d2f9f6605c4ce9a82744bbdb727d6c380f35d3538e57bfa64",
    ),
    (
        "t_roster_named",
        "3abf03c48f57e9205ac49d4ba6d75bdaf2b8b52830c93cc9a10eb228634ddedf",
    ),
    (
        "t_roster_whole",
        "78071e5e81b204b1720c478aac5dac6c604b1ad1885adf04a5b81e77a2e4b618",
    ),
    (
        "t_subscribe",
        "1d91d138d93f644a86f342720cfa889713d019008857c2f463ab6c03e795395e",
    ),
    (
        "t_unsubscribe",
        "3ccfc7555cf69a7180c3ddeb6ea38897c7b5f9ec99cc7c650c2d0156f40a25df",
    ),
    (
        "t_version",
        "445bd52e63e2da3128b9c9dd10c5f2546f766c18d2243f94e31ee141b2028466",
    ),
];

/// The corpus is byte-for-byte what was vendored from message-kit.
#[test]
fn the_corpus_matches_its_pinned_hashes() {
    use sha2::{Digest, Sha256};

    assert_eq!(
        PINNED_SHA256.len(),
        CORPUS.len(),
        "the pin table and CORPUS disagree on how many vectors exist"
    );

    let mut drifted = Vec::new();

    for (name, expected) in PINNED_SHA256 {
        let actual = hex::encode(Sha256::digest(read_golden(name)));
        if actual != *expected {
            drifted.push(format!(
                "  {name}:\n    pinned: {expected}\n    actual: {actual}"
            ));
        }
    }

    assert!(
        drifted.is_empty(),
        "THE GOLDEN CORPUS MOVED — {} of {} vectors no longer match their pinned hash.\n\
         A golden byte moving is a wire change, not a test to re-bless: it needs a\n\
         the maintainer ruling and a coordinated bump. If message-kit's corpus\n\
         legitimately changed upstream, re-vendor and update these hashes in the same\n\
         commit so both moves are visible together.\n{}",
        drifted.len(),
        PINNED_SHA256.len(),
        drifted.join("\n"),
    );
}

/// The frame ceiling this crate enforces is the one message-kit defines —
/// a single constant, not two that can drift apart.
#[test]
fn the_frame_ceiling_is_one_mib() {
    assert_eq!(MAX_ENVELOPE_BYTES, 1 << 20);
}
