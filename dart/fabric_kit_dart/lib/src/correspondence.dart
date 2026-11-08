// What counts as human correspondence in the delivery stream.
//
// Carved from Courier `lib/state.dart` lines 343-456 (block `st-correspondence`,
// assigned to the shell in the parts map). It moves here because
// [FabricSession.connect] filters every delivery through it. Declarations are
// the ones 07's branch (`lib/state/correspondence.dart`) already extracted,
// with `DeliveryEvent` replaced by [FabricDelivery].

import 'dart:convert';

import 'bridge.dart';

/// Payload-type tokens that count as real human correspondence
/// (messaging-architect ruling on DJ's Messages/frames-commingling report,
/// 2026-09-06 — `dlockamy/context:projects/quickring.md`, search
/// "isCorrespondence"). `qr.msg/text` is the canonical token this ruling
/// mints (following the existing `qr.<family>/<verb>` grammar alongside
/// `qr.view/*` and `qr.seal/box`); `text` and `text/plain` are accepted
/// legacy aliases only — see `FabricDelivery.payloadType`'s own doc comment
/// ("text") and `src/data/e1_encryption_mock.dart`'s `startsWith('text')`
/// gate. Consulted only by [isCorrespondence] — never grown ad hoc
/// elsewhere; a new correspondence type is a deliberate protocol-ownership
/// call (messaging-architect's), not a Dart-side addition.
const _kCorrespondencePayloadTypes = {'qr.msg/text', 'text', 'text/plain'};

/// Resolves [event]'s *effective* payload type for the purpose of
/// [isCorrespondence] — the kind Courier should actually reason about,
/// as opposed to the literal wire `payloadType` field. Three cases, in
/// order, per the ruling cited on [_kCorrespondencePayloadTypes]:
///
/// - `null` -> `'qr.msg/text'` (a legacy plaintext send that never set a
///   type at all).
/// - `'qr.seal/box'` -> P22's sentinel, stamped unconditionally by
///   `FabricClient::publish_encrypted` on every sealed frame specifically
///   to deny the hub any traffic-class analysis, and passed through
///   unchanged by `_decryptIfSealed`/`E1Crypto.decryptIfSealed` even after
///   a successful decrypt. The real fix is `encryption.md` §6.5 / Q3(D4)'s
///   inner `payload_type` (`flags` bit 0, `FLAG_INNER_PAYLOAD_TYPE` in
///   `fabric-kit/src/payload.rs`) — but that bit is not implemented yet
///   (`encode_frame` always emits `flags = 0` today; confirmed against
///   `payload.rs`'s own module doc, "deliberately not implemented here").
///   Until it lands, this falls back to `'qr.msg/text'`. **That fallback is
///   correct for the current population and only for it**: `publishText`
///   is the only sealed publisher anywhere in this codebase, and every
///   machine publisher (`publishTyped`, the gateway) is currently
///   unsealed — so every sealed delivery today genuinely is a human text
///   message. This is a time-boxed bridge tied to Q3/D4, not a rule: once
///   inner-type tagging is universal (the ruling's Tier 2), this branch
///   should read the real inner type instead of assuming, and this comment
///   should go with it.
/// - anything else -> `event.payloadType` verbatim.
String effectivePayloadType(FabricDelivery event) {
  final type = event.payloadType;
  if (type == null) return 'qr.msg/text';
  if (type == 'qr.seal/box') {
    // TODO(Q3/D4): once fabric-kit's inner payload_type (flags bit 0) is
    // real, read it here instead of assuming 'qr.msg/text'.
    return 'qr.msg/text';
  }
  return type;
}

/// The enforcement point for the studio's locked "wire traffic is frames,
/// never messages" rule — messaging-architect ruling, 2026-09-06 (see
/// [_kCorrespondencePayloadTypes]'s doc comment for the citation). This is
/// the ONLY place that rule becomes code; [FabricSession.connect] is its only
/// caller in production.
///
/// **Allow-list, never a deny-list**: [event] counts as correspondence
/// iff its [effectivePayloadType] is one of the three text tokens in
/// [_kCorrespondencePayloadTypes]. Every `qr.*` state/control frame
/// (`qr.view/patch`, `qr.view/invoke`, ...) and every unrecognized or
/// future payload type defaults to NOT correspondence. A deny-list here
/// would let the next machine payload type someone adds leak straight back
/// into Messages the moment it ships — exactly the failure DJ hit live on
/// 2026-09-06 (a raw Jellyfin session JSON blob rendered as a chat bubble).
/// A new correspondence type is added here deliberately, by
/// messaging-architect, not discovered by omission.
///
/// Also rejects a body that isn't valid UTF-8: `_decryptIfSealed`
/// deliberately fails open to the original ciphertext bytes on a decrypt
/// failure (wrong key, tampered frame) rather than dropping the delivery,
/// so an undecryptable sealed frame can otherwise reach
/// `messages_screen.dart`'s `utf8.decode(d.bytes)` as raw binary and crash
/// the screen. Rejecting it here — the one gate every delivery already
/// passes through — closes that without every text-rendering call site
/// needing its own `allowMalformed` guard.
bool isCorrespondence(FabricDelivery event) {
  if (!_kCorrespondencePayloadTypes.contains(effectivePayloadType(event))) {
    return false;
  }
  try {
    utf8.decode(event.bytes);
    return true;
  } on FormatException {
    return false;
  }
}
