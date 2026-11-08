//! E1 end-to-end encryption Dart-side wrapper (QR-141).
//!
//! Thin Dart-friendly facade over the bridge's `publishEncrypted` and
//! `decryptDeliveryIfSealed` (fabric-kit's `publish_encrypted` /
//! `Subscription::decrypt_if_sealed`), which handle XChaCha20-Poly1305
//! encryption and P22 sentinel enforcement. No crypto logic lives here: this
//! only adapts the [FabricLink] / [FabricBridge] calls into the shape
//! [FabricSession] wants.
//!
//! Moved from Courier `lib/src/e1_crypto.dart`. The `Courier` and
//! `DeliveryEvent` bridge types became [FabricLink] and [FabricDelivery].

import 'dart:typed_data';

import 'bridge.dart';

/// E1 crypto operations (QR-141).
///
/// Both methods require the household content key (from
/// `FabricSession.householdContentKey`) and are only meaningful when
/// `FabricSession.keyState == KeyState.keyResolved` — callers are responsible
/// for that check (P11); neither method enforces it itself.
abstract class E1Crypto {
  /// Encrypt `plaintext` with the household content key and publish it,
  /// sealed, to `topic` ([FabricLink.publishEncrypted]).
  ///
  /// **Arguments:**
  /// - `link`: the live connected client
  /// - `topic`: any topic valid under the hub's own grammar — sealing is a
  ///   payload-layer property, not a topic namespace (messaging-architect's
  ///   2026-08-19 topic-scope ruling); there is no `qr.view/`-prefix
  ///   requirement
  /// - `contentKey`: 32-byte household symmetric key
  /// - `keyId`: 16-byte key identifier, minted alongside the content key
  ///   (persisted in the frame header for epoch tracking; not consulted by
  ///   the receiver's decrypt — see [decryptIfSealed])
  /// - `plaintext`: the payload to encrypt
  ///
  /// **Proof obligations:**
  /// - P22: outer payload_type is always "qr.seal/box" (hardcoded by fabric-kit)
  /// - P11: caller is responsible for checking the key state before calling —
  ///   not enforced here
  ///
  /// **Throws:** an exception if encryption fails or the hub rejects the
  /// topic/publish.
  static Future<void> publishEncrypted({
    required FabricLink link,
    required String topic,
    required Uint8List contentKey,
    required Uint8List keyId,
    required Uint8List plaintext,
  }) =>
      link.publishEncrypted(
        topic: topic,
        contentKey: contentKey,
        keyId: keyId,
        plaintext: plaintext,
      );

  /// Decrypt `event` if it carries the P22 `qr.seal/box` sentinel
  /// ([FabricBridge.decryptDeliveryIfSealed]).
  ///
  /// The P22 check is entirely the Rust side's: this passes `event`'s own
  /// `payloadType` through unchanged rather than assuming a value, so a
  /// non-sealed delivery (any `payloadType` other than `"qr.seal/box"`) comes
  /// back unchanged, exactly mirroring `decrypt_if_sealed`'s pass-through
  /// branch.
  ///
  /// **Returns:** `event` unchanged if it wasn't sealed; otherwise a new
  /// [FabricDelivery] with `bytes` replaced by the decrypted plaintext.
  ///
  /// **Throws:** an exception if a sealed frame fails to decrypt (wrong key,
  /// tampered ciphertext, or wrong topic/sender — all bound into the AEAD's
  /// AAD). Callers that want fail-open-to-original-bytes behavior (a
  /// corrupted delivery must not crash the delivery feed) should catch this;
  /// [FabricSession] does.
  static Future<FabricDelivery> decryptIfSealed({
    required FabricBridge bridge,
    required FabricDelivery event,
    required Uint8List contentKey,
  }) async {
    final result = await bridge.decryptDeliveryIfSealed(
      topic: event.topic,
      senderDeviceId: event.senderDeviceId,
      payloadType: event.payloadType,
      payload: event.bytes,
      contentKey: contentKey,
    );
    if (!result.wasSealed) return event;
    return event.copyWith(bytes: result.payload);
  }
}
