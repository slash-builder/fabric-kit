// Connection state, E1 key lifecycle state and the key-id minter.
//
// Carved from Courier `lib/state.dart` lines 125-144 and 236-253 (blocks
// `st-conn-key-enums` and `st-keyid`), declarations unchanged except the
// minter's name.

import 'dart:math';

/// The hub the client talks to unless the user overrides it. Hard-wired to
/// Quickring production (`wss://` through Cloudflare to the shared ALB).
/// Courier `lib/state.dart` line 110 (`st-defaults`, a shell block) defined
/// this; it moves because [FabricSession.fromStore] needs a default.
const String kDefaultHubUrl = 'wss://ws.quickring.me/v1';

enum ConnState { disconnected, connecting, ready, error }

/// E1 household content key lifecycle state (QR-141).
///
/// Tracks whether this device holds a decrypted copy of the household's
/// shared content key. The key is needed to decrypt `qr.seal/box` frames.
///
/// **keyPending**: Wrapping/unwrap in progress. The device has fetched a
/// wrapped content key but has not yet unwrapped it to get plaintext.
/// Publishing is blocked (P11: KEY_PENDING state blocks publish).
///
/// **keyResolved**: Unwrap complete. This device holds the plaintext
/// household content key and can encrypt/decrypt household content.
/// Publishing is allowed.
///
/// **keyExpired**: Key has rotated (E3 future). The device's held key is
/// no longer current. Catch-up over expired epoch boundaries fails closed
/// (P13). New wrap is needed before new content can be decrypted.
enum KeyState { keyPending, keyResolved, keyExpired }

/// A fresh 16-byte E1 `key_id` (§3.5), [FabricSession.setKeyResolved]'s
/// default when the caller does not mint one itself.
///
/// Deliberately Dart's own `Random.secure()` (OS CSPRNG) rather than
/// `generateKeyId` over the bridge: a `key_id` is a public label, not a
/// secret, and this keeps the default path callable where the bridge is not
/// initialized (every unit test of this package).
List<int> newContentKeyId() {
  final random = Random.secure();
  return List<int>.generate(16, (_) => random.nextInt(256));
}
