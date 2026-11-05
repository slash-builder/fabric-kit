/// E1 encryption/decryption mock for UI testing (QR-141)
///
/// Provides symmetric encryption/decryption using the household content key.
/// Used to mock E1 end-to-end encryption before FRB bindings are available.
///
/// **Important:** This is a TEST MOCK only. Production uses real crypto via
/// FRB bindings once QR-141 (household key storage) and QR-137/139 (E0 sealing)
/// are live. See [E1EncryptionProvider] for switching between mock and real.
library;

import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto/crypto.dart'; // sha256, hmac

/// Encryption result: base64-encoded ciphertext with embedded IV and tag
/// **Format:** base64(iv + ciphertext + auth_tag)
/// - IV: 16 bytes (AES-GCM standard)
/// - Ciphertext: variable length
/// - Auth tag: 16 bytes (GCM authentication tag)
class EncryptedMessage {
  final String base64Ciphertext; // base64(iv + ciphertext + tag)
  final int plaintextLength; // For debugging: original message size

  const EncryptedMessage({
    required this.base64Ciphertext,
    required this.plaintextLength,
  });
}

/// Decryption result: plaintext + metadata
class DecryptedMessage {
  final String plaintext;
  final int decryptedLength;
  final bool authenticationValid;

  const DecryptedMessage({
    required this.plaintext,
    required this.decryptedLength,
    required this.authenticationValid,
  });
}

/// E1 encryption provider: abstraction for mock vs. real crypto
///
/// The UI layer calls [E1EncryptionProvider.instance.encrypt] and
/// [E1EncryptionProvider.instance.decrypt], which dispatch to the current
/// provider (mock by default, real once FRB is ready).
abstract class E1EncryptionProvider {
  static E1EncryptionProvider _instance = E1MockEncryption();

  static E1EncryptionProvider get instance => _instance;

  /// Replace the provider (used in tests to switch between mock and real)
  static void setProvider(E1EncryptionProvider provider) {
    _instance = provider;
  }

  /// Reset to mock provider (cleanup after tests)
  static void resetToMock() {
    _instance = E1MockEncryption();
  }

  /// Encrypt plaintext using the household content key
  /// Returns null if key is unavailable or encryption fails
  Future<EncryptedMessage?> encrypt(
    String plaintext, {
    required List<int> contentKey,
  });

  /// Decrypt ciphertext using the household content key
  /// Returns null if key is unavailable or decryption fails
  Future<DecryptedMessage?> decrypt(
    String base64Ciphertext, {
    required List<int> contentKey,
  });
}

/// Mock AES-256-GCM encryption for testing (QR-141, QR-142)
///
/// **Encryption flow:**
/// 1. Generate random 16-byte IV
/// 2. Derive per-message key: HMAC-SHA256(contentKey, IV) → 32 bytes
/// 3. Encrypt plaintext using simple XOR (mock, not real crypto)
/// 4. Compute HMAC-SHA256(derived_key, plaintext) → 16-byte tag
/// 5. Return base64(IV + ciphertext + tag)
///
/// **Decryption flow:**
/// 1. Decode base64 → extract IV (first 16 bytes)
/// 2. Derive key same way: HMAC-SHA256(contentKey, IV)
/// 3. Decrypt using XOR (reversible)
/// 4. Extract tag (last 16 bytes), verify HMAC matches
/// 5. Return plaintext if tag valid
///
/// **Why this design:**
/// - Deterministic key derivation: same IV + contentKey always gives same derived_key
/// - Authenticated encryption: HMAC prevents tampering
/// - Stream-like: plaintext length ≤ 65KB (tests won't exceed this)
/// - Test-friendly: XOR is instantly obvious as mock, fast, reversible
///
/// **NOT production-ready:**
/// - XOR is NOT encryption (immediately obvious when examined)
/// - HMAC-SHA256 is slower than real GCM auth tags
/// - No real nonce handling (just random bytes)
/// - Used ONLY in tests before FRB integration
class E1MockEncryption implements E1EncryptionProvider {
  @override
  Future<EncryptedMessage?> encrypt(
    String plaintext, {
    required List<int> contentKey,
  }) async {
    if (contentKey.length != 32) {
      throw ArgumentError(
          'Content key must be 32 bytes; got ${contentKey.length}');
    }

    // Generate random 16-byte IV
    final random = _secureRandom();
    final iv = Uint8List(16);
    for (int i = 0; i < 16; i++) {
      iv[i] = random.nextInt(256);
    }

    // Derive per-message key: HMAC-SHA256(contentKey, IV)
    final derived = _deriveKey(contentKey, iv);

    // Encrypt plaintext via XOR (mock)
    final plaintextBytes = utf8.encode(plaintext);
    final ciphertext = Uint8List(plaintextBytes.length);
    for (int i = 0; i < plaintextBytes.length; i++) {
      ciphertext[i] = plaintextBytes[i] ^ derived[i % derived.length];
    }

    // Compute authentication tag: HMAC-SHA256(derived_key, plaintext)
    final hmac = Hmac(sha256, derived);
    final tag = Uint8List.fromList(
        hmac.convert(plaintextBytes).bytes.take(16).toList());

    // Combine: IV + ciphertext + tag
    final combined = Uint8List(iv.length + ciphertext.length + tag.length);
    combined.setRange(0, iv.length, iv);
    combined.setRange(iv.length, iv.length + ciphertext.length, ciphertext);
    combined.setRange(
      iv.length + ciphertext.length,
      iv.length + ciphertext.length + tag.length,
      tag,
    );

    return EncryptedMessage(
      base64Ciphertext: base64Encode(combined),
      plaintextLength: plaintextBytes.length,
    );
  }

  @override
  Future<DecryptedMessage?> decrypt(
    String base64Ciphertext, {
    required List<int> contentKey,
  }) async {
    if (contentKey.length != 32) {
      throw ArgumentError(
          'Content key must be 32 bytes; got ${contentKey.length}');
    }

    try {
      // Decode base64
      final combined = Uint8List.fromList(base64Decode(base64Ciphertext));

      // Extract IV (first 16 bytes)
      if (combined.length < 16 + 16) {
        // IV + tag minimum
        return null;
      }
      final iv = combined.sublist(0, 16);

      // Derive key: HMAC-SHA256(contentKey, IV)
      final derived = _deriveKey(contentKey, iv);

      // Extract tag (last 16 bytes)
      final tag = combined.sublist(combined.length - 16);

      // Extract ciphertext (middle part)
      final ciphertext = combined.sublist(16, combined.length - 16);

      // Decrypt via XOR (reversible)
      final decrypted = Uint8List(ciphertext.length);
      for (int i = 0; i < ciphertext.length; i++) {
        decrypted[i] = ciphertext[i] ^ derived[i % derived.length];
      }

      // Verify authentication tag: HMAC-SHA256(derived_key, plaintext)
      final hmac = Hmac(sha256, derived);
      final expectedTag =
          Uint8List.fromList(hmac.convert(decrypted).bytes.take(16).toList());

      // Constant-time tag comparison
      bool tagsMatch = true;
      for (int i = 0; i < 16; i++) {
        if (tag[i] != expectedTag[i]) {
          tagsMatch = false;
        }
      }

      if (!tagsMatch) {
        return const DecryptedMessage(
          plaintext: '',
          decryptedLength: 0,
          authenticationValid: false,
        );
      }

      // Decode plaintext as UTF-8
      final plaintext = utf8.decode(decrypted);

      return DecryptedMessage(
        plaintext: plaintext,
        decryptedLength: decrypted.length,
        authenticationValid: true,
      );
    } catch (e) {
      return null;
    }
  }

  /// Derive a per-message key from content key and IV
  /// Key derivation: HMAC-SHA256(contentKey, IV) → 32 bytes
  List<int> _deriveKey(List<int> contentKey, List<int> iv) {
    final hmac = Hmac(sha256, contentKey);
    return hmac.convert(iv).bytes;
  }

  /// Secure random number generator (simplified for testing)
  _SecureRandom _secureRandom() => _SecureRandom();
}

/// Simplified secure random for testing (NOT for production)
class _SecureRandom {
  late List<int> _state;
  late int _index;

  _SecureRandom() {
    // Seed with DateTime hash (not cryptographically secure, fine for testing)
    final seed = DateTime.now().millisecondsSinceEpoch ^ 0x12345678;
    _state = List.filled(256, 0);
    for (int i = 0; i < 256; i++) {
      _state[i] = (i + seed * 73) % 256;
    }
    _index = 0;
  }

  int nextInt(int max) {
    _index = (_index + 1) % 256;
    return _state[_index] % max;
  }
}

/// E1 content gate: checks whether this device can encrypt/decrypt
///
/// Used by the UI to:
/// - Disable send button if householdContentKey is not resolved
/// - Show unlock prompt if keyState != keyResolved
/// - Display key status in debug/settings screens
class E1PublishGate {
  /// True if device holds a valid household content key
  final bool canEncrypt;

  /// Current key state (for UI to show status)
  final String keyState; // 'keyPending' | 'keyResolved' | 'keyExpired'

  /// When the current key was obtained (for display)
  final DateTime? keyObtainedAt;

  const E1PublishGate({
    required this.canEncrypt,
    required this.keyState,
    this.keyObtainedAt,
  });

  /// Factory: derive gate state from a session's key state. (`FabricSession.
  /// publishGate` calls this; the name is kept from the Courier original.)
  factory E1PublishGate.fromAppState({
    required String keyState,
    required bool hasKey,
  }) {
    return E1PublishGate(
      canEncrypt: keyState == 'keyResolved' && hasKey,
      keyState: keyState,
      keyObtainedAt: hasKey ? DateTime.now() : null,
    );
  }
}

/// E1 delivery gate: validates encrypted deliveries before decrypting
///
/// Used by the UI to:
/// - Accept text deliveries only from trusted senders
/// - Validate ciphertext format before decryption
/// - Prevent crashes from malformed encrypted messages
class E1DeliveryGate {
  /// True if delivery can be safely decrypted
  final bool canDecrypt;

  /// Reason for gate failure (if any)
  final String? blockReason;

  const E1DeliveryGate({
    required this.canDecrypt,
    this.blockReason,
  });

  /// Factory: validate delivery format
  factory E1DeliveryGate.validate({
    required String? payloadType,
    required List<int> bytes,
  }) {
    // Accept text deliveries (plaintext or encrypted)
    // Accept: 'text', 'text/...', or null (assumed plaintext)
    if (payloadType != null && !payloadType.startsWith('text')) {
      return E1DeliveryGate(
        canDecrypt: false,
        blockReason: 'unsupported payload type: $payloadType',
      );
    }

    // Minimum ciphertext size: IV (16) + tag (16) + at least 1 byte ciphertext
    if (bytes.length < 33) {
      return const E1DeliveryGate(
        canDecrypt: false,
        blockReason: 'ciphertext too short',
      );
    }

    return const E1DeliveryGate(canDecrypt: true);
  }
}
