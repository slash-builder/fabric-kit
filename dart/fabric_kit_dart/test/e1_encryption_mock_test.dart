// Unit tests for E1 encryption mock (QR-141)

import 'package:test/test.dart';
import 'package:fabric_kit_dart/fabric_kit_dart.dart';

void main() {
  group('E1MockEncryption', () {
    late E1MockEncryption encryption;
    late List<int> contentKey;

    setUpAll(() {
      // Use fixed key for deterministic tests
      contentKey = List.filled(32, 42); // 32-byte key
    });

    setUp(() {
      encryption = E1MockEncryption();
    });

    group('Encryption', () {
      test('encrypts plaintext to base64 ciphertext', () async {
        const plaintext = 'Hello, World!';

        final encrypted = await encryption.encrypt(
          plaintext,
          contentKey: contentKey,
        );

        expect(encrypted, isNotNull);
        expect(encrypted!.base64Ciphertext, isNotEmpty);
        expect(encrypted.plaintextLength, equals(plaintext.length));
      });

      test('rejects key with wrong size', () async {
        const plaintext = 'test';
        final wrongKey = List.filled(16, 42); // 16-byte key, not 32

        expect(
          () => encryption.encrypt(plaintext, contentKey: wrongKey),
          throwsA(isA<ArgumentError>()),
        );
      });

      test('multiple encryptions of same plaintext are decryptable', () async {
        const plaintext = 'test message';

        // Encrypt multiple times and verify each can be decrypted
        for (int i = 0; i < 3; i++) {
          final encrypted = await encryption.encrypt(
            plaintext,
            contentKey: contentKey,
          );
          expect(encrypted, isNotNull);

          // Verify it can be decrypted correctly
          final decrypted = await encryption.decrypt(
            encrypted!.base64Ciphertext,
            contentKey: contentKey,
          );
          expect(decrypted, isNotNull);
          expect(decrypted!.authenticationValid, isTrue);
          expect(decrypted.plaintext, equals(plaintext));
        }
      });

      test('encrypted message contains IV, ciphertext, and tag', () async {
        const plaintext = 'test';

        final encrypted = await encryption.encrypt(
          plaintext,
          contentKey: contentKey,
        );

        expect(encrypted, isNotNull);
        // Minimum size: IV (16) + ciphertext (≥1) + tag (16) = 33 bytes
        // After base64: ~44 characters
        expect(
          encrypted!.base64Ciphertext.length,
          greaterThan(40),
        );
      });

      test('handles empty plaintext', () async {
        const plaintext = '';

        final encrypted = await encryption.encrypt(
          plaintext,
          contentKey: contentKey,
        );

        expect(encrypted, isNotNull);
        expect(encrypted!.plaintextLength, equals(0));
      });

      test('handles long plaintext', () async {
        final plaintext = 'x' * 10000; // 10KB

        final encrypted = await encryption.encrypt(
          plaintext,
          contentKey: contentKey,
        );

        expect(encrypted, isNotNull);
        expect(encrypted!.plaintextLength, equals(10000));
      });

      test('handles UTF-8 text with emoji', () async {
        const plaintext = 'Hello 🏠 Quickring 🎯';

        final encrypted = await encryption.encrypt(
          plaintext,
          contentKey: contentKey,
        );

        expect(encrypted, isNotNull);
        expect(encrypted!.plaintextLength, greaterThan(0));
      });
    });

    group('Decryption', () {
      test('decrypts matching ciphertext correctly', () async {
        const plaintext = 'Secret message';

        final encrypted = await encryption.encrypt(
          plaintext,
          contentKey: contentKey,
        );
        expect(encrypted, isNotNull);

        final decrypted = await encryption.decrypt(
          encrypted!.base64Ciphertext,
          contentKey: contentKey,
        );

        expect(decrypted, isNotNull);
        expect(decrypted!.authenticationValid, isTrue);
        expect(decrypted.plaintext, equals(plaintext));
        expect(decrypted.decryptedLength, equals(plaintext.length));
      });

      test('rejects ciphertext with wrong key', () async {
        const plaintext = 'test';
        final wrongKey = List.filled(32, 99); // Different key

        final encrypted = await encryption.encrypt(
          plaintext,
          contentKey: contentKey,
        );
        expect(encrypted, isNotNull);

        final decrypted = await encryption.decrypt(
          encrypted!.base64Ciphertext,
          contentKey: wrongKey,
        );

        // Decryption succeeds (XOR is reversible) but auth tag fails
        expect(decrypted, isNotNull);
        expect(decrypted!.authenticationValid, isFalse);
      });

      test('rejects tampered ciphertext', () async {
        const plaintext = 'important';

        final encrypted = await encryption.encrypt(
          plaintext,
          contentKey: contentKey,
        );
        expect(encrypted, isNotNull);

        // Corrupt the base64: flip a bit in the middle
        // This is more reliable than character replacement
        final base64 = encrypted!.base64Ciphertext;
        final chars = base64.split('');
        // Replace middle character with something that will corrupt the ciphertext
        if (chars.length > 10) {
          chars[chars.length ~/ 2] =
              chars[chars.length ~/ 2] == 'A' ? 'Z' : 'A';
        }
        final corrupted = chars.join();

        final decrypted = await encryption.decrypt(
          corrupted,
          contentKey: contentKey,
        );

        // Either fails to decode, or auth tag is invalid
        expect(
          decrypted == null || !decrypted.authenticationValid,
          isTrue,
        );
      });

      test('rejects empty ciphertext', () async {
        final decrypted = await encryption.decrypt(
          '',
          contentKey: contentKey,
        );

        expect(decrypted, isNull);
      });

      test('rejects ciphertext that is too short', () async {
        // Less than IV (16) + tag (16)
        final decrypted = await encryption.decrypt(
          'YWJj', // "abc" in base64, only 3 bytes
          contentKey: contentKey,
        );

        expect(decrypted, isNull);
      });

      test('round-trip: encrypt then decrypt preserves plaintext', () async {
        const plaintext = 'The quick brown fox jumps over the lazy dog';

        final encrypted = await encryption.encrypt(
          plaintext,
          contentKey: contentKey,
        );
        expect(encrypted, isNotNull);

        final decrypted = await encryption.decrypt(
          encrypted!.base64Ciphertext,
          contentKey: contentKey,
        );

        expect(decrypted, isNotNull);
        expect(decrypted!.authenticationValid, isTrue);
        expect(decrypted.plaintext, equals(plaintext));
      });

      test('rejects key with wrong size', () async {
        const plaintext = 'test';
        final wrongKey = List.filled(16, 42); // 16-byte key, not 32

        final encrypted = await encryption.encrypt(
          plaintext,
          contentKey: contentKey,
        );
        expect(encrypted, isNotNull);

        expect(
          () => encryption.decrypt(encrypted!.base64Ciphertext,
              contentKey: wrongKey),
          throwsA(isA<ArgumentError>()),
        );
      });
    });

    group('Message integrity', () {
      test('authentication tag prevents silent corruption', () async {
        const plaintext = 'verified message';

        final encrypted = await encryption.encrypt(
          plaintext,
          contentKey: contentKey,
        );
        expect(encrypted, isNotNull);

        // Flip a bit in the ciphertext portion (middle of base64)
        final base64 = encrypted!.base64Ciphertext;
        final chars = base64.split('');
        chars[20] = chars[20] == 'A' ? 'B' : 'A';
        final corrupted = chars.join();

        final decrypted = await encryption.decrypt(
          corrupted,
          contentKey: contentKey,
        );

        // Should fail auth check
        expect(decrypted, isNotNull);
        expect(decrypted!.authenticationValid, isFalse);
      });

      test('different keys produce different ciphertexts for same plaintext',
          () async {
        const plaintext = 'test';
        final key1 = List.filled(32, 1);
        final key2 = List.filled(32, 2);

        final encrypted1 = await encryption.encrypt(
          plaintext,
          contentKey: key1,
        );
        final encrypted2 = await encryption.encrypt(
          plaintext,
          contentKey: key2,
        );

        expect(encrypted1!.base64Ciphertext,
            isNot(equals(encrypted2!.base64Ciphertext)));
      });
    });

    group('E1EncryptionProvider singleton', () {
      test('default provider is E1MockEncryption', () {
        expect(
          E1EncryptionProvider.instance,
          isA<E1MockEncryption>(),
        );
      });

      test('can replace provider', () {
        final customProvider = E1MockEncryption();
        E1EncryptionProvider.setProvider(customProvider);

        expect(E1EncryptionProvider.instance, same(customProvider));

        // Reset for other tests
        E1EncryptionProvider.resetToMock();
      });

      test('resetToMock restores default', () {
        final customProvider = E1MockEncryption();
        E1EncryptionProvider.setProvider(customProvider);
        E1EncryptionProvider.resetToMock();

        expect(E1EncryptionProvider.instance, isA<E1MockEncryption>());
      });
    });
  });

  group('E1PublishGate', () {
    test('canEncrypt true when keyResolved and hasKey', () {
      final gate = E1PublishGate.fromAppState(
        keyState: 'keyResolved',
        hasKey: true,
      );

      expect(gate.canEncrypt, isTrue);
    });

    test('canEncrypt false when keyPending', () {
      final gate = E1PublishGate.fromAppState(
        keyState: 'keyPending',
        hasKey: true,
      );

      expect(gate.canEncrypt, isFalse);
    });

    test('canEncrypt false when keyExpired', () {
      final gate = E1PublishGate.fromAppState(
        keyState: 'keyExpired',
        hasKey: true,
      );

      expect(gate.canEncrypt, isFalse);
    });

    test('canEncrypt false when hasKey is false', () {
      final gate = E1PublishGate.fromAppState(
        keyState: 'keyResolved',
        hasKey: false,
      );

      expect(gate.canEncrypt, isFalse);
    });
  });

  group('E1DeliveryGate', () {
    test('accepts text deliveries', () {
      final gate = E1DeliveryGate.validate(
        payloadType: 'text',
        bytes: List.filled(50, 0),
      );

      expect(gate.canDecrypt, isTrue);
    });

    test('accepts text/encrypted deliveries', () {
      final gate = E1DeliveryGate.validate(
        payloadType: 'text/encrypted+mock',
        bytes: List.filled(50, 0),
      );

      expect(gate.canDecrypt, isTrue);
    });

    test('rejects non-text deliveries', () {
      final gate = E1DeliveryGate.validate(
        payloadType: 'binary/file',
        bytes: List.filled(50, 0),
      );

      expect(gate.canDecrypt, isFalse);
      expect(gate.blockReason, contains('unsupported payload type'));
    });

    test('rejects ciphertext that is too short', () {
      final gate = E1DeliveryGate.validate(
        payloadType: 'text/encrypted',
        bytes: List.filled(20, 0), // Too short
      );

      expect(gate.canDecrypt, isFalse);
      expect(gate.blockReason, contains('too short'));
    });

    test('accepts minimum-size ciphertext', () {
      final gate = E1DeliveryGate.validate(
        payloadType: 'text/encrypted',
        bytes: List.filled(33, 0), // Minimum: IV (16) + tag (16) + 1 byte
      );

      expect(gate.canDecrypt, isTrue);
    });

    test('null payloadType is accepted (treats as plaintext)', () {
      final gate = E1DeliveryGate.validate(
        payloadType: null,
        bytes: List.filled(50, 0),
      );

      expect(gate.canDecrypt, isTrue);
    });
  });
}
