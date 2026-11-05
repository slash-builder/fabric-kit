// Unit tests for E1PublishGate and E1DeliveryGate (QR-141, QR-142)
//
// Validates:
// - E1PublishGate state transitions during key lifecycle
// - E1DeliveryGate format validation
// - Integration with AppState key lifecycle

import 'package:test/test.dart';
import 'package:fabric_kit_dart/fabric_kit_dart.dart';

void main() {
  group('E1PublishGate Key Lifecycle', () {
    test('canEncrypt blocked in keyPending state', () {
      final gate = E1PublishGate.fromAppState(
        keyState: 'keyPending',
        hasKey: false,
      );

      expect(gate.canEncrypt, isFalse);
      expect(gate.keyState, equals('keyPending'));
    });

    test('canEncrypt allowed in keyResolved state with key', () {
      final gate = E1PublishGate.fromAppState(
        keyState: 'keyResolved',
        hasKey: true,
      );

      expect(gate.canEncrypt, isTrue);
      expect(gate.keyState, equals('keyResolved'));
    });

    test('canEncrypt blocked in keyResolved if no key present', () {
      final gate = E1PublishGate.fromAppState(
        keyState: 'keyResolved',
        hasKey: false,
      );

      expect(gate.canEncrypt, isFalse);
    });

    test('canEncrypt blocked in keyExpired state', () {
      final gate = E1PublishGate.fromAppState(
        keyState: 'keyExpired',
        hasKey: true,
      );

      expect(gate.canEncrypt, isFalse);
      expect(gate.keyState, equals('keyExpired'));
    });

    test('Key obtained timestamp is set when available', () {
      final gate = E1PublishGate.fromAppState(
        keyState: 'keyResolved',
        hasKey: true,
      );

      expect(gate.keyObtainedAt, isNotNull);
    });

    test('Key obtained timestamp is null when no key', () {
      final gate = E1PublishGate.fromAppState(
        keyState: 'keyPending',
        hasKey: false,
      );

      expect(gate.keyObtainedAt, isNull);
    });

    test('Gate state transitions during key rotation', () {
      // Initial: resolving key
      var gate = E1PublishGate.fromAppState(
        keyState: 'keyPending',
        hasKey: false,
      );
      expect(gate.canEncrypt, isFalse);

      // Key resolved
      gate = E1PublishGate.fromAppState(
        keyState: 'keyResolved',
        hasKey: true,
      );
      expect(gate.canEncrypt, isTrue);

      // Rotation initiated (pending new key)
      gate = E1PublishGate.fromAppState(
        keyState: 'keyPending',
        hasKey: false,
      );
      expect(gate.canEncrypt, isFalse);

      // New key resolved
      gate = E1PublishGate.fromAppState(
        keyState: 'keyResolved',
        hasKey: true,
      );
      expect(gate.canEncrypt, isTrue);
    });
  });

  group('E1DeliveryGate Format Validation', () {
    test('accepts plaintext deliveries', () {
      final gate = E1DeliveryGate.validate(
        payloadType: 'text',
        bytes: List.filled(50, 0),
      );

      expect(gate.canDecrypt, isTrue);
      expect(gate.blockReason, isNull);
    });

    test('accepts encrypted text deliveries', () {
      final gate = E1DeliveryGate.validate(
        payloadType: 'text/encrypted+mock',
        bytes: List.filled(50, 0),
      );

      expect(gate.canDecrypt, isTrue);
      expect(gate.blockReason, isNull);
    });

    test('rejects non-text payload types', () {
      final gate = E1DeliveryGate.validate(
        payloadType: 'binary/file',
        bytes: List.filled(50, 0),
      );

      expect(gate.canDecrypt, isFalse);
      expect(gate.blockReason, contains('unsupported'));
    });

    test('accepts null payload type (assumes plaintext)', () {
      final gate = E1DeliveryGate.validate(
        payloadType: null,
        bytes: List.filled(50, 0),
      );

      expect(gate.canDecrypt, isTrue);
      expect(gate.blockReason, isNull);
    });

    test('rejects ciphertext too short to decrypt', () {
      final gate = E1DeliveryGate.validate(
        payloadType: 'text/encrypted+mock',
        bytes: List.filled(20, 0), // Minimum is 33 bytes
      );

      expect(gate.canDecrypt, isFalse);
      expect(gate.blockReason, contains('too short'));
    });

    test('accepts minimum-size ciphertext', () {
      // Minimum: IV (16) + ciphertext (1+) + tag (16) = 33 bytes
      final gate = E1DeliveryGate.validate(
        payloadType: 'text/encrypted+mock',
        bytes: List.filled(33, 0),
      );

      expect(gate.canDecrypt, isTrue);
      expect(gate.blockReason, isNull);
    });

    test('large ciphertext is accepted', () {
      final gate = E1DeliveryGate.validate(
        payloadType: 'text/encrypted+mock',
        bytes: List.filled(65536, 0), // 64KB
      );

      expect(gate.canDecrypt, isTrue);
    });

    test('text payload with various MIME types', () {
      final variants = [
        'text',
        'text/plain',
        'text/encrypted',
        'text/encrypted+mock',
      ];

      for (final type in variants) {
        final gate = E1DeliveryGate.validate(
          payloadType: type,
          bytes: List.filled(50, 0),
        );
        expect(gate.canDecrypt, isTrue, reason: 'Failed for $type');
      }
    });

    test('non-text payload types rejected', () {
      final rejectedTypes = [
        'binary/octet-stream',
        'image/png',
        'application/json',
        'qr.view/patch',
        'unknown/type',
      ];

      for (final type in rejectedTypes) {
        final gate = E1DeliveryGate.validate(
          payloadType: type,
          bytes: List.filled(50, 0),
        );
        expect(gate.canDecrypt, isFalse, reason: 'Should reject $type');
        expect(gate.blockReason, isNotNull);
      }
    });
  });

  group('E1Gates Integration with AppState', () {
    test('publish gate reflects key state transitions', () {
      // Initial state: key pending
      var gate = E1PublishGate.fromAppState(
        keyState: 'keyPending',
        hasKey: false,
      );
      expect(gate.canEncrypt, isFalse);

      // Key resolved
      gate = E1PublishGate.fromAppState(
        keyState: 'keyResolved',
        hasKey: true,
      );
      expect(gate.canEncrypt, isTrue);

      // Key rotated (back to pending)
      gate = E1PublishGate.fromAppState(
        keyState: 'keyPending',
        hasKey: false,
      );
      expect(gate.canEncrypt, isFalse);

      // New key resolved
      gate = E1PublishGate.fromAppState(
        keyState: 'keyResolved',
        hasKey: true,
      );
      expect(gate.canEncrypt, isTrue);
    });

    test('delivery gate validates encrypted messages', () {
      // Simulate receiving encrypted message
      const payloadType = 'text/encrypted+mock';
      final bytes = List.filled(100, 0); // Large enough ciphertext

      final gate = E1DeliveryGate.validate(
        payloadType: payloadType,
        bytes: bytes,
      );

      expect(gate.canDecrypt, isTrue);
    });

    test('delivery gate blocks malformed encrypted messages', () {
      // Too short to be valid ciphertext
      const payloadType = 'text/encrypted+mock';
      final bytes = List.filled(5, 0); // Too small

      final gate = E1DeliveryGate.validate(
        payloadType: payloadType,
        bytes: bytes,
      );

      expect(gate.canDecrypt, isFalse);
      expect(gate.blockReason, contains('too short'));
    });
  });

  group('E1Gate Error Scenarios', () {
    test('publish gate handles null key state gracefully', () {
      // Should not crash with null state
      expect(
        () => E1PublishGate.fromAppState(
          keyState: 'unknown',
          hasKey: false,
        ),
        isNotNull,
      );
    });

    test('delivery gate handles empty bytes', () {
      final gate = E1DeliveryGate.validate(
        payloadType: 'text/encrypted+mock',
        bytes: [],
      );

      expect(gate.canDecrypt, isFalse);
      expect(gate.blockReason, isNotNull);
    });

    test('delivery gate handles very large ciphertext', () {
      // Should handle large messages without issues
      final gate = E1DeliveryGate.validate(
        payloadType: 'text/encrypted+mock',
        bytes: List.filled(1000000, 0), // 1MB
      );

      expect(gate.canDecrypt, isTrue);
    });
  });
}
