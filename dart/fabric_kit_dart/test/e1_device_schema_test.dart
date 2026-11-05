// Unit tests for E1 device schema and held key management

import 'package:test/test.dart';
import 'package:fabric_kit_dart/fabric_kit_dart.dart';

void main() {
  group('HeldKey', () {
    test('HeldKey validation: keyBytes must be 32 bytes', () {
      expect(
        () => HeldKey(
          keyId: 'key1',
          epoch: 0,
          keyBytes: List<int>.filled(31, 0), // Too short
          obtainedAtMs: 1000,
          createdAtMs: 1000,
        ),
        throwsA(isA<AssertionError>()),
      );
    });

    test('HeldKey validation: epoch must be non-negative', () {
      expect(
        () => HeldKey(
          keyId: 'key1',
          epoch: -1, // Invalid
          keyBytes: List<int>.filled(32, 0),
          obtainedAtMs: 1000,
          createdAtMs: 1000,
        ),
        throwsA(isA<AssertionError>()),
      );
    });

    test('HeldKey.isValidForDecrypt: current status is valid', () {
      final key = HeldKey(
        keyId: 'key1',
        epoch: 0,
        keyBytes: List<int>.filled(32, 42),
        status: 'current',
        obtainedAtMs: 1000,
        createdAtMs: 1000,
      );

      expect(key.isValidForDecrypt(), isTrue);
    });

    test('HeldKey.isValidForDecrypt: retiring status is valid', () {
      final key = HeldKey(
        keyId: 'key1',
        epoch: 0,
        keyBytes: List<int>.filled(32, 42),
        status: 'retiring',
        obtainedAtMs: 1000,
        createdAtMs: 1000,
      );

      expect(key.isValidForDecrypt(), isTrue);
    });

    test('HeldKey.isValidForDecrypt: expired status is invalid', () {
      final key = HeldKey(
        keyId: 'key1',
        epoch: 0,
        keyBytes: List<int>.filled(32, 42),
        status: 'expired',
        obtainedAtMs: 1000,
        createdAtMs: 1000,
      );

      expect(key.isValidForDecrypt(), isFalse);
    });

    test('HeldKey.isReadyForUse: no future constraint', () {
      final now = DateTime.now().millisecondsSinceEpoch;
      final key = HeldKey(
        keyId: 'key1',
        epoch: 0,
        keyBytes: List<int>.filled(32, 42),
        notBeforeUseMs: now - 1000, // In the past
        obtainedAtMs: 1000,
        createdAtMs: 1000,
      );

      expect(key.isReadyForUse(now), isTrue);
    });

    test('HeldKey.isReadyForUse: future constraint blocks', () {
      final now = DateTime.now().millisecondsSinceEpoch;
      final key = HeldKey(
        keyId: 'key1',
        epoch: 0,
        keyBytes: List<int>.filled(32, 42),
        notBeforeUseMs: now + 1000, // In the future
        obtainedAtMs: 1000,
        createdAtMs: 1000,
      );

      expect(key.isReadyForUse(now), isFalse);
    });

    test('HeldKey JSON serialization round-trip', () {
      final original = HeldKey(
        keyId: 'abc123',
        epoch: 5,
        keyBytes: List<int>.filled(32, 99),
        status: 'current',
        obtainedAtMs: 1234567890,
        createdAtMs: 1234567800,
      );

      final json = original.toJson();
      final restored = HeldKey.fromJson(json);

      expect(restored.keyId, equals(original.keyId));
      expect(restored.epoch, equals(original.epoch));
      expect(restored.keyBytes, equals(original.keyBytes));
      expect(restored.status, equals(original.status));
      expect(restored.obtainedAtMs, equals(original.obtainedAtMs));
      expect(restored.createdAtMs, equals(original.createdAtMs));
    });
  });

  group('E1DeviceSchema', () {
    late E1DeviceSchema schema;

    setUp(() {
      schema = E1DeviceSchema();
    });

    test('storeHeldKey adds key to schema', () {
      final key = HeldKey(
        keyId: 'key1',
        epoch: 0,
        keyBytes: List<int>.filled(32, 42),
        obtainedAtMs: 1000,
        createdAtMs: 1000,
      );

      schema.storeHeldKey(key);
      final retrieved = schema.getHeldKey('key1');

      expect(retrieved, isNotNull);
      expect(retrieved!.epoch, equals(0));
    });

    test('getHeldKey returns null for missing key', () {
      final retrieved = schema.getHeldKey('nonexistent');
      expect(retrieved, isNull);
    });

    test('getCurrentKey returns latest valid key', () {
      final key0 = HeldKey(
        keyId: 'key0',
        epoch: 0,
        keyBytes: List<int>.filled(32, 0),
        status: 'current',
        obtainedAtMs: 1000,
        createdAtMs: 1000,
      );
      final key1 = HeldKey(
        keyId: 'key1',
        epoch: 1,
        keyBytes: List<int>.filled(32, 1),
        status: 'current',
        obtainedAtMs: 2000,
        createdAtMs: 2000,
      );

      schema.storeHeldKey(key0);
      schema.storeHeldKey(key1);

      final current = schema.getCurrentKey();
      expect(current, isNotNull);
      expect(current!.epoch, equals(1)); // Latest epoch
    });

    test('getCurrentKey returns null when no valid keys', () {
      final expiredKey = HeldKey(
        keyId: 'key1',
        epoch: 0,
        keyBytes: List<int>.filled(32, 42),
        status: 'expired',
        obtainedAtMs: 1000,
        createdAtMs: 1000,
      );

      schema.storeHeldKey(expiredKey);
      final current = schema.getCurrentKey();
      expect(current, isNull);
    });

    test('getKeysByEpoch returns keys for specific epoch', () {
      final key0 = HeldKey(
        keyId: 'key0',
        epoch: 0,
        keyBytes: List<int>.filled(32, 0),
        obtainedAtMs: 1000,
        createdAtMs: 1000,
      );
      final key1 = HeldKey(
        keyId: 'key1',
        epoch: 1,
        keyBytes: List<int>.filled(32, 1),
        obtainedAtMs: 2000,
        createdAtMs: 2000,
      );

      schema.storeHeldKey(key0);
      schema.storeHeldKey(key1);

      final epoch0Keys = schema.getKeysByEpoch(0);
      expect(epoch0Keys.length, equals(1));
      expect(epoch0Keys[0].keyId, equals('key0'));

      final epoch1Keys = schema.getKeysByEpoch(1);
      expect(epoch1Keys.length, equals(1));
      expect(epoch1Keys[0].keyId, equals('key1'));
    });

    test('getAllKeys returns all stored keys', () {
      final key0 = HeldKey(
        keyId: 'key0',
        epoch: 0,
        keyBytes: List<int>.filled(32, 0),
        obtainedAtMs: 1000,
        createdAtMs: 1000,
      );
      final key1 = HeldKey(
        keyId: 'key1',
        epoch: 1,
        keyBytes: List<int>.filled(32, 1),
        obtainedAtMs: 2000,
        createdAtMs: 2000,
      );

      schema.storeHeldKey(key0);
      schema.storeHeldKey(key1);

      final allKeys = schema.getAllKeys();
      expect(allKeys.length, equals(2));
    });

    test('markKeyExpired changes status to expired', () {
      final key = HeldKey(
        keyId: 'key1',
        epoch: 0,
        keyBytes: List<int>.filled(32, 42),
        status: 'current',
        obtainedAtMs: 1000,
        createdAtMs: 1000,
      );

      schema.storeHeldKey(key);
      expect(schema.getHeldKey('key1')!.status, equals('current'));

      schema.markKeyExpired('key1');
      expect(schema.getHeldKey('key1')!.status, equals('expired'));
    });

    test('removeHeldKey removes key from schema', () {
      final key = HeldKey(
        keyId: 'key1',
        epoch: 0,
        keyBytes: List<int>.filled(32, 42),
        obtainedAtMs: 1000,
        createdAtMs: 1000,
      );

      schema.storeHeldKey(key);
      expect(schema.getHeldKey('key1'), isNotNull);

      schema.removeHeldKey('key1');
      expect(schema.getHeldKey('key1'), isNull);
    });

    test('holdsKeyForEpoch returns true for held key', () {
      final key = HeldKey(
        keyId: 'key1',
        epoch: 5,
        keyBytes: List<int>.filled(32, 42),
        obtainedAtMs: 1000,
        createdAtMs: 1000,
      );

      schema.storeHeldKey(key);
      expect(schema.holdsKeyForEpoch(5), isTrue);
      expect(schema.holdsKeyForEpoch(6), isFalse);
    });

    test('clearAll removes all keys', () {
      final key0 = HeldKey(
        keyId: 'key0',
        epoch: 0,
        keyBytes: List<int>.filled(32, 0),
        obtainedAtMs: 1000,
        createdAtMs: 1000,
      );
      final key1 = HeldKey(
        keyId: 'key1',
        epoch: 1,
        keyBytes: List<int>.filled(32, 1),
        obtainedAtMs: 2000,
        createdAtMs: 2000,
      );

      schema.storeHeldKey(key0);
      schema.storeHeldKey(key1);
      expect(schema.getAllKeys().length, equals(2));

      schema.clearAll();
      expect(schema.getAllKeys().length, equals(0));
    });

    test('Device holds multiple keys across epochs', () {
      // Simulate multi-epoch scenario
      for (int i = 0; i < 5; i++) {
        final key = HeldKey(
          keyId: 'key$i',
          epoch: i,
          keyBytes: List<int>.filled(32, i),
          status: i == 4 ? 'current' : 'retiring',
          obtainedAtMs: 1000 + (i * 1000),
          createdAtMs: 1000 + (i * 1000),
        );
        schema.storeHeldKey(key);
      }

      // Verify all epochs held
      expect(schema.getAllKeys().length, equals(5));
      for (int i = 0; i < 5; i++) {
        expect(schema.holdsKeyForEpoch(i), isTrue);
      }

      // Verify latest is current
      final latest = schema.getCurrentKey();
      expect(latest!.epoch, equals(4));
    });
  });
}
