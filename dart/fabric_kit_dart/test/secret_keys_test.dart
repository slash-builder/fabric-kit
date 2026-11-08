// kFabricSecretKeys names every key under which the session stores a secret, so a
// host can route exactly those to the platform's secret store. The test plays the
// session through every write path and checks that no secret value is ever stored
// under a key that is not listed.
import 'package:fabric_kit_dart/fabric_kit_dart.dart';
import 'package:fabric_kit_dart/testing.dart';
import 'package:test/test.dart';

class _Recording extends InMemoryKeyValueStore {
  final List<MapEntry<String, String>> written = [];

  @override
  Future<void> setString(String key, String value) {
    written.add(MapEntry(key, value));
    return super.setString(key, value);
  }
}

const _bearer = 'BEARER-SECRET-xyz';
final _identitySeed = 'ab' * 32;
final _sealingSeed = 'cd' * 32;

void main() {
  test('every secret the session persists is under a key in kFabricSecretKeys',
      () async {
    final store = _Recording();
    final session = FabricSession(
      bridge: FakeFabricBridge(),
      store: store,
      hubUrl: 'wss://hub.example',
      bearerToken: '',
      deviceId: 'dev-1',
    );
    await session.saveConfig(
        url: 'wss://hub.example', token: _bearer, device: 'dev-1');
    await session.saveIdentity(_identitySeed);
    await session.saveSealingKeypair(_sealingSeed);
    final contentKey = List<int>.generate(32, (i) => 0xE0 + (i % 16));
    await session.setKeyResolved(contentKey);

    final contentKeyHex =
        contentKey.map((b) => b.toRadixString(16).padLeft(2, '0')).join();
    final secrets = {_bearer, _identitySeed, _sealingSeed, contentKeyHex};

    // Every secret value was stored, and only under a listed key.
    for (final s in secrets) {
      final keys = [
        for (final w in store.written)
          if (w.value.contains(s)) w.key
      ];
      expect(keys, isNotEmpty, reason: 'a secret was not persisted at all');
      for (final k in keys) {
        expect(kFabricSecretKeys, contains(k),
            reason: 'a secret was stored under the unlisted key $k');
      }
    }
    // And every listed key was actually used for a secret.
    expect(
        {for (final w in store.written) w.key}.containsAll(kFabricSecretKeys),
        isTrue);
  });

  test('the secret keys are exactly four, and none is a plain setting', () {
    expect(kFabricSecretKeys, {
      FabricPrefKeys.bearerToken,
      FabricPrefKeys.identitySeedHex,
      FabricPrefKeys.sealingKeypairSeedHex,
      FabricPrefKeys.householdContentKeyHex,
    });
    for (final plain in [
      FabricPrefKeys.hubUrl,
      FabricPrefKeys.deviceId,
      FabricPrefKeys.householdContentKeyIdHex,
      FabricPrefKeys.householdContentKeyEpoch,
    ]) {
      expect(kFabricSecretKeys, isNot(contains(plain)));
    }
  });
}
