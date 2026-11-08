// The slice of `SharedPreferences` the session needs, as an interface.
//
// The session persists its credentials, the pairing seeds and the E1 household
// content key through this. The host adapts whatever it already has
// (`SharedPreferences`, App Context Kit's settings, a keychain wrapper) in a
// few lines. FOUR of the values the session stores here are secrets (bearer
// token, the two seeds, the content key): [kFabricSecretKeys] names them. A host
// must back those with the platform's secret store (Keychain, Keystore,
// libsecret) and not with plain preferences, which are an unencrypted file on
// every desktop platform. The rest (hub URL, device id, key id, epoch and
// timestamps) is not secret. [InMemoryKeyValueStore] is for tests only.

/// Keys the session reads and writes. Kept here so a host that migrates its
/// storage knows every name.
abstract final class FabricPrefKeys {
  static const String hubUrl = 'hub_url';
  static const String bearerToken = 'bearer_token';
  static const String deviceId = 'device_id';
  static const String identitySeedHex = 'identity_seed_hex';
  static const String sealingKeypairSeedHex = 'sealing_keypair_seed_hex';
  static const String householdContentKeyHex = 'household_content_key_hex';
  static const String householdContentKeyIdHex = 'household_content_key_id_hex';
  static const String householdContentKeyEpoch = 'household_content_key_epoch';
  static const String householdContentKeyObtainedMs =
      'household_content_key_obtained_ms';
  static const String householdContentKeyCreatedMs =
      'household_content_key_created_ms';
}

/// The keys whose values are secrets. A [FabricKeyValueStore] must keep these in
/// the platform's secret store, never in plain preferences, never in a second
/// store as well (a secret has one home), and never in a log.
///
/// Not secret, and so free to live in ordinary preferences: [FabricPrefKeys.hubUrl],
/// [FabricPrefKeys.deviceId], [FabricPrefKeys.householdContentKeyIdHex] (an
/// identifier of the key, not the key), the epoch and the two timestamps.
const Set<String> kFabricSecretKeys = {
  FabricPrefKeys.bearerToken,
  FabricPrefKeys.identitySeedHex,
  FabricPrefKeys.sealingKeypairSeedHex,
  FabricPrefKeys.householdContentKeyHex,
};

abstract interface class FabricKeyValueStore {
  String? getString(String key);
  int? getInt(String key);
  Future<void> setString(String key, String value);
  Future<void> remove(String key);
}

/// A [FabricKeyValueStore] that keeps everything in memory.
class InMemoryKeyValueStore implements FabricKeyValueStore {
  InMemoryKeyValueStore([Map<String, Object>? initial])
      : values = {...?initial};

  final Map<String, Object> values;

  @override
  String? getString(String key) {
    final v = values[key];
    return v is String ? v : null;
  }

  @override
  int? getInt(String key) {
    final v = values[key];
    return v is int ? v : null;
  }

  @override
  Future<void> setString(String key, String value) async {
    values[key] = value;
  }

  @override
  Future<void> remove(String key) async {
    values.remove(key);
  }
}
