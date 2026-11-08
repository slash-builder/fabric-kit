// The Fabric session facade: one device's connection to the hub, its
// credentials and pairing seeds, its E1 household content key, and the stream
// of deliveries.
//
// Carved from Courier `lib/state.dart` (`AppState`), blocks `st-fields-session-
// keys`, `st-fields-connection`, `st-fields-keys-deliveries`, `st-key-state-
// methods`, `st-connect-publish`, `st-identity-pairing`, `st-open-stream`,
// `st-ticket-view` and `st-apply-pairing`, plus the session halves of
// `saveConfig` and `signOut` (block `st-saveconfig-signout`, which the map left
// in the shell). Behaviour is unchanged; the differences are the seams:
//
// - the flutter_rust_bridge calls go through [FabricBridge] / [FabricLink],
//   which the host implements;
// - persistence goes through [FabricKeyValueStore] instead of
//   `SharedPreferences`;
// - `print` became a [LogSink];
// - it is a [FabricNotifier], not a `ChangeNotifier`;
// - the gateway-controller and memberships work `connect` used to do inline
//   (set the gateway guard's account id, fetch memberships) is now two hooks,
//   [onSessionEstablished] and [onConnected], which `AppState` supplies;
// - the E1 device schema is per session, not a module-level singleton.

import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';

import 'package:meta/meta.dart';

import 'bridge.dart';
import 'connection.dart';
import 'correspondence.dart';
import 'e1_crypto.dart';
import 'e1_device_schema.dart';
import 'e1_encryption_mock.dart' show E1PublishGate;
import 'gateway_host_registry.dart';
import 'key_value_store.dart';
import 'log_sink.dart';
import 'mount_frame_store.dart';
import 'notifier.dart';

/// Replaces a publish for tests and scratch runs: returns an error string or
/// null on success. See [FabricSession.publishTyped].
typedef PublishOverride = Future<String?> Function(
    String payloadType, String body);

class FabricSession extends FabricNotifier {
  FabricSession({
    required FabricBridge bridge,
    required FabricKeyValueStore store,
    required this.hubUrl,
    required this.bearerToken,
    required this.deviceId,
    this.identitySeedHex,
    this.sealingKeypairSeedHex,
    MountFrameStore? frameStore,
    GatewayHostRegistry? gatewayHosts,
    E1DeviceSchema? deviceSchema,
    PublishOverride? publishOverride,
    this.onSessionEstablished,
    this.onConnected,
    LogSink? log,
  })  : _bridge = bridge,
        _store = store,
        _log = log ?? LogSink.silent,
        frameStore = frameStore ?? MountFrameStore(),
        gatewayHosts = gatewayHosts ?? GatewayHostRegistry(),
        e1DeviceSchema = deviceSchema ?? E1DeviceSchema(),
        _publishOverride = publishOverride;

  /// Builds a session from what a previous run persisted under
  /// [FabricPrefKeys]. [deviceIdOverride] wins over the stored id (Courier's
  /// `--dart-define=QR_DEVICE_ID`); when there is neither, a fresh `dev-...`
  /// id is minted and stored.
  factory FabricSession.fromStore({
    required FabricBridge bridge,
    required FabricKeyValueStore store,
    String deviceIdOverride = '',
    DateTime Function()? clock,
    MountFrameStore? frameStore,
    GatewayHostRegistry? gatewayHosts,
    E1DeviceSchema? deviceSchema,
    PublishOverride? publishOverride,
    void Function(FabricSessionInfo info)? onSessionEstablished,
    void Function()? onConnected,
    LogSink? log,
  }) {
    final storedDevice = store.getString(FabricPrefKeys.deviceId);
    final now = (clock ?? DateTime.now)();
    final deviceId = deviceIdOverride.isNotEmpty
        ? deviceIdOverride
        : (storedDevice ??
            'dev-${now.millisecondsSinceEpoch.toRadixString(36)}');
    if (storedDevice == null && deviceIdOverride.isEmpty) {
      // Fire and forget, as the original did: the id is also held in memory.
      store.setString(FabricPrefKeys.deviceId, deviceId);
    }
    return FabricSession(
      bridge: bridge,
      store: store,
      hubUrl: store.getString(FabricPrefKeys.hubUrl) ?? kDefaultHubUrl,
      // No default token: prod rejects `dev-token`, so a baked-in default
      // would only mislead. Users paste a real hub token.
      bearerToken: store.getString(FabricPrefKeys.bearerToken) ?? '',
      deviceId: deviceId,
      identitySeedHex: store.getString(FabricPrefKeys.identitySeedHex),
      sealingKeypairSeedHex:
          store.getString(FabricPrefKeys.sealingKeypairSeedHex),
      frameStore: frameStore,
      gatewayHosts: gatewayHosts,
      deviceSchema: deviceSchema,
      publishOverride: publishOverride,
      onSessionEstablished: onSessionEstablished,
      onConnected: onConnected,
      log: log,
    );
  }

  final FabricBridge _bridge;
  final FabricKeyValueStore _store;
  final LogSink _log;
  final PublishOverride? _publishOverride;

  /// Called by [connect] once the handshake facts are known and before the
  /// state flips to [ConnState.ready]. Courier uses it to give the gateway
  /// controllers the account id (the gateway-clobber guard).
  ///
  /// Settable after construction on purpose: a host that is itself a
  /// `ChangeNotifier` cannot capture `this` in its constructor's initializer
  /// list, so it builds the session first and binds its own members here.
  void Function(FabricSessionInfo info)? onSessionEstablished;

  /// Called by [connect] after the frame store and host registry are attached,
  /// before the subscription opens. Courier uses it to start the
  /// memberships fetch. It must not throw; a throw is logged and ignored so a
  /// failing hook can never fail the connection. Settable after construction,
  /// like [onSessionEstablished].
  void Function()? onConnected;

  /// The fold of every `qr.view/patch` delivery. Wired by [connect].
  final MountFrameStore frameStore;

  /// Which gateway hosts which mount. Wired by [connect].
  final GatewayHostRegistry gatewayHosts;

  /// This device's held keys. Per session (Courier had a module singleton).
  final E1DeviceSchema e1DeviceSchema;

  String hubUrl;
  String bearerToken;
  String deviceId;

  /// This device's own pairing identity (QR-11/QR-48-50), persisted as a hex
  /// seed. Null for a session that has never been through real pairing (such a
  /// device has nothing to sign with and cannot approve a future device's
  /// pairing; see [identity]).
  String? identitySeedHex;

  /// F7 (QR-140/QR-141): this device's X25519 sealing keypair seed, minted
  /// alongside [identitySeedHex] at pairing claim time and persisted the same
  /// way ("key storage is the caller's job"). Needed to unwrap a sealed
  /// household content key (E0). Null for a device that has never been through
  /// real pairing since this field was added; see [sealingKeypair].
  String? sealingKeypairSeedHex;

  ConnState state = ConnState.disconnected;
  String? lastError;
  FabricLink? _link;

  /// The handshake facts of the current connection, or null.
  FabricSessionInfo? session;

  /// E1 household content key lifecycle state (QR-141). Initially
  /// [KeyState.keyPending]; moves through [setKeyResolved], [setKeyPending],
  /// [setKeyExpired] and [restoreKeyFromStorage].
  KeyState keyState = KeyState.keyPending;

  /// E1 household content key (32-byte symmetric key). Only meaningful when
  /// [keyState] is [KeyState.keyResolved]. Persisted through the injected
  /// [FabricKeyValueStore] as hex under [FabricPrefKeys.householdContentKeyHex]
  /// (a secret: the host's store must be the platform's secret store, see
  /// [kFabricSecretKeys]).
  List<int>? householdContentKey;

  /// E1 (§3.5): the 16-byte `key_id` minted alongside [householdContentKey]
  /// (QRE1 frame header). Not consulted by the receive side. Only meaningful
  /// when [keyState] is [KeyState.keyResolved].
  List<int>? householdContentKeyId;

  /// Received deliveries, newest first. **Unfiltered**: every payload kind
  /// that rides the broadcast topic, including `qr.view/patch` and
  /// `qr.view/invoke` state frames. [frameStore.attach]'s `backlog` replays
  /// this list, so it must never be filtered down.
  final List<FabricDelivery> deliveries = [];

  /// The human-correspondence-only view of [deliveries], newest first, gated by
  /// [isCorrespondence].
  final List<FabricDelivery> correspondence = [];

  final _deliveryEvents = StreamController<FabricDelivery>.broadcast();

  /// Every broadcast-topic delivery, re-emitted as it arrives. Broadcast
  /// stream: many listeners at once.
  Stream<FabricDelivery> get deliveryEvents => _deliveryEvents.stream;

  /// The account broadcast topic: every device on the account sees it.
  String get broadcastTopic =>
      session == null ? '' : 'account/${session!.accountId}/broadcast';

  /// True when [connect] has succeeded and the link is still held.
  bool get hasLink => _link != null;

  /// P11 as a value: whether publishing sealed content is allowed right now.
  E1PublishGate get publishGate => E1PublishGate.fromAppState(
        keyState: keyState.name,
        hasKey: householdContentKey != null,
      );

  // ---------------------------------------------------------------------
  // Credentials
  // ---------------------------------------------------------------------

  Future<void> saveConfig({
    required String url,
    required String token,
    required String device,
  }) async {
    hubUrl = url;
    bearerToken = token;
    deviceId = device;
    await _store.setString(FabricPrefKeys.hubUrl, url);
    await _store.setString(FabricPrefKeys.bearerToken, token);
    await _store.setString(FabricPrefKeys.deviceId, device);
    notifyListeners();
  }

  /// QR-71: the session half of sign-out. Clears every stored credential, the
  /// link and the E1 key state. Does NOT clear `device_id`: that identifies
  /// this physical device to the fabric, independent of which account it is
  /// signed into. The host clears whatever else it layered on (gateway guard,
  /// memberships) before or after calling this.
  Future<void> signOut() async {
    // No explicit disconnect call exists on the bridge yet: dropping this
    // reference is the best available cleanup; the underlying Rust connection
    // is released when FRB disposes the object with no remaining references.
    _link = null;
    bearerToken = '';
    identitySeedHex = null;
    sealingKeypairSeedHex = null;
    session = null;
    state = ConnState.disconnected;
    lastError = null;
    keyState = KeyState.keyPending;
    householdContentKey = null;
    householdContentKeyId = null;
    await _store.remove(FabricPrefKeys.bearerToken);
    await _store.remove(FabricPrefKeys.identitySeedHex);
    await _store.remove(FabricPrefKeys.sealingKeypairSeedHex);
    await _store.remove(FabricPrefKeys.householdContentKeyHex);
    await _store.remove(FabricPrefKeys.householdContentKeyIdHex);
    notifyListeners();
  }

  // ---------------------------------------------------------------------
  // E1 key state
  // ---------------------------------------------------------------------

  /// E1: Initialize key state from persistent storage. Called during app
  /// startup. If a key is stored and valid, transitions to keyResolved;
  /// otherwise remains keyPending.
  Future<void> initializeKeyState() => restoreKeyFromStorage();

  /// E1: Mark the household content key as pending (wrapping in progress).
  /// Called when the device initiates unwrapping or when the key is rotating.
  /// Clears the cached plaintext key and blocks publish operations (P11).
  ///
  /// Also marks the current key as expired in the device schema, moving it out
  /// of the 'current' state for the grace period during rotation.
  Future<void> setKeyPending() async {
    keyState = KeyState.keyPending;
    householdContentKey = null;
    householdContentKeyId = null;
    await _store.remove(FabricPrefKeys.householdContentKeyHex);
    await _store.remove(FabricPrefKeys.householdContentKeyIdHex);

    // Mark current key as expired in device schema
    final currentKey = e1DeviceSchema.getCurrentKey();
    if (currentKey != null) {
      e1DeviceSchema.markKeyExpired(currentKey.keyId);
    }

    notifyListeners();
  }

  /// E1: Store the unwrapped household content key (32 bytes, hex-encoded).
  /// Transitions keyState to keyResolved. Persists through the store so the key
  /// survives app restarts without re-unwrapping.
  ///
  /// Also stores the key in the device schema (E1DeviceSchema) for tracking
  /// key metadata across device and for validating against multi-epoch
  /// scenarios.
  ///
  /// **Security note:** the store is whatever the host injected. The content key
  /// is one of [kFabricSecretKeys]: a host must back it with the platform's secret
  /// store. With plain `shared_preferences` behind it the key would be plaintext
  /// at rest, protected only by the OS app sandbox (an earlier comment said it
  /// "will encrypt at rest", which is wrong; see App Context adoption report 07).
  ///
  /// [keyId] is the 16-byte `key_id` minted alongside [contentKey]. If
  /// omitted, [newContentKeyId] mints one.
  Future<void> setKeyResolved(List<int> contentKey,
      {int? epoch, List<int>? keyId}) async {
    if (contentKey.length != 32) {
      throw ArgumentError(
          'Content key must be 32 bytes; got ${contentKey.length}');
    }
    final resolvedKeyId = keyId ?? newContentKeyId();
    if (resolvedKeyId.length != 16) {
      throw ArgumentError(
          'key_id must be 16 bytes; got ${resolvedKeyId.length}');
    }
    householdContentKey = contentKey;
    householdContentKeyId = resolvedKeyId;
    keyState = KeyState.keyResolved;

    final hexKey =
        contentKey.map((b) => b.toRadixString(16).padLeft(2, '0')).join();
    await _store.setString(FabricPrefKeys.householdContentKeyHex, hexKey);
    final hexKeyId =
        resolvedKeyId.map((b) => b.toRadixString(16).padLeft(2, '0')).join();
    await _store.setString(FabricPrefKeys.householdContentKeyIdHex, hexKeyId);

    // Store in device schema for multi-epoch tracking
    final heldKey = HeldKey(
      keyId: hexKeyId,
      epoch: epoch ?? 0,
      keyBytes: contentKey,
      status: 'current',
      obtainedAtMs: DateTime.now().millisecondsSinceEpoch,
      createdAtMs: DateTime.now().millisecondsSinceEpoch,
    );
    e1DeviceSchema.storeHeldKey(heldKey);

    notifyListeners();
  }

  /// E1: Mark the household content key as expired (key has rotated). Clears
  /// the plaintext key. The device must unwrap a new sealed key before
  /// publishing again.
  ///
  /// Also clears the device schema's current key, preparing for the next
  /// rotation.
  Future<void> setKeyExpired() async {
    keyState = KeyState.keyExpired;
    householdContentKey = null;
    householdContentKeyId = null;
    await _store.remove(FabricPrefKeys.householdContentKeyHex);
    await _store.remove(FabricPrefKeys.householdContentKeyIdHex);

    // Clear expired key from device schema
    e1DeviceSchema.clearAll();

    notifyListeners();
  }

  /// E1: Restore the household content key from persistent storage. Called on
  /// app startup or reconnection. If no key is stored, returns without changing
  /// keyState (remains keyPending). If a key is stored, transitions to
  /// keyResolved.
  ///
  /// Also restores the key into the device schema so key metadata is available
  /// across app restarts for multi-epoch validation.
  Future<void> restoreKeyFromStorage() async {
    final hexKey = _store.getString(FabricPrefKeys.householdContentKeyHex);
    if (hexKey == null) {
      // No stored key; remain in keyPending state
      return;
    }
    try {
      // Decode hex back to bytes
      final contentKey = <int>[];
      for (int i = 0; i < hexKey.length; i += 2) {
        contentKey.add(int.parse(hexKey.substring(i, i + 2), radix: 16));
      }
      if (contentKey.length == 32) {
        householdContentKey = contentKey;

        // Restore the key_id alongside it; self-heal (mint a fresh one, same
        // as setKeyResolved's own fallback) rather than fail the whole restore
        // if it is missing or corrupt: the content key itself already
        // restored fine, and a fresh key_id costs this device nothing
        // (receive-side decrypt never consults key_id).
        final hexKeyId =
            _store.getString(FabricPrefKeys.householdContentKeyIdHex);
        List<int>? keyId;
        if (hexKeyId != null && hexKeyId.length == 32) {
          try {
            keyId = <int>[
              for (int i = 0; i < hexKeyId.length; i += 2)
                int.parse(hexKeyId.substring(i, i + 2), radix: 16),
            ];
          } catch (_) {
            keyId = null;
          }
        }
        keyId ??= newContentKeyId();
        householdContentKeyId = keyId;
        await _store.setString(
          FabricPrefKeys.householdContentKeyIdHex,
          keyId.map((b) => b.toRadixString(16).padLeft(2, '0')).join(),
        );

        keyState = KeyState.keyResolved;

        // Restore to device schema as well
        final heldKey = HeldKey(
          keyId: keyId.map((b) => b.toRadixString(16).padLeft(2, '0')).join(),
          epoch: _store.getInt(FabricPrefKeys.householdContentKeyEpoch) ?? 0,
          keyBytes: contentKey,
          status: 'current',
          obtainedAtMs:
              _store.getInt(FabricPrefKeys.householdContentKeyObtainedMs) ??
                  DateTime.now().millisecondsSinceEpoch,
          createdAtMs:
              _store.getInt(FabricPrefKeys.householdContentKeyCreatedMs) ??
                  DateTime.now().millisecondsSinceEpoch,
        );
        e1DeviceSchema.storeHeldKey(heldKey);

        notifyListeners();
      } else {
        // Corrupted storage; clear and reset to pending
        await setKeyPending();
      }
    } catch (e) {
      // Parse error; clear and reset to pending. The error text is the
      // exception only; it never contains the key.
      _log.log(LogLevel.error, 'Error restoring key from storage',
          error: e.runtimeType);
      await setKeyPending();
    }
  }

  // ---------------------------------------------------------------------
  // Connect, ingest, publish
  // ---------------------------------------------------------------------

  Future<bool> connect() async {
    state = ConnState.connecting;
    lastError = null;
    notifyListeners();
    try {
      final link = await _bridge.connect(
        url: hubUrl,
        bearerToken: bearerToken,
        deviceId: deviceId,
      );
      _link = link;
      final newSession = link.session;
      session = newSession;
      // 2026-09-06: the host feeds this instance's own now-known account into
      // the gateway-clobber guard here (both controllers were constructed
      // before this session existed).
      onSessionEstablished?.call(newSession);
      state = ConnState.ready;
      notifyListeners();

      // QR-106/QR-108: fold every qr.view/patch delivery into frameStore as it
      // arrives, off the SAME broadcast stream every other listener uses
      // (deliveryEvents), not a second real `subscribe` call.
      frameStore.attach(backlog: deliveries, events: deliveryEvents);
      // Same stream, different question: frameStore folds `qr.view/patch` into
      // per-path state, this folds `qr.cluster/advertise` into per-mount
      // ownership. Neither opens a second subscription.
      gatewayHosts.attach(backlog: deliveries, events: deliveryEvents);

      // R1/QR-241/242: the host starts its memberships fetch here. Explicitly
      // not awaited and never allowed to fail the connection.
      try {
        onConnected?.call();
      } catch (e) {
        _log.log(LogLevel.warning, 'onConnected hook threw',
            error: e.runtimeType);
      }

      // Subscribe to the account broadcast topic; deliveries stream in.
      link.subscribe(broadcastTopic).listen(
        (event) async {
          // Decrypt if message is marked as encrypted (E1)
          final processedEvent = await _decryptIfSealed(event);
          _ingestDelivery(processedEvent);
          notifyListeners();
        },
        onDone: () {
          state = ConnState.disconnected;
          notifyListeners();
        },
        onError: (Object e) {
          lastError = '$e';
          state = ConnState.error;
          notifyListeners();
        },
      );
      return true;
    } catch (e) {
      lastError = '$e';
      state = ConnState.error;
      notifyListeners();
      return false;
    }
  }

  /// The one place a delivery lands in [deliveries]/[correspondence]/
  /// [deliveryEvents]. [deliveries] always gets [event]; [correspondence] gets
  /// it too, but only when [isCorrespondence] says it is real human text.
  void _ingestDelivery(FabricDelivery event) {
    deliveries.insert(0, event); // newest first, unfiltered.
    if (isCorrespondence(event)) {
      correspondence.insert(0, event); // newest first, correspondence only.
    }
    if (!_deliveryEvents.isClosed) _deliveryEvents.add(event);
  }

  /// Test-only seam onto the ingest path: lets a test feed a [FabricDelivery]
  /// through the exact same gate [connect] uses, without a live hub.
  @visibleForTesting
  void ingestDeliveryForTest(FabricDelivery event) => _ingestDelivery(event);

  /// P11 (KEY_PENDING blocks publish): no key resolved means BLOCK, returning
  /// an error string, never a silent plaintext fallback.
  Future<String?> publishText(String text) async {
    final link = _link;
    if (link == null || state != ConnState.ready) return 'not connected';
    final contentKey = householdContentKey;
    final keyId = householdContentKeyId;
    if (keyState != KeyState.keyResolved ||
        contentKey == null ||
        keyId == null) {
      return 'key not resolved';
    }

    try {
      // E1: encrypt + publish sealed content via the real fabric-kit primitive.
      await E1Crypto.publishEncrypted(
        link: link,
        topic: broadcastTopic,
        contentKey: Uint8List.fromList(contentKey),
        keyId: Uint8List.fromList(keyId),
        plaintext: Uint8List.fromList(utf8.encode(text)),
      );
      return null;
    } catch (e) {
      return '$e';
    }
  }

  /// Publish a raw JSON body with an explicit payload_type on the account
  /// broadcast topic (e.g. `qr.view/invoke` to toggle a Home Assistant device).
  Future<String?> publishTyped(String payloadType, String body) async {
    final override = _publishOverride;
    if (override != null) return override(payloadType, body);
    final link = _link;
    if (link == null || state != ConnState.ready) return 'not connected';
    try {
      await link.publishTyped(
        topic: broadcastTopic,
        payloadType: payloadType,
        body: Uint8List.fromList(utf8.encode(body)),
      );
      return null;
    } catch (e) {
      return '$e';
    }
  }

  /// Decrypt a delivery if it carries the real P22 `qr.seal/box` sentinel. The
  /// sentinel check lives entirely on the Rust side.
  ///
  /// No key, or a sealed frame that fails to decrypt (wrong key, tampered
  /// ciphertext, wrong topic/sender): both return `event` unchanged rather than
  /// throwing into the delivery feed; a corrupted message stays visible as
  /// opaque bytes instead of crashing the screen.
  Future<FabricDelivery> _decryptIfSealed(FabricDelivery event) async {
    final contentKey = householdContentKey;
    if (contentKey == null) return event;

    try {
      return await E1Crypto.decryptIfSealed(
        bridge: _bridge,
        event: event,
        contentKey: Uint8List.fromList(contentKey),
      );
    } catch (e) {
      return event;
    }
  }

  @override
  void dispose() {
    _deliveryEvents.close();
    super.dispose();
  }

  // ---------------------------------------------------------------------
  // Identity and pairing
  // ---------------------------------------------------------------------

  /// This device's own pairing identity, reconstructed from the persisted seed
  /// (null if it has none; see [identitySeedHex]).
  FabricIdentity? get identity {
    final seed = identitySeedHex;
    if (seed == null) return null;
    return _bridge.identityFromSeed(seed);
  }

  /// Persist this device's identity keypair. Called once: for a newly-paired
  /// device, right after pairing approves it ([applyPairingResult]); for a dev
  /// session, via the config screen's manual "generate an identity".
  Future<void> saveIdentity(String seedHex) async {
    identitySeedHex = seedHex;
    await _store.setString(FabricPrefKeys.identitySeedHex, seedHex);
    notifyListeners();
  }

  /// This device's own sealing keypair, reconstructed from the persisted seed
  /// (null if it has none). **Known migration gap:** a device paired before F7
  /// has no sealing keypair persisted at all; it can connect and publish
  /// plaintext as before but cannot unwrap a sealed content key (E0) until it
  /// re-pairs. No migration path exists yet.
  FabricSealingKeypair? get sealingKeypair {
    final seed = sealingKeypairSeedHex;
    if (seed == null) return null;
    return _bridge.sealingKeypairFromSeed(seed);
  }

  /// Persist this device's sealing keypair. Called once, right alongside
  /// [saveIdentity]; see [applyPairingResult].
  Future<void> saveSealingKeypair(String seedHex) async {
    sealingKeypairSeedHex = seedHex;
    await _store.setString(FabricPrefKeys.sealingKeypairSeedHex, seedHex);
    notifyListeners();
  }

  /// Existing-device side: start a real pairing session over the current
  /// connection.
  Future<(FabricPairInvite, FabricPairingSession)> startPairing(String label) {
    final link = _link;
    if (link == null || state != ConnState.ready) {
      throw StateError('not connected — cannot start a pairing session');
    }
    return link.pairInitiate(label);
  }

  /// New-device side: after a successful claim + approval, adopt the minted
  /// credentials and this session's identity as this device's permanent
  /// configuration, persist them, and connect for real.
  Future<bool> applyPairingResult({
    required String hubWsUrl,
    required FabricPairedCredentials credentials,
    required String pairedIdentitySeedHex,
  }) async {
    await saveConfig(
      url: hubWsUrl,
      token: credentials.bearerToken,
      device: credentials.deviceId,
    );
    await saveIdentity(pairedIdentitySeedHex);
    await saveSealingKeypair(credentials.sealingKeypairSeedHex);
    return connect();
  }

  // ---------------------------------------------------------------------
  // Streams, tickets, remote view
  // ---------------------------------------------------------------------

  /// QR-211 Stage 2/3: open a WebRTC stream session toward `toDeviceId`'s
  /// household gateway for `resource`, over the current fabric connection.
  /// Returns immediately with a handle the caller drives.
  Future<FabricStreamOpen> openJellyfinStream({
    required String toDeviceId,
    required String resource,
  }) {
    final link = _link;
    if (link == null || state != ConnState.ready) {
      throw StateError('not connected — cannot open a stream session');
    }
    return link.streamOpen(toDeviceId: toDeviceId, resource: resource);
  }

  /// Mint a stream ticket without opening a WebRTC session: the LAN-direct
  /// path. Authorization is identical to [openJellyfinStream]: the same
  /// `/stream/mint-ticket` invoke over the fabric, the same exact-resource
  /// binding, the same expiry.
  Future<FabricStreamTicket> mintStreamTicket({
    required String toDeviceId,
    required String resource,
  }) {
    final link = _link;
    if (link == null || state != ConnState.ready) {
      throw StateError('not connected — cannot mint a stream ticket');
    }
    return link.streamMintTicket(
      toDeviceId: toDeviceId,
      resource: resource,
      deviceId: deviceId,
    );
  }

  /// Enumerate a node's children on a remote household gateway. The first data
  /// path that is a **request**, not a watch-share: `walk` is not a watchable
  /// op, so no amount of sharing could ever have surfaced it.
  Future<List<FabricViewEntry>> viewWalk({
    required String toDeviceId,
    required String path,
  }) {
    final link = _link;
    if (link == null || state != ConnState.ready) {
      throw StateError('not connected — cannot browse a remote gateway');
    }
    return link.viewWalk(toDeviceId: toDeviceId, path: path);
  }

  /// Read one node's value on a remote household gateway, as JSON text. Text
  /// rather than a typed model because a `read` returns the upstream service's
  /// own schema.
  Future<String> viewRead({
    required String toDeviceId,
    required String path,
  }) {
    final link = _link;
    if (link == null || state != ConnState.ready) {
      throw StateError('not connected — cannot read from a remote gateway');
    }
    return link.viewRead(toDeviceId: toDeviceId, path: path);
  }
}
