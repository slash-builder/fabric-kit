// App state (QR-8): config, connection lifecycle, one SDK client instance.
//
// Imports of the generated bridge are isolated here + main.dart so the
// post-codegen reconciliation surface stays small.

import 'package:flutter/foundation.dart';
import 'package:shared_preferences/shared_preferences.dart';

import 'src/rust/api/agent.dart';

enum ConnState { disconnected, connecting, ready, error }

class AppState extends ChangeNotifier {
  AppState({
    required this.hubUrl,
    required this.bearerToken,
    required this.deviceId,
    required SharedPreferences prefs,
  }) : _prefs = prefs;

  factory AppState.fromPrefs(SharedPreferences prefs) {
    // Per-instance override so two app instances get distinct device ids:
    //   flutter run --dart-define=QR_DEVICE_ID=dev-a
    const defineDevice = String.fromEnvironment('QR_DEVICE_ID');
    final storedDevice = prefs.getString('device_id');
    final deviceId = defineDevice.isNotEmpty
        ? defineDevice
        : (storedDevice ??
            'dev-${DateTime.now().millisecondsSinceEpoch.toRadixString(36)}');
    if (storedDevice == null && defineDevice.isEmpty) {
      prefs.setString('device_id', deviceId);
    }
    return AppState(
      hubUrl: prefs.getString('hub_url') ?? 'ws://127.0.0.1:8080/v1',
      bearerToken: prefs.getString('bearer_token') ?? 'dev-token',
      deviceId: deviceId,
      prefs: prefs,
    );
  }

  final SharedPreferences _prefs;

  String hubUrl;
  String bearerToken;
  String deviceId;

  ConnState state = ConnState.disconnected;
  String? lastError;
  Agent? _agent;
  SessionSummary? session;
  final List<DeliveryEvent> deliveries = [];

  /// Raw envelope log (QR-9): every T/R/D in and out, oldest first (newest at
  /// the bottom of the pane). Capped so a long session doesn't grow unbounded.
  final List<WireLogEvent> wireLog = [];
  static const _wireLogCap = 500;

  String get broadcastTopic =>
      session == null ? '' : 'account/${session!.accountId}/broadcast';

  Future<void> saveConfig({
    required String url,
    required String token,
    required String device,
  }) async {
    hubUrl = url;
    bearerToken = token;
    deviceId = device;
    await _prefs.setString('hub_url', url);
    await _prefs.setString('bearer_token', token);
    await _prefs.setString('device_id', device);
    notifyListeners();
  }

  Future<bool> connect() async {
    state = ConnState.connecting;
    lastError = null;
    notifyListeners();
    try {
      final agent = await agentConnect(
        url: hubUrl,
        bearerToken: bearerToken,
        deviceId: deviceId,
      );
      _agent = agent;
      session = agent.session();
      state = ConnState.ready;
      notifyListeners();

      // Envelope log (QR-9): replays the handshake, then follows live traffic.
      agent.wireLog().listen(
        (event) {
          wireLog.add(event);
          if (wireLog.length > _wireLogCap) {
            wireLog.removeRange(0, wireLog.length - _wireLogCap);
          }
          notifyListeners();
        },
        onError: (Object _) {}, // diagnostics stream; never fatal
      );

      // Subscribe to the account broadcast topic; deliveries stream in.
      agent.subscribe(topic: broadcastTopic).listen(
        (event) {
          deliveries.insert(0, event); // newest first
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

  Future<String?> publishText(String text) async {
    final agent = _agent;
    if (agent == null || state != ConnState.ready) return 'not connected';
    try {
      await agent.publishText(topic: broadcastTopic, text: text);
      return null;
    } catch (e) {
      return '$e';
    }
  }
}
