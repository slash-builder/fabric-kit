// Pins the messaging-architect ruling on DJ's Messages/frames-commingling
// report (2026-09-06 — `dlockamy/context:projects/quickring.md`, search
// "isCorrespondence"): `AppState.correspondence` is an allow-listed,
// human-text-only view of `AppState.deliveries`, never a deny-list.
//
// The mixed-backlog case below is the ruling's own required test shape: a
// deny-list implementation (block only the payload types we already know
// about) would pass every assertion here EXCEPT the unknown-type one — that
// case is what actually pins the allow-list semantics, and its absence is
// exactly how the original bug (raw Jellyfin JSON rendered as a chat
// bubble) shipped in the first place.
//
// Moved from Courier `test/correspondence_test.dart`; `AppState` became
// `FabricSession` over a fake bridge and an in-memory store.

import 'dart:convert';
import 'dart:typed_data';

import 'package:fabric_kit_dart/fabric_kit_dart.dart';
import 'package:fabric_kit_dart/testing.dart';
import 'package:test/test.dart';

FabricSession _session() => FabricSession(
      bridge: FakeFabricBridge(),
      store: InMemoryKeyValueStore(),
      hubUrl: 'wss://ws.quickring.me/v1',
      bearerToken: 'test-token',
      deviceId: 'test-device',
    );

FabricDelivery _delivery({
  required String messageId,
  required String? payloadType,
  required String body,
  String senderDeviceId = 'phone-b',
}) =>
    FabricDelivery(
      topic: 'account/acct-1/broadcast',
      messageId: messageId,
      senderDeviceId: senderDeviceId,
      serverTimeMs: 0,
      payloadType: payloadType,
      bytes: Uint8List.fromList(utf8.encode(body)),
    );

void main() {
  group('isCorrespondence', () {
    test('null payloadType (legacy plaintext send) is correspondence', () {
      expect(
        isCorrespondence(
            _delivery(messageId: 'm', payloadType: null, body: 'hi')),
        isTrue,
      );
    });

    test('the canonical qr.msg/text token is correspondence', () {
      expect(
        isCorrespondence(
          _delivery(messageId: 'm', payloadType: 'qr.msg/text', body: 'hi'),
        ),
        isTrue,
      );
    });

    test('legacy aliases text and text/plain are correspondence', () {
      expect(
        isCorrespondence(
          _delivery(messageId: 'm', payloadType: 'text', body: 'hi'),
        ),
        isTrue,
      );
      expect(
        isCorrespondence(
          _delivery(messageId: 'm', payloadType: 'text/plain', body: 'hi'),
        ),
        isTrue,
      );
    });

    test(
        'qr.seal/box (the sealed sentinel) falls back to correspondence '
        'today — Q3/D4 inner-type bridge, since publishText is the only '
        'sealed publisher', () {
      expect(
        isCorrespondence(
          _delivery(messageId: 'm', payloadType: 'qr.seal/box', body: 'hi'),
        ),
        isTrue,
      );
    });

    test('qr.view/patch and qr.view/invoke are never correspondence', () {
      expect(
        isCorrespondence(
          _delivery(
            messageId: 'm',
            payloadType: 'qr.view/patch',
            body: '{"path":"/jellyfin/sessions","value":{}}',
          ),
        ),
        isFalse,
      );
      expect(
        isCorrespondence(
          _delivery(
            messageId: 'm',
            payloadType: 'qr.view/invoke',
            body: '{"path":"/ha/services/light","value":{}}',
          ),
        ),
        isFalse,
      );
    });

    test(
        'an unrecognized/fabricated payload type defaults to NOT '
        'correspondence — the allow-list half of the rule, without which '
        'this test would pass against a deny-list too', () {
      expect(
        isCorrespondence(
          _delivery(
            messageId: 'm',
            payloadType: 'qr.fabricated/mystery-frame',
            body: '{"whatever":"future machine payload"}',
          ),
        ),
        isFalse,
      );
    });

    test('a non-UTF-8 body is never correspondence, whatever its type', () {
      final event = FabricDelivery(
        topic: 'account/acct-1/broadcast',
        messageId: 'm',
        senderDeviceId: 'phone-b',
        serverTimeMs: 0,
        payloadType: 'qr.msg/text',
        bytes: Uint8List.fromList(const [0xFF, 0xFE, 0x00, 0xFF]),
      );
      expect(isCorrespondence(event), isFalse);
    });
  });

  test(
      'mixed backlog: deliveries sees everything, correspondence sees only '
      'the real text message (messaging-architect ruling, 2026-09-06)', () {
    final s = _session();

    // One sealed real text message — publishText's own path stamps
    // 'qr.seal/box' unconditionally (P22) and it survives decrypt
    // unchanged; Tier 1's fallback resolves it as correspondence.
    s.ingestDeliveryForTest(_delivery(
      messageId: 'sealed-text',
      payloadType: 'qr.seal/box',
      body: 'Picking up milk',
    ));
    // A Home Assistant/Jellyfin state frame.
    s.ingestDeliveryForTest(_delivery(
      messageId: 'patch',
      payloadType: 'qr.view/patch',
      body: '{"path":"/jellyfin/sessions","value":{}}',
      senderDeviceId: 'gateway-device',
    ));
    // A device-control frame (e.g. a light toggle).
    s.ingestDeliveryForTest(_delivery(
      messageId: 'invoke',
      payloadType: 'qr.view/invoke',
      body: '{"path":"/ha/services/light","value":{}}',
      senderDeviceId: 'gateway-device',
    ));
    // A fabricated/unknown payload type — no allow-list entry exists for
    // it, and none should ever get added just to make it render.
    s.ingestDeliveryForTest(_delivery(
      messageId: 'unknown',
      payloadType: 'qr.fabricated/mystery-frame',
      body: '{"anything":"goes"}',
      senderDeviceId: 'gateway-device',
    ));

    expect(s.deliveries.length, 4);
    expect(s.correspondence.length, 1);
    expect(s.correspondence.single.messageId, 'sealed-text');
  });
}
