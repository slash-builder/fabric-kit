// Unit tests for MountFrameStore (§2.7's "fold the shared frames"
// algorithm, and the substrate every mold section reads from). Verifies
// §3.4's central claim: `snapshot` is now read, not ignored.

import 'dart:convert';

import 'package:test/test.dart';

import 'package:fabric_kit_dart/fabric_kit_dart.dart';

FabricDelivery _patch(String path, dynamic value,
        {bool snapshot = false, String messageId = 'm'}) =>
    FabricDelivery(
      topic: 't',
      messageId: messageId,
      senderDeviceId: 'gw',
      serverTimeMs: 0,
      payloadType: 'qr.view/patch',
      bytes:
          utf8.encode('{"path":"$path","snapshot":$snapshot,"value":$value}'),
    );

void main() {
  test(
      'parsePatchBody parses path/value/snapshot, and rejects malformed '
      'or non-patch bodies without throwing', () {
    final parsed = parsePatchBody('{"path":"/system/cpu","snapshot":true,'
        '"value":{"cores":8}}');
    expect(parsed, isNotNull);
    expect(parsed!.path, '/system/cpu');
    expect(parsed.snapshot, isTrue);
    expect(parsed.value, {'cores': 8});

    expect(parsePatchBody('not json'), isNull);
    expect(parsePatchBody('{"no_path_field": true}'), isNull);
    expect(parsePatchBody('{"path": 5}'), isNull); // wrong type, not a crash
  });

  test('mountOf extracts the first path segment', () {
    expect(mountOf('/jellyfin/sessions'), 'jellyfin');
    expect(mountOf('/system/cpu'), 'system');
    expect(mountOf('/'), '');
  });

  test(
      'ingests only qr.view/patch deliveries, keyed by mount then full '
      'path, and notifies listeners', () {
    final store = MountFrameStore();
    var notifications = 0;
    store.addListener(() => notifications++);

    store.attach(
      backlog: [
        _patch('/jellyfin/sessions', '{"items":[]}', messageId: 'm1'),
        FabricDelivery(
          topic: 't',
          messageId: 'm0',
          senderDeviceId: 'gw',
          serverTimeMs: 0,
          payloadType: 'text', // not a patch — ignored
          bytes: utf8.encode('hi'),
        ),
      ],
      events: const Stream<FabricDelivery>.empty(),
    );

    expect(store.everAnswered('jellyfin'), isTrue);
    expect(store.framesFor('jellyfin').keys, ['/jellyfin/sessions']);
    expect(store.everAnswered('system'), isFalse);
    expect(notifications, greaterThan(0));
  });

  test(
      '§3.4: snapshot is read from the wire and retained on the frame — '
      'this is the fix, not a decoration', () {
    final store = MountFrameStore();
    store.attach(
      backlog: [_patch('/ha/events', '{"note":"placeholder"}', snapshot: true)],
      events: const Stream<FabricDelivery>.empty(),
    );
    final frame = store.frame('ha', 'events');
    expect(frame, isNotNull);
    expect(frame!.snapshot, isTrue);
  });

  test(
      'a later frame on the same path overwrites the earlier one '
      '(latest-value semantics, matching a real namespace node) — '
      '[backlog] is newest-first, exactly like AppState.deliveries', () {
    final store = MountFrameStore();
    store.attach(
      backlog: [
        _patch('/pihole/stats/summary', '{"queries_today":2}', messageId: 'b'),
        _patch('/pihole/stats/summary', '{"queries_today":1}', messageId: 'a'),
      ],
      events: const Stream<FabricDelivery>.empty(),
    );
    expect(
      store.frame('pihole', 'stats/summary')!.value,
      {'queries_today': 2},
    );
  });
}
