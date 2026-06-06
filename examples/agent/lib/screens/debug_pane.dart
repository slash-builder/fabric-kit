// Debug pane (QR-8 shell; QR-9 fills it out).
//
// Already present from the shell slice: connection state, session facts,
// presence readout, a publish control, and the received-messages list.
// QR-9 adds the raw envelope log (needs the SDK wire-tap).

import 'package:flutter/material.dart';
import 'package:provider/provider.dart';

import '../state.dart';

class DebugPane extends StatefulWidget {
  const DebugPane({super.key});

  @override
  State<DebugPane> createState() => _DebugPaneState();
}

class _DebugPaneState extends State<DebugPane> {
  final _input = TextEditingController();

  @override
  void dispose() {
    _input.dispose();
    super.dispose();
  }

  Future<void> _send() async {
    final text = _input.text.trim();
    if (text.isEmpty) return;
    final err = await context.read<AppState>().publishText(text);
    if (err == null) {
      _input.clear();
    } else if (mounted) {
      ScaffoldMessenger.of(context)
          .showSnackBar(SnackBar(content: Text('publish failed: $err')));
    }
  }

  @override
  Widget build(BuildContext context) {
    final state = context.watch<AppState>();
    final session = state.session;

    return Scaffold(
      appBar: AppBar(title: const Text('Quickring Agent — debug pane')),
      body: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            // Connection + session facts.
            Wrap(
              spacing: 12,
              runSpacing: 4,
              crossAxisAlignment: WrapCrossAlignment.center,
              children: [
                Chip(
                  avatar: Icon(
                    state.state == ConnState.ready
                        ? Icons.check_circle
                        : Icons.error,
                    size: 18,
                  ),
                  label: Text(state.state.name),
                ),
                if (session != null) ...[
                  Text('account: ${session.accountId}'),
                  Text('device: ${state.deviceId}'),
                  Text('session: ${session.sessionId}'),
                ],
              ],
            ),
            const SizedBox(height: 8),
            // Presence readout (RHello digest, QR-6).
            if (session != null)
              Text(
                session.onlineDevices.isEmpty
                    ? 'other devices online: none'
                    : 'other devices online: ${session.onlineDevices.join(', ')}',
                style: Theme.of(context).textTheme.bodySmall,
              ),
            const Divider(height: 24),
            // Publish control.
            Row(
              children: [
                Expanded(
                  child: TextField(
                    controller: _input,
                    decoration: InputDecoration(
                      labelText: 'Publish to ${state.broadcastTopic}',
                    ),
                    onSubmitted: (_) => _send(),
                  ),
                ),
                const SizedBox(width: 8),
                FilledButton(onPressed: _send, child: const Text('Send')),
              ],
            ),
            const SizedBox(height: 16),
            // Received messages (newest first).
            Text('Received', style: Theme.of(context).textTheme.titleMedium),
            Expanded(
              child: ListView.builder(
                itemCount: state.deliveries.length,
                itemBuilder: (context, i) {
                  final d = state.deliveries[i];
                  return ListTile(
                    dense: true,
                    title: Text(d.text),
                    subtitle: Text(
                        'from ${d.senderDeviceId} · ${d.messageId} · ${d.serverTimeMs}'),
                  );
                },
              ),
            ),
            const Divider(height: 16),
            // Raw envelope log (QR-9): every T/R/D in and out, newest at the
            // bottom. The point is to SEE the protocol working.
            Text('Envelope log',
                style: Theme.of(context).textTheme.titleMedium),
            Expanded(
              child: ListView.builder(
                reverse: true, // anchored at the bottom = newest visible
                itemCount: state.wireLog.length,
                itemBuilder: (context, i) {
                  final e = state.wireLog[state.wireLog.length - 1 - i];
                  final arrow = e.direction == 'out' ? '→' : '←';
                  final time = DateTime.fromMillisecondsSinceEpoch(e.timeMs)
                      .toIso8601String()
                      .substring(11, 23);
                  return Padding(
                    padding: const EdgeInsets.symmetric(vertical: 1),
                    child: Text(
                      '$arrow ${e.kind.padRight(13)} tag=${e.tag.toString().padLeft(4)}  $time',
                      style: const TextStyle(
                          fontFamily: 'Menlo', fontSize: 12, height: 1.2),
                    ),
                  );
                },
              ),
            ),
          ],
        ),
      ),
    );
  }
}
