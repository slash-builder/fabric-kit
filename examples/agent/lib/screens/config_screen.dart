// Config screen (QR-8): which hub / static credential / device id this
// instance uses. Deliberately minimal — not a real login UI.

import 'package:flutter/material.dart';
import 'package:go_router/go_router.dart';
import 'package:provider/provider.dart';

import '../state.dart';

class ConfigScreen extends StatefulWidget {
  const ConfigScreen({super.key});

  @override
  State<ConfigScreen> createState() => _ConfigScreenState();
}

class _ConfigScreenState extends State<ConfigScreen> {
  late final TextEditingController _url;
  late final TextEditingController _token;
  late final TextEditingController _device;

  @override
  void initState() {
    super.initState();
    final state = context.read<AppState>();
    _url = TextEditingController(text: state.hubUrl);
    _token = TextEditingController(text: state.bearerToken);
    _device = TextEditingController(text: state.deviceId);
  }

  @override
  void dispose() {
    _url.dispose();
    _token.dispose();
    _device.dispose();
    super.dispose();
  }

  Future<void> _connect() async {
    final state = context.read<AppState>();
    await state.saveConfig(
      url: _url.text.trim(),
      token: _token.text.trim(),
      device: _device.text.trim(),
    );
    final ok = await state.connect();
    if (ok && mounted) context.go('/debug');
  }

  @override
  Widget build(BuildContext context) {
    final state = context.watch<AppState>();
    final connecting = state.state == ConnState.connecting;

    return Scaffold(
      appBar: AppBar(title: const Text('Quickring Agent — v0 config')),
      body: Center(
        child: ConstrainedBox(
          constraints: const BoxConstraints(maxWidth: 480),
          child: Padding(
            padding: const EdgeInsets.all(24),
            child: Column(
              mainAxisAlignment: MainAxisAlignment.center,
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                TextField(
                  controller: _url,
                  decoration: const InputDecoration(labelText: 'Hub URL'),
                ),
                const SizedBox(height: 12),
                TextField(
                  controller: _token,
                  decoration: const InputDecoration(
                      labelText: 'Bearer token (static dev creds)'),
                ),
                const SizedBox(height: 12),
                TextField(
                  controller: _device,
                  decoration: const InputDecoration(
                    labelText: 'Device id',
                    helperText:
                        'Run two instances with distinct device ids, same token',
                  ),
                ),
                const SizedBox(height: 24),
                FilledButton(
                  onPressed: connecting ? null : _connect,
                  child: Text(connecting ? 'Connecting…' : 'Connect'),
                ),
                if (state.state == ConnState.error && state.lastError != null)
                  Padding(
                    padding: const EdgeInsets.only(top: 16),
                    child: Text(
                      state.lastError!,
                      style:
                          TextStyle(color: Theme.of(context).colorScheme.error),
                    ),
                  ),
              ],
            ),
          ),
        ),
      ),
    );
  }
}
