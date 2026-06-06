// Quickring v0 agent — app shell (QR-8).
//
// Two instances of this app, same account (dev-token), distinct device ids,
// talking through the hub. The device id can be forced per-instance with
// --dart-define=QR_DEVICE_ID=dev-a (so two instances don't collide).

import 'package:flutter/material.dart';
import 'package:go_router/go_router.dart';
import 'package:provider/provider.dart';
import 'package:shared_preferences/shared_preferences.dart';

import 'screens/config_screen.dart';
import 'screens/debug_pane.dart';
import 'src/rust/frb_generated.dart';
import 'state.dart';

Future<void> main() async {
  WidgetsFlutterBinding.ensureInitialized();
  await RustLib.init(); // flutter_rust_bridge runtime

  final prefs = await SharedPreferences.getInstance();
  final state = AppState.fromPrefs(prefs);

  runApp(
    ChangeNotifierProvider.value(
      value: state,
      child: const AgentApp(),
    ),
  );
}

class AgentApp extends StatelessWidget {
  const AgentApp({super.key});

  @override
  Widget build(BuildContext context) {
    final router = GoRouter(
      routes: [
        GoRoute(path: '/', builder: (_, __) => const ConfigScreen()),
        GoRoute(path: '/debug', builder: (_, __) => const DebugPane()),
      ],
    );

    return MaterialApp.router(
      title: 'Quickring Agent (v0)',
      theme: ThemeData(useMaterial3: true, colorSchemeSeed: Colors.teal),
      routerConfig: router,
    );
  }
}
