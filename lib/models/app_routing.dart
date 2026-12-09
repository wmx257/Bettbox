import 'dart:convert';
import 'dart:io';

import 'package:bett_box/common/path.dart';

/// Per-application proxy routing.
///
/// Stores a `package name -> proxy/group name` mapping and turns it into
/// `PROCESS-NAME` rules that are prepended to the running configuration.
/// Android resolves the owning package of a connection through
/// `PackageManager.getPackagesForUid`, so one rule per package covers all of
/// that app's processes.
class AppRouting {
  AppRouting._();

  static final AppRouting instance = AppRouting._();

  static const _fileName = 'app_routing.json';

  final Map<String, String> _map = {};
  bool _loaded = false;

  Map<String, String> get entries => Map.unmodifiable(_map);

  bool get isEmpty => _map.isEmpty;

  String? targetOf(String packageName) => _map[packageName];

  Future<File> _file() async =>
      File('${await appPath.homeDirPath}${Platform.pathSeparator}$_fileName');

  Future<void> ensureLoaded() async {
    if (_loaded) return;
    _loaded = true;
    try {
      final file = await _file();
      if (!await file.exists()) return;
      final decoded = json.decode(await file.readAsString());
      if (decoded is Map) {
        decoded.forEach((key, value) {
          if (key is String && value is String && value.isNotEmpty) {
            _map[key] = value;
          }
        });
      }
    } catch (_) {
      // A broken file must never block startup; keep the empty mapping.
    }
  }

  Future<void> setTarget(String packageName, String? target) async {
    await ensureLoaded();
    final value = target?.trim() ?? '';
    if (value.isEmpty) {
      _map.remove(packageName);
    } else {
      _map[packageName] = value;
    }
    try {
      final file = await _file();
      await file.writeAsString(json.encode(_map), flush: true);
    } catch (_) {
      // Persisting is best effort; the in-memory mapping still applies.
    }
  }

  /// Rules prepended to every generated configuration, in user-defined order.
  List<String> buildRules() => [
    for (final entry in _map.entries)
      if (entry.value.isNotEmpty) 'PROCESS-NAME,${entry.key},${entry.value}',
  ];
}
