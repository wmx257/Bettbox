import 'dart:async';
import 'dart:typed_data';

import 'package:bett_box/common/common.dart';
import 'package:bett_box/enum/enum.dart';
import 'package:bett_box/models/models.dart';
import 'package:bett_box/plugins/app.dart';
import 'package:bett_box/providers/providers.dart';
import 'package:bett_box/state.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

/// 按应用分流：给单个应用指定出口（代理组 / 直连 / 拒绝），
/// 命中的应用优先于普通规则。
class AppRoutingView extends ConsumerStatefulWidget {
  const AppRoutingView({super.key});

  @override
  ConsumerState<AppRoutingView> createState() => _AppRoutingViewState();
}

class _AppRoutingViewState extends ConsumerState<AppRoutingView> {
  final _searchController = TextEditingController();
  final Map<String, Uint8List?> _icons = {};
  List<Package>? _packages;
  String _query = '';
  bool _showSystem = false;
  bool _showConfigured = false;
  bool _loading = true;

  static const _direct = 'DIRECT';
  static const _reject = 'REJECT';

  @override
  void initState() {
    super.initState();
    _load();
  }

  @override
  void dispose() {
    _searchController.dispose();
    super.dispose();
  }

  Future<void> _load() async {
    await AppRouting.instance.ensureLoaded();
    List<Package> packages = const [];
    try {
      packages = await globalState.appController.getPackages();
    } catch (_) {
      packages = const [];
    }
    if (!mounted) return;
    setState(() {
      _packages = packages;
      _loading = false;
    });
  }

  List<String> get _targets {
    final names = <String>[
      for (final group in globalState.appController.getCurrentGroups())
        if (group.name.isNotEmpty) group.name,
    ];
    return [names.isEmpty ? 'PROXY' : names.first, 'DIRECT', 'REJECT', ...names];
  }

  String _chipLabel(String target) {
    if (target.isEmpty) return '默认';
    if (target == _direct) return '直连';
    if (target == _reject) return '拒绝';
    return target;
  }

  Future<void> _pick(Package package, String current) async {
    final options = <String>['', ..._targets.toSet()];
    final selected = await showModalBottomSheet<String>(
      context: context,
      showDragHandle: true,
      builder: (context) => SafeArea(
        child: ListView(
          shrinkWrap: true,
          children: [
            Padding(
              padding: const EdgeInsets.fromLTRB(20, 0, 20, 8),
              child: Text(
                package.label,
                style: const TextStyle(fontWeight: FontWeight.w600),
              ),
            ),
            for (final option in options)
              ListTile(
                dense: true,
                title: Text(option.isEmpty ? '跟随规则（默认）' : _chipLabel(option)),
                trailing: option == current
                    ? const Icon(Icons.check, size: 20)
                    : null,
                onTap: () => Navigator.of(context).pop(option),
              ),
          ],
        ),
      ),
    );
    if (selected == null) return;
    await AppRouting.instance.setTarget(package.packageName, selected);
    final mode = ref.read(
      patchClashConfigProvider.select((state) => state.findProcessMode),
    );
    if (!AppRouting.instance.isEmpty && mode != FindProcessMode.always) {
      ref
          .read(patchClashConfigProvider.notifier)
          .updateState(
            (state) => state.copyWith(findProcessMode: FindProcessMode.always),
          );
    }
    if (!mounted) return;
    setState(() {});
    unawaited(globalState.appController.applyProfile());
  }

  Future<void> _clearAll() async {
    final entries = AppRouting.instance.entries.keys.toList();
    for (final packageName in entries) {
      await AppRouting.instance.setTarget(packageName, null);
    }
    if (!mounted) return;
    setState(() {});
    unawaited(globalState.appController.applyProfile());
  }

  Widget _icon(Package package) {
    final cached = _icons[package.packageName];
    if (cached != null) {
      return Image.memory(cached, width: 38, height: 38, fit: BoxFit.cover);
    }
    return FutureBuilder<Uint8List?>(
      future: app.getPackageIcon(package.packageName),
      builder: (context, snapshot) {
        final bytes = snapshot.data;
        if (bytes != null && bytes.isNotEmpty) {
          _icons[package.packageName] = bytes;
          return Image.memory(bytes, width: 38, height: 38, fit: BoxFit.cover);
        }
        return Container(
          width: 38,
          height: 38,
          decoration: BoxDecoration(
            color: Theme.of(context).colorScheme.surfaceContainerHighest,
            borderRadius: BorderRadius.circular(10),
          ),
          alignment: Alignment.center,
          child: const Icon(Icons.android, size: 20),
        );
      },
    );
  }

  @override
  Widget build(BuildContext context) {
    final scheme = Theme.of(context).colorScheme;
    var packages = (_packages ?? const <Package>[])
        .where((package) => _showSystem || !package.system)
        .where((package) {
          if (_query.isEmpty) return true;
          final query = _query.toLowerCase();
          return package.label.toLowerCase().contains(query) ||
              package.packageName.toLowerCase().contains(query);
        })
        .toList()
      ..sort((a, b) => a.label.compareTo(b.label));

    if (_showConfigured) {
      packages = packages
          .where((package) =>
              AppRouting.instance.targetOf(package.packageName) != null)
          .toList();
    }

    final routed = AppRouting.instance.entries.length;

    return Scaffold(
      appBar: AppBar(
        title: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            const Text('按应用分流'),
            Text(
              '已为 $routed 个应用指定独立出口 · 优先级高于普通规则',
              style: TextStyle(fontSize: 12, color: scheme.onSurfaceVariant),
            ),
          ],
        ),
      ),
      body: Column(
        children: [
          Padding(
            padding: const EdgeInsets.fromLTRB(16, 8, 16, 8),
            child: Container(
              height: 40,
              padding: const EdgeInsets.all(4),
              decoration: BoxDecoration(
                color: scheme.surfaceContainerHighest,
                borderRadius: BorderRadius.circular(12),
              ),
              child: Row(
                children: [
                  _TabButton(
                    label: '全部应用',
                    selected: !_showConfigured,
                    onTap: () => setState(() => _showConfigured = false),
                  ),
                  _TabButton(
                    label: '已设置 ($routed)',
                    selected: _showConfigured,
                    onTap: () => setState(() => _showConfigured = true),
                  ),
                ],
              ),
            ),
          ),
          Padding(
            padding: const EdgeInsets.symmetric(horizontal: 16),
            child: TextField(
              controller: _searchController,
              onChanged: (value) => setState(() => _query = value.trim()),
              decoration: InputDecoration(
                isDense: true,
                filled: true,
                fillColor: scheme.surfaceContainerHighest,
                prefixIcon: const Icon(Icons.search),
                hintText: '搜索应用名称或包名…',
                border: OutlineInputBorder(
                  borderRadius: BorderRadius.circular(12),
                  borderSide: BorderSide.none,
                ),
              ),
            ),
          ),
          Padding(
            padding: const EdgeInsets.fromLTRB(16, 10, 16, 0),
            child: Row(
              children: [
                OutlinedButton(
                  onPressed: () => setState(() => _showSystem = !_showSystem),
                  child: Text(_showSystem ? '隐藏系统应用' : '显示系统应用'),
                ),
                const SizedBox(width: 10),
                OutlinedButton(
                  onPressed: routed == 0 ? null : _clearAll,
                  child: const Text('清空全部'),
                ),
              ],
            ),
          ),
          const Padding(
            padding: EdgeInsets.fromLTRB(16, 12, 16, 4),
            child: Align(
              alignment: Alignment.centerLeft,
              child: Text(
                '开启后自动启用原生 TUN 识别应用，命中应用优先走所选出出口。',
                style: TextStyle(fontSize: 12),
              ),
            ),
          ),
          Expanded(
            child: _loading
                ? const Center(child: CircularProgressIndicator())
                : packages.isEmpty
                ? const Center(child: Text('没有找到应用'))
                : ListView.separated(
                    padding: const EdgeInsets.fromLTRB(12, 4, 12, 24),
                    itemCount: packages.length,
                    separatorBuilder: (_, __) => Divider(
                      height: 1,
                      indent: 66,
                      color: scheme.outlineVariant.withValues(alpha: 0.35),
                    ),
                    itemBuilder: (context, index) {
                      final package = packages[index];
                      final current =
                          AppRouting.instance.targetOf(package.packageName) ??
                          '';
                      return ListTile(
                        contentPadding: const EdgeInsets.symmetric(
                          horizontal: 8,
                        ),
                        leading: ClipRRect(
                          borderRadius: BorderRadius.circular(10),
                          child: _icon(package),
                        ),
                        title: Text(
                          package.label,
                          maxLines: 1,
                          overflow: TextOverflow.ellipsis,
                        ),
                        subtitle: Text(
                          package.packageName,
                          maxLines: 1,
                          overflow: TextOverflow.ellipsis,
                          style: TextStyle(
                            fontSize: 12,
                            color: scheme.onSurfaceVariant,
                          ),
                        ),
                        trailing: Row(
                          mainAxisSize: MainAxisSize.min,
                          children: [
                            Container(
                              padding: const EdgeInsets.symmetric(
                                horizontal: 10,
                                vertical: 5,
                              ),
                              decoration: BoxDecoration(
                                color: current.isEmpty
                                    ? scheme.surfaceContainerHighest
                                    : scheme.primary.withValues(alpha: 0.14),
                                borderRadius: BorderRadius.circular(16),
                              ),
                              child: Text(
                                _chipLabel(current),
                                style: TextStyle(
                                  fontSize: 12,
                                  color: current.isEmpty
                                      ? scheme.onSurfaceVariant
                                      : scheme.primary,
                                ),
                              ),
                            ),
                            const Icon(Icons.chevron_right, size: 18),
                          ],
                        ),
                        onTap: () => _pick(package, current),
                      );
                    },
                  ),
          ),
        ],
      ),
    );
  }
}

class _TabButton extends StatelessWidget {
  const _TabButton({
    required this.label,
    required this.selected,
    required this.onTap,
  });

  final String label;
  final bool selected;
  final VoidCallback onTap;

  @override
  Widget build(BuildContext context) {
    final scheme = Theme.of(context).colorScheme;
    return Expanded(
      child: GestureDetector(
        onTap: onTap,
        child: Container(
          decoration: BoxDecoration(
            color: selected ? scheme.surface : Colors.transparent,
            borderRadius: BorderRadius.circular(9),
          ),
          alignment: Alignment.center,
          child: Text(
            label,
            style: TextStyle(
              fontSize: 13,
              fontWeight: selected ? FontWeight.w600 : FontWeight.w400,
              color: selected ? scheme.onSurface : scheme.onSurfaceVariant,
            ),
          ),
        ),
      ),
    );
  }
}
