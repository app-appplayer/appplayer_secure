import 'package:flutter_test/flutter_test.dart';
import 'package:appplayer_secure/appplayer_secure.dart';
import 'package:appplayer_secure/src/audit/default_audit_logger.dart';
import 'package:appplayer_secure/src/cryptography/default_crypto_provider.dart';

class _TestEvent extends AuditEvent {
  final String action;
  final Map<String, Object?> _props;
  _TestEvent(this.action, [Map<String, Object?>? props]) : _props = props ?? {};
  @override
  String get name => 'test_event';
  @override
  Map<String, Object?> get payload => {'action': action, ..._props};
}

void main() {
  late DefaultCryptoProvider crypto;
  late InMemoryLocalSink sink;
  late DefaultAuditLogger audit;

  setUp(() {
    crypto = DefaultCryptoProvider();
    sink = InMemoryLocalSink();
    audit = DefaultAuditLogger(crypto, sink);
  });

  group('AuditLogger smoke', () {
    test('record + verifyChain — valid (10 entries)', () async {
      for (var i = 0; i < 10; i++) {
        audit.record(_TestEvent('a$i'));
      }
      final entries = await audit.readLocal();
      expect(entries.length, 10);
      final v = await audit.verifyChain(entries);
      expect(v.valid, isTrue);
    });

    test(
      'detects chain tampering — modified payload of a middle entry',
      () async {
        audit.record(_TestEvent('a'));
        audit.record(_TestEvent('b'));
        audit.record(_TestEvent('c'));
        final entries = await audit.readLocal();
        // Arbitrarily modify the second entry's payload
        final tampered = AuditEntry(
          timestamp: entries[1].timestamp,
          prevHash: entries[1].prevHash,
          hashChain: entries[1].hashChain,
          payload: {'name': 'test_event', 'action': 'TAMPERED'},
        );
        final list = [entries[0], tampered, entries[2]];
        final v = await audit.verifyChain(list);
        expect(v.valid, isFalse);
        expect(v.brokenAt, 1);
      },
    );

    test('detects deletion of a chain entry', () async {
      audit.record(_TestEvent('a'));
      audit.record(_TestEvent('b'));
      audit.record(_TestEvent('c'));
      final entries = await audit.readLocal();
      final shortened = [entries[0], entries[2]];
      final v = await audit.verifyChain(shortened);
      expect(v.valid, isFalse);
      expect(v.brokenAt, 1);
    });

    test(
      'PIIGuard applied — drops email · token, preserves safe keys',
      () async {
        audit.record(
          _TestEvent('login', {
            'email': 'a@b.com',
            'token': 'eyJ...',
            'safe_field': 'kept',
          }),
        );
        final entries = await audit.readLocal();
        final p = entries.single.payload;
        expect(p.containsKey('email'), isFalse);
        expect(p.containsKey('token'), isFalse);
        expect(p['safe_field'], 'kept');
        expect(p['action'], 'login');
      },
    );

    test(
      'record failure is silent — a throwing sink does not block business logic',
      () {
        final failingSink = _FailingSink();
        final a = DefaultAuditLogger(crypto, failingSink);
        expect(() => a.record(_TestEvent('x')), returnsNormally);
      },
    );

    test('CEF export — CEF:0 prefix per line', () async {
      audit.record(_TestEvent('login'));
      audit.record(_TestEvent('logout'));
      final entries = await audit.readLocal();
      final cef = audit.exportCEF(entries);
      final lines = cef.trim().split('\n');
      expect(lines.length, 2);
      expect(
        lines.every((l) => l.startsWith('CEF:0|MakeMind|secure|')),
        isTrue,
      );
    });

    test('PIIGuard.registerBlocked — caller adds blocked keys', () async {
      PIIGuard.registerBlocked({'custom_secret'});
      audit.record(_TestEvent('x', {'custom_secret': 'value', 'ok': 'yes'}));
      final entries = await audit.readLocal();
      final p = entries.single.payload;
      expect(p.containsKey('custom_secret'), isFalse);
      expect(p['ok'], 'yes');
    });
  });

  group('SecureStorage (InMemory) smoke', () {
    late InMemorySecureStorage store;

    setUp(() {
      store = InMemorySecureStorage();
    });

    test('write / read / exists / delete', () async {
      await store.write('k1', 'v1');
      expect(await store.read('k1'), 'v1');
      expect(await store.exists('k1'), isTrue);
      await store.delete('k1');
      expect(await store.read('k1'), isNull);
      expect(await store.exists('k1'), isFalse);
    });

    test('namespace isolation', () async {
      await store.write('k', 'a', namespace: 'ns_a');
      await store.write('k', 'b', namespace: 'ns_b');
      expect(await store.read('k', namespace: 'ns_a'), 'a');
      expect(await store.read('k', namespace: 'ns_b'), 'b');
    });

    test('wipeNamespace — prefix match', () async {
      await store.write('k1', 'a', namespace: 'auth.session');
      await store.write('k2', 'b', namespace: 'auth.profile');
      await store.write('k3', 'c', namespace: 'sync.e2e');
      await store.wipeNamespace('auth.');
      expect(await store.read('k1', namespace: 'auth.session'), isNull);
      expect(await store.read('k2', namespace: 'auth.profile'), isNull);
      expect(await store.read('k3', namespace: 'sync.e2e'), 'c');
    });

    test('listKeys + prefix filter', () async {
      await store.write('a1', '1', namespace: 'ns');
      await store.write('a2', '2', namespace: 'ns');
      await store.write('b1', '3', namespace: 'ns');
      final all = await store.listKeys(namespace: 'ns');
      expect(all.toSet(), {'a1', 'a2', 'b1'});
      final aOnly = await store.listKeys(namespace: 'ns', prefix: 'a');
      expect(aOnly.toSet(), {'a1', 'a2'});
    });
  });
}

class _FailingSink implements LocalSink {
  @override
  Future<void> write(AuditEntry entry) async => throw StateError('sink down');
  @override
  Future<List<AuditEntry>> read({
    DateTime? from,
    DateTime? to,
    int? limit,
  }) async => [];
  @override
  Future<void> clear() async {}
}
