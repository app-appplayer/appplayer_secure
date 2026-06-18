import 'dart:convert';

import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:appplayer_secure/appplayer_secure.dart';
import 'package:appplayer_secure/src/audit/default_audit_logger.dart';
import 'package:appplayer_secure/src/audit/http_remote_sink.dart';
import 'package:appplayer_secure/src/audit/secure_storage_local_sink.dart';
import 'package:appplayer_secure/src/cryptography/default_crypto_provider.dart';

class _TestEvent extends AuditEvent {
  final String action;
  _TestEvent(this.action);
  @override
  String get name => 'test_event';
  @override
  Map<String, Object?> get payload => {'action': action};
}

/// Test http client — returns the response from the handler.
class _FakeHttpClient extends http.BaseClient {
  final Future<http.Response> Function(http.BaseRequest req) onSend;
  final List<http.BaseRequest> requests = [];
  _FakeHttpClient(this.onSend);

  @override
  Future<http.StreamedResponse> send(http.BaseRequest request) async {
    requests.add(request);
    final response = await onSend(request);
    return http.StreamedResponse(
      Stream.value(utf8.encode(response.body)),
      response.statusCode,
      headers: response.headers,
    );
  }
}

void main() {
  group('SecureStorageLocalSink', () {
    late DefaultCryptoProvider crypto;
    late InMemorySecureStorage storage;
    late SecureStorageLocalSink sink;

    setUp(() {
      crypto = DefaultCryptoProvider();
      storage = InMemorySecureStorage();
      sink = SecureStorageLocalSink(storage);
    });

    test('write + read — restores stored entries', () async {
      final audit = DefaultAuditLogger(crypto, sink);
      audit.record(_TestEvent('a'));
      audit.record(_TestEvent('b'));
      await Future<void>.delayed(Duration.zero);
      final entries = await audit.readLocal();
      expect(entries.length, 2);
      expect(entries[0].payload['action'], 'a');
      expect(entries[1].payload['action'], 'b');
    });

    test(
      'bootstrap — new instance reads existing entries + restores seq',
      () async {
        final audit1 = DefaultAuditLogger(crypto, sink);
        audit1.record(_TestEvent('first'));
        audit1.record(_TestEvent('second'));
        await Future<void>.delayed(Duration.zero);

        // New sink instance (same storage)
        final sink2 = SecureStorageLocalSink(storage);
        final entries = await sink2.read();
        expect(entries.length, 2);
        expect(entries[0].payload['action'], 'first');
        expect(entries[1].payload['action'], 'second');

        // Additional record via a new AuditLogger → seq continues
        final audit2 = DefaultAuditLogger(crypto, sink2);
        audit2.record(_TestEvent('third'));
        await Future<void>.delayed(Duration.zero);
        final all = await sink2.read();
        expect(all.length, 3);
        expect(all.last.payload['action'], 'third');
      },
    );

    test('read — time filter (from/to) + limit', () async {
      await sink.write(
        AuditEntry(
          timestamp: DateTime.utc(2026, 1, 1),
          prevHash: '',
          hashChain: 'h1',
          payload: {'name': 'e', 'action': 'a'},
        ),
      );
      await sink.write(
        AuditEntry(
          timestamp: DateTime.utc(2026, 2, 1),
          prevHash: 'h1',
          hashChain: 'h2',
          payload: {'name': 'e', 'action': 'b'},
        ),
      );
      await sink.write(
        AuditEntry(
          timestamp: DateTime.utc(2026, 3, 1),
          prevHash: 'h2',
          hashChain: 'h3',
          payload: {'name': 'e', 'action': 'c'},
        ),
      );
      final only = await sink.read(
        from: DateTime.utc(2026, 1, 15),
        to: DateTime.utc(2026, 2, 15),
      );
      expect(only.map((e) => e.payload['action']).toList(), ['b']);
      final limited = await sink.read(limit: 2);
      expect(limited.length, 2);
    });

    test('clear — deletes all entries + resets seq', () async {
      final audit = DefaultAuditLogger(crypto, sink);
      audit.record(_TestEvent('x'));
      audit.record(_TestEvent('y'));
      await Future<void>.delayed(Duration.zero);
      await sink.clear();
      final empty = await sink.read();
      expect(empty, isEmpty);
      // New records restart from e_00...001
      audit.record(_TestEvent('z'));
      await Future<void>.delayed(Duration.zero);
      final again = await sink.read();
      expect(again.length, 1);
    });

    test('maxEntries cap — deletes the oldest entry when exceeded', () async {
      final capped = SecureStorageLocalSink(storage, maxEntries: 3);
      for (var i = 0; i < 5; i++) {
        await capped.write(
          AuditEntry(
            timestamp: DateTime.utc(2026, 1, 1 + i),
            prevHash: 'p$i',
            hashChain: 'h$i',
            payload: {'name': 'e', 'i': i},
          ),
        );
      }
      final entries = await capped.read();
      // Only 3 remain; the oldest 2 are removed (i=0, i=1 dropped)
      expect(entries.length, 3);
      expect(entries.first.payload['i'], 2);
      expect(entries.last.payload['i'], 4);
    });

    test('chain integrity — passes DefaultAuditLogger.verifyChain', () async {
      final audit = DefaultAuditLogger(crypto, sink);
      for (var i = 0; i < 5; i++) {
        audit.record(_TestEvent('act-$i'));
      }
      await Future<void>.delayed(Duration.zero);
      final entries = await audit.readLocal();
      final v = await audit.verifyChain(entries);
      expect(v.valid, isTrue);
    });
  });

  group('HttpRemoteSink', () {
    test('push — POST + JSON body + 2xx passes', () async {
      late String capturedBody;
      final client = _FakeHttpClient((req) async {
        if (req is http.Request) {
          capturedBody = req.body;
        }
        expect(req.method, 'POST');
        expect(req.url.path, '/api/audit/ingest');
        return http.Response('', 200);
      });
      final sink = HttpRemoteSink(
        client: client,
        endpoint: Uri.parse('https://example.com/api/audit/ingest'),
      );
      await sink.push([
        AuditEntry(
          timestamp: DateTime.utc(2026, 1, 1),
          prevHash: '',
          hashChain: 'h1',
          payload: {'name': 'e', 'k': 'v'},
        ),
      ]);
      final decoded = jsonDecode(capturedBody) as Map<String, Object?>;
      expect((decoded['entries'] as List).length, 1);
      expect((decoded['entries'] as List).first, isA<Map>());
    });

    test(
      'tokenProvider — automatically attaches Authorization: Bearer',
      () async {
        String? capturedAuth;
        final client = _FakeHttpClient((req) async {
          capturedAuth = req.headers['Authorization'];
          return http.Response('', 200);
        });
        final sink = HttpRemoteSink(
          client: client,
          endpoint: Uri.parse('https://example.com/ingest'),
          tokenProvider: () async => 'TOKEN-X',
        );
        await sink.push([
          AuditEntry(
            timestamp: DateTime.utc(2026),
            prevHash: '',
            hashChain: 'h',
            payload: {'name': 'e'},
          ),
        ]);
        expect(capturedAuth, 'Bearer TOKEN-X');
      },
    );

    test('non-2xx → HttpRemoteSinkError', () async {
      final client = _FakeHttpClient(
        (req) async => http.Response('{"error":"rate limited"}', 429),
      );
      final sink = HttpRemoteSink(
        client: client,
        endpoint: Uri.parse('https://example.com/ingest'),
      );
      await expectLater(
        () => sink.push([
          AuditEntry(
            timestamp: DateTime.utc(2026),
            prevHash: '',
            hashChain: 'h',
            payload: {'name': 'e'},
          ),
        ]),
        throwsA(
          isA<HttpRemoteSinkError>().having((e) => e.status, 'status', 429),
        ),
      );
    });

    test('custom headers + empty batch no-op', () async {
      var called = false;
      final client = _FakeHttpClient((req) async {
        called = true;
        return http.Response('', 200);
      });
      final sink = HttpRemoteSink(
        client: client,
        endpoint: Uri.parse('https://example.com/ingest'),
        headers: {'X-Custom': 'v'},
      );
      await sink.push(const []); // empty → no network call
      expect(called, isFalse);
    });
  });

  group('AuditLogger + remote sink integration', () {
    test('flush — clears pending queue on successful remote push', () async {
      final crypto = DefaultCryptoProvider();
      final local = InMemoryLocalSink();
      var count = 0;
      final client = _FakeHttpClient((req) async {
        count++;
        return http.Response('', 200);
      });
      final remote = HttpRemoteSink(
        client: client,
        endpoint: Uri.parse('https://example.com/ingest'),
      );
      final audit = DefaultAuditLogger(crypto, local, remote: remote);
      audit.record(_TestEvent('x'));
      audit.record(_TestEvent('y'));
      await audit.flush();
      expect(count, 1);
    });

    test(
      'flush — keeps pending queue on remote 5xx (retries on next flush)',
      () async {
        final crypto = DefaultCryptoProvider();
        final local = InMemoryLocalSink();
        var attempts = 0;
        final client = _FakeHttpClient((req) async {
          attempts++;
          if (attempts == 1) return http.Response('', 503);
          return http.Response('', 200);
        });
        final remote = HttpRemoteSink(
          client: client,
          endpoint: Uri.parse('https://example.com/ingest'),
        );
        final audit = DefaultAuditLogger(crypto, local, remote: remote);
        audit.record(_TestEvent('a'));
        await audit.flush(); // First attempt fails — silent (requeue)
        expect(attempts, 1);
        await audit.flush(); // Second attempt succeeds
        expect(attempts, 2);
      },
    );
  });
}
