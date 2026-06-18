/// MOD-SECURE-AUDIT · HttpRemoteSink — sends audit batches to the server via HTTP POST.
///
/// Inject a `Client` from `package:http` — the caller configures auth headers · mTLS, etc.
/// This sink sends a batch as a single POST and throws on non-2xx responses (AuditLogger requeues).
library secure.audit.http_remote_sink;

import 'dart:convert';

import 'package:http/http.dart' as http;

import 'audit_logger.dart';

class HttpRemoteSink implements RemoteSink {
  final http.Client _client;
  final Uri _endpoint;
  final Map<String, String> _headers;
  final Future<String?> Function()? _tokenProvider;

  HttpRemoteSink({
    required http.Client client,
    required Uri endpoint,
    Map<String, String>? headers,
    Future<String?> Function()? tokenProvider,
  }) : _client = client,
       _endpoint = endpoint,
       _headers = headers ?? const {},
       _tokenProvider = tokenProvider;

  @override
  Future<void> push(List<AuditEntry> batch) async {
    if (batch.isEmpty) return;
    final body = jsonEncode({
      'entries':
          batch
              .map(
                (e) => {
                  'timestamp': e.timestamp.toIso8601String(),
                  'prevHash': e.prevHash,
                  'hashChain': e.hashChain,
                  'payload': e.payload,
                },
              )
              .toList(),
    });
    final headers = <String, String>{
      'content-type': 'application/json',
      ..._headers,
    };
    final token = await _tokenProvider?.call();
    if (token != null && !headers.containsKey('Authorization')) {
      headers['Authorization'] = 'Bearer $token';
    }
    final res = await _client.post(_endpoint, body: body, headers: headers);
    if (res.statusCode < 200 || res.statusCode >= 300) {
      throw HttpRemoteSinkError(res.statusCode, res.body);
    }
  }
}

class HttpRemoteSinkError implements Exception {
  final int status;
  final String body;
  const HttpRemoteSinkError(this.status, this.body);
  @override
  String toString() => 'HttpRemoteSinkError(status=$status)';
}
