import 'dart:async';
import 'dart:ffi';
import 'dart:io';
import 'dart:isolate';
import 'dart:typed_data';

import 'package:ffi/ffi.dart';

// FFI requires paired native/Dart typedefs for each WinHTTP symbol.
// ignore_for_file: avoid_private_typedef_functions

/// Performs a subscription GET with the Windows WinHTTP stack.
///
/// This is deliberately only used after the app's regular direct request has
/// received an HTTP 403. WinHTTP uses the system networking stack directly and
/// explicitly disables proxy discovery, so importing a subscription never
/// requires Kuaifei's local mixed-port listener or another proxy client.
class WindowsSubscriptionDownloader {
  const WindowsSubscriptionDownloader();

  static const _accessTypeNoProxy = 1;
  static const _queryStatusCode = 19;
  static const _queryFlagNumber = 0x20000000;
  static const _queryRawHeadersCrlf = 22;
  static const _headerErrorInsufficientBuffer = 122;

  Future<WindowsSubscriptionDownloadResult?> download({
    required String url,
    required String savePath,
    required String userAgent,
    required Duration timeout,
  }) async {
    if (!Platform.isWindows) return null;

    final result = await Isolate.run(
      () => _downloadInWorker(
        url: url,
        savePath: savePath,
        userAgent: userAgent,
        timeoutMilliseconds: timeout.inMilliseconds,
      ),
    );
    return WindowsSubscriptionDownloadResult.fromMap(result);
  }

  static Map<String, Object?> _downloadInWorker({
    required String url,
    required String savePath,
    required String userAgent,
    required int timeoutMilliseconds,
  }) {
    // Some subscription gateways select the response format and access policy
    // from the client User-Agent. Keep the caller's UA first, then retry only
    // compatible client identities. This remains a direct WinHTTP request;
    // no local proxy is started or consulted.
    final requestedAgent = _sanitizeHeaderValue(userAgent.isEmpty ? 'Kuaifei subscription downloader' : userAgent);
    final agents = <String>{requestedAgent, 'v2rayN/7.0', 'ClashMeta/1.0', 'sing-box/1.0'};

    Map<String, Object?>? lastResult;
    for (final agent in agents) {
      final result = _downloadInWorkerOnce(
        url: url,
        savePath: savePath,
        userAgent: agent,
        timeoutMilliseconds: timeoutMilliseconds,
      );
      lastResult = result;
      if (result['ok'] == true || result['statusCode'] != 403) return result;
    }
    return lastResult ?? {'ok': false, 'error': 'No compatible User-Agent was available.'};
  }

  static Map<String, Object?> _downloadInWorkerOnce({
    required String url,
    required String savePath,
    required String userAgent,
    required int timeoutMilliseconds,
  }) {
    final uri = Uri.parse(url);
    if (!uri.isScheme('http') && !uri.isScheme('https')) {
      return {'ok': false, 'error': 'Only HTTP(S) subscription URLs are supported.'};
    }

    final api = _WinHttpApi();
    final agent = _sanitizeHeaderValue(userAgent.isEmpty ? 'Kuaifei subscription downloader' : userAgent);
    final target = '${uri.path.isEmpty ? '/' : uri.path}${uri.hasQuery ? '?${uri.query}' : ''}';
    final port = uri.hasPort ? uri.port : (uri.isScheme('https') ? 443 : 80);

    final session = api.open(agent, _accessTypeNoProxy);
    if (session == nullptr) return _lastError('WinHttpOpen');

    Pointer<Void> connection = nullptr;
    Pointer<Void> request = nullptr;
    try {
      if (!api.setTimeouts(session, timeoutMilliseconds)) return _lastError('WinHttpSetTimeouts');

      connection = api.connect(session, uri.host, port);
      if (connection == nullptr) return _lastError('WinHttpConnect');

      request = api.openRequest(connection, 'GET', target, secure: uri.isScheme('https'));
      if (request == nullptr) return _lastError('WinHttpOpenRequest');

      final compatibilityHeaders =
          'User-Agent: $agent\r\nAccept: */*\r\nAccept-Encoding: identity\r\nCache-Control: no-cache\r\n';
      if (!api.sendRequest(request, compatibilityHeaders)) return _lastError('WinHttpSendRequest');
      if (!api.receiveResponse(request)) return _lastError('WinHttpReceiveResponse');

      final statusCode = api.queryStatusCode(request);
      final headers = api.queryResponseHeaders(request);
      final parsedStatusCode = statusCode;
      if (parsedStatusCode == null) return {'ok': false, 'error': 'WinHTTP returned no HTTP status code.'};

      if (parsedStatusCode < 200 || parsedStatusCode >= 300) {
        return {'ok': false, 'statusCode': parsedStatusCode, 'headers': headers, 'error': 'HTTP $parsedStatusCode'};
      }

      final sink = File(savePath).openSync(mode: FileMode.writeOnly);
      try {
        while (true) {
          final available = api.queryDataAvailable(request);
          if (available == null) return _lastError('WinHttpQueryDataAvailable');
          if (available == 0) break;
          final data = api.readData(request, available);
          if (data == null) return _lastError('WinHttpReadData');
          sink.writeFromSync(data);
        }
      } finally {
        sink.closeSync();
      }

      return {'ok': true, 'statusCode': parsedStatusCode, 'headers': headers};
    } finally {
      if (request != nullptr) api.closeHandle(request);
      if (connection != nullptr) api.closeHandle(connection);
      api.closeHandle(session);
    }
  }

  static Map<String, Object?> _lastError(String operation) => {
    'ok': false,
    'error': '$operation failed with Windows error ${_WinHttpApi.currentLastError()}.',
  };

  /// Parses the WinHTTP CRLF header block without preserving sensitive URLs.
  static Map<String, List<String>> parseRawHeaders(String rawHeaders) {
    final headers = <String, List<String>>{};
    for (final line in rawHeaders.split(RegExp(r'\r?\n'))) {
      final separator = line.indexOf(':');
      if (separator <= 0) continue;
      final name = line.substring(0, separator).trim().toLowerCase();
      final value = line.substring(separator + 1).trim();
      if (name.isEmpty) continue;
      headers.putIfAbsent(name, () => []).add(value);
    }
    return headers;
  }

  static String _sanitizeHeaderValue(String value) => value.replaceAll(RegExp(r'[\r\n]'), ' ').trim();
}

class WindowsSubscriptionDownloadResult {
  const WindowsSubscriptionDownloadResult({required this.ok, this.statusCode, this.headers = const {}, this.error});

  factory WindowsSubscriptionDownloadResult.fromMap(Map<String, Object?> map) {
    final rawHeaders = map['headers'];
    return WindowsSubscriptionDownloadResult(
      ok: map['ok'] == true,
      statusCode: map['statusCode'] as int?,
      headers: rawHeaders is Map
          ? rawHeaders.map(
              (key, value) =>
                  MapEntry(key.toString(), (value as List).map((item) => item.toString()).toList(growable: false)),
            )
          : const {},
      error: map['error'] as String?,
    );
  }

  final bool ok;
  final int? statusCode;
  final Map<String, List<String>> headers;
  final String? error;
}

class _WinHttpApi {
  _WinHttpApi() : _library = DynamicLibrary.open('winhttp.dll');

  final DynamicLibrary _library;

  late final _WinHttpOpenDart _winHttpOpen = _library.lookupFunction<_WinHttpOpenNative, _WinHttpOpenDart>(
    'WinHttpOpen',
  );
  late final _WinHttpConnectDart _winHttpConnect = _library.lookupFunction<_WinHttpConnectNative, _WinHttpConnectDart>(
    'WinHttpConnect',
  );
  late final _WinHttpOpenRequestDart _winHttpOpenRequest = _library
      .lookupFunction<_WinHttpOpenRequestNative, _WinHttpOpenRequestDart>('WinHttpOpenRequest');
  late final _WinHttpSetTimeoutsDart _winHttpSetTimeouts = _library
      .lookupFunction<_WinHttpSetTimeoutsNative, _WinHttpSetTimeoutsDart>('WinHttpSetTimeouts');
  late final _WinHttpSendRequestDart _winHttpSendRequest = _library
      .lookupFunction<_WinHttpSendRequestNative, _WinHttpSendRequestDart>('WinHttpSendRequest');
  late final _WinHttpReceiveResponseDart _winHttpReceiveResponse = _library
      .lookupFunction<_WinHttpReceiveResponseNative, _WinHttpReceiveResponseDart>('WinHttpReceiveResponse');
  late final _WinHttpQueryHeadersDart _winHttpQueryHeaders = _library
      .lookupFunction<_WinHttpQueryHeadersNative, _WinHttpQueryHeadersDart>('WinHttpQueryHeaders');
  late final _WinHttpQueryDataAvailableDart _winHttpQueryDataAvailable = _library
      .lookupFunction<_WinHttpQueryDataAvailableNative, _WinHttpQueryDataAvailableDart>('WinHttpQueryDataAvailable');
  late final _WinHttpReadDataDart _winHttpReadData = _library
      .lookupFunction<_WinHttpReadDataNative, _WinHttpReadDataDart>('WinHttpReadData');
  late final _WinHttpCloseHandleDart _winHttpCloseHandle = _library
      .lookupFunction<_WinHttpCloseHandleNative, _WinHttpCloseHandleDart>('WinHttpCloseHandle');
  late final _GetLastErrorDart _getLastError = DynamicLibrary.open(
    'kernel32.dll',
  ).lookupFunction<_GetLastErrorNative, _GetLastErrorDart>('GetLastError');

  Pointer<Void> open(String userAgent, int accessType) {
    final agent = userAgent.toNativeUtf16();
    try {
      return _winHttpOpen(agent, accessType, nullptr, nullptr, 0);
    } finally {
      calloc.free(agent);
    }
  }

  Pointer<Void> connect(Pointer<Void> session, String host, int port) {
    final server = host.toNativeUtf16();
    try {
      return _winHttpConnect(session, server, port, 0);
    } finally {
      calloc.free(server);
    }
  }

  Pointer<Void> openRequest(Pointer<Void> connection, String method, String target, {required bool secure}) {
    final verb = method.toNativeUtf16();
    final objectName = target.toNativeUtf16();
    try {
      return _winHttpOpenRequest(connection, verb, objectName, nullptr, nullptr, nullptr, secure ? 0x00800000 : 0);
    } finally {
      calloc.free(verb);
      calloc.free(objectName);
    }
  }

  bool setTimeouts(Pointer<Void> session, int timeout) =>
      _winHttpSetTimeouts(session, timeout, timeout, timeout, timeout) != 0;

  bool sendRequest(Pointer<Void> request, String headers) {
    final nativeHeaders = headers.toNativeUtf16();
    try {
      return _winHttpSendRequest(request, nativeHeaders, headers.length, nullptr, 0, 0, 0) != 0;
    } finally {
      calloc.free(nativeHeaders);
    }
  }

  bool receiveResponse(Pointer<Void> request) => _winHttpReceiveResponse(request, nullptr) != 0;

  int? queryStatusCode(Pointer<Void> request) {
    final status = calloc<Uint32>();
    final size = calloc<Uint32>()..value = sizeOf<Uint32>();
    try {
      if (_winHttpQueryHeaders(
            request,
            WindowsSubscriptionDownloader._queryStatusCode | WindowsSubscriptionDownloader._queryFlagNumber,
            nullptr,
            status.cast(),
            size,
            nullptr,
          ) ==
          0) {
        return null;
      }
      return status.value;
    } finally {
      calloc.free(status);
      calloc.free(size);
    }
  }

  Map<String, List<String>> queryResponseHeaders(Pointer<Void> request) {
    final headers = <String, List<String>>{};
    final rawHeaders = queryString(request, WindowsSubscriptionDownloader._queryRawHeadersCrlf);
    if (rawHeaders != null) {
      headers.addAll(WindowsSubscriptionDownloader.parseRawHeaders(rawHeaders));
    }

    for (final name in const [
      'subscription-userinfo',
      'profile-title',
      'profile-update-interval',
      'connection-test-url',
      'remote-dns-address',
      'profile-web-page-url',
      'support-url',
    ]) {
      if (headers.containsKey(name)) continue;
      final value = queryString(request, 65535, name: name);
      if (value != null && value.isNotEmpty) headers[name] = [value];
    }
    return headers;
  }

  String? queryString(Pointer<Void> request, int query, {String? name}) {
    final nativeName = name?.toNativeUtf16();
    final size = calloc<Uint32>()..value = 0;
    try {
      _winHttpQueryHeaders(request, query, nativeName ?? nullptr, nullptr, size, nullptr);
      if (lastErrorCode != WindowsSubscriptionDownloader._headerErrorInsufficientBuffer || size.value == 0) return null;
      final buffer = calloc<Uint16>((size.value + sizeOf<Uint16>() - 1) ~/ sizeOf<Uint16>());
      try {
        if (_winHttpQueryHeaders(request, query, nativeName ?? nullptr, buffer.cast(), size, nullptr) == 0) return null;
        return buffer.cast<Utf16>().toDartString();
      } finally {
        calloc.free(buffer);
      }
    } finally {
      calloc.free(size);
      if (nativeName != null) calloc.free(nativeName);
    }
  }

  int? queryDataAvailable(Pointer<Void> request) {
    final available = calloc<Uint32>();
    try {
      if (_winHttpQueryDataAvailable(request, available) == 0) return null;
      return available.value;
    } finally {
      calloc.free(available);
    }
  }

  Uint8List? readData(Pointer<Void> request, int available) {
    final buffer = calloc<Uint8>(available);
    final read = calloc<Uint32>();
    try {
      if (_winHttpReadData(request, buffer.cast(), available, read) == 0) return null;
      return Uint8List.fromList(buffer.asTypedList(read.value));
    } finally {
      calloc.free(buffer);
      calloc.free(read);
    }
  }

  bool closeHandle(Pointer<Void> handle) => _winHttpCloseHandle(handle) != 0;

  int get lastErrorCode => _getLastError();

  static int currentLastError() =>
      DynamicLibrary.open('kernel32.dll').lookupFunction<_GetLastErrorNative, _GetLastErrorDart>('GetLastError')();
}

typedef _WinHttpOpenNative = Pointer<Void> Function(Pointer<Utf16>, Uint32, Pointer<Utf16>, Pointer<Utf16>, Uint32);
typedef _WinHttpOpenDart = Pointer<Void> Function(Pointer<Utf16>, int, Pointer<Utf16>, Pointer<Utf16>, int);
typedef _WinHttpConnectNative = Pointer<Void> Function(Pointer<Void>, Pointer<Utf16>, Uint16, Uint32);
typedef _WinHttpConnectDart = Pointer<Void> Function(Pointer<Void>, Pointer<Utf16>, int, int);
typedef _WinHttpOpenRequestNative =
    Pointer<Void> Function(
      Pointer<Void>,
      Pointer<Utf16>,
      Pointer<Utf16>,
      Pointer<Utf16>,
      Pointer<Utf16>,
      Pointer<Pointer<Utf16>>,
      Uint32,
    );
typedef _WinHttpOpenRequestDart =
    Pointer<Void> Function(
      Pointer<Void>,
      Pointer<Utf16>,
      Pointer<Utf16>,
      Pointer<Utf16>,
      Pointer<Utf16>,
      Pointer<Pointer<Utf16>>,
      int,
    );
typedef _WinHttpSetTimeoutsNative = Int32 Function(Pointer<Void>, Int32, Int32, Int32, Int32);
typedef _WinHttpSetTimeoutsDart = int Function(Pointer<Void>, int, int, int, int);
typedef _WinHttpSendRequestNative =
    Int32 Function(Pointer<Void>, Pointer<Utf16>, Uint32, Pointer<Void>, Uint32, Uint32, IntPtr);
typedef _WinHttpSendRequestDart = int Function(Pointer<Void>, Pointer<Utf16>, int, Pointer<Void>, int, int, int);
typedef _WinHttpReceiveResponseNative = Int32 Function(Pointer<Void>, Pointer<Void>);
typedef _WinHttpReceiveResponseDart = int Function(Pointer<Void>, Pointer<Void>);
typedef _WinHttpQueryHeadersNative =
    Int32 Function(Pointer<Void>, Uint32, Pointer<Utf16>, Pointer<Void>, Pointer<Uint32>, Pointer<Uint32>);
typedef _WinHttpQueryHeadersDart =
    int Function(Pointer<Void>, int, Pointer<Utf16>, Pointer<Void>, Pointer<Uint32>, Pointer<Uint32>);
typedef _WinHttpQueryDataAvailableNative = Int32 Function(Pointer<Void>, Pointer<Uint32>);
typedef _WinHttpQueryDataAvailableDart = int Function(Pointer<Void>, Pointer<Uint32>);
typedef _WinHttpReadDataNative = Int32 Function(Pointer<Void>, Pointer<Void>, Uint32, Pointer<Uint32>);
typedef _WinHttpReadDataDart = int Function(Pointer<Void>, Pointer<Void>, int, Pointer<Uint32>);
typedef _WinHttpCloseHandleNative = Int32 Function(Pointer<Void>);
typedef _WinHttpCloseHandleDart = int Function(Pointer<Void>);
typedef _GetLastErrorNative = Uint32 Function();
typedef _GetLastErrorDart = int Function();
