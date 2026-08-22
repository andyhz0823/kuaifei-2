import 'package:flutter_test/flutter_test.dart';
import 'package:hiddify/core/http_client/windows_subscription_downloader.dart';

void main() {
  test('parses repeated response headers and ignores status lines', () {
    final headers = WindowsSubscriptionDownloader.parseRawHeaders(
      'HTTP/1.1 200 OK\r\n'
      'Subscription-Userinfo: upload=1;download=2\r\n'
      'Set-Cookie: a=1\r\n'
      'Set-Cookie: b=2\r\n'
      '\r\n',
    );

    expect(headers['subscription-userinfo'], ['upload=1;download=2']);
    expect(headers['set-cookie'], ['a=1', 'b=2']);
    expect(headers.containsKey('http/1.1 200 ok'), isFalse);
  });

  test('round-trips isolate result maps', () {
    final result = WindowsSubscriptionDownloadResult.fromMap({
      'ok': true,
      'statusCode': 200,
      'headers': {
        'subscription-userinfo': ['upload=1;download=2'],
      },
    });

    expect(result.ok, isTrue);
    expect(result.statusCode, 200);
    expect(result.headers['subscription-userinfo'], ['upload=1;download=2']);
  });
}
