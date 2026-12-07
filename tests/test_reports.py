import base64
import io
import random
import sys
import unittest

from introspection_check.cli import main


def sample(path):
    with open(path, encoding='utf-8') as source:
        return source.read()


class Reports(unittest.TestCase):
    def run_case(self, case):
        args, code, expected, error, data = case
        def opener(path):
            if path == 'req.txt':
                return 'nope\n' if error else 'token=abc&token_type_hint=access_token\n'
            if data is None:
                raise OSError()
            return data
        stdout, stderr = io.StringIO(), io.StringIO()
        actual = main(args, stdout, stderr, opener)
        self.assertEqual((actual, stdout.getvalue(), stderr.getvalue()), (code, expected, error))

    def test_rfc7662_accept(self):
        self.run_case((['--now', '1419353238', '--skew', '60', '--resource-id', 'https://protected.example.net/resource', 'samples/active-7662.txt'], 0, 'note unknown extension_field\nnote cache a cached active true must not outlive exp\nverdict: accept\n', '', sample('samples/active-7662.txt')))

    def test_rfc9701_accept(self):
        self.run_case((['--now', '1514797900', '--skew', '60', '--resource-id', 'https://rs.example.com/resource', 'samples/jwt-9701.txt'], 0, 'note signature-not-checked signature not checked\nnote unknown birthdate\nnote unknown family_name\nnote unknown given_name\nnote cache a cached active true must not outlive exp\nverdict: accept\n', '', sample('samples/jwt-9701.txt')))

    def test_inactive(self):
        self.run_case((['--now', '1700000050', '--skew', '60', 'samples/inactive.txt'], 1, 'error inactive\nverdict: reject\n', '', sample('samples/inactive.txt')))

    def test_inactive_extra_json(self):
        self.run_case((['--now', '1700000050', '--skew', '60', '--expect-client-id', 'other', 'samples/inactive-extra.txt'], 1, 'error inactive\nwarn inactive-extra 2\nverdict: reject\n', '', sample('samples/inactive-extra.txt')))

    def test_inactive_ignores_client_and_exp(self):
        self.run_case((['--now', '1700000050', '--skew', '60', '--expect-client-id', 'other', 'resp.txt'], 1, 'error inactive\nwarn inactive-extra 2\nverdict: reject\n', '', 'HTTP/1.1 200 OK\nContent-Type: application/json\n\n{"active":false,"client_id":"c","exp":1}\n'))

    def test_active_string(self):
        self.run_case((['--now', '1700000050', '--skew', '60', 'samples/active-string.txt'], 1, 'error active-type\nverdict: reject\n', '', sample('samples/active-string.txt')))

    def test_active_number(self):
        self.run_case((['--now', '1700000050', '--skew', '60', 'resp.txt'], 1, 'error active-type\nverdict: reject\n', '', 'HTTP/1.1 200 OK\nContent-Type: application/json\n\n{"active":1}\n'))

    def test_active_missing(self):
        self.run_case((['--now', '1700000050', '--skew', '60', 'resp.txt'], 1, 'error active-missing\nverdict: reject\n', '', 'HTTP/1.1 200 OK\nContent-Type: application/json\n\n{}\n'))

    def test_duplicate_active(self):
        self.run_case((['--now', '1700000050', '--skew', '60', 'samples/duplicate-active.txt'], 1, 'error duplicate active\nverdict: reject\n', '', sample('samples/duplicate-active.txt')))

    def test_expired_skew0(self):
        self.run_case((['--now', '1700000050', '--skew', '0', 'resp.txt'], 1, 'error expired exp\nnote cache a cached active true must not outlive exp\nnote resource-unchecked\nverdict: reject\n', '', 'HTTP/1.1 200 OK\nContent-Type: application/json\n\n{"active":true,"exp":1700000050}\n'))

    def test_expired_skew_boundary(self):
        self.run_case((['--now', '1700000050', '--skew', '60', 'resp.txt'], 1, 'error expired exp\nnote cache a cached active true must not outlive exp\nnote resource-unchecked\nverdict: reject\n', '', 'HTTP/1.1 200 OK\nContent-Type: application/json\n\n{"active":true,"exp":1699999990}\n'))

    def test_inside_skew(self):
        self.run_case((['--now', '1700000050', '--skew', '60', 'resp.txt'], 0, 'note cache a cached active true must not outlive exp\nnote resource-unchecked\nverdict: accept\n', '', 'HTTP/1.1 200 OK\nContent-Type: application/json\n\n{"active":true,"exp":1699999991}\n'))

    def test_millis(self):
        self.run_case((['--now', '1700000050', '--skew', '60', 'samples/millis.txt'], 1, 'error time-millis exp\nnote cache-no-exp a cached active true has no exp\nnote resource-unchecked\nverdict: reject\n', '', sample('samples/millis.txt')))

    def test_float_exp_asks(self):
        self.run_case((['--now', '1700000050', '--skew', '60', 'resp.txt'], 1, 'warn time-float exp\nnote cache-no-exp a cached active true has no exp\nnote resource-unchecked\nverdict: ask\n', '', 'HTTP/1.1 200 OK\nContent-Type: application/json\n\n{"active":true,"exp":1.5}\n'))

    def test_float_iat_accepts(self):
        self.run_case((['--now', '1700000050', '--skew', '60', 'resp.txt'], 0, 'warn time-float iat\nnote cache-no-exp a cached active true has no exp\nnote resource-unchecked\nverdict: accept\n', '', 'HTTP/1.1 200 OK\nContent-Type: application/json\n\n{"active":true,"iat":1.5}\n'))

    def test_nbf(self):
        self.run_case((['--now', '1700000050', '--skew', '60', 'resp.txt'], 1, 'error not-yet nbf\nnote cache-no-exp a cached active true has no exp\nnote resource-unchecked\nverdict: reject\n', '', 'HTTP/1.1 200 OK\nContent-Type: application/json\n\n{"active":true,"nbf":1700000111}\n'))

    def test_scope_list(self):
        self.run_case((['--now', '1700000050', '--skew', '60', 'samples/scope-list.txt'], 1, 'error scope-type json-list oauth-string\nnote cache-no-exp a cached active true has no exp\nnote resource-unchecked\nverdict: reject\n', '', sample('samples/scope-list.txt')))

    def test_scope_double_space(self):
        self.run_case((['--now', '1700000050', '--skew', '60', 'resp.txt'], 1, 'error scope-token\nnote cache-no-exp a cached active true has no exp\nnote resource-unchecked\nverdict: reject\n', '', 'HTTP/1.1 200 OK\nContent-Type: application/json\n\n{"active":true,"scope":"read  write"}\n'))

    def test_scope_substring(self):
        self.run_case((['--now', '1700000050', '--skew', '60', '--resource-id', 'https://rs.example/api', '--require-scope', 'read', 'resp.txt'], 1, 'error insufficient-scope\nnote cache-no-exp a cached active true has no exp\nverdict: reject\n', '', 'HTTP/1.1 200 OK\nContent-Type: application/json\n\n{"active":true,"scope":"reading","aud":"https://rs.example/api"}\n'))

    def test_scope_miss(self):
        self.run_case((['--now', '1700000050', '--skew', '60', '--resource-id', 'https://rs.example/api', '--require-scope', 'write', 'samples/scope-miss.txt'], 1, 'error insufficient-scope\nnote cache-no-exp a cached active true has no exp\nverdict: reject\n', '', sample('samples/scope-miss.txt')))

    def test_scope_hit(self):
        self.run_case((['--now', '1700000050', '--skew', '60', '--resource-id', 'https://rs.example/api', '--require-scope', 'read', 'resp.txt'], 0, 'note cache-no-exp a cached active true has no exp\nverdict: accept\n', '', 'HTTP/1.1 200 OK\nContent-Type: application/json\n\n{"active":true,"scope":"read","aud":"https://rs.example/api"}\n'))

    def test_aud_list(self):
        self.run_case((['--now', '1700000050', '--skew', '60', '--resource-id', 'https://rs.example/api', 'samples/aud-list.txt'], 0, 'note cache-no-exp a cached active true has no exp\nverdict: accept\n', '', sample('samples/aud-list.txt')))

    def test_aud_other(self):
        self.run_case((['--now', '1700000050', '--skew', '60', '--resource-id', 'https://rs.example/api', 'samples/aud-other.txt'], 1, 'error aud-mismatch\nnote cache-no-exp a cached active true has no exp\nverdict: reject\n', '', sample('samples/aud-other.txt')))

    def test_aud_prefix(self):
        self.run_case((['--now', '1700000050', '--skew', '60', '--resource-id', 'https://rs.example/api', 'samples/aud-prefix.txt'], 1, 'error aud-mismatch\nnote cache-no-exp a cached active true has no exp\nverdict: reject\n', '', sample('samples/aud-prefix.txt')))

    def test_aud_slash(self):
        self.run_case((['--now', '1700000050', '--skew', '60', '--resource-id', 'https://rs.example/api', 'samples/aud-slash.txt'], 1, 'error aud-mismatch\nnote cache-no-exp a cached active true has no exp\nverdict: reject\n', '', sample('samples/aud-slash.txt')))

    def test_aud_missing_asks(self):
        self.run_case((['--now', '1700000050', '--skew', '60', '--resource-id', 'https://rs.example/api', '--require-scope', 'read', 'samples/no-aud.txt'], 1, 'note aud-missing\nnote cache-no-exp a cached active true has no exp\nverdict: ask\n', '', sample('samples/no-aud.txt')))

    def test_client_mismatch(self):
        self.run_case((['--now', '1700000050', '--skew', '60', '--resource-id', 'https://rs.example/api', '--expect-client-id', 'client-b', 'samples/client-mismatch.txt'], 1, 'error client-id mismatch\nnote cache-no-exp a cached active true has no exp\nverdict: reject\n', '', sample('samples/client-mismatch.txt')))

    def test_client_missing(self):
        self.run_case((['--now', '1700000050', '--skew', '60', '--resource-id', 'https://rs.example/api', '--expect-client-id', 'client-a', 'resp.txt'], 1, 'error client-id missing\nnote cache-no-exp a cached active true has no exp\nverdict: reject\n', '', 'HTTP/1.1 200 OK\nContent-Type: application/json\n\n{"active":true,"aud":"https://rs.example/api"}\n'))

    def test_client_match(self):
        self.run_case((['--now', '1700000050', '--skew', '60', '--resource-id', 'https://rs.example/api', '--expect-client-id', 'client-a', 'resp.txt'], 0, 'note cache-no-exp a cached active true has no exp\nverdict: accept\n', '', 'HTTP/1.1 200 OK\nContent-Type: application/json\n\n{"active":true,"aud":"https://rs.example/api","client_id":"client-a"}\n'))

    def test_status_401(self):
        self.run_case((['samples/status-401.txt'], 1, 'error caller-refused\nverdict: reject\n', '', sample('samples/status-401.txt')))

    def test_status_400(self):
        self.run_case((['resp.txt'], 1, 'error status\nverdict: reject\n', '', 'HTTP/1.1 400 Bad Request\nContent-Type: application/json\n\nno\n'))

    def test_html(self):
        self.run_case((['--now', '1700000050', '--skew', '60', 'samples/html.txt'], 1, 'error content-type\nverdict: reject\n', '', sample('samples/html.txt')))

    def test_charset_utf8(self):
        self.run_case((['--now', '1700000050', '--skew', '60', 'resp.txt'], 0, 'note cache-no-exp a cached active true has no exp\nnote resource-unchecked\nverdict: accept\n', '', 'HTTP/1.1 200 OK\nContent-Type: application/json; charset=utf-8\n\n{"active":true}\n'))
        self.run_case((['--now', '1', 'resp.txt'], 0, 'note cache-no-exp a cached active true has no exp\nnote resource-unchecked\nverdict: accept\n', '', 'HTTP/1.1 200 OK\nContent-Type: application/json; foo="a;b"; charset=UTF-8\n\n{"active":true}\n'))
        for parameter in ('foo="a;b"; FOO=x', 'foo="a;b', 'foo="a;b"x', 'foo="a\\b"'):
            self.run_case((['--now', '1', 'resp.txt'], 1, 'error content-type\nverdict: reject\n', '', 'HTTP/1.1 200 OK\nContent-Type: application/json; ' + parameter + '\n\n{"active":true}\n'))

    def test_charset_utf16(self):
        self.run_case((['--now', '1700000050', '--skew', '60', 'resp.txt'], 1, 'error content-type\nverdict: reject\n', '', 'HTTP/1.1 200 OK\nContent-Type: application/json; charset=utf-16\n\n{"active":true}\n'))

    def test_date_header_is_clock(self):
        self.run_case((['resp.txt'], 0, 'note cache a cached active true must not outlive exp\nnote resource-unchecked\nverdict: accept\n', '', 'HTTP/1.1 200 OK\nDate: Sun, 06 Nov 1994 08:49:37 GMT\nContent-Type: application/json\n\n{"active":true,"exp":784111778}\n'))

    def test_bad_date_with_now(self):
        self.run_case((['--now', '1700000050', '--skew', '60', 'resp.txt'], 0, 'warn date-header\nnote cache-no-exp a cached active true has no exp\nnote resource-unchecked\nverdict: accept\n', '', 'HTTP/1.1 200 OK\nDate: not-a-date\nContent-Type: application/json\n\n{"active":true}\n'))

    def test_now_required(self):
        self.run_case((['resp.txt'], 2, '', 'unreadable now\n', 'HTTP/1.1 200 OK\nContent-Type: application/json\n\n{}\n'))

    def test_jwt_inactive_extra(self):
        self.run_case((['--now', '1514797900', '--skew', '60', '--resource-id', 'https://rs.example.com/resource', 'samples/jwt-inactive-extra.txt'], 1, 'note signature-not-checked signature not checked\nerror inactive\nerror inactive-extra 1\nverdict: reject\n', '', sample('samples/jwt-inactive-extra.txt')))

        prefix = 'HTTP/1.1 200 OK\nContent-Type: application/token-introspection+jwt\n\n'
        header, payload, _ = sample('samples/jwt-inactive-extra.txt').split('\n\n', 1)[1].strip().split('.')
        expected = 'note signature-not-checked signature not checked\nerror inactive\nerror inactive-extra 1\nverdict: reject\n'
        for signature in ('a', 'a=', 'a==', 'ab='):
            self.run_case((['--now', '1514797900', 'resp.txt'], 1, expected, '', prefix + header + '.' + payload + '.' + signature))
        for signature in ('a+', 'a/', 'a===', 'a=b'):
            self.run_case((['--now', '1514797900', 'resp.txt'], 1, 'error jwt-b64\nverdict: reject\n', '', prefix + header + '.' + payload + '.' + signature))
        for token in ('a.' + payload + '.sig', header + '.a.sig', 'ab=.' + payload + '.sig'):
            self.run_case((['--now', '1514797900', 'resp.txt'], 1, 'error jwt-b64\nverdict: reject\n', '', prefix + token))

    def test_jwt_five_parts(self):
        self.run_case((['--now', '1514797900', 'resp.txt'], 1, 'note jwt-encrypted not readable offline\nverdict: ask\n', '', 'HTTP/1.1 200 OK\nContent-Type: application/token-introspection+jwt\n\na.b.c.d.e\n'))

    def test_jwt_alg_none(self):
        self.run_case((['--now', '10', 'resp.txt'], 1, 'note signature-not-checked signature not checked\nerror jwt-alg\nverdict: reject\n', '', 'HTTP/1.1 200 OK\nContent-Type: application/token-introspection+jwt\n\neyJ0eXAiOiJ0b2tlbi1pbnRyb3NwZWN0aW9uK2p3dCIsImFsZyI6Im5vbmUifQ.e30.c2ln\n'))

    def test_jwt_bad_typ(self):
        self.run_case((['--now', '10', 'resp.txt'], 1, 'note signature-not-checked signature not checked\nerror jwt-typ\nverdict: reject\n', '', 'HTTP/1.1 200 OK\nContent-Type: application/token-introspection+jwt\n\neyJ0eXAiOiJKV1QiLCJhbGciOiJSUzI1NiJ9.e30.c2ln\n'))

    def test_jwt_outer_aud(self):
        self.run_case((['--now', '1514797900', '--resource-id', 'https://rs.example.com/resource', 'resp.txt'], 1, 'note signature-not-checked signature not checked\nerror jwt-aud\nnote cache-no-exp a cached active true has no exp\nverdict: reject\n', '', 'HTTP/1.1 200 OK\nContent-Type: application/token-introspection+jwt\n\neyJ0eXAiOiJ0b2tlbi1pbnRyb3NwZWN0aW9uK2p3dCIsImFsZyI6IlJTMjU2In0.eyJpc3MiOiJodHRwczovL2FzLmV4YW1wbGUuY29tLyIsImF1ZCI6Imh0dHBzOi8vb3RoZXIuZXhhbXBsZS9yZXNvdXJjZSIsImlhdCI6MTUxNDc5Nzg5MiwidG9rZW5faW50cm9zcGVjdGlvbiI6eyJhY3RpdmUiOnRydWUsImF1ZCI6Imh0dHBzOi8vcnMuZXhhbXBsZS5jb20vcmVzb3VyY2UifX0.c2ln\n'))

    def test_jwt_extra_sub(self):
        self.run_case((['--now', '1514797900', '--skew', '60', '--resource-id', 'https://rs.example.com/resource', 'resp.txt'], 0, 'note signature-not-checked signature not checked\nwarn jwt-extra sub\nnote cache-no-exp a cached active true has no exp\nverdict: accept\n', '', 'HTTP/1.1 200 OK\nContent-Type: application/token-introspection+jwt\n\neyJ0eXAiOiJ0b2tlbi1pbnRyb3NwZWN0aW9uK2p3dCIsImFsZyI6IlJTMjU2In0.eyJpc3MiOiJodHRwczovL2FzLmV4YW1wbGUuY29tLyIsImF1ZCI6Imh0dHBzOi8vcnMuZXhhbXBsZS5jb20vcmVzb3VyY2UiLCJpYXQiOjE1MTQ3OTc4OTIsInN1YiI6InMiLCJ0b2tlbl9pbnRyb3NwZWN0aW9uIjp7ImFjdGl2ZSI6dHJ1ZSwiYXVkIjoiaHR0cHM6Ly9ycy5leGFtcGxlLmNvbS9yZXNvdXJjZSJ9fQ.c2ln\n'))

    def test_request_ok_same_report(self):
        self.run_case((['--request', 'req.txt', '--now', '1700000050', '--skew', '60', 'resp.txt'], 0, 'note cache-no-exp a cached active true has no exp\nnote resource-unchecked\nverdict: accept\n', '', 'HTTP/1.1 200 OK\nContent-Type: application/json\n\n{"active":true}\n'))

    def test_request_bad(self):
        self.run_case((['--request', 'req.txt', '--now', '10', 'resp.txt'], 2, '', 'unreadable request\n', 'HTTP/1.1 200 OK\nContent-Type: application/json\n\n{"active":true}\n'))

    def test_json_mode_inactive(self):
        self.run_case((['--json', '--now', '1700000050', '--skew', '60', 'resp.txt'], 1, '{"findings":[{"level":"error","code":"inactive"}],"verdict":"reject"}\n', '', 'HTTP/1.1 200 OK\nContent-Type: application/json\n\n{"active":false}\n'))

    def test_require_scope_consumes_json_flag(self):
        self.run_case((['--require-scope', '--json', '--now', '1700000050', 'resp.txt'], 0, 'note cache-no-exp a cached active true has no exp\nnote resource-unchecked\nverdict: accept\n', '', 'HTTP/1.1 200 OK\nContent-Type: application/json\n\n{"active":true,"scope":"--json"}\n'))

    def test_duplicate_skew_flag(self):
        self.run_case(([], 2, '', 'unreadable argv\n', ''))
        self.run_case((['--now', '--skew', '0', 'resp.txt'], 2, '', 'unreadable argv\n', ''))
        self.run_case((['--skew', '60', '--skew', '0', '--now', '1', 'resp.txt'], 2, '', 'unreadable argv\n', 'HTTP/1.1 200 OK\nContent-Type: application/json\n\n{"active":true}\n'))

    def test_missing_file(self):
        self.run_case((['--now', '1', 'missing.txt'], 2, '', 'unreadable open\n', None))

    def test_exponent_is_json(self):
        self.run_case((['--now', '1700000050', '--skew', '60', 'resp.txt'], 1, 'error json\nverdict: reject\n', '', 'HTTP/1.1 200 OK\nContent-Type: application/json\n\n{"active":true,"exp":1e2}\n'))

    def test_crlf_inactive(self):
        self.run_case((['--now', '1700000050', '--skew', '60', 'resp.txt'], 1, 'error inactive\nverdict: reject\n', '', 'HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{"active":false}\r\n'))

    def test_marker_absent(self):
        self.run_case((['--now', '1700000050', '--skew', '60', '--resource-id', 'https://rs.example/api', '--require-scope', 'read', 'resp.txt'], 1, 'error insufficient-scope\nerror aud-mismatch\nnote cache-no-exp a cached active true has no exp\nverdict: reject\n', '', 'HTTP/1.1 200 OK\nContent-Type: application/json\n\n{"active":true,"scope":"MARKERVALUE","aud":"MARKERVALUE"}\n'))
        self.assertNotIn("MARKERVALUE", 'error insufficient-scope\nerror aud-mismatch\nnote cache-no-exp a cached active true has no exp\nverdict: reject\n')

    def test_resource_unchecked(self):
        self.run_case((['--now', '1514797900', '--skew', '60', 'resp.txt'], 0, 'note signature-not-checked signature not checked\nnote unknown birthdate\nnote unknown family_name\nnote unknown given_name\nnote cache a cached active true must not outlive exp\nnote resource-unchecked\nverdict: accept\n', '', sample('samples/jwt-9701.txt')))

    def test_unknown_sorted(self):
        self.run_case((['--now', '1514797900', '--skew', '60', '--resource-id', 'https://rs.example.com/resource', 'samples/jwt-9701.txt'], 0, 'note signature-not-checked signature not checked\nnote unknown birthdate\nnote unknown family_name\nnote unknown given_name\nnote cache a cached active true must not outlive exp\nverdict: accept\n', '', sample('samples/jwt-9701.txt')))

    def test_member_type(self):
        self.run_case((['--now', '1700000050', '--skew', '60', 'resp.txt'], 1, 'error member-type username\nnote cache-no-exp a cached active true has no exp\nnote resource-unchecked\nverdict: reject\n', '', 'HTTP/1.1 200 OK\nContent-Type: application/json\n\n{"active":true,"username":""}\n'))

    def test_depth_limit(self):
        self.run_case((['--now', '1700000050', '--skew', '60', 'resp.txt'], 1, 'error json\nverdict: reject\n', '', 'HTTP/1.1 200 OK\nContent-Type: application/json\n\n{"active":true,"z":{"a":{"a":{"a":{"a":{"a":{"a":{"a":{"a":{"a":{}}}}}}}}}}}\n'))
        def encoded(value):
            return base64.urlsafe_b64encode(value.encode('utf-8')).decode('ascii').rstrip('=')
        if sys.version_info >= (3, 12):
            self.run_case((['--now', '1', 'resp.txt'], 1, 'error json\nverdict: reject\n', '', 'HTTP/1.1 200 OK\nContent-Type: application/json\n\n' + ('[' * 995) + '\n'))
        deep = '[' * 3000 + '0' + ']' * 3000
        header = encoded('{"typ":"token-introspection+jwt","alg":"RS256"}')
        for parts in ((encoded(deep), encoded('{}')), (header, encoded(deep))):
            data = 'HTTP/1.1 200 OK\nContent-Type: application/token-introspection+jwt\n\n' + '.'.join(parts) + '.c2ln\n'
            self.run_case((['--now', '1', 'resp.txt'], 2, '', 'unreadable limit\n', data))

    def test_oversize(self):
        self.run_case((['--now', '1', 'resp.txt'], 2, '', 'unreadable size\n', 'x' * 65537))

    def test_nul(self):
        self.run_case((['--now', '1700000050', '--skew', '60', 'resp.txt'], 2, '', 'unreadable nul\n', 'HTTP/1.1 200 OK\nContent-Type: application/json\n\n{"active":true}\n\x00'))

    def test_duplicate_header(self):
        self.run_case((['--now', '1700000050', '--skew', '60', 'resp.txt'], 2, '', 'unreadable header\n', 'HTTP/1.1 200 OK\nContent-Type: application/json\nContent-Type: application/json\n\n{"active":true}\n'))

    def test_http10(self):
        self.run_case((['--now', '10', 'resp.txt'], 0, 'note cache-no-exp a cached active true has no exp\nnote resource-unchecked\nverdict: accept\n', '', 'HTTP/1.0 200 OK\nContent-Type: application/json\n\n{"active":true}\n'))

    def test_cache_note_on_expired(self):
        self.run_case((['--now', '1700000050', '--skew', '60', '--resource-id', 'https://rs.example/api', 'samples/expired.txt'], 1, 'error expired exp\nnote cache a cached active true must not outlive exp\nverdict: reject\n', '', sample('samples/expired.txt')))

    def test_fuzz_seed_9110(self):
        rng = random.Random(9110)
        for _ in range(80):
            data = "".join(chr(rng.randrange(128)) for _ in range(rng.randrange(200)))
            main(["--now", "1", "resp.txt"], io.StringIO(), io.StringIO(), lambda path: data)

    def test_inactive_extra_many(self):
        self.run_case((['--now', '1700000050', '--skew', '60', 'resp.txt'], 1, 'error inactive\nwarn inactive-extra many\nverdict: reject\n', '', 'HTTP/1.1 200 OK\nContent-Type: application/json\n\n{"active":false,"k01":1,"k02":1,"k03":1,"k04":1,"k05":1,"k06":1,"k07":1,"k08":1,"k09":1,"k10":1,"k11":1,"k12":1,"k13":1,"k14":1,"k15":1,"k16":1,"k17":1}\n'))

    def test_bare_cr(self):
        self.run_case((['--now', '1', 'resp.txt'], 2, '', 'unreadable cr\n', 'HTTP/1.1 200 OK\rX'))

    def test_time_type(self):
        self.run_case((['--now', '1700000050', '--skew', '60', 'resp.txt'], 1, 'error time-type exp\nnote cache-no-exp a cached active true has no exp\nnote resource-unchecked\nverdict: reject\n', '', 'HTTP/1.1 200 OK\nContent-Type: application/json\n\n{"active":true,"exp":true}\n'))

    def test_time_range(self):
        self.run_case((['--now', '1700000050', '--skew', '60', 'resp.txt'], 1, 'error time-range exp\nnote cache-no-exp a cached active true has no exp\nnote resource-unchecked\nverdict: reject\n', '', 'HTTP/1.1 200 OK\nContent-Type: application/json\n\n{"active":true,"exp":-1}\n'))

    def test_duplicate_name_bad(self):
        self.run_case((['--now', '1700000050', '--skew', '60', 'resp.txt'], 1, 'error duplicate name-bad 3\nverdict: reject\n', '', 'HTTP/1.1 200 OK\nContent-Type: application/json\n\n{"active":true,"1ab":1,"1ab":2}\n'))
        self.run_case((['--json', '--now', '1700000050', '--skew', '60', 'resp.txt'], 1, '{"findings":[{"level":"error","code":"duplicate","name":"name-bad","count":3}],"verdict":"reject"}\n', '', 'HTTP/1.1 200 OK\nContent-Type: application/json\n\n{"active":true,"1ab":1,"1ab":2}\n'))

    def test_duplicate_name_long(self):
        self.run_case((['--now', '1700000050', '--skew', '60', 'resp.txt'], 1, 'error duplicate name-bad long\nverdict: reject\n', '', 'HTTP/1.1 200 OK\nContent-Type: application/json\n\n{"active":true,"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa":1,"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa":2}\n'))
        self.run_case((['--json', '--now', '1700000050', '--skew', '60', 'resp.txt'], 1, '{"findings":[{"level":"error","code":"duplicate","name":"name-bad","text":"long"}],"verdict":"reject"}\n', '', 'HTTP/1.1 200 OK\nContent-Type: application/json\n\n{"active":true,"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa":1,"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa":2}\n'))

    def test_json_client_id(self):
        self.run_case((['--json', '--now', '1700000050', '--skew', '60', '--resource-id', 'https://rs.example/api', '--expect-client-id', 'client-a', 'resp.txt'], 1, '{"findings":[{"level":"error","code":"client-id","name":"missing"},{"level":"note","code":"cache-no-exp","text":"a cached active true has no exp"}],"verdict":"reject"}\n', '', 'HTTP/1.1 200 OK\nContent-Type: application/json\n\n{"active":true,"aud":"https://rs.example/api"}\n'))

    def test_json_scope_type(self):
        self.run_case((['--json', '--now', '1700000050', '--skew', '60', 'resp.txt'], 1, '{"findings":[{"level":"error","code":"scope-type","name":"json-list","text":"oauth-string"},{"level":"note","code":"cache-no-exp","text":"a cached active true has no exp"},{"level":"note","code":"resource-unchecked"}],"verdict":"reject"}\n', '', 'HTTP/1.1 200 OK\nContent-Type: application/json\n\n{"active":true,"scope":["read","write"]}\n'))

    def test_jwt_header_bad(self):
        self.run_case((['--now', '10', 'resp.txt'], 1, 'error jwt-header\nverdict: reject\n', '', 'HTTP/1.1 200 OK\nContent-Type: application/token-introspection+jwt\n\new==.e30=.c2ln\n'))

    def test_jwt_header_extra_order(self):
        self.run_case((['--now', '1514797900', '--skew', '60', 'resp.txt'], 1, 'note signature-not-checked signature not checked\nnote jwt-header-extra a\nnote jwt-header-extra z\nerror jwt-claim iss\nverdict: reject\n', '', 'HTTP/1.1 200 OK\nContent-Type: application/token-introspection+jwt\n\neyJ0eXAiOiJ0b2tlbi1pbnRyb3NwZWN0aW9uK2p3dCIsImFsZyI6IlJTMjU2IiwieiI6MSwiYSI6MX0=.eyJ0b2tlbl9pbnRyb3NwZWN0aW9uIjp7ImFjdGl2ZSI6dHJ1ZX19.c2ln\n'))

    def test_unknown_name_bad(self):
        self.run_case((['--now', '1700000050', '--skew', '60', 'resp.txt'], 0, 'note unknown name-bad 3\nnote cache-no-exp a cached active true has no exp\nnote resource-unchecked\nverdict: accept\n', '', 'HTTP/1.1 200 OK\nContent-Type: application/json\n\n{"active":true,"1ab":1}\n'))

    def test_jwt_inactive_extra_many(self):
        self.run_case((['--now', '1514797900', '--skew', '60', '--resource-id', 'https://rs.example.com/resource', 'resp.txt'], 1, 'note signature-not-checked signature not checked\nerror inactive\nerror inactive-extra many\nverdict: reject\n', '', 'HTTP/1.1 200 OK\nContent-Type: application/token-introspection+jwt\n\neyJ0eXAiOiJ0b2tlbi1pbnRyb3NwZWN0aW9uK2p3dCIsImFsZyI6IlJTMjU2In0=.eyJpc3MiOiJodHRwczovL2FzLmV4YW1wbGUuY29tLyIsImF1ZCI6Imh0dHBzOi8vcnMuZXhhbXBsZS5jb20vcmVzb3VyY2UiLCJpYXQiOjE1MTQ3OTc4OTIsInRva2VuX2ludHJvc3BlY3Rpb24iOnsiYWN0aXZlIjpmYWxzZSwiazAxIjoxLCJrMDIiOjEsImswMyI6MSwiazA0IjoxLCJrMDUiOjEsImswNiI6MSwiazA3IjoxLCJrMDgiOjEsImswOSI6MSwiazEwIjoxLCJrMTEiOjEsImsxMiI6MSwiazEzIjoxLCJrMTQiOjEsImsxNSI6MSwiazE2IjoxLCJrMTciOjF9fQ==.c2ln\n'))

