import base64
import calendar
import json
import re
import sys


class Unreadable(Exception):
    pass


class Duplicate(Exception):
    def __init__(self, name: str) -> None:
        self.name = name


def usable(value: object, limit: int = 256) -> bool:
    return isinstance(value, str) and 1 <= len(value) <= limit and not any(ord(c) < 32 or ord(c) == 127 for c in value)


def scope_token(value: str) -> bool:
    return 1 <= len(value) <= 64 and all(ord(c) == 33 or 36 <= ord(c) <= 91 or 93 <= ord(c) <= 126 for c in value)


def flags(argv: list) -> dict:
    result = {'--require-scope': []}
    value_flags = {'--now', '--skew', '--resource-id', '--expect-client-id', '--request', '--require-scope'}
    i = 0
    while i < len(argv):
        arg = argv[i]
        if arg in value_flags:
            if i + 1 == len(argv) or (arg != '--require-scope' and arg in result):
                raise Unreadable('argv')
            value = argv[i + 1]
            i += 2
            if arg == '--require-scope':
                if not scope_token(value) or len(result[arg]) == 8:
                    raise Unreadable('argv')
                result[arg].append(value)
            elif arg in ('--now', '--skew'):
                if not re.fullmatch(r'0|[1-9][0-9]{0,9}', value) or (arg == '--skew' and int(value) > 86400):
                    raise Unreadable('argv')
                result[arg] = int(value)
            else:
                if arg == '--request':
                    valid = bool(value) and not value.startswith('-')
                elif arg == '--resource-id':
                    valid = 1 <= len(value) <= 256 and all(33 <= ord(c) <= 126 and c not in '"\\#' for c in value)
                else:
                    valid = bool(re.fullmatch(r'[A-Za-z0-9._~-]{1,128}', value))
                if not valid:
                    raise Unreadable('argv')
                result[arg] = value
        elif arg == '--json':
            if arg in result:
                raise Unreadable('argv')
            result[arg] = True
            i += 1
        elif arg.startswith('-') or 'file' in result:
            raise Unreadable('argv')
        else:
            result['file'] = arg
            i += 1
            if i != len(argv):
                raise Unreadable('argv')
    if 'file' not in result:
        raise Unreadable('argv')
    result.setdefault('--skew', 60)
    return result


def read(path: str, opener: object, limit: int) -> str:
    try:
        if opener is None:
            with open(path, 'rb') as f:
                data = f.read(limit + 1)
            if len(data) > limit:
                raise Unreadable('size')
            if b'\x00' in data:
                raise Unreadable('nul')
            try:
                data = data.decode('utf-8')
            except UnicodeError:
                raise Unreadable('utf8')
        else:
            data = opener(path)
            try:
                raw = data.encode('utf-8')
            except UnicodeError:
                raise Unreadable('utf8')
            if len(raw) > limit:
                raise Unreadable('size')
            if '\x00' in data:
                raise Unreadable('nul')
        if data.startswith('\ufeff'):
            raise Unreadable('utf8')
        return data
    except OSError:
        raise Unreadable('open')


def parse_date(value: str) -> object:
    m = re.fullmatch(r'(Mon|Tue|Wed|Thu|Fri|Sat|Sun), (\d{2}) (Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) (\d{4}) (\d{2}):(\d{2}):(\d{2}) GMT', value)
    if not m:
        return None
    weekday, day, month, year, hour, minute, second = m.groups()
    year, day, hour, minute, second = map(int, (year, day, hour, minute, second))
    month = ['Jan','Feb','Mar','Apr','May','Jun','Jul','Aug','Sep','Oct','Nov','Dec'].index(month) + 1
    if year < 1970 or not 1 <= day <= calendar.monthrange(year, month)[1] or hour > 23 or minute > 59 or second > 59 or ['Mon','Tue','Wed','Thu','Fri','Sat','Sun'][calendar.weekday(year, month, day)] != weekday:
        return None
    return calendar.timegm((year, month, day, hour, minute, second))


def response(data: str) -> tuple:
    if re.search(r'\r(?!\n)', data):
        raise Unreadable('cr')
    data = data.replace('\r\n', '\n')
    if '\n\n' not in data:
        raise Unreadable('header')
    head, body = data.split('\n\n', 1)
    lines = head.split('\n')
    m = re.fullmatch(r'HTTP/1\.[01] ([0-9]{3})(?: [\x20-\x7e]{1,64})?', lines[0])
    if not m or len(lines) > 33:
        raise Unreadable('header')
    headers = {}
    for line in lines[1:]:
        match = re.fullmatch(r"([!#$%&'*+.^_`|~0-9A-Za-z-]+):[ \t]?([\x20-\x7e]{0,2048})", line)
        if not match or len(line) > 2048 or match[1].lower() in headers:
            raise Unreadable('header')
        headers[match[1].lower()] = match[2]
    return int(m[1]), headers, body


def content_type(value: str) -> object:
    media, separator, parameters = value.partition(';')
    media = media.lower()
    if media not in ('application/json', 'application/token-introspection+jwt'):
        return None
    seen = set()
    while separator:
        m = re.match(r''' ?([!#$%&'*+.^_`|~0-9A-Za-z-]+)=([!#$%&'*+.^_`|~0-9A-Za-z-]+|"[\x20-\x21\x23-\x5b\x5d-\x7e]*")(?=;|$)''', parameters)
        if not m or m[1].lower() in seen:
            return None
        key = m[1].lower()
        seen.add(key)
        if key == 'charset' and m[2].strip('"').lower() != 'utf-8':
            return None
        remaining = parameters[m.end():]
        separator = remaining[:1]
        parameters = remaining[1:]
    return media


def parse_json(text: str) -> object:
    def pairs(items: list) -> dict:
        result = {}
        for key, value in items:
            key.encode('utf-8')
            if key in result:
                raise Duplicate(key)
            result[key] = value
        return result
    def number(value: str) -> object:
        parts = value.lstrip('-').split('.')
        if len(parts[0]) > 19 or len(parts) > 2 or (len(parts) == 2 and len(parts[1]) > 6) or 'e' in value.lower():
            raise ValueError()
        return float(value) if len(parts) == 2 else int(value)
    # Python 3.9.25 json.loads raises RecursionError above 994 nested arrays.
    # Python 3.12 parses that valid text, then the depth walk reports jwt-header.
    # Count first. Raise only after json.loads accepts the text.
    # Unmatched brackets stay a JSON error. Depth 9 through 994 still uses the depth rule.
    depth = 0
    max_depth = 0
    quoted = False
    escaped = False
    for char in text:
        if quoted:
            if escaped:
                escaped = False
            elif char == '\\':
                escaped = True
            elif char == '"':
                quoted = False
            continue
        if char == '"':
            quoted = True
        elif char in '[{':
            depth += 1
            if depth > max_depth:
                max_depth = depth
        elif char in ']}' and depth:
            depth -= 1
    obj = json.loads(text, object_pairs_hook=pairs, parse_int=number, parse_float=number, parse_constant=lambda x: (_ for _ in ()).throw(ValueError()))
    if max_depth > 994:
        raise RecursionError
    def walk(value: object, depth: int) -> None:
        if depth > 8:
            raise ValueError()
        if isinstance(value, str):
            value.encode('utf-8')
        elif isinstance(value, dict):
            for k, v in value.items():
                k.encode('utf-8')
                walk(v, depth + 1)
        elif isinstance(value, list):
            for item in value:
                walk(item, depth + 1)
    walk(obj, 1)
    return obj


class Report:
    def __init__(self, options: dict) -> None:
        self.options = options
        self.items = []
        self.ask = False

    def add(self, level: str, code: str, name: str = None, count: int = None, text: str = None) -> None:
        item = {'level': level, 'code': code}
        if name is not None:
            item['name'] = name
        if count is not None:
            item['count'] = count
        if text is not None:
            item['text'] = text
        self.items.append(item)
        if code in ('aud-missing', 'jwt-encrypted') or (code == 'time-float' and name in ('exp', 'nbf')):
            self.ask = True

    def named(self, level: str, code: str, name: str) -> None:
        if re.fullmatch(r'[A-Za-z][A-Za-z0-9_-]{0,31}', name):
            self.add(level, code, name)
        elif len(name.encode('utf-8')) <= 32:
            self.add(level, code, 'name-bad', count=len(name.encode('utf-8')))
        else:
            self.add(level, code, 'name-bad', text='long')

    def output(self) -> tuple:
        verdict = 'reject' if any(x['level'] == 'error' for x in self.items) else 'ask' if self.ask else 'accept'
        if self.options.get('--json'):
            output = json.dumps({'findings': self.items, 'verdict': verdict}, separators=(',', ':'), ensure_ascii=True) + '\n'
        else:
            lines = [' '.join(str(v) for v in item.values()) for item in self.items]
            output = '\n'.join(lines + ['verdict: ' + verdict]) + '\n'
        return (0 if verdict == 'accept' else 1), output

    def body(self, obj: dict, now: int, jwt: bool = False) -> None:
        if 'active' not in obj:
            self.add('error', 'active-missing'); return
        if type(obj['active']) is not bool:
            self.add('error', 'active-type'); return
        if not obj['active']:
            self.add('error', 'inactive')
            count = len(obj) - 1
            if count:
                level = 'error' if jwt else 'warn'
                if count > 16: self.add(level, 'inactive-extra', 'many')
                else: self.add(level, 'inactive-extra', count=count)
            return
        scope = obj.get('scope', '')
        if not isinstance(scope, str):
            if isinstance(scope, list): self.add('error', 'scope-type', 'json-list', text='oauth-string')
            else: self.add('error', 'scope-type')
        elif scope and not all(scope_token(s) for s in scope.split(' ')):
            self.add('error', 'scope-token')
        elif any(s not in scope.split(' ') for s in self.options['--require-scope']):
            self.add('error', 'insufficient-scope')
        times = {}
        for name in ('exp', 'iat', 'nbf'):
            if name not in obj: continue
            value = obj[name]
            if type(value) not in (int, float): self.add('error', 'time-type', name)
            elif isinstance(value, float): self.add('warn', 'time-float', name)
            elif value < 0: self.add('error', 'time-range', name)
            elif value >= 100000000000: self.add('error', 'time-millis', name)
            else: times[name] = value
        skew = self.options['--skew']
        if 'exp' in times and times['exp'] + skew <= now: self.add('error', 'expired', 'exp')
        if 'nbf' in times and times['nbf'] > now + skew: self.add('error', 'not-yet', 'nbf')
        if 'iat' in times and times['iat'] > now + skew: self.add('warn', 'iat-future', 'iat')
        resource = self.options.get('--resource-id')
        if resource is not None:
            aud = obj.get('aud')
            if 'aud' not in obj or aud == '' or aud == [] or (isinstance(aud, list) and '' in aud): self.add('note', 'aud-missing')
            elif not isinstance(aud, (str, list)) or (isinstance(aud, list) and not all(isinstance(x, str) for x in aud)): self.add('error', 'aud-type')
            elif isinstance(aud, list) and (len(aud) > 16 or any(len(x.encode('utf-8')) > 256 for x in aud)): self.add('error', 'aud-size')
            elif resource not in ([aud] if isinstance(aud, str) else aud): self.add('error', 'aud-mismatch')
        names = ('username', 'token_type', 'sub', 'iss', 'jti', 'client_id')
        for name in names:
            if name in obj and not usable(obj[name]): self.add('error', 'member-type', name)
        expected = self.options.get('--expect-client-id')
        if expected is not None:
            if 'client_id' not in obj: self.add('error', 'client-id', 'missing')
            elif usable(obj['client_id']) and obj['client_id'] != expected: self.add('error', 'client-id', 'mismatch')
        known = set(names) | {'active', 'scope', 'exp', 'iat', 'nbf', 'aud'}
        unknown = sorted((x for x in obj if x not in known), key=lambda x: x.encode('utf-8'))
        for name in unknown[:8]: self.named('note', 'unknown', name)
        if len(unknown) > 8: self.add('note', 'unknown-many')
        if 'exp' in times: self.add('note', 'cache', text='a cached active true must not outlive exp')
        else: self.add('note', 'cache-no-exp', text='a cached active true has no exp')
        if resource is None: self.add('note', 'resource-unchecked')

    def jwt(self, body: str, now: int) -> None:
        if body.endswith('\n') and body.count('\n') == 1:
            body = body[:-1]
        if any(c.isspace() for c in body):
            self.add('error', 'jwt-shape'); return
        parts = body.split('.')
        if len(parts) == 5:
            self.add('note', 'jwt-encrypted', text='not readable offline'); return
        if len(parts) != 3 or any(not x for x in parts):
            self.add('error', 'jwt-shape'); return
        if (any(not re.fullmatch(r'[A-Za-z0-9_-]+={0,2}', p) for p in parts)
                or any(len(p.rstrip('=')) % 4 == 1 or ('=' in p and len(p) % 4 != 0) for p in parts[:2])):
            self.add('error', 'jwt-b64'); return
        def decode(part: str) -> str:
            part = part.rstrip('=')
            return base64.urlsafe_b64decode(part + '=' * (-len(part) % 4)).decode('utf-8')
        try:
            header = parse_json(decode(parts[0]))
            if not isinstance(header, dict): raise ValueError()
        except (ValueError, UnicodeError, Duplicate):
            self.add('error', 'jwt-header'); return
        self.add('note', 'signature-not-checked', text='signature not checked')
        if header.get('typ') != 'token-introspection+jwt': self.add('error', 'jwt-typ'); return
        if not isinstance(header.get('alg'), str) or not header['alg'] or header['alg'] == 'none': self.add('error', 'jwt-alg'); return
        if 'kid' in header and not usable(header['kid'], 128): self.add('error', 'jwt-header', 'kid'); return
        if 'crit' in header: self.add('error', 'jwt-crit'); return
        extra = sorted((k for k in header if k not in ('typ', 'alg', 'kid', 'crit')), key=lambda x: x.encode('utf-8'))
        for name in extra[:8]: self.named('note', 'jwt-header-extra', name)
        if len(extra) > 8: self.add('note', 'jwt-header-extra', 'many')
        try:
            payload = parse_json(decode(parts[1]))
            if not isinstance(payload, dict): raise ValueError()
        except Duplicate as exc:
            self.named('error', 'duplicate', exc.name); return
        except (ValueError, UnicodeError):
            self.add('error', 'jwt-payload'); return
        for name in ('iss', 'aud', 'iat', 'token_introspection'):
            if name not in payload: self.add('error', 'jwt-claim', name); return
        if not usable(payload['iss']): self.add('error', 'jwt-claim', 'iss'); return
        aud = payload['aud']
        if isinstance(aud, str): aud = [aud]
        if not isinstance(aud, list) or not 1 <= len(aud) <= 16 or not all(isinstance(x, str) and x and len(x.encode('utf-8')) <= 256 for x in aud):
            self.add('error', 'jwt-claim', 'aud'); return
        if '--resource-id' in self.options and self.options['--resource-id'] not in aud: self.add('error', 'jwt-aud')
        iat = payload['iat']
        if type(iat) is not int or iat < 0: self.add('error', 'jwt-claim', 'iat'); return
        if iat >= 100000000000: self.add('error', 'jwt-iat-millis'); return
        if iat > now + self.options['--skew']: self.add('warn', 'jwt-iat-future')
        for name in ('sub', 'exp'):
            if name in payload: self.add('warn', 'jwt-extra', name)
        inner = payload['token_introspection']
        if not isinstance(inner, dict): self.add('error', 'jwt-claim', 'token_introspection'); return
        self.body(inner, now, True)


def main(argv: list = None, stdout: object = None, stderr: object = None, opener: object = None) -> int:
    if argv is None: argv = sys.argv[1:]
    if stdout is None: stdout = sys.stdout
    if stderr is None: stderr = sys.stderr
    try:
        options = flags(argv)
        if '--request' in options:
            try:
                request = read(options['--request'], opener, 4096)
                if not re.fullmatch(r'token=[A-Za-z0-9._~-]{1,64}(?:&token_type_hint=(?:access_token|refresh_token))?\n?', request):
                    raise Unreadable('request')
            except Unreadable as exc:
                if str(exc) == 'open': raise
                raise Unreadable('request')
        data = read(options['file'], opener, 65536)
        status, headers, body = response(data)
        report = Report(options)
        if status != 200:
            report.add('error', 'caller-refused' if status == 401 else 'status')
        else:
            date = parse_date(headers['date']) if 'date' in headers else None
            if '--now' not in options and date is None: raise Unreadable('now')
            now = options.get('--now', date)
            if 'date' in headers and date is None: report.add('warn', 'date-header')
            media = content_type(headers.get('content-type', ''))
            if media is None: report.add('error', 'content-type')
            elif media.endswith('+jwt'): report.jwt(body, now)
            else:
                try:
                    obj = parse_json(body)
                    if not isinstance(obj, dict): report.add('error', 'json-type')
                    else: report.body(obj, now)
                except Duplicate as exc: report.named('error', 'duplicate', exc.name)
                except (ValueError, UnicodeError): report.add('error', 'json')
        code, output = report.output()
        stdout.write(output)
        return code
    except RecursionError:
        stderr.write('unreadable limit\n'); return 2
    except Unreadable as exc:
        stderr.write('unreadable ' + str(exc) + '\n'); return 2
