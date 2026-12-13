"""Cloudflare Access validation and bounded key retrieval. No tunnel is started here."""
import http.client
import ipaddress
import json
import threading
import time
import re
from dataclasses import dataclass
import jwt


def hostname(value):
    if not isinstance(value, str) or not value.isascii() or not 1 <= len(value) <= 253:
        raise ValueError('Enter an ASCII DNS hostname (use punycode for IDNs).')
    value = value.lower()
    labels = value.split('.')
    if len(labels) < 2 or any(not re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', x) for x in labels):
        raise ValueError('Enter a hostname only, without scheme, port or path.')
    if not re.search(r'[a-z]', labels[-1]) or labels[-1] in {'local', 'localhost', 'internal', 'invalid', 'test', 'onion'}:
        raise ValueError('A public DNS hostname is required.')
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return value
    raise ValueError('Use a DNS hostname, not an IP address.')


@dataclass(frozen=True)
class AccessConfig:
    domain: str
    team: str
    audience: str
    port: int = 8000

    def __post_init__(self):
        object.__setattr__(self, 'domain', hostname(self.domain))
        if not isinstance(self.team, str) or not re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', self.team):
            raise ValueError('Enter the Cloudflare team name only.')
        if not isinstance(self.audience, str) or not re.fullmatch('[a-f0-9]{64}', self.audience):
            raise ValueError('Enter the 64-character Access application AUD tag.')
        if type(self.port) is not int or not 1024 <= self.port <= 65535:
            raise ValueError('Port must be 1024–65535.')

    @property
    def issuer(self):
        return f'https://{self.team}.cloudflareaccess.com'

    def preview(self):
        return {'public_url': f'https://{self.domain}', 'origin': f'http://127.0.0.1:{self.port}',
                'issuer': self.issuer, 'certs': self.issuer+'/cdn-cgi/access/certs',
                'network_verified': False, 'public_enabled': False}


def access_header(token):
    if not isinstance(token, str) or not 1 <= len(token) <= 16384:
        raise jwt.InvalidTokenError('Missing or oversized assertion')
    header = jwt.get_unverified_header(token)
    kid = header.get('kid')
    if header.get('alg') != 'RS256' or not isinstance(kid, str) or not 1 <= len(kid) <= 128 or 'crit' in header:
        raise jwt.InvalidTokenError('Unexpected token header')
    return header


def valid_key_set(keys):
    return (isinstance(keys, dict) and isinstance(keys.get('keys'), list)
            and 1 <= len(keys['keys']) <= 32
            and all(isinstance(k, dict) for k in keys['keys']))


def validate_access(token, config, jwks):
    """Validate against trusted, independently retrieved current Access JWKS.

    Never take keys or issuer from the incoming request. The default desktop
    and CLI launch paths remain local-only.
    """
    header = access_header(token)
    if not valid_key_set(jwks):
        raise jwt.InvalidTokenError('Invalid signing key set')
    matches = [k for k in jwks['keys'] if k.get('kid') == header['kid'] and k.get('kty') == 'RSA'
               and k.get('alg', 'RS256') == 'RS256' and k.get('use', 'sig') == 'sig']
    if len(matches) != 1:
        raise jwt.InvalidTokenError('Unknown or ambiguous signing key')
    public = matches[0]
    if any(name in public for name in ('d','p','q','dp','dq','qi','oth')):
        raise jwt.InvalidTokenError('Expected a public signing key')
    try:
        key = jwt.PyJWK.from_dict(public, algorithm='RS256').key
        if not 2048 <= key.key_size <= 8192:
            raise jwt.InvalidTokenError('Unsupported signing key size')
        claims = jwt.decode(token, key, algorithms=['RS256'], audience=config.audience, issuer=config.issuer,
                            options={'require': ['exp', 'iat', 'iss', 'aud', 'sub']})
    except (ValueError, TypeError, KeyError, OverflowError, jwt.PyJWTError) as exc:
        raise jwt.InvalidTokenError('Invalid Access assertion') from exc
    if not isinstance(claims.get('sub'), str) or not 1 <= len(claims['sub']) <= 256:
        raise jwt.InvalidTokenError('Invalid subject')
    if any(type(claims.get(name)) is not int for name in ('iat','exp')):
        raise jwt.InvalidTokenError('Invalid assertion dates')
    if claims['exp'] <= claims['iat']:
        raise jwt.InvalidTokenError('Invalid assertion interval')
    return claims


def fetch_access_keys(config):
    """Fetch only the configured issuer over verified TLS; never follow redirects."""
    connection = http.client.HTTPSConnection(config.team+'.cloudflareaccess.com', timeout=5)
    try:
        connection.request('GET', '/cdn-cgi/access/certs', headers={'Accept':'application/json'})
        response = connection.getresponse()
        if response.status != 200:
            raise ValueError('Signing keys unavailable')
        raw = response.read(262145)
        if len(raw) > 262144:
            raise ValueError('Signing key response too large')
        return json.loads(raw)
    finally:
        connection.close()


class AccessGate:
    """Cache trusted keys briefly; fail closed on retrieval or signature errors.

    An unknown key is rejected until the next bounded refresh, avoiding an
    attacker-triggered network fetch for every arbitrary key ID.
    """
    def __init__(self, config, fetch=fetch_access_keys, clock=time.monotonic):
        if not isinstance(config, AccessConfig):
            raise ValueError('Access configuration required')
        self.config = config
        self._fetch, self._clock = fetch, clock
        self._lock = threading.Lock()
        self._keys, self._expires, self._retry = None, 0, 0

    def verify(self, token):
        access_header(token)
        with self._lock:
            now = self._clock()
            if now >= self._expires:
                if now < self._retry:
                    raise jwt.InvalidTokenError('Signing keys unavailable')
                try:
                    keys = self._fetch(self.config)
                    if not valid_key_set(keys):
                        raise ValueError('Invalid signing keys')
                except (OSError, ValueError, http.client.HTTPException) as exc:
                    self._keys = None
                    self._retry = now+15
                    raise jwt.InvalidTokenError('Signing keys unavailable') from exc
                self._keys, self._expires = keys, self._clock()+300
                self._retry = 0
            keys = self._keys
        return validate_access(token, self.config, keys)
