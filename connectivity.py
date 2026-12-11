"""Offline configuration validation; never creates a tunnel or opens a connection."""
import ipaddress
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


def validate_access(token, config, jwks):
    """Validate against trusted, independently retrieved current Access JWKS.

    This helper is not wired into the local-only Flask server. The caller must
    retrieve keys securely from the configured issuer and enforce expiry/rotation.
    Never take keys or issuer from the incoming request.
    """
    if not isinstance(token, str) or not 1 <= len(token) <= 16384:
        raise jwt.InvalidTokenError('Missing or oversized assertion')
    header = jwt.get_unverified_header(token)
    if header.get('alg') != 'RS256' or not isinstance(header.get('kid'), str):
        raise jwt.InvalidTokenError('Unexpected token header')
    matches = [k for k in jwks['keys'] if k.get('kid') == header['kid'] and k.get('kty') == 'RSA'
               and k.get('alg', 'RS256') == 'RS256' and k.get('use', 'sig') == 'sig']
    if len(matches) != 1:
        raise jwt.InvalidTokenError('Unknown or ambiguous signing key')
    key = jwt.PyJWK.from_dict(matches[0], algorithm='RS256').key
    if key.key_size < 2048:
        raise jwt.InvalidTokenError('Weak signing key')
    return jwt.decode(token, key, algorithms=['RS256'], audience=config.audience, issuer=config.issuer,
                      options={'require': ['exp', 'iat', 'iss', 'aud', 'sub']})
