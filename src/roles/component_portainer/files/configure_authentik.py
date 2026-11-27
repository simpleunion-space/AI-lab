#!/usr/bin/env python3
"""Configure Portainer OAuth through its supported API without exposing credentials."""
import argparse
import json
from pathlib import Path
import ssl
import urllib.error
import urllib.parse
import urllib.request


def request(url, *, method='GET', body=None, token=None, context=None):
    headers = {'Accept': 'application/json'}
    if body is not None:
        headers['Content-Type'] = 'application/json'
    if token:
        headers['Authorization'] = 'Bearer ' + token
    req = urllib.request.Request(url, data=json.dumps(body).encode() if body is not None else None,
                                 headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=15, context=context) as response:
        content = response.read(1048577)
        if len(content) > 1048576:
            raise ValueError('response_too_large')
        return json.loads(content) if content else {}


def configure(storage: Path, authentik: str, public_url: str) -> str:
    if not storage.is_absolute() or '..' in storage.parts:
        raise ValueError('invalid_storage')
    for value in (authentik, public_url):
        parsed = urllib.parse.urlsplit(value)
        if parsed.scheme != 'https' or not parsed.hostname or parsed.path not in ('', '/') or parsed.query or parsed.fragment:
            raise ValueError('invalid_public_url')
    secret_dir = storage / '_secrets'
    admin_password = (secret_dir / 'portainer-admin-password').read_text(encoding='utf-8').strip()
    client_secret = (secret_dir / 'authentik-portainer-client-secret').read_text(encoding='utf-8').strip()
    if not admin_password or not client_secret:
        raise ValueError('credentials_unavailable')
    discovery = request(authentik.rstrip('/') + '/application/o/portainer/.well-known/openid-configuration')
    expected_host = urllib.parse.urlsplit(authentik).hostname
    for key in ('authorization_endpoint', 'token_endpoint', 'userinfo_endpoint'):
        endpoint = urllib.parse.urlsplit(discovery.get(key, ''))
        if endpoint.scheme != 'https' or endpoint.hostname != expected_host or endpoint.username or endpoint.password:
            raise ValueError('invalid_oidc_discovery')
    # Portainer's host-local listener uses its own self-signed certificate.
    local = 'https://127.0.0.1:9443'
    ctx = ssl._create_unverified_context()
    try:
        request(local + '/api/users/admin/check', context=ctx)
    except urllib.error.HTTPError as error:
        if error.code != 404:
            raise
        request(local + '/api/users/admin/init', method='POST',
                body={'Username': 'admin', 'Password': admin_password}, context=ctx)
    login = request(local + '/api/auth', method='POST', body={'Username': 'admin', 'Password': admin_password}, context=ctx)
    token = login.get('jwt')
    if not isinstance(token, str) or not token:
        raise ValueError('admin_auth_failed')
    current = request(local + '/api/settings', token=token, context=ctx)
    oauth = dict(current.get('OAuthSettings') or {})
    identifier = 'sub'
    if current.get('AuthenticationMethod') == 3:
        identifier = oauth.get('UserIdentifier')
        if oauth.get('ClientID') != 'portainer' or identifier not in ('email', 'sub', 'portainer_login'):
            raise ValueError('existing_oauth_identifier_unverified')
    named = identifier == 'portainer_login'
    expected = {'ClientID': 'portainer', 'AuthorizationURI': discovery['authorization_endpoint'],
                'AccessTokenURI': discovery['token_endpoint'], 'ResourceURI': discovery['userinfo_endpoint'],
                'RedirectURI': public_url.rstrip('/'), 'UserIdentifier': identifier,
                'Scopes': 'openid profile email portainer_login' if named else 'openid profile email',
                'OAuthAutoCreateUsers': not named}
    if current.get('AuthenticationMethod') == 3 and all(oauth.get(k) == v for k, v in expected.items()):
        return 'unchanged'
    oauth.update(expected)
    oauth['ClientSecret'] = client_secret
    request(local + '/api/settings', method='PUT', body={'AuthenticationMethod': 3, 'OAuthSettings': oauth},
            token=token, context=ctx)
    public = request(local + '/api/settings/public', context=ctx)
    login_uri = urllib.parse.urlsplit(public.get('OAuthLoginURI', ''))
    if public.get('AuthenticationMethod') != 3 or login_uri.scheme != 'https' or login_uri.hostname != expected_host:
        raise ValueError('oauth_verification_failed')
    return 'configured'


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--storage', required=True, type=Path)
    parser.add_argument('--authentik', required=True)
    parser.add_argument('--portainer', required=True)
    args = parser.parse_args()
    try:
        print('portainer_sso=' + configure(args.storage, args.authentik, args.portainer))
    except (OSError, ValueError, TypeError, urllib.error.URLError, json.JSONDecodeError):
        raise SystemExit('portainer_sso_configuration_failed') from None


if __name__ == '__main__':
    main()
