"""Shared web boundary: exact authorities, credentials, and cookie CSRF checks."""
from __future__ import annotations

import secrets
import threading
import time
from collections import OrderedDict

from starlette.requests import Request
from starlette.responses import Response

from ..secrets import get_secret, set_secret


class WebAuth:
    def __init__(self, settings, rotate=False):
        self.settings = settings
        self.sessions = OrderedDict()
        self.lock = threading.Lock()
        self.token = '' if rotate else get_secret(settings.web.token_env, '')
        if not self.token:
            self.rotate()

    def rotate(self):
        with self.lock:
            self.token = secrets.token_urlsafe(32)
            self.sessions.clear()
            # K1.1: remembered even when it never touches the keyring, so the
            # sanitizer can still redact it if it ever leaks into provider
            # text or an error message.
            from ..providers.errors import register_secret
            register_secret(self.token)
            try:
                set_secret(self.settings.web.token_env, self.token)
            except Exception:
                print('Web token is ephemeral for this run (no usable keyring backend).')

    def matches(self, token):
        return isinstance(token, str) and secrets.compare_digest(token.encode(), self.token.encode())

    def login(self):
        with self.lock:
            sid = secrets.token_urlsafe(32)
            self.sessions[sid] = time.monotonic()
            while len(self.sessions) > 8:
                self.sessions.popitem(last=False)
            return sid

    def cookie_valid(self, sid):
        with self.lock:
            now = time.monotonic()
            for key, accessed in list(self.sessions.items()):
                if now - accessed >= 12 * 3600:
                    del self.sessions[key]
            if sid not in self.sessions:
                return False
            self.sessions[sid] = now
            self.sessions.move_to_end(sid)
            return True


class WebGuard:
    def __init__(self, app, auth):
        self.app, self.auth = app, auth

    async def __call__(self, scope, receive, send):
        if scope['type'] != 'http':
            return await self.app(scope, receive, send)
        request = Request(scope)
        port = self.auth.settings.web.port
        allowed = {f'127.0.0.1:{port}', f'localhost:{port}', f'[::1]:{port}'}
        host = self.auth.settings.web.host
        if host not in {'127.0.0.1', 'localhost', '::1'}:
            allowed.add(f'{host}:{port}')
        authority = request.headers.get('host', '')
        status = None
        api = scope['path'].startswith('/api/')
        if authority not in allowed or len(request.headers.getlist('host')) != 1:
            status = 421
        elif (api and scope['method'] in {'POST', 'PUT', 'PATCH', 'DELETE'}
              and request.headers.get('origin') is not None
              and request.headers['origin'] != f"{scope['scheme']}://{authority}"):
            status = 403
        elif api and scope['path'] != '/api/login':
            authorization = request.headers.get('authorization', '')
            bearer = authorization.startswith('Bearer ') and self.auth.matches(authorization[7:])
            if not bearer and not self.auth.cookie_valid(request.cookies.get('atlas_session')):
                status = 401
            elif not bearer and scope['method'] in {'POST', 'PUT', 'PATCH', 'DELETE'}:
                if request.headers.get('origin') != f"{scope['scheme']}://{authority}":
                    status = 403
            elif not bearer and scope['path'] == '/api/events':
                # Browsers omit Origin on a same-origin GET, which is what EventSource
                # sends, so require either our exact Origin or the browser's own
                # `Sec-Fetch-Site: same-origin`. A cross-site page sends a foreign
                # Origin and `Sec-Fetch-Site: cross-site`, and both are refused.
                origin = request.headers.get('origin')
                if origin is not None:
                    if origin != f"{scope['scheme']}://{authority}":
                        status = 403
                elif request.headers.get('sec-fetch-site') != 'same-origin':
                    status = 403

        async def secure_send(message):
            if message['type'] == 'http.response.start':
                headers = list(message.get('headers', []))
                headers.extend([(b'content-security-policy', b"default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"),
                                (b'x-content-type-options', b'nosniff'), (b'referrer-policy', b'no-referrer')])
                if api:
                    headers.append((b'cache-control', b'no-store'))
                message['headers'] = headers
            await send(message)
        if status:
            return await Response(status_code=status)(scope, receive, secure_send)
        started = False
        async def tracked_send(message):
            nonlocal started
            if message['type'] == 'http.response.start':
                started = True
            await secure_send(message)
        try:
            await self.app(scope, receive, tracked_send)
        except Exception:
            if started:
                raise
            await Response(status_code=500)(scope, receive, secure_send)
