"""Shared web boundary: exact authorities, credentials, and cookie CSRF checks.

Two doors, never more: the loopback door (computer sessions and the
cockpit token, exactly as before) and — only while phone access is on —
the private-name door, where the only way in is a phone session. The
cockpit never binds beyond loopback; the private network passes HTTPS
requests for the private name to the loopback cockpit.
"""
from __future__ import annotations

import secrets
import threading
import time
from collections import OrderedDict

import re
from starlette.requests import Request
from starlette.responses import JSONResponse, Response

from ..secrets import get_secret, set_secret

# Paths a phone session may not write (rule 9): resuming, settings
# writes, and phone administration. Refused by the server, not hidden.
_PHONE_FORBIDDEN_PREFIXES = (
    "/api/lifecycle/resume",
    "/api/employees/hire",
    "/api/phone/pairing",
    "/api/phone/phones",
    "/api/reset",
    "/api/memory/never",
)
# Computer-only reads. Writes are refused by the prefix list above; a GET
# is open to a phone unless it is named here. The activity export is one.
_PHONE_COMPUTER_ONLY_READS = (
    "/api/audit/export",
)
_PHONE_FORBIDDEN_SKILL_SUFFIXES = ("/enable", "/disable", "/test")
_VALID_EMP_SLUG_RE = re.compile(r"^[a-z0-9]{1,16}$")


def _phone_employee_write_forbidden(path: str) -> bool:
    """Fail closed for phone writes under `/api/employees`: allow only suspend and single approval resolution."""
    if path != "/api/employees" and not path.startswith("/api/employees/"):
        return False
    if "//" in path or "\\" in path or path.endswith("/"):
        return True
    parts = path.lstrip("/").split("/")
    # Exact /api/employees/<slug>/suspend
    if len(parts) == 4 and _VALID_EMP_SLUG_RE.fullmatch(parts[2]) and parts[3] == "suspend":
        return False
    # Exact /api/employees/<slug>/approvals/<id>
    if (
        len(parts) == 5
        and _VALID_EMP_SLUG_RE.fullmatch(parts[2])
        and parts[3] == "approvals"
        and parts[4] not in ("", ".", "..")
    ):
        return False
    return True

#: Only the cockpit's own page may use the microphone; no page may use the camera or the location.
_PERMISSIONS_POLICY = "microphone=(self), camera=(), geolocation=()"


class WebAuth:
    def __init__(self, settings, rotate=False):
        self.settings = settings
        self.sessions = OrderedDict()
        self.lock = threading.Lock()
        self.token = '' if rotate else get_secret(settings.web.token_env, '')
        if not self.token:
            self.rotate()
        self._phone_store = None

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
                set_secret(self.settings.web.token_env, self.token, settings=self.settings)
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

    # -- the private door (atlas.phone's stated interface only) -----------

    def phone_private_name(self):
        """This computer's private name while phone access is on, else None."""
        try:
            from ..phone.access import private_name

            return private_name(self.settings)
        except Exception:  # noqa: BLE001 - no phone package state, no door
            return None

    def phone_session(self, cookie):
        """The phone record for an `atlas_phone` cookie, else None. Fresh read."""
        if not cookie:
            return None
        try:
            from ..phone.devices import PhoneStore, phone_db_path

            if self._phone_store is None:
                self._phone_store = PhoneStore(phone_db_path(self.settings))
            return self._phone_store.validate_session(cookie, now=time.time())
        except Exception:  # noqa: BLE001 - a bad store means no phone gets in
            return None


def _canonical_authority(authority: str) -> str:
    """A Host or Origin host part compared case-insensitively.

    Domain names do not differ by case or by a trailing dot, so those
    spellings name the same computer; any other port or name does not.
    """
    value = authority.strip().lower()
    if value.startswith('['):
        return value
    host, sep, port = value.rpartition(':')
    if sep and port.isdigit():
        return f"{host.rstrip('.')}:{port}"
    return value.rstrip('.')


def _canonical_origin(origin: str | None) -> str | None:
    if origin is None:
        return None
    value = origin.strip().lower()
    if value.startswith('https://'):
        return 'https://' + _canonical_authority(value[len('https://'):])
    return value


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
        api = scope['path'].startswith('/api/')
        private_name = self.auth.phone_private_name()
        canonical_name = _canonical_authority(private_name) if private_name else None
        private = bool(canonical_name) and _canonical_authority(authority) in {
            canonical_name, f'{canonical_name}:443'}
        status = None
        detail = None
        if len(request.headers.getlist('host')) != 1:
            status = 421
        elif private:
            status, detail = self._private_door(scope, request, private_name)
            if status is None:
                scope['atlas_caller'] = 'phone'
                scope['atlas_private'] = True
        elif authority not in allowed:
            status = 421
        else:
            scope['atlas_caller'] = 'computer'
            status = self._loopback_door(scope, request, authority)
        return await self._reply(scope, receive, send, status, detail, api)

    # -- the private door: phone sessions only, HTTPS origins only ---------

    def _private_door(self, scope, request, private_name):
        """(status, detail) to refuse with, or (None, None) to let through.

        Security guards (rules 4, 5, 9): the cockpit token, a Bearer
        header and a computer session are all refused here (only the
        `atlas_phone` cookie is even read); a write needs
        `Origin: https://<private name>` exactly; computer-only paths
        are refused for phone sessions. Switching any check off makes
        its rule's tests fail.
        """
        path = scope['path']
        method = scope['method']
        canonical_name = _canonical_authority(private_name)
        https_origins = {f'https://{canonical_name}', f'https://{canonical_name}:443'}
        if not path.startswith('/api/'):
            return None, None  # the app shell: HTML, assets, manifest, worker
        if path == '/api/phone/pair' and method == 'POST':
            if _canonical_origin(request.headers.get('origin')) not in https_origins:
                return 403, 'Pairing needs the phone address in your browser.'
            return None, None
        if path == '/api/login':
            return 403, 'Sign in on this computer, or pair this phone.'
        record = self.auth.phone_session(request.cookies.get('atlas_phone'))
        if record is None:
            return 401, None
        scope['atlas_phone_name'] = record['name']
        if path in _PHONE_COMPUTER_ONLY_READS:
            return 403, 'Do this on your computer'
        if method in {'POST', 'PUT', 'PATCH', 'DELETE'}:
            if (path.startswith(_PHONE_FORBIDDEN_PREFIXES)
                    or _phone_employee_write_forbidden(path)
                    or (path.startswith('/api/skills/')
                        and path.endswith(_PHONE_FORBIDDEN_SKILL_SUFFIXES))
                    or path.startswith('/api/browser/')
                    # Background tasks may be started, stopped, resumed,
                    # discarded and cleared from a phone (the owner,
                    # 2026-12-03); a task's risky actions still ask.
                    or (method == 'DELETE' and path.startswith('/api/sessions/'))):
                return 403, 'Do this on your computer'
            if _canonical_origin(request.headers.get('origin')) not in https_origins:
                return 403, None
        elif path == '/api/events':
            origin = request.headers.get('origin')
            if origin is not None:
                if _canonical_origin(origin) not in https_origins:
                    return 403, None
            elif request.headers.get('sec-fetch-site') != 'same-origin':
                return 403, None
        return None, None

    # -- the loopback door: unchanged ---------------------------------------

    def _loopback_door(self, scope, request, authority):
        api = scope['path'].startswith('/api/')
        if (api and scope['method'] in {'POST', 'PUT', 'PATCH', 'DELETE'}
              and request.headers.get('origin') is not None
              and request.headers['origin'] != f"{scope['scheme']}://{authority}"):
            return 403
        if api and scope['path'] != '/api/login':
            authorization = request.headers.get('authorization', '')
            bearer = authorization.startswith('Bearer ') and self.auth.matches(authorization[7:])
            # A phone cookie alone never opens the loopback door (rule 4):
            # only the Bearer token or a computer session is read here.
            if not bearer and not self.auth.cookie_valid(request.cookies.get('atlas_session')):
                return 401
            if not bearer and scope['method'] in {'POST', 'PUT', 'PATCH', 'DELETE'}:
                if request.headers.get('origin') != f"{scope['scheme']}://{authority}":
                    return 403
            elif not bearer and scope['path'] == '/api/events':
                # Browsers omit Origin on a same-origin GET, which is what EventSource
                # sends, so require either our exact Origin or the browser's own
                # `Sec-Fetch-Site: same-origin`. A cross-site page sends a foreign
                # Origin and `Sec-Fetch-Site: cross-site`, and both are refused.
                origin = request.headers.get('origin')
                if origin is not None:
                    if origin != f"{scope['scheme']}://{authority}":
                        return 403
                elif request.headers.get('sec-fetch-site') != 'same-origin':
                    return 403
        return None

    async def _reply(self, scope, receive, send, status, detail, api):
        async def secure_send(message):
            if message['type'] == 'http.response.start':
                headers = list(message.get('headers', []))
                headers.extend([(b'content-security-policy', b"default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"),
                                (b'x-content-type-options', b'nosniff'), (b'referrer-policy', b'no-referrer'),
                                # rule 13: only the cockpit's own page may ask for the microphone
                                # (the voice button); no page may use the camera or your location.
                                (b'permissions-policy', _PERMISSIONS_POLICY.encode())])
                if api:
                    headers.append((b'cache-control', b'no-store'))
                message['headers'] = headers
            await send(message)
        if status:
            body = JSONResponse({'detail': detail}, status_code=status) if detail else Response(status_code=status)
            return await body(scope, receive, secure_send)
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
