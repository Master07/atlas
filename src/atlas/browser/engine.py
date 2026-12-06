"""Atlas's own browser: one visible Chromium profile, driven from one dedicated thread.

Why a thread with its own event loop: Playwright's objects belong to the thread that made
them, cockpit sessions run on several threads, and paused requests must be answered even
while Atlas is idle (you clicking in the window). So every operation is submitted to this
thread's asyncio loop, and tools wait for the result.

The guard (probed on macOS, Playwright 1.64; see docs/handoff/P4E_PROMPT.md):
- CDP ``Fetch`` on Atlas's tab pauses every document request, **each redirect hop included**.
  A main-frame request to a site without a grant fails there, before it is sent. Sub-frame
  documents (third-party embeds) and other requests (a granted site's own scripts) pass.
- Pop-ups and new tabs get their own CDP session too late, so a context route aborts any
  navigation that doesn't belong to Atlas's tab, and the extra page is closed.
- While you've taken over, nothing is blocked: grants limit Atlas, not you.
"""
from __future__ import annotations

import asyncio
import atexit
import re
import threading
import time
import uuid

from pathlib import Path
from typing import Any, Callable

from .review import ElementInfo, never_type_reason
from .sites import ACT, READ, SiteGrants

SNAPSHOT_LIMIT = 12_000
SHOT_LIFETIME = 24 * 3600
#: How long Atlas waits for you to complete a human check before telling the model it's still there.
WAIT_FOR_PERSON = 300
# Pages that want a person: a CAPTCHA, an "unusual traffic" stop, a "verify you're human" wall.
_HUMAN_CHECK = re.compile(
    r"captcha|i'?m not a robot|not a robot|unusual traffic|verify (?:that )?you(?:'re| are) (?:a )?human"
    r"|are you a robot|checking your browser|google\.com/sorry/|cf-challenge|human verification")
# An element reference: e7, or f12e282 for an element inside a frame (real sites label most elements so).
_REF = re.compile(r"(?:f\d{1,6})?e\d{1,7}")
# What the card and the checks need to know about an element. Never its current value:
# a password typed by you must not reach the card, the log or the model.
_ELEMENT_JS = """(el) => {
  const tag = el.tagName.toLowerCase();
  const type = (el.getAttribute('type') || '').toLowerCase();
  const labels = [];
  if (el.labels) for (const l of el.labels) labels.push(l.innerText || '');
  const aria = el.getAttribute('aria-label'); if (aria) labels.push(aria);
  const by = el.getAttribute('aria-labelledby');
  if (by) for (const id of by.split(/\\s+/)) { const n = document.getElementById(id); if (n) labels.push(n.innerText || ''); }
  const field = tag === 'input' || tag === 'textarea' || tag === 'select';
  const form = el.form || el.closest('form');
  return {
    tag, type, role: el.getAttribute('role') || '', label: labels.join(' '),
    text: field ? '' : (el.innerText || '').slice(0, 300),
    name: el.getAttribute('name') || '', id: el.id || '', placeholder: el.getAttribute('placeholder') || '',
    autocomplete: el.getAttribute('autocomplete') || '', href: el.getAttribute('href') ? el.href : '',
    download: el.hasAttribute('download'), formAction: form && form.getAttribute('action') ? form.action : '',
    isSubmit: !!form && ((tag === 'button' && (type === '' || type === 'submit'))
                         || (tag === 'input' && (type === 'submit' || type === 'image'))),
    editable: !!el.isContentEditable,
    options: tag === 'select' ? Array.from(el.options).map(o => o.text) : [],
  };
}"""
# Every filled-in field with what the never-type rules need: the snapshot shows typed values
# (a password you typed yourself included), so these values are hidden before it leaves.
_FIELDS_JS = """() => {
  // Every input and textarea, inside open web-component (shadow) roots too.
  const found = [];
  const walk = root => {
    for (const el of root.querySelectorAll('input, textarea')) found.push(el);
    for (const el of root.querySelectorAll('*')) if (el.shadowRoot) walk(el.shadowRoot);
  };
  walk(document);
  return found.map(el => {
  const labels = [];
  if (el.labels) for (const l of el.labels) labels.push(l.innerText || '');
  const aria = el.getAttribute('aria-label'); if (aria) labels.push(aria);
  return {tag: el.tagName.toLowerCase(), type: (el.getAttribute('type') || '').toLowerCase(),
          name: el.getAttribute('name') || '', id: el.id || '', label: labels.join(' '),
          placeholder: el.getAttribute('placeholder') || '', autocomplete: el.getAttribute('autocomplete') || '',
          value: (el.value || '').slice(0, 1024)};
  }).filter(f => f.value);
}"""
#: The page-wide backstop replaces only values this long: a short code ("12") is hidden on its
#: own line, never across the page's text.
GLOBAL_HIDE_MIN = 4
_FIELD_ROLES = ("textbox", "searchbox", "combobox", "spinbutton")
_HIGHLIGHT_JS = """(b) => {
  const d = document.createElement('div');
  d.setAttribute('data-atlas-highlight', '');
  Object.assign(d.style, {position: 'fixed', left: (b.x - 4) + 'px', top: (b.y - 4) + 'px',
    width: (b.width + 8) + 'px', height: (b.height + 8) + 'px', border: '3px solid #d0021b',
    borderRadius: '6px', zIndex: '2147483647', pointerEvents: 'none',
    boxShadow: '0 0 0 9999px rgba(0, 0, 0, 0.18)'});
  document.documentElement.appendChild(d);
  return d;
}"""


class BrowserUnavailable(RuntimeError):
    """Atlas's browser couldn't start or was closed; the message is plain English."""


class BrowserEngine:
    def __init__(self, state_dir: Path, *, headless: bool = False, launch_args: list[str] | None = None,
                 timeout_seconds: int = 30) -> None:
        self.folder = Path(state_dir) / "browser"
        self.grants = SiteGrants(state_dir)
        self.headless = headless
        self.launch_args = list(launch_args or [])
        self.timeout = timeout_seconds
        self.taken_over = False
        self.waiting_for_you = False  # a human check is on screen: your turn
        self.wait_for_person = WAIT_FOR_PERSON
        self.blocked: list[str] = []  # addresses stopped since the last tool call
        self.on_state: Callable[[dict], None] | None = None
        self._loop: asyncio.AbstractEventLoop | None = None
        self._thread: threading.Thread | None = None
        self._lock = threading.Lock()
        self._pw = None
        self._ctx = None
        self._page = None
        self._closing = False
        self._closed_by_user = False
        self._run_stop: threading.Event | None = None
        self._op = threading.Lock()  # sessions share one tab: operations take turns
        self.prepared: dict[str, tuple] = {}  # reference → what you approved (its fingerprint)

    # --- the thread -----------------------------------------------------------------------------------

    def _ensure_loop(self) -> asyncio.AbstractEventLoop:
        with self._lock:
            if self._loop is None:
                loop = asyncio.new_event_loop()
                ready = threading.Event()

                def run() -> None:
                    asyncio.set_event_loop(loop)
                    loop.call_soon(ready.set)
                    loop.run_forever()

                self._thread = threading.Thread(target=run, name="atlas-browser", daemon=True)
                self._thread.start()
                ready.wait(10)
                self._loop = loop
            return self._loop

    def _call(self, coro_fn, *args, timeout: float | None = None) -> Any:
        loop = self._ensure_loop()
        future = asyncio.run_coroutine_threadsafe(coro_fn(*args), loop)
        return future.result(timeout or self.timeout + 15)

    # --- starting and stopping ------------------------------------------------------------------------

    async def _ensure_page(self):
        if self._page is not None and not self._page.is_closed():
            return self._page
        if self._ctx is not None and self._closed_by_user:
            await self._teardown()  # you closed Atlas's tab or window: start a fresh one
        if self._ctx is None:
            from playwright.async_api import async_playwright

            self.folder.mkdir(parents=True, exist_ok=True)
            try:
                self._pw = await async_playwright().start()
                self._ctx = await self._pw.chromium.launch_persistent_context(
                    str(self.folder / "profile"),
                    headless=self.headless,
                    service_workers="block",
                    accept_downloads=False,
                    no_viewport=not self.headless,
                    viewport={"width": 1280, "height": 800} if self.headless else None,
                    args=self.launch_args,
                )
            except Exception as exc:  # noqa: BLE001
                await self._teardown()
                raise BrowserUnavailable(
                    "Atlas's browser couldn't start. Install it with: uv run playwright install chromium") from exc
            self._ctx.on("page", lambda page: asyncio.ensure_future(self._new_page(page)))
            self._ctx.on("close", lambda _ctx: self._lost("closed"))
            await self._ctx.route("**/*", self._route)
        pages = [p for p in self._ctx.pages if not p.is_closed()]
        page = pages[0] if pages else await self._ctx.new_page()
        for extra in pages[1:]:
            await extra.close()
        page.set_default_timeout(self.timeout * 1000)
        try:
            await self._guard(page)
        except Exception:  # noqa: BLE001 - the tab went away under us: one fresh start
            await self._teardown()
            return await self._ensure_page()
        page.on("close", lambda _page: self._lost("tab closed"))
        self._page = page
        self._closed_by_user = False
        self._emit_state()
        return page

    def _lost(self, why: str) -> None:
        """You closed Atlas's tab or window: Atlas's run stops, and the next use opens a fresh window."""
        if self._closing:
            return
        self._closed_by_user = True
        self._page = None
        if self._run_stop is not None:
            self._run_stop.set()
        self._emit_state()

    async def _teardown(self) -> None:
        self._closing = True
        try:
            if self._ctx is not None:
                await self._ctx.close()
        except Exception:  # noqa: BLE001 - best effort
            pass
        try:
            if self._pw is not None:
                await self._pw.stop()
        except Exception:  # noqa: BLE001
            pass
        self._ctx = self._pw = self._page = None
        self._closing = False

    def close(self) -> None:
        """Close the window (from the cockpit, or when Atlas exits)."""
        if self._loop is None:
            return
        try:
            self._call(self._teardown, timeout=20)
        except Exception:  # noqa: BLE001
            pass
        self.taken_over = False
        self._emit_state()

    # --- the guard ------------------------------------------------------------------------------------

    async def _guard(self, page) -> None:
        cdp = await self._ctx.new_cdp_session(page)
        tree = await cdp.send("Page.getFrameTree")
        main_frame = tree["frameTree"]["frame"]["id"]

        def paused(event: dict) -> None:
            asyncio.ensure_future(self._decide(cdp, event, main_frame))

        cdp.on("Fetch.requestPaused", paused)
        await cdp.send("Fetch.enable", {"patterns": [
            {"urlPattern": "*", "resourceType": "Document", "requestStage": "Request"}]})

    def navigation_allowed(self, url: str) -> bool:
        """Whether Atlas's tab may load this address as its page."""
        if self.taken_over:
            return True
        if url == "about:blank":
            return True
        return self.grants.allows(url, READ)

    async def _decide(self, cdp, event: dict, main_frame: str) -> None:
        request_id = event["requestId"]
        try:
            url = event["request"]["url"]
            if event.get("frameId") != main_frame or self.navigation_allowed(url):
                await cdp.send("Fetch.continueRequest", {"requestId": request_id})
                return
            self.blocked.append(url)
            # "Aborted" cancels the navigation and keeps the current page, with no error page
            # for Atlas to get stuck on. The request never leaves either way.
            await cdp.send("Fetch.failRequest", {"requestId": request_id, "errorReason": "Aborted"})
        except Exception:  # noqa: BLE001 - fail closed: a request we can't judge doesn't go out
            try:
                await cdp.send("Fetch.failRequest", {"requestId": request_id, "errorReason": "Aborted"})
            except Exception:  # noqa: BLE001
                pass

    async def _route(self, route, request) -> None:
        if not request.is_navigation_request() or self.taken_over:
            await route.continue_()
            return
        try:
            mine = request.frame.page == self._page
        except Exception:  # noqa: BLE001 - a pop-up's first request comes before its frame exists
            mine = False
        if mine:
            await route.continue_()  # Atlas's own tab: the CDP guard checks every hop
            return
        self.blocked.append(request.url)
        await route.abort("aborted")

    async def _new_page(self, page) -> None:
        if self.taken_over or page == self._page:
            return
        if page.url and page.url != "about:blank":
            self.blocked.append(page.url)
        try:
            await page.close()
        except Exception:  # noqa: BLE001
            pass

    # --- what the tools use ---------------------------------------------------------------------------

    def set_run_stop(self, stop: threading.Event | None) -> None:
        """The current run's stop signal: closing Atlas's window stops that run."""
        self._run_stop = stop

    def take_blocked(self) -> list[str]:
        blocked, self.blocked = self.blocked, []
        return blocked

    def _check_usable(self) -> None:
        if self.taken_over:
            raise BrowserUnavailable("You're using Atlas's browser. Hand it back in the cockpit, then ask again.")

    async def _open(self, url: str) -> dict:
        page = await self._ensure_page()
        try:
            await page.goto(url, wait_until="domcontentloaded")
        except Exception as exc:  # noqa: BLE001 - a blocked or failed navigation
            if not self.blocked:
                raise BrowserUnavailable(f"The page didn't open ({type(exc).__name__}).") from exc
        return await self._describe(page)

    async def _hidden_values(self, page) -> list[str]:
        """Values in password, code, card and bank fields, in every frame Atlas can reach."""
        values: list[str] = []
        for frame in page.frames:
            try:
                fields = await frame.evaluate(_FIELDS_JS)
            except Exception:  # noqa: BLE001 - a frame that went away or refuses scripts
                continue
            for item in fields:
                if never_type_reason(ElementInfo.from_page(item)):
                    values.append(str(item.get("value") or ""))
        return [v for v in values if v]

    async def _hide_field_lines(self, page, snapshot: str) -> str:
        """Hide the value on each secret field's own line: that exact element, checked by its reference.

        A field Atlas can't inspect has its value hidden too (fail closed).
        """
        lines = snapshot.split("\n")
        for index, line in enumerate(lines):
            stripped = line.lstrip()
            if not stripped.startswith("- ") or not stripped[2:].startswith(_FIELD_ROLES):
                continue
            at = line.find("[ref=")
            end = line.find("]", at)
            cut = line.find(": ", end)
            if at < 0 or end < 0 or cut < 0:
                continue
            ref = line[at + 5:end]
            try:
                data = await page.locator(f"aria-ref={ref}").evaluate(_ELEMENT_JS)
                secret = never_type_reason(ElementInfo.from_page(data)) is not None
            except Exception:  # noqa: BLE001
                secret = True
            if secret:
                lines[index] = line[:cut] + ": (hidden)"
        return "\n".join(lines)

    async def _needs_person(self, page, snapshot: str) -> str:
        """"check" for a human check (CAPTCHA), "sign-in" for a password field, or "" for neither."""
        text = (snapshot + " " + page.url).lower()
        if _HUMAN_CHECK.search(text):
            return "check"
        try:
            if await page.evaluate("() => !!document.querySelector('input[type=password]')"):
                return "sign-in"
        except Exception:  # noqa: BLE001
            pass
        return ""

    async def _describe(self, page) -> dict:
        try:
            snapshot = await page.locator("body").aria_snapshot(mode="ai")
        except Exception:  # noqa: BLE001 - an empty or still-loading page
            snapshot = ""
        needs_person = await self._needs_person(page, snapshot)
        snapshot = await self._hide_field_lines(page, snapshot)
        try:
            hidden = await self._hidden_values(page)
        except Exception:  # noqa: BLE001
            hidden = []
        snapshot = hide_values(snapshot, [v for v in hidden if len(v) >= GLOBAL_HIDE_MIN])
        if len(snapshot) > SNAPSHOT_LIMIT:
            snapshot = snapshot[:SNAPSHOT_LIMIT] + "\n…[the rest of the page was cut]"
        title = ""
        try:
            title = await page.title()
        except Exception:  # noqa: BLE001
            pass
        return {"title": title, "url": page.url, "snapshot": snapshot, "needs_person": needs_person}

    async def _read(self) -> dict:
        page = await self._ensure_page()
        return await self._describe(page)

    def visit(self, url: str) -> dict:
        from urllib.parse import urlsplit

        if urlsplit(url).scheme.lower() not in ("http", "https"):
            # Not a network request, so the guard wouldn't see it: refused here (the policy refuses it too).
            raise BrowserUnavailable("Atlas's browser opens web pages only (http or https).")
        with self._op:
            self._check_usable()
            result = self._call(self._open, url)
            result["blocked"] = self.take_blocked()
        self._emit_state()
        return self._your_turn(result)

    def read(self) -> dict:
        with self._op:
            self._check_usable()
            result = self._call(self._read)
            result["blocked"] = self.take_blocked()
        if not self.navigation_allowed(result["url"]):
            raise BrowserUnavailable("The page in Atlas's browser isn't on a site you allowed.")
        return self._your_turn(result)

    # --- acting (after a card) -------------------------------------------------------------------------

    async def _inspect(self, ref: str):
        if not isinstance(ref, str) or not _REF.fullmatch(ref):
            raise BrowserUnavailable("That isn't an element reference (they look like e7 or f2e7, from browser_read).")
        page = await self._ensure_page()
        locator = page.locator(f"aria-ref={ref}")
        if await locator.count() != 1:
            raise BrowserUnavailable("That element isn't on the page any more (the page changed). Read the page again.")
        info = ElementInfo.from_page(await locator.evaluate(_ELEMENT_JS))
        # An element inside a frame belongs to that frame's site: Atlas acts there only if you allowed it too.
        # window.origin is the frame's effective origin: an inline (srcdoc) frame inherits its page's.
        origin = await locator.evaluate("el => (el.ownerDocument.defaultView || {}).origin || ''")
        page_origin = await page.evaluate("() => window.origin")
        if origin == page_origin:
            return page, locator, info  # the page itself: its own grant is checked when the card is built
        if not isinstance(origin, str) or not origin.startswith(("http://", "https://")):
            raise BrowserUnavailable("That element is inside part of the page whose site Atlas can't tell, so Atlas "
                                     "won't act there.")
        if not self.grants.allows(origin + "/", ACT):
            from .sites import site_of
            raise BrowserUnavailable(f"That element is inside part of the page that comes from {site_of(origin + '/')}. "
                                     "Atlas acts only on sites you allowed with Read and act.")
        return page, locator, info

    async def _prepare(self, ref: str, shot: Path):
        page, locator, info = await self._inspect(ref)
        try:
            await locator.scroll_into_view_if_needed(timeout=5000)
            box = await locator.bounding_box()
            marker = await page.evaluate_handle(_HIGHLIGHT_JS, box) if box else None
            clip = None
            if box:
                # The area around the element, so it's readable on a card even in a big window.
                width, height = await page.evaluate("() => [window.innerWidth, window.innerHeight]")
                left, top = max(0, box["x"] - 360), max(0, box["y"] - 200)
                right = min(width, box["x"] + box["width"] + 360)
                bottom = min(height, box["y"] + box["height"] + 200)
                if right > left and bottom > top:
                    clip = {"x": left, "y": top, "width": right - left, "height": bottom - top}
            try:
                await page.screenshot(path=str(shot), type="jpeg", quality=75, clip=clip)
            finally:
                if marker is not None:
                    await marker.evaluate("d => d.remove()")
        except Exception:  # noqa: BLE001 - the card still works without a picture
            pass
        return page.url, info

    async def _act(self, kind: str, ref: str, expected: tuple, text: str | None, submit: bool,
                   option: str | None) -> dict:
        page, locator, info = await self._inspect(ref)
        if info.fingerprint() != expected:
            raise BrowserUnavailable("The page changed after you approved this, so nothing was done. "
                                     "Read the page again.")
        if not self.grants.allows(page.url, ACT):
            raise BrowserUnavailable("This page isn't on a site where Atlas may act.")
        if kind == "click":
            await locator.click()
        elif kind == "type":
            await locator.fill(text or "")
            if submit:
                await locator.press("Enter")
        elif kind == "select":
            try:
                await locator.select_option(label=option)
            except Exception:  # noqa: BLE001 - fall back to the option's value
                await locator.select_option(value=option)
        try:
            await page.wait_for_load_state("domcontentloaded", timeout=10_000)
        except Exception:  # noqa: BLE001
            pass
        await asyncio.sleep(0.3)
        return await self._describe(page)

    def _new_shot(self) -> Path:
        folder = self.folder / "shots"
        folder.mkdir(parents=True, exist_ok=True)
        cutoff = time.time() - SHOT_LIFETIME
        for old in folder.glob("*.jpg"):
            try:
                if old.stat().st_mtime < cutoff:
                    old.unlink()
            except OSError:
                pass
        return folder / f"{uuid.uuid4().hex}.jpg"

    def prepare(self, ref: str) -> tuple[str, ElementInfo, Path | None]:
        """Find the element, outline it in a screenshot, and remember it for the check after you approve."""
        with self._op:
            self._check_usable()
            shot = self._new_shot()
            url, info = self._call(self._prepare, ref, shot)
            self.prepared[ref] = info.fingerprint()
        return url, info, (shot if shot.exists() else None)

    def forget(self, ref: str) -> None:
        self.prepared.pop(ref, None)

    def act(self, kind: str, ref: str, *, text: str | None = None, submit: bool = False,
            option: str | None = None) -> dict:
        with self._op:
            self._check_usable()
            expected = self.prepared.pop(ref, None)
            if expected is None:
                raise BrowserUnavailable("Atlas shows you every action first; this one wasn't shown.")
            result = self._call(self._act, kind, ref, expected, text, submit, option)
            result["blocked"] = self.take_blocked()
        self._emit_state()
        return self._your_turn(result)

    async def _screenshot(self, path: Path) -> str:
        page = await self._ensure_page()
        if not self.navigation_allowed(page.url):
            raise BrowserUnavailable("The page in Atlas's browser isn't on a site you allowed.")
        path.parent.mkdir(parents=True, exist_ok=True)
        await page.screenshot(path=str(path))
        return page.url

    def screenshot(self, path: Path) -> str:
        with self._op:
            self._check_usable()
            return self._call(self._screenshot, Path(path))

    def current_url(self) -> str | None:
        page = self._page
        return None if page is None or page.is_closed() else page.url

    # --- you, in control ------------------------------------------------------------------------------

    # --- a human check: your turn, then Atlas carries on ----------------------------------------------

    async def _check_now(self) -> str:
        page = await self._ensure_page()
        try:
            text = await page.locator("body").inner_text(timeout=3000)
        except Exception:  # noqa: BLE001 - a page in the middle of loading
            return "check"
        return await self._needs_person(page, text)

    async def _bring_to_front(self) -> None:
        page = await self._ensure_page()
        try:
            await page.bring_to_front()
        except Exception:  # noqa: BLE001
            pass

    def _your_turn(self, result: dict) -> dict:
        """A page that wants a human check: pause, show you it's your turn, and carry on when it's done.

        Atlas never touches the check itself. It brings its window to the front, the cockpit says
        "Your turn", and Atlas looks every second until the check is gone (you did it), the run is
        stopped, or WAIT_FOR_PERSON seconds pass.
        """
        if result.get("needs_person") != "check" or self.taken_over:
            return result
        self.waiting_for_you = True
        self._emit_state()
        try:
            self._call(self._bring_to_front)
            give_up = time.monotonic() + self.wait_for_person
            done = False
            while time.monotonic() < give_up:
                if self._run_stop is not None and self._run_stop.is_set():
                    break
                time.sleep(1.0)
                if self._call(self._check_now) != "check":
                    done = True
                    break
        finally:
            self.waiting_for_you = False
            self._emit_state()
        if not done:
            result["person_wait"] = "gave up"
            return result
        with self._op:
            fresh = self._call(self._read)
            fresh["blocked"] = self.take_blocked()
        fresh["person_wait"] = "done"
        return fresh

    def take_over(self) -> None:
        self.taken_over = True
        self._emit_state()

    def hand_back(self) -> None:
        self.taken_over = False
        self._emit_state()

    def state(self) -> dict:
        page = self._page
        is_open = page is not None and not page.is_closed()
        return {"open": is_open, "taken_over": self.taken_over, "url": page.url if is_open else None,
                "closed_by_you": self._closed_by_user, "waiting_for_you": self.waiting_for_you}

    def _emit_state(self) -> None:
        listener = self.on_state or _listeners.get(self.folder.parent.resolve())
        if listener is not None:
            try:
                listener(self.state())
            except Exception:  # noqa: BLE001
                pass


def hide_values(snapshot: str, values: list[str]) -> str:
    """Replace every appearance of the given field values in the snapshot, plain or quoted."""
    import json

    forms: set[str] = set()
    for value in values:
        forms.add(value)
        forms.add(json.dumps(value)[1:-1])  # the snapshot quotes values with special characters
    for form in sorted(forms, key=len, reverse=True):
        if form:
            snapshot = snapshot.replace(form, "(hidden)")
    return snapshot


_engines: dict[Path, BrowserEngine] = {}
_engines_lock = threading.Lock()
_listeners: dict[Path, Callable[[dict], None]] = {}


def listen(settings, callback: Callable[[dict], None]) -> None:
    """Hear about the browser for this state folder: open, closed, taken over (the cockpit's banner)."""
    _listeners[Path(settings.state_dir).resolve()] = callback


def existing_engine(settings) -> BrowserEngine | None:
    """The browser for this state folder if it was ever started, without starting one."""
    with _engines_lock:
        return _engines.get(Path(settings.state_dir).resolve())


def engine_for(settings) -> BrowserEngine:
    """The one browser for this state folder (one profile can't be opened twice)."""
    from ..lifecycle import suspension

    key = Path(settings.state_dir).resolve()
    with _engines_lock:
        engine = _engines.get(key)
        if engine is None:
            engine = BrowserEngine(settings.state_dir, headless=settings.browser.headless,
                                   launch_args=settings.browser.launch_args,
                                   timeout_seconds=settings.browser.action_timeout_seconds)
            _engines[key] = engine

            def _close_on_suspend(_before=None, _key=key) -> None:
                # Close Playwright cleanly while keeping the cached BrowserEngine instance
                # reusable (avoiding leaked event-loop threads and duplicate suspend callbacks).
                with _engines_lock:
                    eng = _engines.get(_key)
                if eng is not None:
                    eng.close()

            suspension.when_suspended(settings, _close_on_suspend)
        return engine


def close_all() -> None:
    with _engines_lock:
        engines = list(_engines.values())
        _engines.clear()
    for engine in engines:
        engine.close()


atexit.register(close_all)
