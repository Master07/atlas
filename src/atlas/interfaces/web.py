from __future__ import annotations
from ..providers.errors import redact_secrets, redact_payload

import asyncio
import json
import queue
import re
import threading
from pathlib import Path
from typing import Any, Callable
from .events import EventBus

from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from .web_auth import WebAuth, WebGuard

from pydantic import BaseModel

from ..agent import Agent, AgentBusy, AgentRunner
from ..agent.session import SessionStore
from ..approvals import ApprovalBroker
from ..config import Settings
from ..providers import build_client
from ..providers.errors import report_unexpected
from ..tools import all_tools


class RunBody(BaseModel):
    instruction: str


class ApprovalBody(BaseModel):
    decision: str = "deny"  # allow | session | deny | never
    lines: list[str] = []  # for "never": indexes of the suggestion's added lines
    proposal_sha256: str = ""


WEB_UI = Path(__file__).with_name("web_ui")



class RedactJSONResponses:
    """ASGI middleware: redact secrets in every JSON response body before it leaves.

    One boundary for all routes and error handlers (job instructions in /api/jobs and
    /api/health, a skill name echoed in a 404, …), so a new route can't forget it.
    Streams (SSE) and other content types pass through untouched; the event stream is
    redacted where events are published.
    """

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        start = None
        chunks: list[bytes] = []

        async def wrapped(message):
            nonlocal start
            if message["type"] == "http.response.start":
                headers = dict((k.lower(), v) for k, v in message.get("headers", []))
                if headers.get(b"content-type", b"").startswith(b"application/json"):
                    start = message
                    return
                return await send(message)
            if message["type"] == "http.response.body" and start is not None:
                chunks.append(message.get("body", b""))
                if message.get("more_body"):
                    return
                body = b"".join(chunks)
                try:
                    import json

                    from ..providers.errors import redact_values

                    body = json.dumps(redact_values(json.loads(body)), separators=(",", ":"),
                                      ensure_ascii=False).encode("utf-8")
                except ValueError:
                    pass  # not valid JSON after all: leave it as it is
                headers = [(k, v) for k, v in start.get("headers", []) if k.lower() != b"content-length"]
                headers.append((b"content-length", str(len(body)).encode()))
                await send({**start, "headers": headers})
                return await send({"type": "http.response.body", "body": body})
            return await send(message)

        return await self.app(scope, receive, wrapped)

def _default_runner(settings: Settings, session_id: str | None = None) -> AgentRunner:
    client = build_client(settings.provider, settings.model, temperature=settings.temperature, reasoning_effort=settings.model_options.reasoning_effort)
    store = SessionStore(settings.db_path)
    agent = Agent(
        client,
        settings,
        store,
        all_tools(),
        echo=lambda _line: None,
        confirm_fn=lambda _question: False,
    )
    if session_id is None:
        agent.new_session()
    else:
        from ..agent.prompts import build_system_prompt
        agent.session_id = session_id
        agent.messages = store.load(session_id) or [{"role": "system", "content": build_system_prompt(settings, agent.tools)}]
        agent.restore_loaded_groups()
        store.save(session_id, agent.messages)
    return AgentRunner(agent)


def build_app(
    settings: Settings, runner: Any | None = None, broker: ApprovalBroker | None = None,
    voice_run: Any | None = None,
):
    from fastapi import FastAPI, HTTPException, Query
    from fastapi.responses import FileResponse, HTMLResponse, PlainTextResponse

    settings = settings.for_surface("web")
    broker = broker if broker is not None else ApprovalBroker(
        timeout=settings.approval_timeout,
        log_path=settings.state_dir / "approvals.log",
        allow_mutations=tuple(settings.surfaces.allow_mutations),
        allow_security=tuple(settings.surfaces.allow_security),
        max_log_bytes=settings.log_max_bytes,
        settings=settings,
    )
    auth = WebAuth(settings)
    from contextlib import asynccontextmanager

    @asynccontextmanager
    async def lifespan(app):
        # Background tasks (P5a) run while the cockpit runs.
        runner = getattr(app.state, "tasks", None)
        if runner is not None:
            runner.start()
        try:
            yield
        finally:
            if runner is not None:
                runner.close()

    app = FastAPI(title="Atlas", docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)
    # Set when the server starts shutting down, so open event streams end and
    # Ctrl-C is not held up by a connected browser tab (it reconnects later).
    app.state.shutting_down = threading.Event()
    from fastapi.exceptions import RequestValidationError
    @app.exception_handler(RequestValidationError)
    async def invalid_request(request, exc):
        return JSONResponse({"detail": "invalid request"}, status_code=422)
    app.state.auth = auth
    app.add_middleware(WebGuard, auth=auth)
    # Outermost: every JSON response body, from any route or error handler, is redacted.
    app.add_middleware(RedactJSONResponses)
    app.state.broker = broker
    bus = EventBus()
    app.state.bus = bus
    broker.on_event = bus.publish
    from .. import job_approvals
    job_approvals.subscribe(settings, bus.publish)
    if hasattr(runner, "agent"):
        runner.agent.on_event = lambda kind, data: bus.publish(kind, data, runner.agent.session_id)
        runner.agent.surface = "web"

    from ..agent.sessions import SessionManager
    store = SessionStore(settings.db_path)
    default_id = getattr(getattr(runner, "agent", None), "session_id", None) or store.new()
    def factory(sid):
        result = _default_runner(settings, sid)
        result.agent.on_event = lambda kind, data: bus.publish(kind, data, sid)
        result.agent.surface = "web"
        return result
    manager = SessionManager(store, factory, settings.web.max_runners)
    if runner is not None:
        manager.runners[default_id] = {"runner": runner, "busy": False, "used": 0}
    app.state.sessions = manager

    def execute(selected, sid, text):
        # Set by the session manager for this run: a Stop also declines a waiting approval.
        stop = getattr(getattr(selected, "agent", None), "stop_event", None)

        def confirm(conf):
            conf.session_id = sid
            return broker.decide("web", conf, stop=stop)
        trigger = None
        if hasattr(selected, "agent"):
            from ..skills.store import SkillStore
            trigger = SkillStore(settings).match_trigger(text)
        if trigger:
            return selected.run_triggered(text, trigger, confirm_detail_fn=confirm, block=False)
        return selected.run(text, confirm_detail_fn=confirm, block=False)

    # --- Background tasks (P5a) ------------------------------------------------------------------------------
    from ..tasks.runner import TaskRunner
    from ..tasks.store import ACTIVE, TaskError, TaskStore

    tasks = TaskStore(settings)

    def make_task_agent(scoped, sid):
        result = _default_runner(scoped, sid)
        result.agent.on_event = lambda kind, data: bus.publish(kind, data, sid)
        result.agent.surface = "web"
        return result

    task_runner = TaskRunner(settings, tasks, broker=broker, make_agent=make_task_agent, new_session=store.new,
                             on_event=bus.publish)
    app.state.tasks = task_runner

    def task_session_active(sid: str) -> bool:
        # Unfinished, or stopped and resumable: its conversation belongs to the task.
        return any(t.session_id == sid and t.state in (*ACTIVE, "stopped") for t in tasks.list())

    @app.exception_handler(TaskError)
    async def task_refused(request, exc):
        return JSONResponse({"detail": str(exc)}, status_code=400)

    def _task_id(task_id: str) -> str:
        if not re.fullmatch(r"[a-f0-9]{12}", task_id):
            raise KeyError(task_id)
        return task_id

    def _limits(body: dict):
        limits = body.get("limits")
        if limits is not None and not isinstance(limits, dict):
            raise TaskError("The limits must be a time in minutes, a number of steps and a spending cap")
        folders = body.get("folders")
        if folders is not None and not (isinstance(folders, list) and all(isinstance(f, str) for f in folders)):
            raise TaskError("folders must be a list of paths")
        return folders, limits

    # --- Suspend (lifecycle L1) ---------------------------------------------------------------------------------
    from ..lifecycle import suspension
    from ..lifecycle.identity import ensure_install_identity
    from ..lifecycle.offboard_plan import offboarding_block_reason
    from ..lifecycle.records_volume import ensure_records_dir, is_external_volume_path
    from ..lifecycle.triggers import budget_status

    try:
        if offboarding_block_reason(settings) is None:
            ensure_install_identity(settings)
            if not is_external_volume_path(settings.records_root):
                ensure_records_dir(settings.records_root)
    except OSError:
        pass

    @app.exception_handler(suspension.SuspensionError)
    async def suspension_refused(request, exc):
        return JSONResponse({"detail": str(exc)}, status_code=400)

    def lifecycle_state() -> dict:
        from ..lifecycle.offboard import offboarding_status

        return redact_payload({
            **suspension.status(settings).public(),
            "budget": budget_status(settings),
            "offboarding": offboarding_status(settings),
        })

    def _reason(body: dict | None) -> str:
        reason = (body or {}).get("reason")
        if not isinstance(reason, str):
            raise suspension.SuspensionError("Say why, in a few words")
        return reason

    @app.get("/api/lifecycle")
    def lifecycle():
        return lifecycle_state()

    @app.post("/api/lifecycle/suspend")
    def suspend_atlas(body: dict | None = None):
        suspension.suspend(settings, _reason(body), by="cockpit")
        state = lifecycle_state()
        bus.publish("lifecycle", state, None)
        return state

    @app.post("/api/lifecycle/resume")
    def resume_atlas(body: dict | None = None):
        suspension.resume(settings, _reason(body), by="cockpit")
        state = lifecycle_state()
        bus.publish("lifecycle", state, None)
        return state

    @app.get("/api/tasks")
    def list_tasks():
        return redact_payload({"tasks": [t.public() for t in tasks.list()],
                               "max_running": settings.tasks.max_running})

    @app.post("/api/tasks")
    def add_task(body: dict):
        # The user's own proposal, from the Tasks screen. It still starts only with Start.
        folders, limits = _limits(body)
        task = tasks.propose(body.get("title"), body.get("goal"), folders=folders, limits=limits)
        bus.publish("task", task.public(), None)
        return redact_payload(task.public())

    @app.post("/api/tasks/{task_id}/start")
    def start_task(task_id: str, body: dict | None = None):
        folders, limits = _limits(body or {})
        if suspension.is_suspended(settings):
            raise HTTPException(423, suspension.message(settings))
        task = tasks.start(_task_id(task_id), folders=folders, limits=limits)
        bus.publish("task", task.public(), None)
        return redact_payload(task.public())

    @app.post("/api/tasks/{task_id}/stop")
    def stop_task(task_id: str):
        return redact_payload(task_runner.stop(_task_id(task_id)).public())

    @app.post("/api/tasks/{task_id}/resume")
    def resume_task(task_id: str, body: dict | None = None):
        if suspension.is_suspended(settings):
            raise HTTPException(423, suspension.message(settings))
        _, limits = _limits(body or {})
        task = tasks.resume(_task_id(task_id), limits=limits)  # checked and changed in one step
        bus.publish("task", task.public(), None)
        return redact_payload(task.public())

    @app.post("/api/tasks/{task_id}/discard")
    def discard_task(task_id: str):
        task = tasks.discard(_task_id(task_id))
        bus.publish("task", task.public(), None)
        return redact_payload(task.public())

    @app.post("/api/tasks/{task_id}/clear")
    def clear_task(task_id: str):
        task = tasks.clear(_task_id(task_id))
        bus.publish("task", task.public(), None)
        return redact_payload(task.public())

    @app.exception_handler(KeyError)
    async def missing(request, exc):
        return JSONResponse({"detail": "not found"}, status_code=404)

    @app.exception_handler(AgentBusy)
    async def busy(request, exc):
        return JSONResponse({"detail": "session busy"}, status_code=409)

    @app.exception_handler(Exception)
    async def unhandled(request, exc):
        # K2: every place text leaves Atlas is sanitized/categorical — an
        # unexpected exception reaching a route handler must never return
        # its own text (it might embed request/response content).
        return JSONResponse({"detail": report_unexpected(exc, request.url.path)}, status_code=500)

    @app.post("/api/sessions")
    def create_session():
        return {"id": store.new()}

    @app.get("/api/sessions")
    def list_sessions(limit: int = 50, offset: int = 0):
        return redact_payload({"sessions": store.list(limit, offset)})

    @app.get("/api/sessions/{sid}")
    def get_session(sid: str):
        manager.validate(sid)
        messages = []
        for index, m in enumerate(store.load(sid)):
            if m["role"] == "system":
                continue
            display = {"role": m["role"], "text": m.get("content") or "", "message_index": index}
            if m.get("tool_calls"):
                display["tool_calls"] = [{"id": c.id, "tool": c.name, "args": c.arguments} for c in m["tool_calls"]]
            if m.get("tool_call_id"):
                display["call_id"] = m["tool_call_id"]
            messages.append(display)
        with manager.lock:
            running = bool(manager.runners.get(sid, {}).get("busy"))
        return redact_payload({"id": sid, "messages": messages, "running": running})

    @app.delete("/api/sessions/{sid}", status_code=204)
    def delete_session(sid: str):
        if task_session_active(sid):
            raise HTTPException(409, "This conversation belongs to a background task that hasn't finished; clear "
                                     "the task first")
        manager.delete(sid)
        broker.clear_session(sid)
        return Response(status_code=204)

    @app.post("/api/sessions/{sid}/run", status_code=202)
    def start_run(sid: str, body: dict):
        text = body.get("text")
        if not isinstance(text, str) or not text.strip():
            raise HTTPException(400, "text required")
        if task_session_active(sid):
            raise HTTPException(409, "This conversation belongs to a background task; you can read it, and resume "
                                     "the task on Background tasks")
        if suspension.is_suspended(settings):
            raise HTTPException(423, suspension.message(settings))
        return {"run_id": manager.start(sid, text, execute)}

    @app.post("/api/sessions/{sid}/stop")
    def stop_run(sid: str):
        # Kills a running command (its whole process group), declines a waiting approval,
        # and ends the run with a plain "Stopped" reply; `done` follows on the event stream.
        for task in tasks.list():
            if task.session_id == sid and task.state in ACTIVE:
                task_runner.stop(task.id)
                return {"stopped": True}
        return {"stopped": manager.stop(sid)}

    # --- Atlas's own browser (P4e) -----------------------------------------------------------------
    from ..browser import engine as browser_engine
    from ..browser.sites import SiteGrants

    browser_engine.listen(settings, lambda state: bus.publish("browser_state", state))
    closed_state = {"open": False, "taken_over": False, "url": None, "closed_by_you": False}

    @app.get("/api/browser/state")
    def browser_state():
        engine = browser_engine.existing_engine(settings)
        return engine.state() if engine is not None else dict(closed_state)

    @app.post("/api/browser/takeover")
    def browser_take_over():
        engine = browser_engine.existing_engine(settings)
        if engine is None:
            return dict(closed_state)
        engine.take_over()
        return engine.state()

    @app.post("/api/browser/handback")
    def browser_hand_back():
        engine = browser_engine.existing_engine(settings)
        if engine is None:
            return dict(closed_state)
        engine.hand_back()
        return engine.state()

    @app.post("/api/browser/close")
    def browser_close():
        engine = browser_engine.existing_engine(settings)
        if engine is not None:
            engine.close()
        return dict(closed_state)

    @app.get("/api/browser/sites")
    def browser_sites():
        grants = SiteGrants(settings.state_dir).all()
        return {"sites": [{"site": site, "level": level} for site, level in grants.items()]}

    @app.delete("/api/browser/sites/{site}", status_code=204)
    def browser_remove_site(site: str):
        if not SiteGrants(settings.state_dir).revoke(site):
            raise HTTPException(404, "not found")
        return Response(status_code=204)

    @app.get("/api/browser/shots/{shot}")
    def browser_shot(shot: str):
        # Only the file names Atlas makes (32 hex characters): nothing else in the folder is reachable.
        if not re.fullmatch(r"[a-f0-9]{32}\.jpg", shot):
            raise HTTPException(404, "not found")
        path = settings.browser_dir / "shots" / shot
        if not path.is_file():
            raise HTTPException(404, "not found")
        return FileResponse(path, media_type="image/jpeg", headers={"Cache-Control": "no-store"})

    @app.post("/api/login")
    async def login(request: Request):
        try:
            data = await request.json()
        except Exception:
            return Response(status_code=401)
        if not isinstance(data, dict) or not auth.matches(data.get("token")):
            return Response(status_code=401)
        response = JSONResponse({"ok": True})
        response.set_cookie("atlas_session", auth.login(), httponly=True,
                            samesite="strict", secure=request.url.scheme == "https", path="/")
        return response

    @app.post("/api/logout")
    def logout(request: Request):
        if request.scope.get("atlas_private"):
            # A phone signing out ends its own phone session, not a
            # computer session it does not hold.
            cookie = request.cookies.get("atlas_phone")
            if cookie:
                from ..phone.devices import PhoneStore, phone_db_path

                PhoneStore(phone_db_path(settings)).revoke_session(cookie)
            response = JSONResponse({"ok": True})
            response.delete_cookie("atlas_phone", path="/")
            response.delete_cookie("atlas_session", path="/")
            return response
        with auth.lock:
            auth.sessions.pop(request.cookies.get("atlas_session"), None)
        response = JSONResponse({"ok": True})
        response.delete_cookie("atlas_session", path="/")
        return response

    # --- Phone access (P5b): pairing, the phone list, push -----------------
    # Thin routes over atlas.phone's stated interface; the door rules
    # (who may call these, from where) live in WebGuard.
    @app.post("/api/phone/pairing")
    def phone_pairing(request: Request):
        import time as _time

        from ..phone import pairing

        try:
            code = pairing.create_code(settings, now=_time.time())
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc
        from ..phone.access import phone_address

        return {"code": code, "address": phone_address(settings), "expires_in": 300}

    @app.post("/api/phone/pair")
    async def phone_pair(request: Request):
        import time as _time

        if not request.scope.get("atlas_private"):
            raise HTTPException(403, "Pairing only works at the phone address. "
                                     "Open it on the phone and try again.")
        raw = await request.body()
        if len(raw) > 65536:  # measured, never the promised length
            raise HTTPException(413, "That request is too big.")
        try:
            data = json.loads(raw) if raw else None
        except Exception:
            raise HTTPException(400, "That code isn't right. Check it and try again.")
        if not isinstance(data, dict):
            raise HTTPException(400, "That code isn't right. Check it and try again.")
        from ..phone import pairing

        try:
            session_id = pairing.redeem_code(
                settings, data.get("code"), data.get("name"), now=_time.time())
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc
        response = JSONResponse({"ok": True})
        response.set_cookie("atlas_phone", session_id, httponly=True, secure=True,
                            samesite="strict", path="/", max_age=30 * 24 * 3600)
        return response

    @app.get("/api/phone/status")
    def phone_status_route(request: Request):
        import time as _time

        from ..phone.access import is_phone_on, phone_address
        from ..phone.devices import PhoneStore, phone_db_path

        phones = PhoneStore(phone_db_path(settings)).list_phones(
            now=_time.time()) if is_phone_on(settings) else []
        return {"on": is_phone_on(settings), "address": phone_address(settings),
                "caller": request.scope.get("atlas_caller", "computer"),
                "phones": [{"name": p["name"], "added": p["created_at"],
                            "last_used": p["last_used"]} for p in phones]}

    @app.get("/api/phone/push/key")
    def phone_push_key():
        from ..phone.push import public_key_b64

        return {"public_key": public_key_b64(settings)}

    @app.post("/api/phone/push/subscribe")
    async def phone_push_subscribe(request: Request):
        import time as _time

        raw = await request.body()
        if len(raw) > 65536:  # measured, never the promised length
            raise HTTPException(413, "That request is too big.")
        try:
            data = json.loads(raw) if raw else None
        except Exception:
            raise HTTPException(400, "That notification sign-up isn't usable.")
        if not isinstance(data, dict):
            raise HTTPException(400, "That notification sign-up isn't usable.")
        keys = data.get("keys") if isinstance(data.get("keys"), dict) else {}
        from ..phone.devices import PhoneStore, phone_db_path
        from ..phone.push import PushError, validate_endpoint

        try:
            endpoint = validate_endpoint(data.get("endpoint"))
        except PushError as exc:
            raise HTTPException(400, str(exc)) from exc
        cookie = request.cookies.get("atlas_phone")
        if not cookie:
            raise HTTPException(401, "Pair this phone first.")
        try:
            PhoneStore(phone_db_path(settings)).add_subscription(
                cookie, endpoint, str(keys.get("p256dh", "")), str(keys.get("auth", "")),
                now=_time.time())
        except ValueError as exc:
            raise HTTPException(401, str(exc)) from exc
        return {"ok": True}

    @app.delete("/api/phone/phones/{name}")
    def phone_remove_route(name: str):
        from ..phone.devices import PhoneStore, phone_db_path

        if not PhoneStore(phone_db_path(settings)).revoke_by_name(name):
            raise HTTPException(404, "No signed-in phone with that name.")
        return {"ok": True}

    @app.get("/")
    def index(request: Request):
        path = WEB_UI / "index.html"
        if not path.is_file():
            return PlainTextResponse("Cockpit build missing. Run cd web && npm run build.", status_code=503,
                                     headers={"Cache-Control": "no-store"})
        if request.scope.get("atlas_private"):
            # The page tells the app which door it came through, so a phone
            # whose session has ended gets the pairing page, never the token
            # box (token login is refused at the private door). Decided by
            # the server's door, not guessed from the address in the browser.
            html = path.read_text(encoding="utf-8").replace(
                "<head>", '<head>\n    <meta name="atlas-door" content="phone" />', 1)
            return HTMLResponse(html, headers={"Cache-Control": "no-store"})
        return FileResponse(path, media_type="text/html", headers={"Cache-Control": "no-store"})

    @app.get("/assets/{file:path}")
    def asset(file: str):
        import mimetypes
        if any(c in file for c in ("..", "%", "\\", "\x00")):
            raise HTTPException(404, "not found")
        try:
            root = WEB_UI.resolve() / "assets"
            path = (root / file).resolve()
            exists = path.is_relative_to(root) and path.is_file()
        except (OSError, ValueError, RuntimeError):
            exists = False
        if not exists:
            raise HTTPException(404, "not found")
        return FileResponse(path, media_type=mimetypes.guess_type(path.name)[0] or "application/octet-stream",
                            headers={"Cache-Control": "public, max-age=31536000, immutable"})

    @app.get("/manifest.webmanifest")
    def manifest():
        path = WEB_UI / "manifest.webmanifest"
        if not path.is_file():
            raise HTTPException(404, "not found")
        return FileResponse(path, media_type="application/manifest+json",
                            headers={"Cache-Control": "no-store"})

    @app.get("/sw.js")
    def service_worker():
        path = WEB_UI / "sw.js"
        if not path.is_file():
            raise HTTPException(404, "not found")
        # The worker's cache name carries this build's mark, so a new
        # build replaces the old shell instead of serving it for ever.
        import hashlib

        index = WEB_UI / "index.html"
        source = index.read_bytes() if index.is_file() else b""
        assets = WEB_UI / "assets"
        names = ",".join(sorted(p.name for p in assets.iterdir())) if assets.is_dir() else ""
        mark = hashlib.sha256(source + names.encode("utf-8")).hexdigest()[:12]
        body = path.read_text(encoding="utf-8").replace("__ATLAS_BUILD__", mark)
        return Response(content=body, media_type="text/javascript",
                        headers={"Cache-Control": "no-store", "Service-Worker-Allowed": "/"})

    @app.get("/icon.svg")
    def app_icon():
        path = WEB_UI / "icon.svg"
        if not path.is_file():
            raise HTTPException(404, "not found")
        return FileResponse(path, media_type="image/svg+xml",
                            headers={"Cache-Control": "public, max-age=31536000, immutable"})

    @app.get("/api/events")
    async def events(request: Request, session: str | None = None):
        from fastapi.responses import StreamingResponse
        try:
            after = int(request.headers["last-event-id"]) if "last-event-id" in request.headers else None
        except ValueError:
            raise HTTPException(400, "invalid Last-Event-ID")
        async def stream():
            q, replay = bus.subscribe(after, session)
            def frame(event):
                return f"id: {event['id']}\nevent: {event['kind']}\ndata: {json.dumps(event)}\n\n"
            try:
                yield ": connected\n\n"
                for event in replay:
                    yield frame(event)
                heartbeat = asyncio.get_running_loop().time()
                shutting_down = request.app.state.shutting_down
                while not shutting_down.is_set() and not await request.is_disconnected():
                    if asyncio.get_running_loop().time() - heartbeat >= 15:
                        yield ": heartbeat\n\n"
                        heartbeat = asyncio.get_running_loop().time()
                    try:
                        yield frame(q.get_nowait())
                    except queue.Empty:
                        await asyncio.sleep(0.05)
            finally:
                bus.unsubscribe(q)
        return StreamingResponse(stream(), media_type="text/event-stream")

    @app.get("/api/health")
    def health() -> dict:
        from ..scheduler import describe_job

        return {
            "ok": True,
            "provider": settings.provider,
            "model": settings.model,
            "policy": settings.policy.mode,
            "tools": len(all_tools()),
            "jobs": [describe_job(job) for job in settings.jobs],
        }

    @app.get("/api/audit")
    def audit(limit: int = 100, before: float | None = None, tool: str | None = None,
              verdict: str | None = None, kind: str | None = None):
        from ..audit import read
        try:
            return {"records": read(settings, limit, before, tool, verdict, kind=kind)}
        except ValueError as exc:
            raise HTTPException(400, str(exc))

    @app.get("/api/audit/export")
    def audit_export():
        from ..audit_export import build_export
        filename, body = build_export(settings)
        return Response(content=body, media_type="text/csv; charset=utf-8",
                        headers={"Content-Disposition": f'attachment; filename="{filename}"'})

    @app.get("/api/usage")
    def usage_summary(days: int = Query(30, ge=1, le=366)):
        from ..usage import summary
        return summary(settings, days=days)

    @app.get("/api/tools")
    def tools() -> dict:
        from ..tools.groups import group_for_tool, hidden_groups

        hidden = set(hidden_groups(settings))
        return {
            "tools": [
                {
                    "name": t.name, "risk": t.risk, "description": t.description,
                    "on_demand": group_for_tool(t.name) in hidden,
                    "on_demand_label": "offered on request" if group_for_tool(t.name) in hidden else "",
                }
                for t in all_tools()
            ]
        }

    def _scheduled_record(approval_id: str):
        """One scheduled approval, or 503 when that list could not be read.

        The sentence is the fixed one. Nothing from the file is returned.
        """
        from .. import job_approvals
        try:
            return job_approvals.get(settings, approval_id)
        except ValueError as exc:
            if str(exc) != job_approvals.UNREADABLE:
                raise
            raise HTTPException(503, job_approvals.UNREADABLE) from None

    @app.get("/api/approvals")
    def approvals() -> dict:
        from .. import job_approvals
        from ..memory_maintenance import MEMORY_PROPOSAL_KIND
        pending, ok = job_approvals.read_pending(settings)
        live = broker.list_pending()
        payload = {"live": live, "jobs": [r for r in pending if r.get("kind") != MEMORY_PROPOSAL_KIND],
                "memory": [r for r in pending if r.get("kind") == MEMORY_PROPOSAL_KIND], "approvals": live}
        if not ok:
            payload["note"] = job_approvals.UNREADABLE
        return redact_payload(payload)

    @app.post("/api/approvals/{approval_id}")
    def resolve_approval(
        approval_id: str,
        body: ApprovalBody,
        request: Request,
    ) -> dict:
        if body.decision not in {"allow", "session", "deny", "never", "allow_read"}:
            raise HTTPException(400, "invalid decision")
        if request.scope.get("atlas_caller") == "phone" and body.decision in {"allow_read", "never"}:
            raise HTTPException(403, "Do this on your computer")
        if request.scope.get("atlas_caller") == "phone" and body.decision != "deny":
            # Rule 9 (security guard): a phone may deny any card, but
            # allowing one that would save a skill or tool, change what
            # Atlas remembers, let its browser use a new site, or allow
            # a tool for the whole conversation needs the computer.
            pending = next((p for p in broker.list_pending() if p.get("id") == approval_id), None)
            record = None
            if pending is None or not ((pending or {}).get("tool") or (pending or {}).get("kind")):
                from .. import job_approvals

                if pending is None:
                    record = _scheduled_record(approval_id)
                else:
                    try:
                        record = job_approvals.get(settings, approval_id)
                    except ValueError as exc:
                        if str(exc) != job_approvals.UNREADABLE:
                            raise
                        record = None
            tool = (pending or {}).get("tool") or (record or {}).get("tool")
            kind = (pending or {}).get("kind") or (record or {}).get("kind")
            if (body.decision == "session"
                    or tool in {"tool_propose", "skill_propose", "skill_forget",
                                "memory_apply", "browser_allow_site"}
                    or kind in {"tool_propose", "memory_proposal", "browser_site"}):
                detail = ("Review on your computer" if tool == "tool_propose"
                          or kind == "tool_propose" else "Do this on your computer")
                raise HTTPException(403, detail)
        decision = body.decision
        if decision == "never":
            from ..memory_maintenance import remember_and_deny
            from ..memory_never import NeverError
            try:
                outcome = remember_and_deny(
                    settings, approval_id, body.lines, body.proposal_sha256)
            except NeverError as exc:
                raise HTTPException(400, str(exc)) from exc
            except ValueError as exc:
                from ..job_approvals import UNREADABLE
                if str(exc) != UNREADABLE:
                    raise
                raise HTTPException(503, UNREADABLE) from None
            if outcome in {"missing", "wrong"}:
                raise HTTPException(400, "That decision does not apply here.")
            if outcome != "ok":
                raise HTTPException(409, "approval stale")
            return {"ok": True}
        if decision == "allow_read":
            pending = next((p for p in broker.list_pending() if p.get("id") == approval_id), None)
            asked = ((pending or {}).get("args") or {}).get("level")
            if (pending or {}).get("tool") != "browser_allow_site" or (pending or {}).get("kind") != "browser_site":
                raise HTTPException(400, "That decision does not apply here.")
            if asked != "act":
                raise HTTPException(400, "This already asks only to read.")
        from .. import job_approvals, memory_maintenance
        from ..lifecycle import suspension

        has_local_fn = getattr(broker, "has_local_pending", None)
        in_local_pending = bool(has_local_fn(approval_id)) if callable(has_local_fn) else False
        if in_local_pending:
            record = None
            is_live = True
        else:
            record = _scheduled_record(approval_id)
            is_live = (record is not None and bool(record.get("live"))) or any(
                p.get("id") == approval_id for p in broker.list_pending()
            )
        if not is_live and record is None:
            raise HTTPException(404, "no such pending approval")
        if decision != "deny" and suspension.is_suspended(settings):  # nothing is allowed while suspended (L1)
            raise HTTPException(423, suspension.message(settings))
        if is_live:
            resolve_detailed_fn = getattr(broker, "resolve_detailed", None)
            try:
                if callable(resolve_detailed_fn):
                    resolved, code_or_msg, _rec = resolve_detailed_fn(
                        approval_id,
                        decision,
                        enforce_requester=False,
                        decided_by="web",
                    )
                else:
                    resolved = bool(broker.resolve(approval_id, decision, enforce_requester=False))
                    code_or_msg = "" if resolved else "stale"
            except ValueError as exc:
                if str(exc) == job_approvals.UNREADABLE:
                    raise HTTPException(503, job_approvals.UNREADABLE) from None
                raise HTTPException(400, str(exc)) from exc
            if resolved:
                return {"ok": True}
            if code_or_msg == "not_found":
                raise HTTPException(404, "no such pending approval")
            if "suspend" in code_or_msg.lower():
                raise HTTPException(423, code_or_msg)
            raise HTTPException(409, "approval stale")
        if decision == "session":
            raise HTTPException(400, "job approvals cannot be session granted")
        try:
            if record.get("kind") == memory_maintenance.MEMORY_PROPOSAL_KIND:
                resolved, refusal = memory_maintenance.resolve_proposal_approval(settings, approval_id, decision)
            else:
                resolved, refusal = job_approvals.resolve(settings, approval_id, decision), None
        except ValueError as exc:
            if str(exc) != job_approvals.UNREADABLE:
                raise
            raise HTTPException(503, job_approvals.UNREADABLE) from None
        if refusal or not resolved:
            raise HTTPException(409, refusal or "approval stale")
        return {"ok": True}

    @app.get("/api/memory/never")
    def memory_never_list() -> dict:
        from ..memory_never import entries
        return redact_payload({"entries": entries(settings)})

    @app.delete("/api/memory/never/{entry_id}")
    def memory_never_remove(entry_id: str) -> dict:
        from ..memory_never import NeverError, remove
        try:
            found = remove(settings, entry_id)
        except NeverError as exc:
            raise HTTPException(400, str(exc)) from exc
        if not found:
            raise HTTPException(404, "That line is not on the list.")
        return {"ok": True}

    @app.post("/api/run")
    def run(body: RunBody) -> dict:
        if suspension.is_suspended(settings):
            raise HTTPException(423, suspension.message(settings))
        selected = manager.reserve(default_id)
        try:
            reply = execute(selected, default_id, body.instruction)
        finally:
            manager.release(default_id)
        return {"reply": redact_secrets(reply)}

    @app.post("/api/reset")
    def reset() -> dict:
        selected = manager.reserve(default_id)
        try:
            if hasattr(selected, "agent"):
                from ..agent.prompts import build_system_prompt
                selected.agent.messages = [{"role": "system", "content": build_system_prompt(settings, selected.agent.tools)}]
                selected.agent._ended = False
                selected.agent._outside_text = ""  # a fresh conversation: earlier pages and files no longer count
                store.save(default_id, selected.agent.messages)
            else:
                selected.reset()
            broker.clear_session(default_id)
        finally:
            manager.release(default_id)
        return {"ok": True}

    from .web_reads import install_read_routes
    install_read_routes(app, settings)
    # Voice in the cockpit (phase 8): a thin route over atlas.speech. The start-up sweep removes
    # leftover recordings an earlier crash left in the per-user temp folder (rule 5).
    from .web_voice import install_voice_routes

    install_voice_routes(app, settings, voice_run)
    from ..speech import sweep

    app.state.voice_swept = sweep()
    return app


class WebPortInUse(RuntimeError):
    """`atlas web` could not bind its port: something else is already listening there (F3)."""


def run_web(
    settings: Settings,
    print_login: bool = False,
    rotate_token: bool = False,
    on_listening: Callable[[int], None] | None = None,
    login_url: bool = True,
    broker: ApprovalBroker | None = None,
) -> None:
    """Serve the cockpit. ``on_listening(port)`` fires only after the bind succeeds (F4)."""
    from ..providers.errors import set_error_log

    set_error_log(settings.state_dir / "errors.log")
    from ..secrets import register_known_secrets

    register_known_secrets(settings)
    import errno
    import inspect
    import socket
    import uvicorn

    try:
        accepts_broker = "broker" in inspect.signature(build_app).parameters or any(
            p.kind == inspect.Parameter.VAR_KEYWORD
            for p in inspect.signature(build_app).parameters.values()
        )
    except (TypeError, ValueError):
        accepts_broker = False
    app = build_app(settings, broker=broker) if accepts_broker else build_app(settings)
    if rotate_token:
        app.state.auth.rotate()
    if print_login:
        print(f"Login: http://127.0.0.1:{settings.web.port}/#token={app.state.auth.token}")
        return
    family = socket.AF_INET6 if ':' in settings.web.host else socket.AF_INET
    sock = socket.socket(family)
    try:
        sock.bind((settings.web.host, settings.web.port))
    except OSError as exc:
        sock.close()
        if exc.errno == errno.EADDRINUSE:
            raise WebPortInUse(
                f"Port {settings.web.port} is already in use. Is another `atlas web` running? "
                f"Stop it, or start this one with `--port {settings.web.port + 1}`."
            ) from exc
        raise
    with sock:
        settings.web.port = sock.getsockname()[1]
        if login_url:
            # Never under the background service: its stdout is a log file on
            # disk, so the token must not be printed there (phase 4c).
            print(f"Login: http://127.0.0.1:{settings.web.port}/#token={app.state.auth.token}")
        # The CLI's "ready" banner (and anything else that should only
        # happen once the socket is actually accepting connections) fires
        # here — after the bind, before the server starts serving.
        if on_listening is not None:
            on_listening(settings.web.port)
        class CockpitServer(uvicorn.Server):
            async def shutdown(self, sockets=None):
                # uvicorn waits for open connections before it exits; end the
                # live event streams first so one Ctrl-C is enough.
                app.state.shutting_down.set()
                await super().shutdown(sockets=sockets)

        server = CockpitServer(uvicorn.Config(app, host=settings.web.host, port=settings.web.port,
                                              access_log=False, timeout_graceful_shutdown=5))
        server.run(sockets=[sock])
