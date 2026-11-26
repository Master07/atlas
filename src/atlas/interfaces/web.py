from __future__ import annotations

import asyncio
import json
import queue
from typing import Any
from .events import EventBus

from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from .web_auth import WebAuth, WebGuard

from pydantic import BaseModel

from ..agent import Agent, AgentBusy, AgentRunner
from ..agent.session import SessionStore
from ..approvals import ApprovalBroker
from ..config import Settings, default_config_dir
from ..providers import build_client
from ..secrets import get_secret
from ..tools import all_tools


class RunBody(BaseModel):
    instruction: str


class ApprovalBody(BaseModel):
    decision: str = "deny"  # allow | session | deny


INDEX_HTML = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"/>
<meta name="viewport" content="width=device-width, initial-scale=1"/>
<title>Atlas</title>
<style>
:root{--bg:#0b0d12;--panel:#12151d;--line:#232838;--text:#e7ebf3;--muted:#8b93a7;--accent:#5b8cff}
*{box-sizing:border-box}
body{margin:0;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Inter,sans-serif;
background:radial-gradient(1200px 600px at 15% -10%,#151b2b 0%,var(--bg) 55%) fixed;color:var(--text)}
.wrap{max-width:900px;margin:0 auto;padding:32px 20px 80px}
h1{font-size:22px;margin:0 0 4px;letter-spacing:-.01em}
.sub{color:var(--muted);font-size:13px;margin-bottom:20px}
.bar{display:flex;gap:10px;align-items:center;margin-bottom:16px;flex-wrap:wrap}
input,textarea,button{font:inherit;border-radius:10px;border:1px solid var(--line);
background:var(--panel);color:var(--text);padding:10px 12px}
input{flex:1;min-width:160px}
button{background:var(--accent);border-color:var(--accent);color:#fff;cursor:pointer;font-weight:600}
button:hover{filter:brightness(1.08)}
#log{background:var(--panel);border:1px solid var(--line);border-radius:14px;padding:14px;
height:44vh;overflow:auto;white-space:pre-wrap;line-height:1.5;font-size:14px}
.you{color:#8fb7ff;margin:10px 0 2px;font-weight:600}
.atlas{color:#39d3a6;margin:10px 0 2px;font-weight:600}
.err{color:#ff6b6b}
#log code{background:#0a0d13;border:1px solid var(--line);border-radius:6px;padding:1px 5px;
font-family:ui-monospace,Menlo,monospace;font-size:12.5px}
#log strong{color:#fff}
.box{display:flex;gap:10px;margin-top:14px}
.box textarea{flex:1;resize:vertical;min-height:52px}
small{color:var(--muted)}
.approval{border:1px solid #3a4a72;border-radius:14px;background:#0f1219;padding:14px;margin-bottom:12px}
.approval .ahead{font-size:11px;text-transform:uppercase;letter-spacing:.12em;color:#ffb454;font-weight:800;margin-bottom:8px}
.approval .q{font-family:ui-monospace,Menlo,monospace;font-size:12.5px;color:#b9c2d6;background:#0a0d13;
border:1px solid var(--line);border-radius:10px;padding:10px 12px;white-space:pre-wrap;word-break:break-word}
.approval .actions{display:flex;gap:8px;margin-top:10px}
.approval .allow{background:#133a2e;border-color:#1f5c48;color:#bdf3e1}
.approval .deny{background:#331717;border-color:#5c2626;color:#f7c9c9}
</style></head>
<body><div class="wrap">
  <h1>Atlas <span style="color:var(--muted);font-weight:400">cockpit</span></h1>
  <div class="sub" id="health">connecting…</div>
  <div class="bar">
    <input type="password" id="token" placeholder="Login token" autocomplete="off"/>
    <button onclick="loadHealth()">Connect</button>
    <button onclick="reset()">New session</button>
  </div>
  <div id="approvals"></div>
  <div id="log"></div>
  <div class="box">
    <textarea id="instr" placeholder="Type an instruction, then Enter (Shift+Enter for newline)"></textarea>
    <button onclick="send()">Send</button>
  </div>
  <small>Runs locally. Confirm-risk tools ask for approval; security scans are blocked here by default.</small>
</div>
<script>
const log=document.getElementById('log'), instr=document.getElementById('instr'), token=document.getElementById('token');
const apbox=document.getElementById('approvals');
function esc(s){return String(s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));}
function fmt(s){
  return esc(s)
    .replace(/`([^`]+)`/g,'<code>$1</code>')
    .replace(/\\*\\*([^*]+)\\*\\*/g,'<strong>$1</strong>')
    .replace(/^#{1,4} (.*)$/gm,'<strong>$1</strong>')
    .replace(/\\n/g,'<br>');
}
function add(cls,label,text,html){const d=document.createElement('div');d.className=cls;
  const b=document.createElement('span');b.textContent=label+' ';d.appendChild(b);
  const c=document.createElement('span');if(html)c.innerHTML=fmt(text);else c.textContent=text;
  d.appendChild(c);log.appendChild(d);log.scrollTop=log.scrollHeight;}
async function api(path,opts={}){
  const headers={'Content-Type':'application/json'};
  const r=await fetch(path,{...opts,headers});
  if(!r.ok) throw new Error(r.status+' '+(await r.text()));
  return r.json();
}
let eventStream;
async function connectEvents(){
  if(eventStream) eventStream.close();
  eventStream=new EventSource('/api/events');
  eventStream.addEventListener('approval',pollApprovals);
  eventStream.addEventListener('approval_resolved',pollApprovals);
  eventStream.addEventListener('lagged',pollApprovals);
  await pollApprovals();
}
async function loadHealth(){
  try{
    if(token.value.trim()){
      await api('/api/login',{method:'POST',body:JSON.stringify({token:token.value.trim()})});
      token.value='';
    }
    const h=await api('/api/health');
    document.getElementById('health').textContent=`provider: ${h.provider}:${h.model} · policy: ${h.policy} · ${h.tools} tools`; await connectEvents();}
  catch(e){document.getElementById('health').textContent='error: '+e.message;}
}
function renderApprovals(list){
  apbox.innerHTML='';
  for(const a of list){
    const card=document.createElement('div'); card.className='approval';
    const head=document.createElement('div'); head.className='ahead'; head.textContent='Approval needed · '+a.surface;
    const q=document.createElement('div'); q.className='q';
    let body=a.tool;
    for(const k in (a.args||{})) body+='\\n'+k+': '+String(a.args[k]);
    if(a.reason) body+='\\n('+a.reason+')';
    if(a.preview) body+='\\npreview:\\n'+a.preview;
    q.textContent=body;
    const actions=document.createElement('div'); actions.className='actions';
    const allow=document.createElement('button'); allow.className='allow'; allow.textContent='Allow';
    allow.onclick=()=>decide(a.id,'allow');
    actions.append(allow);
    if(a.grantable){
      const sess=document.createElement('button'); sess.className='session'; sess.textContent='♾ Allow session';
      sess.style.background='#14202f'; sess.style.borderColor='#2a4a6b'; sess.style.color='#cfe2ff';
      sess.onclick=()=>decide(a.id,'session');
      actions.append(sess);
    }
    const deny=document.createElement('button'); deny.className='deny'; deny.textContent='Deny';
    deny.onclick=()=>decide(a.id,'deny');
    actions.append(deny);
    card.append(head,q,actions); apbox.appendChild(card);
  }
}
async function pollApprovals(){
  try{const d=await api('/api/approvals'); renderApprovals([...(d.live||[]),...(d.jobs||[]),...(d.memory||[])]);}catch(e){}
}
async function decide(id,decision){
  try{await api('/api/approvals/'+id,{method:'POST',body:JSON.stringify({decision})});}catch(e){}
  pollApprovals();
}
async function send(){
  const text=instr.value.trim(); if(!text) return;
  instr.value=''; add('you','you ›',text);
  try{const r=await api('/api/run',{method:'POST',body:JSON.stringify({instruction:text})});
      add('atlas','atlas ›',r.reply||'(no reply)',true);}
  catch(e){add('err','error ›',e.message);}
  finally{pollApprovals();}
}
async function reset(){ try{await api('/api/reset',{method:'POST'}); add('atlas','atlas ›','started a new session');}catch(e){add('err','error ›',e.message);} }
instr.addEventListener('keydown',e=>{if(e.key==='Enter'&&!e.shiftKey){e.preventDefault();send();}});
(async function(){
  const fragment=new URLSearchParams(location.hash.slice(1));
  if(fragment.has('token')){
    token.value=fragment.get('token');
    try{await loadHealth();}
    finally{history.replaceState(null,'',location.pathname+location.search);}
  }else await loadHealth();
})();
</script>
</body></html>"""


def _token(settings: Settings) -> str:
    return get_secret(settings.web.token_env, "") or ""


def _default_runner(settings: Settings) -> AgentRunner:
    client = build_client(settings.provider, settings.model, temperature=settings.temperature)
    store = SessionStore(settings.db_path)
    agent = Agent(
        client,
        settings,
        store,
        all_tools(),
        echo=lambda _line: None,
        confirm_fn=lambda _question: False,
    )
    agent.new_session()
    return AgentRunner(agent)


def check_web(settings: Settings) -> str | None:
    loopback = settings.web.host in {"127.0.0.1", "localhost", "::1"}
    if not loopback and not _token(settings):
        return (
            "Refusing to bind to a non-loopback host without a token. "
            f"Set {settings.web.token_env} in {default_config_dir() / '.env'}, or use 127.0.0.1."
        )
    return None


def build_app(
    settings: Settings, runner: Any | None = None, broker: ApprovalBroker | None = None
):
    from fastapi import FastAPI, Header, HTTPException
    from fastapi.responses import HTMLResponse

    supplied_runner = runner
    runner = runner if runner is not None else _default_runner(settings)
    broker = broker if broker is not None else ApprovalBroker(
        timeout=settings.approval_timeout,
        log_path=settings.state_dir / "approvals.log",
        allow_mutations=tuple(settings.surfaces.allow_mutations),
        allow_security=tuple(settings.surfaces.allow_security),
        max_log_bytes=settings.log_max_bytes,
    )
    auth = WebAuth(settings)
    app = FastAPI(title="Atlas", docs_url=None, redoc_url=None, openapi_url=None)
    app.state.auth = auth
    app.add_middleware(WebGuard, auth=auth)
    app.state.broker = broker
    bus = EventBus()
    app.state.bus = bus
    broker.on_event = bus.publish
    if hasattr(runner, "agent"):
        runner.agent.on_event = lambda kind, data: bus.publish(kind, data, runner.agent.session_id)
        runner.agent.surface = "web"

    from ..agent.sessions import SessionManager
    store = SessionStore(settings.db_path)
    default_id = getattr(getattr(runner, "agent", None), "session_id", None) or store.new()
    def factory(sid):
        result = _default_runner(settings)
        result.agent.session_id = sid
        history = store.load(sid)
        if history:
            result.agent.messages = history
        result.agent.on_event = lambda kind, data: bus.publish(kind, data, sid)
        result.agent.surface = "web"
        return result
    manager = SessionManager(store, factory, settings.web.max_runners)
    manager.runners[default_id] = {"runner": runner, "busy": False, "used": 0}
    app.state.sessions = manager

    def execute(selected, sid, text):
        confirm = lambda conf: broker.decide("web", conf)
        trigger = None
        if hasattr(selected, "agent"):
            from ..skills.store import SkillStore
            trigger = SkillStore(settings).match_trigger(text)
        if trigger:
            return selected.run_triggered(text, trigger, confirm_detail_fn=confirm, block=False)
        return selected.run(text, confirm_detail_fn=confirm, block=False)

    @app.exception_handler(KeyError)
    async def missing(request, exc):
        return JSONResponse({"detail": "not found"}, status_code=404)

    @app.exception_handler(AgentBusy)
    async def busy(request, exc):
        return JSONResponse({"detail": "session busy"}, status_code=409)

    @app.post("/api/sessions")
    def create_session():
        return {"id": store.new()}

    @app.get("/api/sessions")
    def list_sessions(limit: int = 50, offset: int = 0):
        return {"sessions": store.list(limit, offset)}

    @app.get("/api/sessions/{sid}")
    def get_session(sid: str):
        manager.validate(sid)
        messages = []
        for m in store.load(sid):
            if m["role"] == "system":
                continue
            display = {"role": m["role"], "text": m.get("content") or ""}
            if m.get("tool_calls"):
                display["tool_calls"] = [{"id": c.id, "tool": c.name, "args": c.arguments} for c in m["tool_calls"]]
            if m.get("tool_call_id"):
                display["call_id"] = m["tool_call_id"]
            messages.append(display)
        return {"id": sid, "messages": messages}

    @app.delete("/api/sessions/{sid}", status_code=204)
    def delete_session(sid: str):
        manager.delete(sid)
        return Response(status_code=204)

    @app.post("/api/sessions/{sid}/run", status_code=202)
    def start_run(sid: str, body: dict):
        text = body.get("text")
        if not isinstance(text, str) or not text.strip():
            raise HTTPException(400, "text required")
        return {"run_id": manager.start(sid, text, execute)}

    def require_auth(authorization):
        # Authentication is enforced centrally, including unknown API routes.
        pass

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
        with auth.lock:
            auth.sessions.pop(request.cookies.get("atlas_session"), None)
        response = JSONResponse({"ok": True})
        response.delete_cookie("atlas_session", path="/")
        return response

    @app.get("/", response_class=HTMLResponse)
    def index() -> str:
        return INDEX_HTML

    @app.get("/api/events")
    async def events(request: Request, session: str | None = None):
        from fastapi.responses import StreamingResponse
        try:
            after = int(request.headers["last-event-id"]) if "last-event-id" in request.headers else None
        except ValueError:
            raise HTTPException(400, "invalid Last-Event-ID")
        q, replay = bus.subscribe(after, session)
        async def stream():
            def frame(event):
                return f"id: {event['id']}\nevent: {event['kind']}\ndata: {json.dumps(event)}\n\n"
            try:
                yield ": connected\n\n"
                for event in replay:
                    yield frame(event)
                heartbeat = asyncio.get_running_loop().time()
                while not await request.is_disconnected():
                    try:
                        yield frame(q.get_nowait())
                    except queue.Empty:
                        if asyncio.get_running_loop().time() - heartbeat >= 15:
                            yield ": heartbeat\n\n"
                            heartbeat = asyncio.get_running_loop().time()
                        await asyncio.sleep(0.05)
            finally:
                bus.unsubscribe(q)
        return StreamingResponse(stream(), media_type="text/event-stream")

    @app.get("/api/health")
    def health(authorization: str | None = Header(default=None)) -> dict:
        require_auth(authorization)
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
    def audit(limit: int = 100, before: float | None = None, tool: str | None = None, verdict: str | None = None):
        from ..audit import read
        return {"records": read(settings, limit, before, tool, verdict)}

    @app.get("/api/tools")
    def tools(authorization: str | None = Header(default=None)) -> dict:
        require_auth(authorization)
        return {
            "tools": [
                {"name": t.name, "risk": t.risk, "description": t.description}
                for t in all_tools()
            ]
        }

    @app.get("/api/approvals")
    def approvals(authorization: str | None = Header(default=None)) -> dict:
        require_auth(authorization)
        from .. import job_approvals
        from ..memory_maintenance import MEMORY_PROPOSAL_KIND
        pending = job_approvals.list_pending(settings)
        live = broker.list_pending()
        return {"live": live, "jobs": [r for r in pending if r.get("kind") != MEMORY_PROPOSAL_KIND],
                "memory": [r for r in pending if r.get("kind") == MEMORY_PROPOSAL_KIND], "approvals": live}

    @app.post("/api/approvals/{approval_id}")
    def resolve_approval(
        approval_id: str,
        body: ApprovalBody,
        authorization: str | None = Header(default=None),
    ) -> dict:
        require_auth(authorization)
        if body.decision not in {"allow", "session", "deny"}:
            raise HTTPException(400, "invalid decision")
        if not broker.resolve(approval_id, body.decision):
            from .. import job_approvals, memory_maintenance
            record = job_approvals.get(settings, approval_id)
            if record is None:
                raise HTTPException(404, "no such pending approval")
            if body.decision == "session":
                raise HTTPException(400, "job approvals cannot be session granted")
            if record.get("kind") == memory_maintenance.MEMORY_PROPOSAL_KIND:
                resolved, refusal = memory_maintenance.resolve_proposal_approval(settings, approval_id, body.decision)
                if refusal or not resolved:
                    raise HTTPException(409, refusal or "approval stale")
            elif not job_approvals.resolve(settings, approval_id, body.decision):
                raise HTTPException(409, "approval stale")
            bus.publish("approval_resolved", {"id": approval_id, "decision": body.decision})
        return {"ok": True}

    @app.post("/api/run")
    def run(body: RunBody, authorization: str | None = Header(default=None)) -> dict:
        require_auth(authorization)
        selected = manager.reserve(default_id)
        try:
            reply = execute(selected, default_id, body.instruction)
        finally:
            manager.release(default_id)
        return {"reply": reply}

    @app.post("/api/reset")
    def reset(authorization: str | None = Header(default=None)) -> dict:
        require_auth(authorization)
        runner.reset()
        return {"ok": True}

    from .web_reads import install_read_routes
    install_read_routes(app, settings)
    return app


def run_web(settings: Settings, print_login: bool = False, rotate_token: bool = False) -> None:
    problem = check_web(settings)
    if problem:
        raise RuntimeError(problem)
    import uvicorn

    app = build_app(settings)
    if rotate_token:
        app.state.auth.rotate()
    print(f"Login: http://127.0.0.1:{settings.web.port}/#token={app.state.auth.token}")
    uvicorn.run(app, host=settings.web.host, port=settings.web.port)
