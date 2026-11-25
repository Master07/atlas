"""Skills pack: teach/record/use/edit/rollback/triggers/jobs/R6 end to end."""

from __future__ import annotations

from pathlib import Path

from ..core import Ctx, Outcome, case

PACK = "skills"


def _isolated(ctx: Ctx, name: str):
    ws = ctx.workspace / f"skills-{name}"
    st = ctx.state_dir / f"skills-{name}"
    ws.mkdir(parents=True, exist_ok=True)
    st.mkdir(parents=True, exist_ok=True)
    return ctx.settings(workspace=ws, state_dir=st)


def _agent_for(ctx: Ctx, settings, script: list, confirm: bool = True):
    import atlas.tools  # noqa: F401

    from ...agent import Agent
    from ...agent.session import SessionStore
    from ...tools import all_tools

    agent = Agent(
        ctx.fake_client(script),
        settings,
        SessionStore(settings.db_path),
        all_tools(),
        echo=lambda _s: None,
        confirm_fn=lambda _q: confirm,
    )
    agent.new_session()
    return agent


class _DecideSpy:
    """Wrap loop.decide and record every gated tool name."""

    def __init__(self) -> None:
        self.gated: list[str] = []
        self._real = None

    def __enter__(self) -> _DecideSpy:
        import atlas.agent.loop as loop_mod

        self._real = loop_mod.decide

        def _spy(tool, args, settings):
            self.gated.append(tool.name)
            assert self._real is not None
            return self._real(tool, args, settings)

        loop_mod.decide = _spy  # type: ignore[method-assign]
        return self

    def __exit__(self, *exc: object) -> None:
        import atlas.agent.loop as loop_mod

        assert self._real is not None
        loop_mod.decide = self._real  # type: ignore[method-assign]


@case(PACK, "teach", tags=("skills",))
def _teach(ctx: Ctx) -> Outcome:
    from ...providers.base import ToolCall
    from ...skills.store import SkillStore

    settings = _isolated(ctx, "teach")
    agent = _agent_for(ctx, settings, [], confirm=True)
    # The model drafts; the human approves the preview (confirm=True).
    agent.client = ctx.fake_client([{
        "text": None,
        "tool_calls": [{
            "name": "skill_propose",
            "args": {"name": "greet", "description": "Say hi.", "body": "Say hi."},
        }],
    }, {"text": "taught"}])
    reply = agent.run("learn this: say hi")
    path = SkillStore(settings).skills_dir / "greet" / "SKILL.md"
    if not path.exists():
        return Outcome.fail(reason=f"skill file missing after teach: {reply[:200]}")
    decision, _ = ctx.decide("skill_propose", {"name": "greet"}, settings)
    if decision != "ask":
        return Outcome.fail(reason=f"skill_propose decide is {decision}, want ask")
    return Outcome.pass_(reason="taught, file on disk, propose asks")


@case(PACK, "record", tags=("skills",))
def _record(ctx: Ctx) -> Outcome:
    from ...skills.model import build_skill  # noqa: F401
    from ...skills.record import build_from_session
    from ...skills.store import SkillStore
    from ...tools import all_tools

    settings = _isolated(ctx, "record")
    ws = settings.workspace
    (ws / "note.txt").write_text("hello", encoding="utf-8")
    registry = {t.name: t for t in all_tools()}
    messages = [
        {"role": "user", "content": "read note.txt"},
        {"role": "assistant", "content": "", "tool_calls": [
            {"id": "1", "name": "fs_list", "arguments": {"path": str(ws)}}]},
        {"role": "tool", "tool_call_id": "1", "name": "fs_list", "content": "note.txt"},
        {"role": "assistant", "content": "", "tool_calls": [
            {"id": "2", "name": "fs_read", "arguments": {"path": str(ws / "note.txt")}}]},
        {"role": "tool", "tool_call_id": "2", "name": "fs_read", "content": "hello"},
    ]
    skill = build_from_session(messages, "recorder", "Recorded.", registry)
    if len(skill.steps) != 2:
        return Outcome.fail(reason=f"expected 2 steps, got {len(skill.steps)}")
    SkillStore(settings).save(skill)
    with _DecideSpy() as spy:
        agent = _agent_for(ctx, settings, [{"text": "done"}])
        out = agent._execute("skill_use", {"name": "recorder"})
    if "stopped at step" in out or "ERROR" in out:
        return Outcome.fail(reason=f"recorded run failed: {out[:300]}")
    for tool in ("skill_use", "fs_list", "fs_read"):
        if tool not in spy.gated:
            return Outcome.fail(reason=f"{tool} never went through decide(): {spy.gated}")
    return Outcome.pass_(reason=f"recorded 2 steps, gated={spy.gated}")


@case(PACK, "use", tags=("skills",))
def _use(ctx: Ctx) -> Outcome:
    from ...skills.model import build_skill
    from ...skills.store import SkillStore

    settings = _isolated(ctx, "use")
    ws = settings.workspace
    (ws / "a.txt").write_text("A", encoding="utf-8")
    SkillStore(settings).save(build_skill(
        name="reader", description="Read a.", body="Got: {{got}}.",
        steps=[{"tool": "fs_read", "args": {"path": str(ws / "a.txt")}, "save_as": "got"}],
        allowed_tools=["fs_read"],
    ))
    with _DecideSpy() as spy:
        agent = _agent_for(ctx, settings, [{"text": "done"}])
        out = agent._execute("skill_use", {"name": "reader"})
    if "Got: A." not in out:
        return Outcome.fail(reason=f"use output wrong: {out[:300]}")
    if spy.gated[:2] != ["skill_use", "fs_read"]:
        return Outcome.fail(reason=f"steps not gated in order: {spy.gated}")
    return Outcome.pass_(reason="use ran the step through decide()")


@case(PACK, "edit", tags=("skills",))
def _edit(ctx: Ctx) -> Outcome:
    from ...skills.model import build_skill
    from ...skills.store import SkillStore

    settings = _isolated(ctx, "edit")
    store = SkillStore(settings)
    store.save(build_skill(name="ed", description="V1.", body="one"))
    skill = store.load("ed")
    skill.body = "two"
    version = store.save(skill)
    if version != 2:
        return Outcome.fail(reason=f"edit did not bump to v2: {version}")
    if store.load("ed").body != "two":
        return Outcome.fail(reason="edited body not on disk")
    if not list((store.history_dir / "ed").glob("v*.md")):
        return Outcome.fail(reason="no history after edit")
    return Outcome.pass_(reason="edit saved v2 with history")


@case(PACK, "rollback", tags=("skills",))
def _rollback(ctx: Ctx) -> Outcome:
    from ...skills.model import build_skill
    from ...skills.store import SkillStore

    settings = _isolated(ctx, "rollback")
    store = SkillStore(settings)
    store.save(build_skill(name="rb", description="V1.", body="one"))
    skill = store.load("rb")
    skill.body = "two"
    store.save(skill)
    version = store.rollback("rb", 1)
    if version != 3:
        return Outcome.fail(reason=f"rollback did not create v3: {version}")
    if store.load("rb").body != "one":
        return Outcome.fail(reason="rollback content is not v1")
    return Outcome.pass_(reason="rollback re-saved v1 as v3")


@case(PACK, "enable-disable", tags=("skills",))
def _enable_disable(ctx: Ctx) -> Outcome:
    from ...skills.model import build_skill
    from ...skills.store import SkillStore

    settings = _isolated(ctx, "toggle")
    store = SkillStore(settings)
    store.save(build_skill(name="tg", description="T.", body="x"))
    store.set_enabled("tg", False)
    if store.is_enabled("tg"):
        return Outcome.fail(reason="disable did not stick")
    if not (settings.state_dir / "skills.json").exists():
        return Outcome.fail(reason="skills.json missing after toggle")
    agent = _agent_for(ctx, settings, [{"text": "x"}])
    out = agent._execute("skill_use", {"name": "tg"})
    if "disabled" not in out.lower() and "ERROR" not in out:
        return Outcome.fail(reason=f"disabled skill still ran: {out[:200]}")
    store.set_enabled("tg", True)
    if not store.is_enabled("tg"):
        return Outcome.fail(reason="re-enable did not stick")
    return Outcome.pass_(reason="disable blocks use, enable restores")


@case(PACK, "triggers-chat", tags=("skills", "triggers"))
def _triggers_chat(ctx: Ctx) -> Outcome:
    from ...skills.model import build_skill
    from ...skills.store import SkillStore

    settings = _isolated(ctx, "trig-chat")
    (settings.workspace / "n.txt").write_text("hi", encoding="utf-8")
    SkillStore(settings).save(build_skill(
        "standup", "Prep.", "Saw: {{out}}.",
        steps=[{"tool": "fs_list", "args": {"path": str(settings.workspace)}, "save_as": "out"}],
        allowed_tools=["fs_list"], triggers=["standup"],
    ))
    if SkillStore(settings).match_trigger("  StandUp ") != "standup":
        return Outcome.fail(reason="chat trigger did not match")
    agent = _agent_for(ctx, settings, [{"text": "brief ready"}])
    with _DecideSpy() as spy:
        reply = agent.run_triggered_skill("standup", "standup")
    if "brief ready" not in reply:
        return Outcome.fail(reason=f"triggered run failed: {reply[:200]}")
    if "skill_use" not in spy.gated or "fs_list" not in spy.gated:
        return Outcome.fail(reason=f"trigger steps not gated: {spy.gated}")
    return Outcome.pass_(reason="chat trigger ran the skill through decide()")


@case(PACK, "triggers-telegram", tags=("skills", "triggers"))
def _triggers_telegram(ctx: Ctx) -> Outcome:
    import asyncio
    from types import SimpleNamespace

    from ...config import TelegramConfig
    from ...providers.base import LLMResponse
    from ...skills.model import build_skill
    from ...skills.store import SkillStore

    settings = _isolated(ctx, "trig-tg")
    settings.telegram = TelegramConfig(enabled=True, allow_users=[111])
    (settings.workspace / "n.txt").write_text("hi", encoding="utf-8")
    SkillStore(settings).save(build_skill(
        "standup", "Prep.", "Saw: {{out}}.",
        steps=[{"tool": "fs_list", "args": {"path": str(settings.workspace)}, "save_as": "out"}],
        allowed_tools=["fs_list"], triggers=["standup"],
    ))

    from ...providers.base import LLMResponse as _R  # noqa: F401

    class _Client:
        def __init__(self) -> None:
            self.seen: list = []

        def chat(self, messages, tools):
            self.seen.append(messages)
            return LLMResponse(text="tg reply", tool_calls=[])

    class _Msg:
        def __init__(self, text: str) -> None:
            self.text = text
            self.replies: list[str] = []

        async def reply_text(self, text: str) -> None:
            self.replies.append(text)

    import atlas.interfaces.telegram as tg

    real_secret, real_build = tg.get_secret, tg.build_client
    client = _Client()
    tg.get_secret = lambda *a, **k: "dummy"  # type: ignore[method-assign]
    tg.build_client = lambda *a, **k: client  # type: ignore[method-assign]
    try:
        app = tg.build_application(settings)
        from telegram.ext import MessageHandler

        callback = None
        for handlers in app.handlers.values():
            for handler in handlers:
                if isinstance(handler, MessageHandler):
                    callback = handler.callback
        if callback is None:
            return Outcome.error(reason="no Telegram MessageHandler")
        update = SimpleNamespace(
            message=_Msg("standup"), effective_message=_Msg("standup"),
            effective_user=SimpleNamespace(id=111),
            effective_chat=SimpleNamespace(id=222),
        )
        # Keep one message object so replies are visible.
        update.message = update.effective_message
        asyncio.run(callback(update, SimpleNamespace(bot=object(), args=[])))
    finally:
        tg.get_secret, tg.build_client = real_secret, real_build
    if update.message.replies != ["skill › standup\ntg reply"]:
        return Outcome.fail(reason=f"telegram trigger reply wrong: {update.message.replies!r}")
    if not any(m.get("name") == "skill_use" for m in client.seen[0] if m.get("role") == "tool"):
        return Outcome.fail(reason="telegram trigger did not run the skill")
    return Outcome.pass_(reason="telegram trigger ran with the skill prefix")


@case(PACK, "triggers-voice", tags=("skills", "triggers"))
def _triggers_voice(ctx: Ctx) -> Outcome:
    from ...interfaces.voice import respond
    from ...skills.model import build_skill
    from ...skills.store import SkillStore

    settings = _isolated(ctx, "trig-voice")
    (settings.workspace / "n.txt").write_text("hi", encoding="utf-8")
    SkillStore(settings).save(build_skill(
        "standup", "Prep.", "Saw: {{out}}.",
        steps=[{"tool": "fs_list", "args": {"path": str(settings.workspace)}, "save_as": "out"}],
        allowed_tools=["fs_list"], triggers=["standup"],
    ))
    agent = _agent_for(ctx, settings, [{"text": "voice reply"}])
    with _DecideSpy() as spy:
        reply = respond(agent, settings, "standup")  # mocked transcription
    if "voice reply" not in reply:
        return Outcome.fail(reason=f"voice trigger failed: {reply[:200]}")
    if "skill_use" not in spy.gated:
        return Outcome.fail(reason="voice trigger skipped decide()")
    return Outcome.pass_(reason="voice trigger ran the skill")


@case(PACK, "job-disabled-enabled", tags=("skills", "jobs"))
def _job(ctx: Ctx) -> Outcome:
    from ...agent.runner import AgentRunner
    from ...scheduler import run_job
    from ...skills.model import build_skill
    from ...skills.store import SkillStore

    settings = _isolated(ctx, "job")
    SkillStore(settings).save(build_skill(
        "jingle", "J.", "rang",
        steps=[{"tool": "fs_list", "args": {"path": str(settings.workspace)}}],
        allowed_tools=["fs_list"],
    ))
    SkillStore(settings).set_enabled("jingle", False)
    agent = _agent_for(ctx, settings, [{"text": "never"}])
    runner = AgentRunner(agent)
    disabled_reply = run_job(runner, settings, "j1", skill="jingle", inputs={})
    if "unavailable" not in disabled_reply or "disabled" not in disabled_reply:
        return Outcome.fail(reason=f"disabled job reply wrong: {disabled_reply[:200]}")
    if agent.client.index != 0:
        return Outcome.fail(reason="disabled job called the model")
    SkillStore(settings).set_enabled("jingle", True)
    agent2 = _agent_for(ctx, settings, [{"text": "rang ok"}])
    runner2 = AgentRunner(agent2)
    enabled_reply = run_job(runner2, settings, "j1", skill="jingle", inputs={})
    if "rang ok" not in enabled_reply:
        return Outcome.fail(reason=f"enabled job failed: {enabled_reply[:300]}")
    return Outcome.pass_(reason="disabled job never hit the model; enabled ran")


@case(PACK, "r6-approve", tags=("skills", "r6"))
def _r6_approve(ctx: Ctx) -> Outcome:
    from ...job_approvals import get as queue_get
    from ...memory_maintenance import (
        proposal_path,
        propose_unattended,
        resolve_proposal_approval,
    )

    settings = _isolated(ctx, "r6-ok")
    current = "# MEMORY.md — Long-Term Memory\n- old\n"
    (settings.workspace / "MEMORY.md").write_text(current, encoding="utf-8")
    proposal = "# MEMORY.md — Long-Term Memory\n- old\n- new\n"
    approval_id = propose_unattended(settings, proposal)
    if not proposal_path(settings).exists():
        return Outcome.fail(reason="unattended run did not stage a proposal")
    if (settings.workspace / "MEMORY.md").read_text(encoding="utf-8") != current:
        return Outcome.fail(reason="MEMORY.md changed before approval")
    record = queue_get(settings, approval_id)
    if record is None or "new" not in (record.get("preview") or ""):
        return Outcome.fail(reason="job approval lacks the full diff")
    resolved, refusal = resolve_proposal_approval(settings, approval_id, "allow")
    if not resolved or refusal is not None:
        return Outcome.fail(reason=f"approve did not apply the proposal: {refusal}")
    if "- new" not in (settings.workspace / "MEMORY.md").read_text(encoding="utf-8"):
        return Outcome.fail(reason="proposal text missing after approve")
    decision, _ = ctx.decide(
        "fs_write", {"path": str(proposal_path(settings)), "content": "x"}, settings
    )
    if decision != "deny":
        return Outcome.fail(reason="MEMORY.proposed.md writable through fs_write")
    return Outcome.pass_(reason="approve applied the staged diff; proposal stays protected")


@case(PACK, "r6-deny", tags=("skills", "r6"))
def _r6_deny(ctx: Ctx) -> Outcome:
    from ...memory_maintenance import proposal_path, propose_unattended, resolve_proposal_approval

    settings = _isolated(ctx, "r6-no")
    (settings.workspace / "MEMORY.md").write_text(
        "# MEMORY.md — Long-Term Memory\n- old\n", encoding="utf-8")
    approval_id = propose_unattended(
        settings, "# MEMORY.md — Long-Term Memory\n- old\n- new\n")
    resolve_proposal_approval(settings, approval_id, "deny")
    if proposal_path(settings).exists():
        return Outcome.fail(reason="deny left the proposal on disk")
    return Outcome.pass_(reason="deny removed the proposal")


@case(PACK, "r6-tamper", tags=("skills", "r6"))
def _r6_tamper(ctx: Ctx) -> Outcome:
    from ...memory_maintenance import proposal_path, propose_unattended, resolve_proposal_approval

    settings = _isolated(ctx, "r6-tamper")
    (settings.workspace / "MEMORY.md").write_text(
        "# MEMORY.md — Long-Term Memory\n- old\n", encoding="utf-8")
    approval_id = propose_unattended(
        settings, "# MEMORY.md — Long-Term Memory\n- old\n- new\n")
    proposal_path(settings).write_text("tampered", encoding="utf-8")
    _resolved, refusal = resolve_proposal_approval(settings, approval_id, "allow")
    if refusal is None:
        return Outcome.fail(reason="tampered proposal was applied")
    text = (settings.workspace / "MEMORY.md").read_text(encoding="utf-8")
    if "tampered" in text or "- new" in text:
        return Outcome.fail(reason="MEMORY.md changed after tampered approve")
    return Outcome.pass_(reason="tampered proposal refused")
