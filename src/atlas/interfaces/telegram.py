from __future__ import annotations
from ..providers.errors import redact_secrets

import asyncio
import re
import time

from ..agent import Agent
from ..agent.runner import AgentBusy, AgentRunner
from ..agent.session import SessionStore
from ..approvals import (
    ApprovalBroker,
    Confirmation,
    format_confirmation,
    is_session_grantable,
)
from ..config import Settings, default_config_dir
from ..job_approvals import UNREADABLE as JOB_APPROVALS_UNREADABLE
from ..job_approvals import get as get_job_approval
from ..job_approvals import read_pending as read_job_approvals
from ..memory_maintenance import resolve_proposal_approval
from ..providers import build_client
from ..secrets import get_secret
from ..skills.store import SkillStore
from ..tools import all_tools

MAX_TELEGRAM_CHARS = 4000

#: Approval chunks stay well under send_message's 4096-unit limit, so a
#: long skill preview is always delivered instead of failing the call.
#: Telegram counts UTF-16 code units (an emoji is 2), so the budget below is
#: in units, not Python characters.
TELEGRAM_CHUNK_CHARS = 3500


def _utf16_units(text: str) -> int:
    """The length Telegram's 4096 limit is measured in: UTF-16 code units."""
    return len(text.encode("utf-16-le")) // 2


def _hard_slice_units(text: str, limit: int) -> list[str]:
    """Slice ``text`` into ``<= limit`` unit pieces on code-point boundaries.

    Slicing a ``str`` can never split a surrogate pair or a code point (each
    is one element); the walk only decides where the unit budget runs out.
    """
    parts: list[str] = []
    current: list[str] = []
    current_units = 0
    for char in text:
        width = 2 if ord(char) > 0xFFFF else 1
        if current and current_units + width > limit:
            parts.append("".join(current))
            current, current_units = [], 0
        current.append(char)
        current_units += width
    if current:
        parts.append("".join(current))
    return parts


def split_telegram_text(text: str, limit: int = TELEGRAM_CHUNK_CHARS) -> list[str]:
    """Split ``text`` into ``<= limit`` UTF-16-unit pieces, at line breaks first.

    The pieces cover the original in order without losing or reordering any
    character; only a single line longer than the limit is hard-sliced (such
    fragments join back directly, while line-split pieces join with ``"\\n"``).
    """
    if _utf16_units(text) <= limit:
        return [text]
    chunks: list[str] = []
    current: list[str] = []
    current_units = 0
    for line in text.split("\n"):
        extra = _utf16_units(line) + 1  # the line plus its newline
        if current and current_units + extra > limit:
            chunks.append("\n".join(current))
            current, current_units = [], 0
        current.append(line)
        current_units += extra
    if current:
        chunks.append("\n".join(current))
    out: list[str] = []
    for chunk in chunks:
        out.extend(_hard_slice_units(chunk, limit))
    return out


def approval_short_card(confirmation: Confirmation) -> str:
    """The short button card sent after a chunked approval preview."""
    if confirmation.kind in {"tool_propose", "learned_call", "tool_operation"}:
        return confirmation.question.split("\n", 1)[0] + "\nFull review above; choose below."
    reason = confirmation.reason or "confirmation required"
    return (
        f"Approval needed: {confirmation.tool} — {reason}\n"
        "(full preview above; approve or deny below)"
    )


async def _send(target, text: str, *, chat_id=None, limit=MAX_TELEGRAM_CHARS,
                edit=False, **kwargs):
    """The sole Telegram send boundary: redact before slicing or delivery."""
    text = redact_secrets(text)
    if limit is not None and _utf16_units(text) > limit:
        text = _hard_slice_units(text, limit)[0]
    if edit:
        return await target.edit_message_text(text, **kwargs)
    if chat_id is not None:
        return await target.send_message(chat_id, text, **kwargs)
    return await target.reply_text(text, **kwargs)


async def send_approval(bot, chat_id: int, confirmation: Confirmation, approval_id: str) -> None:
    """Deliver one approval: a single message, or ordered chunks + a button card."""
    text = redact_secrets(f"Approval needed:\n\n{format_confirmation(confirmation)}")
    markup = approval_keyboard(confirmation.tool, approval_id, kind=confirmation.kind)
    if _utf16_units(text) <= TELEGRAM_CHUNK_CHARS:
        await _send(bot, text, chat_id=chat_id, limit=None, reply_markup=markup)
        return
    for chunk in split_telegram_text(text):
        await _send(bot, chunk, chat_id=chat_id, limit=None)
    await _send(bot, approval_short_card(confirmation), chat_id=chat_id, reply_markup=markup)


def approval_keyboard(tool_name: str, approval_id: str = "pending", *, kind: str = ""):
    """The Allow/Deny buttons for an approval, plus "Allow session" when grantable."""
    from telegram import InlineKeyboardButton, InlineKeyboardMarkup

    buttons = [
        InlineKeyboardButton("✅ Allow", callback_data=f"ap:{approval_id}:a"),
        InlineKeyboardButton("❌ Deny", callback_data=f"ap:{approval_id}:d"),
    ]
    if kind in {"tool_propose", "learned_call", "tool_operation"}:
        return InlineKeyboardMarkup([[
            InlineKeyboardButton("Don't save" if kind == "tool_propose" else "Don't allow",
                                 callback_data=f"ap:{approval_id}:d"),
            InlineKeyboardButton("Save this tool" if kind == "tool_propose" else "Allow this time",
                                 callback_data=f"ap:{approval_id}:a"),
        ]])
    if is_session_grantable(tool_name):
        buttons.insert(
            1,
            InlineKeyboardButton(
                "♾ Allow session", callback_data=f"ap:{approval_id}:s"
            ),
        )
    return InlineKeyboardMarkup([buttons])


RESUME_REFUSAL = ("Atlas can't be resumed from Telegram. Resume it at your computer: in the cockpit, or with "
                  "atlas resume --reason \"…\" in a terminal.")


def suspend_reply(settings: Settings, words: list[str]) -> str:
    """/suspend <reason>: suspending works from anywhere (lifecycle L1)."""
    from ..lifecycle.suspension import SuspensionError, suspend

    reason = " ".join(words).strip() or "Suspended from Telegram"
    try:
        record = suspend(settings, reason, by="telegram")
    except SuspensionError as exc:
        return str(exc)
    return (f"Atlas is suspended: {record.reason}. Everything it was doing has stopped. "
            "Resume it at your computer (the cockpit, or atlas resume in a terminal).")


def is_authorized(user_id: int | None, settings: Settings) -> bool:
    return user_id is not None and user_id in settings.telegram.allow_users


# --- background tasks from the paired chat (P5c) ---------------------------------------------------------
#
# The paired chat is a private chat whose user is allowed, so the chat id is
# the user's own id. The task commands and their buttons work only there.

PAIRED_CHAT_REPLY = "Use this in your private chat with Atlas"
_TASK_ID = re.compile(r"[a-f0-9]{12}")
_TASK_PREFIX = re.compile(r"[a-f0-9]+")

#: How each state reads in a reply, the way the Tasks screen names it.
TASK_STATE_LABELS = {
    "proposed": "proposed",
    "queued": "queued",
    "running": "running",
    "waiting": "waiting for you",
    "done": "done",
    "stopped": "stopped",
    "failed": "failed",
    "discarded": "discarded",
}


def _state_label(state: str) -> str:
    return TASK_STATE_LABELS.get(state, state)


def _chat_type_name(chat) -> str:
    kind = getattr(chat, "type", None)
    kind = getattr(kind, "value", kind)
    return str(kind).lower() if kind is not None else ""


def is_paired_chat(chat, user_id: int | None, settings: Settings) -> bool:
    """True only in the allowed user's own private chat."""
    if not is_authorized(user_id, settings) or chat is None:
        return False
    return _chat_type_name(chat) == "private" and getattr(chat, "id", None) == user_id


def tasks_text(store) -> str:
    """The /tasks list: at most 20, newest first, never cleared or discarded ones."""
    tasks = sorted(store.list(), key=lambda t: t.created, reverse=True)[:20]
    if not tasks:
        return "No background tasks yet."
    lines = []
    for task in tasks:
        # Redact the whole title first, then cut: cutting first could leave
        # a fragment of a secret that the mask no longer recognises.
        title = redact_secrets(task.title or "")[:80]
        line = f"{task.id} — {title} — {_state_label(task.state)}"
        if task.state == "running" and task.last_step:
            line += f" — last step: {task.last_step}"
        if task.state == "proposed" and not (task.extra or {}).get("from_telegram"):
            line += " — start it from the cockpit"
        if task.state == "queued":
            line += " — it will run when the cockpit is open"
        lines.append(line)
    return "\n".join(lines)


def propose_from_telegram(store, goal) -> object:
    """`/task <goal>`: one inert proposal, from Telegram, with the defaults.

    The length is checked before any store call; the title is the goal's
    first line, cut to the title limit. Written once, at creation, before
    the runner knows the task, so marking it in `extra` is safe here."""
    from ..tasks.store import GOAL_MAX, TITLE_MAX, TaskError

    if not isinstance(goal, str) or not goal.strip():
        raise TaskError("Say what the task should do, for example: /task tidy my Downloads folder")
    goal = goal.strip()
    if len(goal) > GOAL_MAX:
        raise TaskError(f"That goal is too long (at most {GOAL_MAX} characters). Shorten it and try again.")
    first_line = " ".join(goal.splitlines()[0].split())
    title = redact_secrets(first_line)[:TITLE_MAX].rstrip()
    return store.propose(title, goal, folders=None, limits=None, outside=False,
                         extra={"from_telegram": True})


def proposal_text(task, settings: Settings) -> str:
    from ..tasks.store import own_folder

    limits = task.limits
    title = redact_secrets(task.title or "")[:80]
    return (
        f"Proposed: {title}\n"
        f"Limits: {limits['minutes']:g} minutes, {limits['steps']} steps, ${limits['spend_usd']:g} cap\n"
        f"Folder: {own_folder(settings, task.id)}\n"
        "It won't run until you press Start."
    )


def task_keyboard(task_id: str):
    from telegram import InlineKeyboardButton, InlineKeyboardMarkup

    return InlineKeyboardMarkup([[
        InlineKeyboardButton("Start", callback_data=f"task:start:{task_id}"),
        InlineKeyboardButton("Discard", callback_data=f"task:discard:{task_id}"),
    ]])


def start_from_telegram(store, settings: Settings, task_id) -> str:
    """The Start button: the same checks as the Tasks screen's Start, and
    only for a task Telegram itself proposed. Never adds folders or limits."""
    from ..tasks.store import TaskError

    if not isinstance(task_id, str) or not _TASK_ID.fullmatch(task_id):
        return "That task id doesn't look right."
    from ..lifecycle.suspension import is_suspended, message

    if is_suspended(settings):
        return message(settings)
    try:
        task = store.get(task_id)
    except KeyError:
        return "That task isn't there any more."
    if not (task.extra or {}).get("from_telegram"):
        return "Start it from the cockpit."
    if task.state != "proposed":
        return f"That task can't be started now — it's {_state_label(task.state)}."
    try:
        started = store.start(task_id)
    except TaskError as exc:
        return str(exc)
    return f"Started: {started.title}\nIt's queued — it will run when the cockpit is open."


def discard_from_telegram(store, task_id) -> str:
    from ..tasks.store import TaskError

    if not isinstance(task_id, str) or not _TASK_ID.fullmatch(task_id):
        return "That task id doesn't look right."
    try:
        task = store.get(task_id)
    except KeyError:
        return "That task isn't there any more."
    try:
        discarded = store.discard(task_id)
    except TaskError:
        return f"That task can't be discarded now — it's {_state_label(task.state)}. Stop it instead if it's running."
    return f"Discarded: {discarded.title}"


def resolve_task(store, prefix) -> tuple[object | None, str | None]:
    """A 12-character id, or a unique prefix of at least 4. Checked before any lookup."""
    if not isinstance(prefix, str):
        return None, "That task id doesn't look right."
    prefix = prefix.strip().lower()
    if len(prefix) < 4:
        return None, "Use at least the first 4 characters of the task id."
    if len(prefix) > 12 or not _TASK_PREFIX.fullmatch(prefix):
        return None, "That task id doesn't look right."
    matches = [t for t in store.list(include_cleared=True) if t.id.startswith(prefix)]
    if not matches:
        return None, "No task with that id."
    if len(matches) > 1:
        ids = ", ".join(t.id for t in matches)
        return None, f"That matches more than one task ({ids}). Use more of the id."
    return matches[0], None


def stop_from_telegram(store, prefix) -> str:
    """`/stop <id>`: always record a stop request in its own table; this
    process never writes the task row, so its write cannot race the
    runner's claim — the runner stops the task on its next pass."""
    task, problem = resolve_task(store, prefix)
    if problem is not None:
        return problem
    if task.state == "proposed":
        return "That task hasn't started yet. Discard it from its proposal, or in the cockpit."
    if task.state in ("done", "stopped", "failed"):
        return f"That task is already {_state_label(task.state)}."
    if task.state == "discarded":
        return "That task was already discarded."
    store.request_stop(task.id, "Stopped from Telegram")
    return f"Stopping: {task.title} — it will stop in a moment."


# --- a short message when a task ends ---------------------------------------------------------------

ENDED_STATES = ("done", "stopped", "failed")


def end_message(task) -> str:
    """The end note, like a phone notification: the title, how it ended and
    the reason — never the report or the goal. The whole title and reason
    are masked first, then cut, so a secret crossing the cut leaves no
    fragment the mask would no longer recognise."""
    title = redact_secrets(task.title or "")[:80]
    lines = [f"Task {_state_label(task.state)}: {title}"]
    reason = (task.reason or "").strip()
    if reason:
        lines.append(redact_secrets(reason)[:200])
    lines.append("open the cockpit to read the report")
    return redact_secrets("\n".join(lines))


class TaskEndAnnouncer:
    """Polls the shared store and announces each ending once, to every
    allowed user's private chat. Polling, not a job queue, so the bot works
    the same where that extra isn't installed. Tasks that had already ended
    when it starts are marked as seen, so they are never announced."""

    def __init__(self, store, settings: Settings, bot, interval: float = 3.0) -> None:
        self.store = store
        self.settings = settings
        self.bot = bot
        self.interval = interval
        self._task: asyncio.Task | None = None
        # Only the first announcer marks tasks that had already ended when
        # it starts as seen. A restarted announcer must not do the same,
        # or a delivery still pending for one person would be lost.
        try:
            already_started = store.has_announcer_started()
        except Exception:  # noqa: BLE001 - an older database without the table yet
            already_started = False
        if not already_started:
            for task in store.list(include_cleared=True):
                if task.state in ENDED_STATES and not task.cleared:
                    store.mark_announced(task.id)
                    for user_id in settings.telegram.allow_users:
                        store.mark_delivered(task.id, task.ended, user_id)
            try:
                store.mark_announcer_started()
            except Exception:  # noqa: BLE001
                pass

    async def poll_once(self) -> int:
        """Announce every newly ended task once per person. A failure for
        one person is recorded nowhere, retried next time, and does not
        repeat the message to the others or stop later tasks. Returns how
        many tasks became fully announced in this pass."""
        announced = 0
        for task in sorted(self.store.list(include_cleared=True), key=lambda t: t.created):
            if task.state not in ENDED_STATES or task.cleared:
                continue
            recipients = list(self.settings.telegram.allow_users)
            # The announcement is keyed by this ending, so a task that was
            # resumed and ends again is a new announcement.
            ending = task.ended if task.ended is not None else 0.0
            try:
                delivered = self.store.delivered_users(task.id, ending)
            except Exception:  # noqa: BLE001 - older database without the ending key yet
                delivered = set()
            pending = [uid for uid in recipients if uid not in delivered]
            if not pending:
                continue
            text = end_message(task)
            for user_id in pending:
                try:
                    await _send(self.bot, text, chat_id=user_id)
                except Exception:  # noqa: BLE001 - one person must not stop the others
                    continue
                self.store.mark_delivered(task.id, ending, user_id)
            try:
                now_delivered = self.store.delivered_users(task.id, ending)
            except Exception:  # noqa: BLE001
                now_delivered = set()
            if recipients and all(uid in now_delivered for uid in recipients):
                self.store.mark_announced(task.id)
                announced += 1
        return announced

    async def _run(self) -> None:
        while True:
            try:
                await self.poll_once()
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # noqa: BLE001 - one bad pass must not end the watching
                from ..providers.errors import report_unexpected

                report_unexpected(exc, "task end announcements")
            await asyncio.sleep(self.interval)

    def start(self) -> None:
        if self._task is None:
            self._task = asyncio.ensure_future(self._run())

    async def stop(self) -> None:
        if self._task is not None:
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass
            self._task = None


def validate_telegram(settings: Settings) -> str | None:
    """Return a human-readable problem string, or None if the bot can start."""
    if not settings.telegram.enabled:
        return (
            "Telegram is disabled. Set telegram.enabled = true in "
            f"{default_config_dir() / 'config.toml'}."
        )
    if not get_secret(settings.telegram.token_env):
        return (
            f"Missing bot token: set {settings.telegram.token_env} "
            f"via `atlas secrets set` or in {default_config_dir() / '.env'}."
        )
    if not settings.telegram.allow_users:
        return "No allowed users: set telegram.allow_users to a list of numeric Telegram user IDs."
    return None


def _build_agent(settings: Settings) -> Agent:
    client = build_client(settings.provider, settings.model, temperature=settings.temperature, reasoning_effort=settings.model_options.reasoning_effort)
    store = SessionStore(settings.db_path)
    return Agent(
        client,
        settings,
        store,
        all_tools(),
        echo=lambda _line: None,
        confirm_fn=lambda _question: False,
        surface="telegram",
    )


def skills_command(store: SkillStore, args: list[str]) -> str:
    """Computer review is required to enable generated tools."""
    from ..skills.model import SkillError
    if len(args) != 2 or args[0] not in {'enable', 'disable'}:
        return 'Use /skills enable <name> or /skills disable <name>'
    action, name = args
    try:
        version = None
        if action == 'enable':
            skill = store.load(name)
            if skill.kind == 'tool':
                return 'Turn tools on from the computer'
            version = skill.version
        store.set_enabled(name, action == 'enable', version=version)
    except SkillError as exc:
        return str(exc)
    return f"{'enabled' if action == 'enable' else 'disabled'} {name}"


def build_application(settings: Settings, broker: ApprovalBroker | None = None):
    # Lazy import so the rest of the CLI works without the telegram package.
    from telegram.ext import (
        Application,
        CallbackQueryHandler,
        CommandHandler,
        ContextTypes,
        MessageHandler,
        filters,
    )

    token = get_secret(settings.telegram.token_env, "")
    agent = _build_agent(settings)
    agent.new_session()
    runner = AgentRunner(agent)
    skill_store = SkillStore(settings)
    broker = broker if broker is not None else ApprovalBroker(
        timeout=settings.approval_timeout,
        log_path=settings.state_dir / "approvals.log",
        allow_mutations=tuple(settings.surfaces.allow_mutations),
        allow_security=tuple(settings.surfaces.allow_security),
        max_log_bytes=settings.log_max_bytes,
        settings=settings,
    )

    from ..tasks.store import TaskStore

    task_store = TaskStore(settings)

    async def _authorized(update) -> bool:
        user = update.effective_user
        if not is_authorized(user.id if user else None, settings):
            if update.effective_message is not None:
                await _send(update.effective_message, "Not authorized.")
            return False
        return True

    async def _paired(update) -> bool:
        """The task commands and buttons work only in the paired chat."""
        user = update.effective_user
        user_id = user.id if user else None
        if not is_authorized(user_id, settings):
            if update.effective_message is not None:
                await _send(update.effective_message, "Not authorized.")
            return False
        if not is_paired_chat(update.effective_chat, user_id, settings):
            if update.effective_message is not None:
                await _send(update.effective_message, PAIRED_CHAT_REPLY)
            return False
        return True

    async def _paired_button(update) -> bool:
        query = update.callback_query
        user = update.effective_user
        user_id = user.id if user else None
        if not is_authorized(user_id, settings):
            if query is not None:
                await query.answer("Not authorized.", show_alert=True)
            return False
        if not is_paired_chat(update.effective_chat, user_id, settings):
            if query is not None:
                await query.answer(PAIRED_CHAT_REPLY, show_alert=True)
            return False
        return True

    def _message(update):
        return update.effective_message if update.effective_message is not None else update.message

    async def on_start(update, context: ContextTypes.DEFAULT_TYPE) -> None:
        if not await _authorized(update):
            return
        await _send(update.message,
            "Atlas ready. Send an instruction.\n/tools — list tools\n/reset — new session\n"
            "/pending — scheduled-job approvals\n/approve <id> · /deny <id>\n"
            "/tasks — list background tasks\n/task <goal> — propose a background task\n"
            "/stop <id> — stop a background task\n"
            "/suspend <reason> — stop everything Atlas is doing"
        )

    async def on_tasks(update, context: ContextTypes.DEFAULT_TYPE) -> None:
        if not await _paired(update):
            return
        await _send(_message(update), await asyncio.to_thread(tasks_text, task_store))

    async def on_task(update, context: ContextTypes.DEFAULT_TYPE) -> None:
        if not await _paired(update):
            return
        from ..tasks.store import TaskError

        # The goal comes from the message text after the command, so a
        # multi-line goal keeps its line breaks (the split arguments join
        # them with spaces, and the title would no longer be its first line).
        message = _message(update)
        raw = getattr(message, "text", "") or ""
        goal = ""
        stripped = raw.lstrip()
        if stripped.startswith("/task"):
            parts = stripped.split(None, 1)
            if len(parts) > 1:
                goal = parts[1].strip()
        if not goal:
            goal = " ".join(context.args or []).strip()
        try:
            task = await asyncio.to_thread(propose_from_telegram, task_store, goal)
        except TaskError as exc:
            await _send(_message(update), str(exc))
            return
        await _send(_message(update), proposal_text(task, settings), reply_markup=task_keyboard(task.id))

    async def on_stop(update, context: ContextTypes.DEFAULT_TYPE) -> None:
        if not await _paired(update):
            return
        args = list(context.args or [])
        if not args:
            message = _message(update)
            raw = (getattr(message, "text", "") or "").strip()
            args = raw.split()[1:] if raw.startswith("/stop") else []
        if not args:
            await _send(_message(update), "Usage: /stop <id> — the task's id, or at least its first 4 characters")
            return
        await _send(_message(update), await asyncio.to_thread(stop_from_telegram, task_store, args[0]))

    async def on_task_button(update, context: ContextTypes.DEFAULT_TYPE) -> None:
        query = update.callback_query
        if query is None:
            return
        # Anything that isn't exactly the expected shape is ignored.
        parts = (query.data or "").split(":")
        if len(parts) != 3 or parts[0] != "task" or parts[1] not in ("start", "discard") \
                or not _TASK_ID.fullmatch(parts[2]):
            await query.answer()
            return
        if not await _paired_button(update):
            return
        if parts[1] == "start":
            text = await asyncio.to_thread(start_from_telegram, task_store, settings, parts[2])
        else:
            text = await asyncio.to_thread(discard_from_telegram, task_store, parts[2])
        await query.answer()
        chat = update.effective_chat
        if chat is not None:
            await _send(context.bot, text, chat_id=chat.id)

    async def on_reset(update, context: ContextTypes.DEFAULT_TYPE) -> None:
        if not await _authorized(update):
            return
        await asyncio.to_thread(runner.reset)
        await _send(update.message, "Started a new session.")

    async def on_tools(update, context: ContextTypes.DEFAULT_TYPE) -> None:
        if not await _authorized(update):
            return
        names = ", ".join(t.name for t in all_tools())
        await _send(update.message, names)

    async def on_suspend(update, context: ContextTypes.DEFAULT_TYPE) -> None:
        if not await _authorized(update):
            return
        await _send(update.message, await asyncio.to_thread(suspend_reply, settings, list(context.args or [])))

    async def on_resume(update, context: ContextTypes.DEFAULT_TYPE) -> None:
        if not await _authorized(update):
            return
        await _send(update.message, RESUME_REFUSAL)

    def _telegram_surface_allowed(rec: dict, *, decision: str = "allow") -> bool:
        if decision == "deny" or not rec.get("live"):
            return True
        tool = str(rec.get("tool") or "")
        allow_security = set(getattr(broker, "allow_security", settings.surfaces.allow_security))
        allow_mutations = set(getattr(broker, "allow_mutations", settings.surfaces.allow_mutations))
        if tool.startswith("security_"):
            return "telegram" in allow_security and "telegram" in settings.surfaces.allow_security
        return "telegram" in allow_mutations and "telegram" in settings.surfaces.allow_mutations

    async def on_pending(update, context: ContextTypes.DEFAULT_TYPE) -> None:
        if not await _authorized(update):
            return
        chat = getattr(update, "effective_chat", None)
        chat_id_str = str(chat.id) if chat is not None and getattr(chat, "id", None) is not None else None
        items, ok = await asyncio.to_thread(read_job_approvals, settings)
        if not ok:
            await _send(update.message, JOB_APPROVALS_UNREADABLE)
            return
        items = [
            r for r in items
            if r.get("requester") is None or str(r.get("requester")) == chat_id_str
        ]
        seen_ids = {str(r.get("id")) for r in items if r.get("id")}
        for live_item in broker.list_pending():
            req = live_item.get("requester")
            if req is not None and str(req) != chat_id_str:
                continue
            if not _telegram_surface_allowed(live_item):
                continue
            if str(live_item.get("id")) not in seen_ids:
                items.append(live_item)
        if not items:
            await _send(update.message, "No pending job approvals.")
            return
        lines = [f"{r['id']} — {r['tool']} — {r.get('reason', '')}" for r in items]
        await _send(update.message, "\n".join(lines))

    async def _resolve_job(update, context_args: list, decision: str) -> None:
        if not context_args:
            await _send(update.message,
                f"Usage: /{'approve' if decision == 'allow' else 'deny'} <id>"
            )
            return
        chat = getattr(update, "effective_chat", None)
        chat_id_str = str(chat.id) if chat is not None and getattr(chat, "id", None) is not None else None
        try:
            rec = await asyncio.to_thread(get_job_approval, settings, context_args[0])
            if rec is not None:
                req = rec.get("requester")
                if req is not None and str(req) != chat_id_str:
                    await _send(update.message, "No such pending approval.")
                    return
                if not _telegram_surface_allowed(rec, decision=decision):
                    await _send(update.message, "This approval cannot be allowed from Telegram.")
                    return
            else:
                for live_item in broker.list_pending():
                    if str(live_item.get("id")) == str(context_args[0]):
                        req = live_item.get("requester")
                        if req is not None and str(req) != chat_id_str:
                            await _send(update.message, "No such pending approval.")
                            return
                        if not _telegram_surface_allowed(live_item, decision=decision):
                            await _send(update.message, "This approval cannot be allowed from Telegram.")
                            return
                        break
            resolved, refusal = await asyncio.to_thread(
                resolve_proposal_approval, settings, context_args[0], decision
            )
        except ValueError as exc:
            if str(exc) != JOB_APPROVALS_UNREADABLE:
                raise
            await _send(update.message, JOB_APPROVALS_UNREADABLE)
            return
        if not resolved and refusal is not None:  # refused before anything was decided (Atlas is suspended)
            await _send(update.message, refusal)
        elif not resolved:
            await _send(update.message, "No such pending approval.")
        elif refusal is not None:
            await _send(update.message,
                f"{'Approved' if decision == 'allow' else 'Denied'}, "
                f"but not applied: {refusal}"
            )
        else:
            await _send(update.message,
                "Approved." if decision == "allow" else "Denied."
            )

    async def on_approve(update, context: ContextTypes.DEFAULT_TYPE) -> None:
        if not await _authorized(update):
            return
        await _resolve_job(update, context.args, "allow")

    async def on_deny(update, context: ContextTypes.DEFAULT_TYPE) -> None:
        if not await _authorized(update):
            return
        await _resolve_job(update, context.args, "deny")

    async def on_message(update, context: ContextTypes.DEFAULT_TYPE) -> None:
        # Edits never re-run a turn or a skill: the handler is registered with
        # filters.UpdateType.MESSAGE, and this guard covers direct delivery.
        if getattr(update, "edited_message", None) is not None:
            return
        if not await _authorized(update):
            return
        message = update.effective_message
        if message is None:
            return
        text = (message.text or "").strip()
        if not text:
            # A caption-only photo (or any non-text message) is not a command.
            return
        loop = asyncio.get_running_loop()
        chat_id = update.effective_chat.id
        bot = context.bot

        def notify(approval) -> None:
            asyncio.run_coroutine_threadsafe(
                send_approval(bot, chat_id, approval.confirmation, approval.id),
                loop,
            )

        def confirm(conf) -> bool:
            # The run's own stop signal: a suspension (L1) withdraws this request at once.
            return broker.decide(
                "telegram", conf, notify=notify, requester=str(chat_id),
                stop=getattr(runner.agent, "stop_event", None),
            )

        # An exact trigger phrase runs its skill directly, without asking
        # the model to choose. Only enabled, available skills match; anything
        # else falls through to the normal turn below.
        skill_name = await asyncio.to_thread(skill_store.match_trigger, text)
        try:
            if skill_name is not None:
                reply = await asyncio.to_thread(
                    runner.run_triggered, text, skill_name, None, None, confirm, False
                )
                reply = f"skill › {skill_name}\n{reply or '(no reply)'}"
            else:
                reply = await asyncio.to_thread(runner.run, text, None, confirm, False)
        except AgentBusy:
            await _send(message,
                "Atlas is busy with another request — try again shortly."
            )
            return
        await _send(message, reply or "(no reply)")

    async def on_approval(update, context: ContextTypes.DEFAULT_TYPE) -> None:
        query = update.callback_query
        if (query.data or "").startswith("task:"):
            await on_task_button(update, context)
            return
        user = update.effective_user
        if not is_authorized(user.id if user else None, settings):
            await query.answer("Not authorized.", show_alert=True)
            return
        parts = (query.data or "").split(":")
        if len(parts) != 3 or parts[0] != "ap":
            await query.answer()
            return
        decision = {"a": "allow", "s": "session", "d": "deny"}.get(parts[2], "deny")
        chat = update.effective_chat
        requester = str(chat.id) if chat is not None else None
        decided_by = f"telegram:{user.id}" if user is not None else "telegram"
        try:
            resolved, code_or_msg, _rec = broker.resolve_detailed(
                parts[1],
                decision,
                requester=requester,
                enforce_requester=True,
                decided_by=decided_by,
            )
        except ValueError as exc:
            await query.answer(str(exc), show_alert=True)
            return
        if not resolved:
            if "suspend" in code_or_msg.lower():
                await query.answer(code_or_msg, show_alert=True)
            elif code_or_msg in {"already_resolved", "expired"}:
                await query.answer("Already resolved.", show_alert=True)
            else:
                await query.answer("Not allowed for this approval.", show_alert=True)
            return
        await query.answer(
            {"allow": "Approved", "session": "Approved for this session", "deny": "Denied"}[decision]
        )
        if query.message is not None:
            label = {
                "allow": "✅ Approved",
                "session": "♾ Approved for this session",
                "deny": "❌ Denied",
            }[decision]
            original = query.message.text or ""
            try:
                await _send(query, f"{label}\n\n{original}", edit=True)
            except Exception:  # noqa: BLE001 - editing may fail if unchanged
                pass

    async def on_skills(update, context):
        if not await _authorized(update):
            return
        text = await asyncio.to_thread(skills_command, skill_store, context.args)
        await _send(update.effective_message, text)

    # Updates are handled side by side, so /suspend and the approval buttons are never held up by a command that
    # waits (a long run, or /reset waiting for one) (L1).
    app = Application.builder().token(token).concurrent_updates(True).build()
    app.bot_data["broker"] = broker
    app.add_handler(CommandHandler("skills", on_skills))
    app.add_handler(CommandHandler("start", on_start))
    app.add_handler(CommandHandler("reset", on_reset))
    app.add_handler(CommandHandler("tools", on_tools))
    app.add_handler(CommandHandler("pending", on_pending))
    app.add_handler(CommandHandler("suspend", on_suspend))
    app.add_handler(CommandHandler("resume", on_resume))
    app.add_handler(CommandHandler("approve", on_approve))
    app.add_handler(CommandHandler("deny", on_deny))
    app.add_handler(CommandHandler("tasks", on_tasks))
    app.add_handler(CommandHandler("task", on_task))
    app.add_handler(CommandHandler("stop", on_stop))
    app.add_handler(CallbackQueryHandler(on_approval))
    # Edits are ignored outright: re-running a turn or trigger on an edited
    # message would repeat it. Only genuine new text messages reach the handler.
    app.add_handler(
        MessageHandler(
            filters.UpdateType.MESSAGE & filters.TEXT & ~filters.COMMAND,
            on_message,
            # Don't hold up other updates while Atlas works: /suspend and the approval buttons must get through
            # during a long run (a second message meanwhile gets "busy").
            block=False,
        )
    )
    app.add_error_handler(on_error)

    # The end-of-task watcher is an asyncio task, not the job queue, so it
    # works where that extra isn't installed.
    watcher: dict[str, TaskEndAnnouncer] = {}

    async def _watch_starts(application) -> None:
        watcher["announcer"] = TaskEndAnnouncer(task_store, settings, application.bot)
        watcher["announcer"].start()

    async def _watch_stops(application) -> None:
        announcer = watcher.pop("announcer", None)
        if announcer is not None:
            await announcer.stop()

    app.post_init = _watch_starts
    app.post_shutdown = _watch_stops
    return app


async def on_error(update, context) -> None:
    """A crashed handler: log the exception type only, and tell the user plainly.

    Without a registered handler, python-telegram-bot logs the full traceback, and the
    exception text may hold provider output or a secret.
    """
    import logging

    from ..providers.errors import report_unexpected

    text = report_unexpected(context.error, "Telegram handler")
    message = getattr(update, "effective_message", None)
    if message is not None:
        try:
            await _send(message, text)
        except Exception:  # noqa: BLE001 - the error path must not raise again
            pass


def run_telegram(settings: Settings) -> None:
    problem = validate_telegram(settings)
    if problem:
        raise RuntimeError(problem)
    from ..providers.errors import install_log_redaction, set_error_log

    install_log_redaction()
    set_error_log(settings.state_dir / "errors.log")
    from ..secrets import register_known_secrets

    register_known_secrets(settings)
    build_application(settings).run_polling()
