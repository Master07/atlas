from __future__ import annotations
from atlas.providers.errors import _ANSI, install_log_redaction, mask_rendered, redact_secrets

import copy
import difflib
import io
import os
import shlex
import subprocess
import sys
import logging
import tempfile
from pathlib import Path

import httpx
import typer
from rich.console import Console
from rich.segment import Segment
from rich.markdown import Markdown
from rich.markup import escape
from rich.panel import Panel as RichPanel
from rich.table import Table as RichTable
from rich.text import Text as RichText

import atlas.tools  # noqa: F401  (registers built-in tools)
from atlas.agent import Agent
from atlas.agent.session import SessionStore
from atlas.config import default_config_dir, find_config_file, load_settings
from atlas.providers import PROVIDERS, ModelError, ProviderError, build_client
from atlas.providers.errors import GENERIC_ERROR_MESSAGE, sanitize
from atlas.secrets import get_secret, set_secret, source_of, _known_secret_names
from atlas.tools import all_tools, tool_reason

app = typer.Typer(add_completion=False, help="Atlas — a personal computer-control agent.")
def _safe_display(value):
    """Inspect supported Rich trees before wrapping can split a credential.

    Copy caller-owned objects; an unsupported renderable must never silently
    bypass the output boundary.
    """
    if value is None:
        return None
    if isinstance(value, str):
        return redact_secrets(value)
    if isinstance(value, RichText):
        result = value.copy()
        result.plain = redact_secrets(value.plain)
        return result
    if isinstance(value, Markdown):
        return Markdown(redact_secrets(value.markup), code_theme=value.code_theme,
                        justify=value.justify, style=value.style,
                        hyperlinks=value.hyperlinks,
                        inline_code_lexer=value.inline_code_lexer,
                        inline_code_theme=value.inline_code_theme)
    if isinstance(value, RichPanel):
        result = copy.copy(value)
        result.renderable = _safe_display(value.renderable)
        result.title = _safe_display(value.title)
        result.subtitle = _safe_display(value.subtitle)
        return result
    if isinstance(value, RichTable):
        result = copy.copy(value)
        result.title = _safe_display(value.title)
        result.caption = _safe_display(value.caption)
        result.columns = [copy.copy(column) for column in value.columns]
        for column in result.columns:
            column.header = _safe_display(column.header)
            column.footer = _safe_display(column.footer)
            column._cells = [_safe_display(cell) for cell in column._cells]
        return result
    if isinstance(value, (int, float, bool)):
        return str(value)
    raise TypeError(f"Uninspected console renderable: {type(value).__name__}")


class Text(RichText):
    def __init__(self, text="", *args, **kwargs):
        super().__init__(redact_secrets(text), *args, **kwargs)


class Panel(RichPanel):
    def __init__(self, renderable, *args, **kwargs):
        for name in ("title", "subtitle"):
            if name in kwargs:
                kwargs[name] = _safe_display(kwargs[name])
        super().__init__(_safe_display(renderable), *args, **kwargs)


class Table(RichTable):
    def add_row(self, *cells, **kwargs):
        return super().add_row(*(_safe_display(cell) for cell in cells), **kwargs)


class SecretSafeConsole(Console):
    """A console that never shows a registered secret.

    Output is rendered for this console exactly as Rich would print it (same width,
    styles and layout), then masked in place by ``mask_rendered`` before it's written:
    registered secrets are found even when Rich markup, Markdown, a panel border or a
    line wrap splits them, and strong-prefixed keys and JWTs are masked too. Masking
    only replaces the secret's own characters with ``*``, so the layout stays the same.

    In strict mode (Atlas's own console) an object Rich can render but this class has
    never been checked against still raises, so a new kind of output gets a test.
    """

    _strict = True

    def print(self, *objects, **kwargs):
        return self._guarded("print", objects, kwargs)

    def log(self, *objects, **kwargs):
        # The caller is three frames further away: log -> _guarded -> _render.
        kwargs["_stack_offset"] = kwargs.get("_stack_offset", 1) + 3
        return self._guarded("log", objects, kwargs)

    def _renderer(self) -> Console:
        """A private plain console with this one's settings, writing to a string.

        Rendering there (not via self.capture()) leaves this console's buffer, capture,
        recording, live display and log-time state untouched.
        """
        sub = Console(
            file=io.StringIO(), width=self.width, height=self.height,
            color_system=self.color_system, force_terminal=self.is_terminal, force_jupyter=False,
            soft_wrap=self.soft_wrap, tab_size=self.tab_size, markup=self._markup,
            emoji=self._emoji, emoji_variant=self._emoji_variant, highlight=self._highlight,
            highlighter=self.highlighter, safe_box=self.safe_box, legacy_windows=False,
            log_time=self._log_render.show_time, log_path=self._log_render.show_path,
            log_time_format=self._log_render.time_format,
            get_datetime=self.get_datetime, get_time=self.get_time,
        )
        sub._thread_locals.theme_stack = self._thread_locals.theme_stack
        return sub

    def _render(self, method, objects, kwargs) -> str:
        sub = self._renderer()
        getattr(sub, method)(*objects, **kwargs)
        return sub.file.getvalue()

    def _guarded(self, method, objects, kwargs):
        # Two renders, because each catches what the other can't:
        # - the original objects: markup or Markdown may split a secret that only
        #   reassembles on screen (masked here, across layout);
        # - the source-redacted objects: Rich may truncate a secret ("sk-ddd…"), and a
        #   truncated secret no longer matches after rendering.
        safe = [_safe_display(o) for o in objects] if self._strict else list(objects)
        raw = self._render(method, objects, kwargs)
        from_original = mask_rendered(raw)
        masked = mask_rendered(self._render(method, safe, kwargs))
        if from_original != raw:
            if len(from_original) == len(masked):
                # Source redaction keeps lengths, so both renders share one layout:
                # combine the masks character by character.
                masked = "".join("*" if o == "*" and r != "*" else m
                                 for o, r, m in zip(from_original, raw, masked))
            else:
                masked = from_original
        if self.legacy_windows:
            # Old Windows consoles can't take raw ANSI codes: print the plain text.
            return super().print(RichText(_ANSI.sub("", masked)), end="", markup=False,
                                 highlight=False, emoji=False, soft_wrap=True)
        # Hand the finished text to Rich's own output path, so capture, recording,
        # locking and broken-pipe handling behave as for any print.
        with self:
            self._buffer.append(Segment(masked))


class _LenientSecretSafeConsole(SecretSafeConsole):
    """For Typer's own help and error panels: only the final plain-text check applies."""

    _strict = False


def _secret_safe_typer_console() -> None:
    """Typer prints usage errors ("'sk-…' is not a valid integer") on its own console."""
    import typer.rich_utils as rich_utils

    original = getattr(rich_utils, "_get_rich_console", None)
    if original is None or getattr(original, "_atlas_safe", False):
        return

    def safe(stderr: bool = False) -> Console:
        result = original(stderr=stderr)
        result.__class__ = _LenientSecretSafeConsole
        return result

    safe._atlas_safe = True
    rich_utils._get_rich_console = safe


_secret_safe_typer_console()


console = SecretSafeConsole()
approvals_app = typer.Typer(help="Review approvals requested by scheduled jobs.")
app.add_typer(approvals_app, name="approvals")
secrets_app = typer.Typer(help="Store provider/Telegram/web secrets in the OS keyring.")
app.add_typer(secrets_app, name="secrets")
skills_app = typer.Typer(help="Teach, list and manage skills.")
app.add_typer(skills_app, name="skills")
jobs_app = typer.Typer(help="List scheduled jobs.")
app.add_typer(jobs_app, name="jobs")
from atlas.fieldtest.cli import app as fieldtest_app

app.add_typer(fieldtest_app, name="fieldtest")


def _build(provider: str | None, model: str | None):
    settings = load_settings()
    if provider:
        settings.provider = provider
    if model:
        settings.model = model
    client = build_client(settings.provider, settings.model, temperature=settings.temperature)
    store = SessionStore(settings.db_path)
    return settings, client, store


@app.command()
def chat(
    provider: str = typer.Option(None, help="Override the configured provider."),
    model: str = typer.Option(None, help="Override the configured model."),
    session: str = typer.Option(None, help="Resume a session id."),
) -> None:
    """Start an interactive chat session."""
    try:
        settings, client, store = _build(provider, model)
    except ProviderError as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(1)

    agent = Agent(
        client,
        settings,
        store,
        all_tools(),
        echo=lambda s: console.print(f"[dim]{s}[/dim]"),
        confirm_fn=_confirm,
    )
    if session:
        agent.resume(session)
    else:
        agent.new_session()

    from atlas.skills.store import SkillStore

    skill_store = SkillStore(settings)

    console.print(
        Panel.fit(
            f"[bold]Atlas[/bold] · {settings.provider}:{settings.model}\n"
            f"session [cyan]{agent.session_id}[/cyan] · policy [yellow]{settings.policy.mode}[/yellow]\n"
            "Type your instruction. [dim]Ctrl-C or 'exit' to quit.[/dim]",
            border_style="cyan",
        )
    )

    while True:
        try:
            user_input = console.input("\n[bold cyan]you ›[/bold cyan] ").strip()
        except (KeyboardInterrupt, EOFError):
            console.print("\n[dim]bye[/dim]")
            break
        if user_input.lower() in {"exit", "quit", ":q"}:
            console.print("[dim]bye[/dim]")
            break
        if not user_input:
            continue

        try:
            # Chat-only: an exact trigger phrase activates its skill directly,
            # without asking the model to choose.
            triggered = skill_store.match_trigger(user_input)
            if triggered is not None:
                console.print(f"[dim]skill › {triggered}[/dim]")
                reply = agent.run_triggered_skill(user_input, triggered)
            else:
                reply = agent.run(user_input)
        except ModelError as exc:
            # Plain language, not a traceback (F1): the same message the
            # cockpit shows in the chat for this failure. markup=False (K5):
            # the provider's own text might contain '[...]', which Rich
            # would otherwise try to parse as markup and crash on.
            console.print(sanitize(exc.message), style="red", markup=False, highlight=False)
            continue
        except httpx.HTTPError as exc:
            console.print(f"request failed: {sanitize(str(exc))}", style="red", markup=False, highlight=False)
            continue
        except Exception:  # noqa: BLE001 - K2: never a traceback, never the exception's own text
            console.print(f"[red]{GENERIC_ERROR_MESSAGE}[/red]")
            continue
        console.print("\n[bold green]atlas ›[/bold green]")
        console.print(Markdown(reply or "(no reply)"))

    agent.end_session()


@app.command()
def run(
    instruction: str = typer.Argument(..., help="A single instruction to execute."),
    provider: str = typer.Option(None),
    model: str = typer.Option(None),
) -> None:
    """Run one instruction and exit."""
    try:
        settings, client, store = _build(provider, model)
    except ProviderError as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(1)

    agent = Agent(
        client,
        settings,
        store,
        all_tools(),
        echo=lambda s: console.print(f"[dim]{s}[/dim]"),
        confirm_fn=_confirm,
    )
    agent.new_session()
    try:
        reply = agent.run(instruction)
    except ModelError as exc:
        # Plain language, not a traceback (F1): the same message the
        # cockpit shows in the chat for this failure. markup=False (K5):
        # the provider's own text might contain '[...]', which Rich would
        # otherwise try to parse as markup and crash on.
        console.print(sanitize(exc.message), style="red", markup=False, highlight=False)
        raise typer.Exit(1)
    except httpx.HTTPError as exc:
        console.print(f"request failed: {sanitize(str(exc))}", style="red", markup=False, highlight=False)
        console.print("Is the backend running? Try: atlas doctor", style="dim", markup=False, highlight=False)
        raise typer.Exit(1)
    except Exception:  # noqa: BLE001 - K2: never a traceback, never the exception's own text
        console.print(GENERIC_ERROR_MESSAGE, style="red", markup=False, highlight=False)
        raise typer.Exit(1)
    agent.end_session()
    console.print(Markdown(reply or "(no reply)"))


@app.command()
def tools(
    include_all: bool = typer.Option(
        False, "--all", help="Also list tools unavailable on this host, with the reason."
    ),
) -> None:
    """List the available tools."""
    for t in all_tools(available_only=not include_all):
        reason = tool_reason(t)
        suffix = f" [yellow](unavailable — {reason})[/yellow]" if reason else ""
        console.print(f"[bold]{t.name}[/bold] [dim]({t.risk})[/dim] — {t.description}{suffix}")


def _editor_argv() -> list[str]:
    """The user's editor: $EDITOR, else notepad on Windows, else vi."""
    editor = os.environ.get("EDITOR", "").strip()
    if not editor:
        editor = "notepad" if os.name == "nt" else "vi"
    return shlex.split(editor, posix=os.name != "nt")


def _edit_text(initial: str) -> str | None:
    """Open the editor on a temp copy of ``initial``; return the edited text."""
    with tempfile.NamedTemporaryFile(
        "w", suffix=".md", delete=False, encoding="utf-8"
    ) as handle:
        handle.write(initial)
        path = handle.name
    try:
        try:
            subprocess.run([*_editor_argv(), path], check=False)
        except OSError as exc:
            console.print(f"[red]could not start the editor: {exc}[/red]")
            return None
        return Path(path).read_text(encoding="utf-8")
    finally:
        try:
            os.unlink(path)
        except OSError:
            pass


def _skill_diff(old: str, new: str, name: str, version: int) -> str:
    return redact_secrets("\n".join(
        difflib.unified_diff(
            old.splitlines(),
            new.splitlines(),
            fromfile=f"{name} (current)",
            tofile=f"{name} v{version}",
            lineterm="",
        )
    ))


@app.command()
def teach() -> None:
    """Teach Atlas a new skill in plain English: describe it, review it, save it."""
    from atlas.skills.model import SkillError, parse, render
    from atlas.skills.store import SkillStore

    description = typer.prompt("Describe the skill in plain English").strip()
    if not description:
        console.print("[yellow]Nothing to teach.[/yellow]")
        raise typer.Exit(1)
    try:
        settings, client, store = _build(None, None)
    except ProviderError as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(1)

    skill_store = SkillStore(settings)
    agent = Agent(
        client,
        settings,
        store,
        all_tools(),
        echo=lambda s: console.print(f"[dim]{escape(s)}[/dim]"),
        confirm_fn=_confirm,
    )
    agent.new_session()

    def confirm_proposal(conf) -> bool:
        from atlas.skills.model import build_skill

        if conf.tool != "skill_propose":
            return _confirm(conf.question)
        preview = conf.preview or "(empty preview)"
        # The editor always gets the full rendered SKILL.md, never the diff:
        # a diff is not parseable, so editing an update would be a dead end.
        try:
            draft = build_skill(
                conf.args.get("name"),
                conf.args.get("description"),
                conf.args.get("body"),
                inputs=conf.args.get("inputs"),
                steps=conf.args.get("steps"),
                allowed_tools=conf.args.get("allowed_tools"),
                triggers=conf.args.get("triggers"),
                platforms=conf.args.get("platforms"),
            )
            draft.version = skill_store.next_version(draft.name)
            full = render(draft)
        except SkillError:
            full = preview
        while True:
            console.print(
                Panel(Text(preview), title="Proposed skill", border_style="cyan")
            )
            choice = (
                typer.prompt("Save this skill? [y/n/edit]", default="y").strip().lower()
            )
            if choice in {"y", "yes"}:
                return True
            if choice in {"n", "no"}:
                agent._proposal_override = None
                return False
            if choice in {"e", "edit"}:
                edited = _edit_text(full)
                if edited is None:
                    continue
                try:
                    revised = parse(edited)
                    skill_store.validate_for_save(revised)
                except SkillError as exc:
                    console.print(f"[red]still invalid: {escape(str(exc))}[/red]")
                    continue
                agent._proposal_override = revised
                revised.version = skill_store.next_version(revised.name)
                full = render(revised)
                try:
                    current = render(skill_store.load(revised.name))
                except SkillError:
                    current = None
                if current is None:
                    preview = full
                else:
                    diff = _skill_diff(current, full, revised.name, revised.version)
                    preview = diff if diff.strip() else full
                console.print(
                    f"[green]re-validated[/green] — review the edited proposal below."
                )
                continue
            console.print("Answer y, n or edit.")

    agent.confirm_detail_fn = confirm_proposal
    try:
        reply = agent.run(
            "Draft ONE skill from the description below by calling skill_propose "
            "exactly once (pick the name, description, body, inputs and steps), "
            "then reply with a one-line summary and stop. "
            "Do not call any other tool unless you must read a file to get a "
            f"fact right.\n\nDescription: {description}"
        )
    except ModelError as exc:
        # K6: the providers now raise ModelError, not a bare httpx.HTTPError.
        console.print(sanitize(exc.message), style="red", markup=False, highlight=False)
        raise typer.Exit(1)
    except httpx.HTTPError as exc:
        console.print(f"request failed: {sanitize(str(exc))}", style="red", markup=False, highlight=False)
        raise typer.Exit(1)
    except Exception as exc:  # noqa: BLE001 - categorical output only
        logging.getLogger(__name__).error("Model command failed: %s", type(exc).__name__)
        console.print(GENERIC_ERROR_MESSAGE, style="red", markup=False, highlight=False)
        raise typer.Exit(1) from None
    agent.end_session()
    console.print(Markdown(reply or "(no reply)"))


@skills_app.command("list")
def skills_list() -> None:
    """List taught skills: version, enabled, availability, triggers."""
    from atlas.skills.store import SkillStore

    store = SkillStore(load_settings())
    state_error = store.state_error()
    if state_error is not None:
        console.print(
            f"[red]warning:[/red] {escape(state_error)} "
            "(every skill reads as disabled until it is fixed; "
            "the next enable/disable moves it aside)",
        )
    skills = store.list_skills()
    if not skills:
        console.print("No skills yet. Run [bold]atlas teach[/bold] to create one.")
        return
    table = Table(title="Skills")
    table.add_column("name")
    table.add_column("version")
    table.add_column("enabled")
    table.add_column("available")
    table.add_column("triggers")
    for skill in skills:
        if skill.error is not None:
            table.add_row(
                skill.name,
                "—",
                "yes" if skill.enabled else "no",
                f"[red]malformed: {escape(skill.error)}[/red]",
                "",
            )
        else:
            table.add_row(
                skill.name,
                str(skill.version),
                "yes" if skill.enabled else "no",
                (
                    "[green]yes[/green]"
                    if skill.available
                    else f"[yellow]{escape(skill.reason)}[/yellow]"
                ),
                Text(", ".join(skill.triggers)),
            )
    console.print(table)


@skills_app.command("show")
def skills_show(
    name: str = typer.Argument(..., help="Skill name."),
    version: int = typer.Option(None, "--version", "-v", help="Show a past version."),
) -> None:
    """Print a skill's SKILL.md (optionally a past version)."""
    from atlas.skills.model import SkillError, SkillNotFound, render
    from atlas.skills.store import SkillStore

    store = SkillStore(load_settings())
    try:
        skill = store.load_version(name, version) if version else store.load(name)
    except SkillNotFound as exc:
        console.print(f"[red]{escape(str(exc))}[/red]")
        raise typer.Exit(1)
    except SkillError as exc:
        console.print(f"[yellow]malformed: {escape(str(exc))}[/yellow]")
        try:
            raw = store.skill_path(name).read_text(encoding="utf-8")
        except (OSError, SkillError) as read_exc:
            console.print(f"[red]{escape(str(read_exc))}[/red]")
            raise typer.Exit(1)
        console.print(raw, markup=False, highlight=False)
        raise typer.Exit(1)
    console.print(render(skill), markup=False, highlight=False)


@skills_app.command("edit")
def skills_edit(name: str = typer.Argument(..., help="Skill name.")) -> None:
    """Edit a skill in $EDITOR, review the diff, save as a new version."""
    from atlas.skills.model import SkillError, SkillNotFound, parse, render
    from atlas.skills.store import SkillStore

    store = SkillStore(load_settings())
    try:
        raw = store.skill_path(name).read_text(encoding="utf-8")
    except SkillNotFound as exc:
        console.print(f"[red]{escape(str(exc))}[/red]")
        raise typer.Exit(1)
    except (OSError, SkillError) as exc:
        console.print(f"[red]{escape(str(exc))}[/red]")
        raise typer.Exit(1)
    try:
        base = render(store.load(name))
    except SkillError:
        base = raw  # malformed file: edit the raw text to repair it
    edited = _edit_text(base)
    if edited is None:
        raise typer.Exit(1)
    if edited == base:
        console.print("No changes.")
        return
    try:
        skill = parse(edited)
        store.validate_for_save(skill)
    except SkillError as exc:
        console.print(f"[red]invalid: {escape(str(exc))}[/red]")
        raise typer.Exit(1)
    if skill.name != name:
        console.print(
            f"[red]renaming via edit is not supported "
            f"(file is {name!r}, edited name is {skill.name!r})[/red]"
        )
        raise typer.Exit(1)
    skill.version = store.next_version(name)
    new = render(skill)
    diff = _skill_diff(base, new, name, skill.version)
    if not diff.strip():
        console.print("No changes.")
        return
    console.print(Panel(Text(diff), title="Diff", border_style="cyan"))
    if not typer.confirm("Save as a new version?", default=False):
        console.print("Not saved.")
        return
    saved = store.save(skill)
    console.print(f"[green]saved[/green] {name} v{saved}")


def _parse_cli_value(text: str):
    lowered = text.lower()
    if lowered in {"true", "false"}:
        return lowered == "true"
    try:
        return int(text)
    except ValueError:
        pass
    try:
        return float(text)
    except ValueError:
        return text


@skills_app.command("test")
def skills_test(
    name: str = typer.Argument(..., help="Skill name."),
    inputs: list[str] = typer.Option(
        [], "--input", "-i", help="Skill input as k=v (repeatable)."
    ),
) -> None:
    """Run a skill once in a fresh session with interactive confirmations."""
    from atlas.skills.model import SkillError
    from atlas.skills.store import SkillStore

    values: dict = {}
    for item in inputs:
        if "=" not in item:
            console.print(f"[red]each --input must be k=v, got {item!r}[/red]")
            raise typer.Exit(2)
        key, text = item.split("=", 1)
        values[key] = _parse_cli_value(text)
    try:
        settings, client, store = _build(None, None)
    except ProviderError as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(1)
    try:
        SkillStore(settings).load(name)
    except SkillError as exc:
        console.print(f"[red]{escape(str(exc))}[/red]")
        raise typer.Exit(1)
    agent = Agent(
        client,
        settings,
        store,
        all_tools(),
        echo=lambda s: console.print(f"[dim]{escape(s)}[/dim]"),
        confirm_fn=_confirm,
    )
    agent.new_session()
    try:
        reply = agent.run_triggered_skill(f"test skill {name}", name, values)
    except ModelError as exc:
        console.print(sanitize(exc.message), style="red", markup=False, highlight=False)
        raise typer.Exit(1)
    except httpx.HTTPError as exc:
        console.print(f"request failed: {sanitize(str(exc))}", style="red", markup=False, highlight=False)
        raise typer.Exit(1)
    except Exception as exc:  # noqa: BLE001 - categorical output only
        logging.getLogger(__name__).error("Model command failed: %s", type(exc).__name__)
        console.print(GENERIC_ERROR_MESSAGE, style="red", markup=False, highlight=False)
        raise typer.Exit(1) from None
    agent.end_session()
    console.print(Markdown(reply or "(no reply)"))


@skills_app.command("record")
def skills_record(
    name: str = typer.Argument(..., help="Skill name."),
    session: str = typer.Option(
        None, "--session", help="Session to record (default: the most recent)."
    ),
    description: str = typer.Option(
        None, "--description", help="One-line skill description."
    ),
    last: int = typer.Option(
        None, "--last", help="Only the last N user turns of the session."
    ),
) -> None:
    """Record a session's successful tool calls as a skill, review it, save it."""
    from atlas.agent.session import SessionStore
    from atlas.skills.model import SkillError, parse, render
    from atlas.skills.record import build_from_session, take_last_turns
    from atlas.skills.store import SkillStore

    settings = load_settings()
    store = SessionStore(settings.db_path)
    sid = session or store.latest()
    if sid is None:
        console.print("[yellow]No chat sessions yet — nothing to record.[/yellow]")
        raise typer.Exit(1)
    messages = store.load(sid)
    if not messages:
        console.print(f"[yellow]Session {sid} has no messages — nothing to record.[/yellow]")
        raise typer.Exit(1)
    if last is not None:
        if last < 1:
            console.print("[red]--last must be at least 1.[/red]")
            raise typer.Exit(2)
        messages = take_last_turns(messages, last)
    try:
        skill = build_from_session(
            messages,
            name,
            description or f"Recorded from session {sid}",
            all_tools(),
        )
    except SkillError as exc:
        console.print(f"[red]cannot record {name}: {escape(str(exc))}[/red]")
        raise typer.Exit(1)

    skill_store = SkillStore(settings)
    try:
        skill_store.validate_for_save(skill)
    except SkillError as exc:
        console.print(f"[red]invalid: {escape(str(exc))}[/red]")
        raise typer.Exit(1)

    def preview_for(proposal) -> tuple[str, str]:
        """The (full SKILL.md, shown preview) pair: a diff when updating."""
        try:
            current = render(skill_store.load(proposal.name))
        except SkillError:
            current = None
        proposal.version = skill_store.next_version(proposal.name)
        full = render(proposal)
        if current is None:
            return full, full
        diff = _skill_diff(current, full, proposal.name, proposal.version)
        return full, diff if diff.strip() else full

    full, preview = preview_for(skill)
    while True:
        console.print(
            Panel(Text(preview), title=f"Recorded skill: {name}", border_style="cyan")
        )
        choice = (
            typer.prompt("Save this skill? [y/n/edit]", default="y").strip().lower()
        )
        if choice in {"y", "yes"}:
            saved = skill_store.save(skill)
            console.print(f"[green]saved[/green] {name} v{saved}")
            return
        if choice in {"n", "no"}:
            console.print("Not saved.")
            return
        if choice in {"e", "edit"}:
            edited = _edit_text(full)
            if edited is None:
                continue
            try:
                revised = parse(edited)
                skill_store.validate_for_save(revised)
            except SkillError as exc:
                console.print(f"[red]still invalid: {escape(str(exc))}[/red]")
                continue
            if revised.name != name:
                console.print(
                    "[red]renaming here is not supported "
                    f"(recording {name!r}, edited name is {revised.name!r})[/red]"
                )
                continue
            skill = revised
            full, preview = preview_for(skill)
            console.print(
                "[green]re-validated[/green] — review the edited proposal below."
            )
            continue
        console.print("Answer y, n or edit.")


def _set_skill_enabled(name: str, enabled: bool) -> None:
    from atlas.skills.model import SkillError, SkillNotFound
    from atlas.skills.store import SkillStore

    store = SkillStore(load_settings())
    try:
        exists = store.skill_path(name).is_file()
    except SkillNotFound:
        exists = False
    except SkillError as exc:
        console.print(f"[red]{escape(str(exc))}[/red]")
        raise typer.Exit(1)
    if not exists:
        console.print(f"[red]no such skill: {name}[/red]")
        raise typer.Exit(1)
    store.set_enabled(name, enabled)
    console.print(f"[green]{'enabled' if enabled else 'disabled'}[/green] {name}")


@skills_app.command("enable")
def skills_enable(name: str = typer.Argument(..., help="Skill name.")) -> None:
    """Enable a skill."""
    _set_skill_enabled(name, True)


@skills_app.command("disable")
def skills_disable(name: str = typer.Argument(..., help="Skill name.")) -> None:
    """Disable a skill (it stays on disk with its history)."""
    _set_skill_enabled(name, False)


@skills_app.command("rollback")
def skills_rollback(
    name: str = typer.Argument(..., help="Skill name."),
    version: int = typer.Argument(..., help="Version to roll back to."),
) -> None:
    """Show the diff against a past version, confirm, re-save it as new."""
    from atlas.skills.model import SkillError, SkillNotFound, render
    from atlas.skills.store import SkillStore

    store = SkillStore(load_settings())
    try:
        old = store.load_version(name, version)
    except (SkillNotFound, SkillError) as exc:
        console.print(f"[red]{escape(str(exc))}[/red]")
        raise typer.Exit(1)
    try:
        base = render(store.load(name))
    except SkillError as exc:
        console.print(f"[red]current file is malformed: {escape(str(exc))}[/red]")
        raise typer.Exit(1)
    old.version = store.next_version(name)
    new = render(old)
    diff = _skill_diff(base, new, name, old.version)
    if not diff.strip():
        console.print("Already at that version — nothing to do.")
        return
    console.print(
        Panel(Text(diff), title=f"Rollback {name} to v{version}", border_style="cyan")
    )
    if not typer.confirm(f"Roll back {name} to v{version}?", default=False):
        console.print("Not rolled back.")
        return
    saved = store.rollback(name, version)
    console.print(f"[green]rolled back[/green] {name} to v{version} (now v{saved})")


@secrets_app.command("set")
def secrets_set(
    name: str = typer.Argument(..., help="Secret name, e.g. OPENAI_API_KEY."),
    value: str = typer.Option(None, "--value", help="Omit to be prompted (hidden input)."),
) -> None:
    """Store a secret in the OS keyring."""
    if value is None:
        value = typer.prompt(f"Value for {name}", hide_input=True, confirmation_prompt=False)
    try:
        set_secret(name, value)
    except RuntimeError as exc:
        console.print(f"[red]{escape(str(exc))}[/red]")
        raise typer.Exit(1)
    console.print(f"[green]stored[/green] {name} in the OS keyring")


@secrets_app.command("list")
def secrets_list() -> None:
    """List known secret names and their source (keyring/env/unset) — never a value."""
    settings = load_settings()
    table = Table(title="Secrets")
    table.add_column("name")
    table.add_column("source")
    for name in _known_secret_names(settings):
        table.add_row(name, source_of(name) or "[dim]unset[/dim]")
    console.print(table)


@app.command()
def telegram() -> None:
    """Run the Telegram bot (needs Telegram config + a bot token)."""
    settings = load_settings()
    from atlas.interfaces.telegram import run_telegram, validate_telegram

    problem = validate_telegram(settings)
    if problem:
        console.print(f"[red]{escape(problem)}[/red]")
        raise typer.Exit(1)
    console.print("[bold]Atlas Telegram bot[/bold] running — Ctrl-C to stop.")
    try:
        run_telegram(settings)
    except KeyboardInterrupt:
        console.print("\n[dim]stopped[/dim]")
    except ProviderError as exc:
        console.print(f"[red]{escape(str(exc))}[/red]")
        raise typer.Exit(1)


def _job_source(job: dict) -> str:
    """What a job runs: its skill and inputs, or its instruction."""
    if job["skill"] is not None:
        inputs = " ".join(f"{k}={v}" for k, v in (job["inputs"] or {}).items())
        return f"skill {job['skill']}" + (f" ({inputs})" if inputs else "")
    return str(job["instruction"] or "")


@jobs_app.command("list")
def jobs_list() -> None:
    """List scheduled jobs: schedule, enabled state, skill + inputs or instruction."""
    from atlas.scheduler import describe_job

    jobs = [describe_job(job) for job in load_settings().jobs]
    if not jobs:
        console.print("No scheduled jobs. Add a [[jobs]] entry in config.toml.")
        return
    table = Table(title="Scheduled jobs")
    table.add_column("name")
    table.add_column("cron")
    table.add_column("enabled")
    table.add_column("runs")
    for job in jobs:
        table.add_row(
            job["name"],
            job["cron"],
            "yes" if job["enabled"] else "no",
            _job_source(job),
        )
    console.print(table)


@app.command()
def schedule() -> None:
    """Run scheduled jobs and the heartbeat (blocks)."""
    settings = load_settings()
    from atlas.scheduler import run_scheduler

    if not any(j.enabled for j in settings.jobs) and not settings.heartbeat.enabled:
        console.print(
            "[yellow]Nothing scheduled — add a jobs entry or enable heartbeat in config.toml.[/yellow]"
        )
        raise typer.Exit(1)
    console.print("[bold]Atlas scheduler[/bold] running — Ctrl-C to stop.")
    try:
        run_scheduler(settings)
    except KeyboardInterrupt:
        console.print("\n[dim]stopped[/dim]")
    except (ProviderError, ValueError) as exc:
        console.print(f"[red]{escape(str(exc))}[/red]")
        raise typer.Exit(1)


@app.command()
def voice() -> None:
    """Push-to-talk voice loop (record → transcribe → act → speak)."""
    settings = load_settings()
    from atlas.interfaces.voice import run_voice

    console.print("[bold]Atlas voice[/bold] — Ctrl-C to quit.")
    try:
        run_voice(settings)
    except KeyboardInterrupt:
        console.print("\n[dim]bye[/dim]")
    except (ProviderError, RuntimeError) as exc:
        console.print(f"[red]{escape(str(exc))}[/red]")
        raise typer.Exit(1)


@app.command()
def web(
    host: str = typer.Option(None, help="Bind host (default 127.0.0.1)."),
    port: int = typer.Option(None, help="Bind port (default 8765)."),
    print_login: bool = typer.Option(False, help="Print the login URL."),
    rotate_token: bool = typer.Option(False, help="Replace the web token."),
) -> None:
    """Serve the local web cockpit (loopback by default)."""
    settings = load_settings()
    if host:
        settings.web.host = host
    if port:
        settings.web.port = port
    from atlas.interfaces.web import run_web

    def announce_listening(bound_port: int) -> None:
        # Only printed once the socket is actually bound (F4): a failed bind
        # (F3) never shows a banner implying the server is up.
        console.print(
            f"[bold]Atlas web[/bold] → http://{settings.web.host}:{bound_port}  "
            "[dim](Ctrl-C to stop)[/dim]"
        )

    try:
        run_web(
            settings,
            print_login=print_login,
            rotate_token=rotate_token,
            on_listening=None if print_login else announce_listening,
        )
    except KeyboardInterrupt:
        console.print("\n[dim]stopped[/dim]")
    except (ProviderError, RuntimeError) as exc:
        console.print(f"[red]{escape(str(exc))}[/red]")
        raise typer.Exit(1)


@app.command()
def maintain_memory(
    days: int = typer.Option(7, help="Days of daily notes to distill."),
    dry_run: bool = typer.Option(False, help="Print the diff instead of writing."),
    yes: bool = typer.Option(
        False, "--yes", help="Apply without asking (for scripted use)."
    ),
    unattended: bool = typer.Option(
        False,
        "--unattended",
        help="Write MEMORY.proposed.md and raise a job approval instead of asking.",
    ),
) -> None:
    """Distill recent daily notes into MEMORY.md, after showing the diff."""
    settings = load_settings()
    from atlas.memory_maintenance import (
        MemoryProposalError,
        distill,
        prepare_proposal,
        proposal_diff,
        propose_unattended,
        save,
    )

    try:
        # K6: use the configured setting (unset means unsent, F2's rule),
        # instead of hard-coding 0.2.
        client = build_client(settings.provider, settings.model, temperature=settings.temperature)
    except ProviderError as exc:
        console.print(f"[red]{escape(str(exc))}[/red]")
        raise typer.Exit(1)
    try:
        text = distill(client, settings, days)
    except ModelError as exc:
        console.print(sanitize(exc.message), style="red", markup=False, highlight=False)
        raise typer.Exit(1)
    except httpx.HTTPError as exc:
        console.print(f"request failed: {sanitize(str(exc))}", style="red", markup=False, highlight=False)
        raise typer.Exit(1)
    except Exception as exc:  # noqa: BLE001 - categorical output only
        logging.getLogger(__name__).error("Model command failed: %s", type(exc).__name__)
        console.print(GENERIC_ERROR_MESSAGE, style="red", markup=False, highlight=False)
        raise typer.Exit(1) from None
    if not text:
        console.print("[yellow]No recent notes to distill.[/yellow]")
        raise typer.Exit(0)
    try:
        proposal = prepare_proposal(text)
    except MemoryProposalError as exc:
        console.print(f"[red]invalid proposal: {escape(str(exc))} — nothing written[/red]")
        raise typer.Exit(1)
    memory = settings.memory_file
    current = (
        memory.read_text(encoding="utf-8", errors="ignore") if memory.exists() else ""
    )
    if current == proposal:
        console.print("no changes")
        return
    diff = proposal_diff(current, proposal)
    shown = diff if diff.strip() else "(identical except the trailing newline)"
    # --dry-run wins over --unattended: print the diff and write/queue nothing.
    if dry_run:
        console.print(shown, markup=False, highlight=False)
        return
    if unattended:
        try:
            approval_id = propose_unattended(settings, proposal)
        except (MemoryProposalError, OSError) as exc:
            console.print(f"[red]cannot stage the proposal: {escape(str(exc))}[/red]")
            raise typer.Exit(1)
        console.print(
            "Proposal written to MEMORY.proposed.md — "
            f"approval requested: {approval_id}"
        )
        console.print(shown, markup=False, highlight=False)
        return
    console.print(shown, markup=False, highlight=False)
    if not yes and not typer.confirm("Update MEMORY.md?", default=False):
        console.print("Not updated.")
        return
    path = save(settings, proposal)
    console.print(f"[green]Updated[/green] {path}")


@approvals_app.command("list")
def approvals_list() -> None:
    """List pending scheduled-job approvals."""
    from atlas.job_approvals import list_pending

    pending = list_pending(load_settings())
    if not pending:
        console.print("No pending approvals.")
        return
    table = Table(title="Pending approvals")
    table.add_column("id")
    table.add_column("tool")
    table.add_column("reason")
    table.add_column("created")
    for record in pending:
        table.add_row(
            str(record.get("id")),
            str(record.get("tool")),
            str(record.get("reason", "")),
            str(record.get("created", "")),
        )
    console.print(table)


def _resolve_job_approval(approval_id: str, decision: str) -> None:
    from atlas.job_approvals import get
    from atlas.memory_maintenance import resolve_proposal_approval

    settings = load_settings()
    resolved, refusal = resolve_proposal_approval(settings, approval_id, decision)
    if not resolved:
        console.print(f"[red]No pending approval with id {approval_id}.[/red]")
        raise typer.Exit(1)
    if refusal is not None:
        console.print(f"[red]not applied: {escape(refusal)}[/red]")
        raise typer.Exit(1)
    record = get(settings, approval_id) or {}
    if record.get("kind") == "memory_proposal":
        detail = "MEMORY.md updated" if decision == "allow" else "proposal discarded"
        console.print(
            f"[green]{'Approved' if decision == 'allow' else 'Denied'}[/green] "
            f"{approval_id} ({detail})"
        )
    else:
        console.print(f"[green]{'Approved' if decision == 'allow' else 'Denied'}[/green] {approval_id}")


@approvals_app.command("allow")
def approvals_allow(approval_id: str) -> None:
    """Approve a scheduled-job request."""
    _resolve_job_approval(approval_id, "allow")


@approvals_app.command("deny")
def approvals_deny(approval_id: str) -> None:
    """Deny a scheduled-job request."""
    _resolve_job_approval(approval_id, "deny")


@approvals_app.command("show")
def approvals_show(approval_id: str) -> None:
    """Show one job approval in full, including its untruncated preview."""
    from atlas.job_approvals import get

    record = get(load_settings(), approval_id)
    if record is None:
        console.print(f"[red]No approval with id {approval_id}.[/red]")
        raise typer.Exit(1)
    console.print(f"[bold]{record.get('tool')}[/bold] ({record.get('status')})")
    if record.get("reason"):
        console.print(f"reason: {record.get('reason')}")
    console.print(f"created: {record.get('created', '')}")
    if record.get("preview"):
        console.print(
            Panel(Text(record["preview"]), title="Preview", border_style="cyan")
        )


@app.command()
def triage(
    report: str = typer.Argument(None, help="Report text (omit to use --file or stdin)."),
    file: Path = typer.Option(None, "--file", "-f", help="Read the report from a file."),
    target: str = typer.Option(None, "--target", help="Override the target."),
) -> None:
    """Triage a bug-bounty report (readiness, severity, escalation)."""
    from atlas.triage import triage as run_triage

    if file is not None:
        text = file.read_text(encoding="utf-8")
    elif report:
        text = report
    elif not sys.stdin.isatty():
        text = sys.stdin.read()
    else:
        console.print("Provide a report argument, --file, or pipe it on stdin.")
        raise typer.Exit(2)
    if not text.strip():
        console.print("[red]Empty report.[/red]")
        raise typer.Exit(2)

    settings = load_settings()
    try:
        # K6: use the configured setting (unset means unsent, F2's rule),
        # instead of hard-coding 0.2.
        client = build_client(settings.provider, settings.model, temperature=settings.temperature)
    except ProviderError as exc:
        console.print(f"[red]{escape(str(exc))}[/red]")
        raise typer.Exit(1)
    try:
        result = run_triage(client, text, target)
    except ModelError as exc:
        console.print(sanitize(exc.message), style="red", markup=False, highlight=False)
        raise typer.Exit(1)
    except httpx.HTTPError as exc:
        console.print(f"request failed: {sanitize(str(exc))}", style="red", markup=False, highlight=False)
        raise typer.Exit(1)
    except Exception as exc:  # noqa: BLE001 - categorical output only
        logging.getLogger(__name__).error("Model command failed: %s", type(exc).__name__)
        console.print(GENERIC_ERROR_MESSAGE, style="red", markup=False, highlight=False)
        raise typer.Exit(1) from None
    console.print(Markdown(result or "(no output)"))


@app.command()
def doctor() -> None:
    """Check configuration, providers, and local backends."""
    settings = load_settings()
    cfg = find_config_file()
    console.print(f"config file : [cyan]{cfg or '(none — using defaults)'}[/cyan]")
    console.print(f"provider    : [cyan]{settings.provider}[/cyan]")
    console.print(f"model       : [cyan]{settings.model}[/cyan]")
    temp_display = "default" if settings.temperature is None else str(settings.temperature)
    console.print(f"temperature : [cyan]{temp_display}[/cyan]")
    console.print(f"workspace   : [cyan]{settings.workspace}[/cyan]")
    from atlas.config import old_workspace_notice
    from atlas.safety.policy import deny_path_containing

    denied = deny_path_containing(settings.workspace, settings)
    if denied is not None:
        console.print(
            f"[yellow]warning[/yellow] workspace is inside a deny path ({denied}); "
            "file and shell tools will refuse it",
            markup=True,
            highlight=False,
        )
    notice = old_workspace_notice(settings.workspace)
    if notice is not None:
        console.print(f"[yellow]warning[/yellow] {notice.removeprefix('atlas: ')}", highlight=False)
    console.print(f"policy mode : [cyan]{settings.policy.mode}[/cyan]")
    console.print(f"allowed roots: {', '.join(str(p) for p in settings.allowed_roots())}")
    console.print(
        f"deny paths  : {', '.join(str(p) for p in settings.policy.effective_deny_paths()) or '(none)'}"
    )

    from atlas.skills.store import SkillStore

    store = SkillStore(settings)
    try:
        found_skills = store.list_skills()
    except OSError:
        found_skills = []
    try:
        state_error = store.state_error()
    except OSError:
        state_error = "corrupt skills.json: cannot be read"
    malformed = [s for s in found_skills if s.error is not None]
    enabled = sum(1 for s in found_skills if s.enabled and s.error is None)
    console.print(
        f"\nskills      : [cyan]{len(found_skills)} taught ({enabled} enabled)[/cyan]"
    )
    if state_error is not None:
        console.print(f"  [red]state:[/red] {escape(state_error)}")
    for skill in malformed:
        console.print(
            f"  [yellow]malformed {skill.name}/SKILL.md:[/yellow] "
            f"{escape(skill.error or '')}"
        )

    from atlas.scheduler import describe_job

    scheduled = [describe_job(job) for job in settings.jobs]
    if scheduled:
        console.print("\n[bold]Scheduled jobs[/bold]")
        for job in scheduled:
            state = "" if job["enabled"] else " [dim](disabled)[/dim]"
            console.print(
                f"  {job['name']}  {job['cron']}{state}\n"
                f"    → {escape(_job_source(job))}"
            )

    console.print("\n[bold]Providers[/bold]")
    for name, spec in PROVIDERS.items():
        env = spec.get("api_key_env")
        if env:
            src = source_of(env)
            mark = f"[green]key set ({src})[/green]" if src else f"[yellow]needs {env}[/yellow]"
        else:
            mark = "[green]no key needed[/green]"
        console.print(f"  {name:<10} {mark}")

    from atlas.safety.scope import legacy_scope_in_use, scope_file

    legacy_scope = legacy_scope_in_use(settings)
    if legacy_scope is not None:
        console.print(
            f"scope file  : [yellow]{legacy_scope} (legacy — move it to "
            f"{scope_file(settings)})[/yellow]"
        )
    else:
        console.print(f"scope file  : [cyan]{scope_file(settings)}[/cyan]")

    env_file = default_config_dir() / ".env"
    if env_file.exists() and os.name != "nt" and (env_file.stat().st_mode & 0o077):
        console.print(
            f"[yellow]warning[/yellow] {env_file} is group/world-readable "
            f"(run: chmod 600 {env_file})"
        )

    console.print("\n[bold]Ollama[/bold]")
    try:
        resp = httpx.get("http://localhost:11434/api/tags", timeout=2.0)
        resp.raise_for_status()
        models = [m["name"] for m in resp.json().get("models", [])]
        if models:
            for m in models:
                console.print(f"  [green]✓[/green] {m}")
        else:
            console.print("  [yellow]reachable but no models pulled[/yellow] (try: ollama pull llama3.1)")
    except httpx.HTTPError as exc:
        console.print(f"  [yellow]not reachable[/yellow] ({exc})")


def _confirm(question: str) -> bool:
    if not sys.stdin.isatty():
        console.print(f"[yellow]no terminal to confirm — skipping:[/yellow] {question}")
        return False
    # A TTY prompt goes straight to the terminal, past the console's redaction.
    return typer.confirm(redact_secrets(question), default=False)


def _safe_console_streams() -> None:
    """Never crash on a character the console can't encode.

    Piped or redirected output on Windows uses the legacy code page (often cp1252),
    which can't encode characters like an arrow or a check mark, and printing one
    raised UnicodeEncodeError. Keep the stream's encoding, but replace what it can't
    show with '?'.
    """
    for stream in (sys.stdout, sys.stderr):
        encoding = (getattr(stream, "encoding", None) or "").lower().replace("_", "-")
        if encoding in ("utf-8", "utf8") or not hasattr(stream, "reconfigure"):
            continue
        try:
            stream.reconfigure(errors="replace")
        except (ValueError, OSError):  # a stream that can't be reconfigured
            pass


def main() -> None:
    from atlas.tools.shell import set_stream_sink

    _safe_console_streams()
    install_log_redaction()

    set_stream_sink(lambda line: console.print(line, markup=False, highlight=False))
    app()


if __name__ == "__main__":
    main()
