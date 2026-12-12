from __future__ import annotations
from atlas.providers.errors import (
    displayed_secret_spans, install_log_redaction, redact_secrets,
)

import copy
from contextlib import contextmanager, nullcontext
import difflib
import io
import json
import os
import shlex
import re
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
from atlas.tools.streaming import StreamRedactor  # noqa: F401  (moved; kept importable here)
from atlas.agent import Agent
from atlas.agent.session import SessionStore
from atlas.config import default_config_dir, find_config_file, load_settings
from atlas.providers import PROVIDERS, ModelError, ProviderError, build_client
from atlas.providers.errors import report_unexpected, sanitize
from atlas.secrets import get_secret, set_secret, source_of, _known_secret_names
from atlas.tools import all_tools, tool_reason
from atlas.lifecycle.suspension import Suspended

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
    """A console that never shows a secret: masking happens inside Rich's own output path.

    Rich renders everything (print, log, prompts, live displays, Typer's panels) into a
    buffer of segments, already laid out for this console: its width, encoding (ASCII
    borders on an ASCII stream), theme, styles and settings. Just before that buffer is
    written, recorded or captured, ``_mask_buffer`` finds every secret in the joined text
    of the segments (``displayed_secret_spans``: registered secrets across wraps, borders
    and markup; fragments of them; strong-prefixed keys and JWTs) and in hyperlink
    targets, and replaces only those characters with ``*``. Output without a secret is
    exactly what plain Rich prints.
    """

    def _mask_buffer(self) -> None:
        buffer = self._buffer
        if not buffer:
            return
        texts = ["" if segment.control else segment.text for segment in buffer]
        spans = displayed_secret_spans("".join(texts))
        has_links = any(segment.style is not None and segment.style.link for segment in buffer)
        if not spans and not has_links:
            return
        masked, pos, k = [], 0, 0
        for segment, text in zip(buffer, texts):
            start, end = pos, pos + len(text)
            pos = end
            value, style = segment.text, segment.style
            while k < len(spans) and spans[k][1] <= start:
                k += 1
            if text and k < len(spans) and spans[k][0] < end:
                chars, j = list(value), k
                while j < len(spans) and spans[j][0] < end:
                    for i in range(max(spans[j][0], start), min(spans[j][1], end)):
                        chars[i - start] = "*"
                    j += 1
                value = "".join(chars)
            if style is not None and style.link:
                link = style.link
                link_spans = displayed_secret_spans(link)
                safe_link = redact_secrets(link)
                if link_spans:
                    chars = list(safe_link)
                    for a, b in link_spans:
                        chars[a:b] = "*" * (b - a)
                    safe_link = "".join(chars)
                if safe_link != link:
                    style = style.update_link(safe_link)
            masked.append(Segment(value, style, segment.control))
        buffer[:] = masked

    def _write_buffer(self) -> None:
        if self._buffer_index == 0:
            self._mask_buffer()
        super()._write_buffer()

    def end_capture(self) -> str:
        self._mask_buffer()
        return super().end_capture()


def _print_live(stream: str, line: str) -> None:
    """A command's output as it runs, for the interactive commands.

    Each line was already held back while it could be the start of a secret, and masked
    (``LiveOutput``); the console masks once more as it prints.
    """
    console.print(line, markup=False, highlight=False)


class _LenientSecretSafeConsole(SecretSafeConsole):
    """For Typer's own help and error panels (the same buffer masking)."""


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
service_app = typer.Typer(help="Run Atlas in the background, starting at login.")
app.add_typer(service_app, name="service")
phone_app = typer.Typer(help="Reach Atlas from your phone over your private network.")
app.add_typer(phone_app, name="phone")
records_app = typer.Typer(help="Manage retained offboarding records and purge expired ones.")
app.add_typer(records_app, name="records")
emp_app = typer.Typer(help="Manage isolated Atlas employees (owner only).")
app.add_typer(emp_app, name="emp")
pack_app = typer.Typer(help="Sign, verify and compare employee role packs (owner only).")
emp_app.add_typer(pack_app, name="pack")


@pack_app.command("sign")
def emp_pack_sign_cmd(
    pack_dir: Path = typer.Argument(..., help="Role pack folder, e.g. role-packs/juno."),
    version: str = typer.Option(..., "--version", help="Pack version to record in pack.toml."),
    key_id: str | None = typer.Option(None, "--key-id", help="Owner signing key ID."),
    base_dir: Path = typer.Option(Path("/Library/Atlas"), "--base-dir", help="Atlas root directory."),
) -> None:
    """List every file's SHA-256 in pack.toml and sign it with the owner key (pack.sig)."""
    from atlas.employees.cli_ops import emp_pack_sign

    try:
        out = emp_pack_sign(pack_dir=pack_dir, version=version, key_id=key_id, base_dir=base_dir)
    except Exception as exc:  # noqa: BLE001
        console.print(f"[red]{redact_secrets(str(exc))}[/red]")
        raise typer.Exit(1)
    typer.echo(json.dumps(out, indent=2))


@pack_app.command("verify")
def emp_pack_verify_cmd(
    pack_dir: Path = typer.Argument(..., help="Signed role pack folder."),
    expect: str | None = typer.Option(None, "--expect", help="Manifest SHA-256 the pack must have."),
    base_dir: Path = typer.Option(Path("/Library/Atlas"), "--base-dir", help="Atlas root directory."),
    installed: bool | None = typer.Option(
        None,
        "--installed/--source",
        help="Use the stricter rules for a pack installed in an employee's control folder. "
        "By default a folder named control/role-pack is checked as installed, anything else as a source pack.",
    ),
) -> None:
    """Check a signed pack as an employee's runtime would (installed packs) or as signing would (source packs)."""
    from atlas.employees.cli_ops import emp_pack_verify

    try:
        out = emp_pack_verify(pack_dir=pack_dir, base_dir=base_dir, expected_manifest_sha256=expect,
                              installed=installed)
    except Exception as exc:  # noqa: BLE001
        console.print(f"[red]{redact_secrets(str(exc))}[/red]")
        raise typer.Exit(1)
    typer.echo(json.dumps(out, indent=2))


@pack_app.command("diff")
def emp_pack_diff_cmd(
    old_dir: Path = typer.Argument(..., help="Current pack folder."),
    new_dir: Path = typer.Argument(..., help="Proposed pack folder."),
) -> None:
    """Show which files a new pack version adds, removes or changes, before you sign it."""
    from atlas.employees.cli_ops import emp_pack_diff

    try:
        out = emp_pack_diff(old_dir=old_dir, new_dir=new_dir)
    except Exception as exc:  # noqa: BLE001
        console.print(f"[red]{redact_secrets(str(exc))}[/red]")
        raise typer.Exit(1)
    typer.echo(json.dumps(out, indent=2))
from atlas.fieldtest.cli import app as fieldtest_app

app.add_typer(fieldtest_app, name="fieldtest")


@emp_app.command("status")
def emp_status_cmd(
    name: str = typer.Argument(..., help="Employee slug."),
    base_dir: Path = typer.Option(Path("/Library/Atlas"), help="Atlas root directory."),
) -> None:
    """Show owner-verified employee hire, decision, and runtime status."""
    from atlas.employees.cli_ops import emp_status

    try:
        info = emp_status(employee=name, base_dir=base_dir)
    except Exception as exc:  # noqa: BLE001
        console.print(f"[red]{redact_secrets(str(exc))}[/red]")
        raise typer.Exit(1)
    typer.echo(redact_secrets(json.dumps(info, indent=2, default=str)))


@emp_app.command("summary")
def emp_summary_cmd(
    name: str = typer.Argument(..., help="Employee slug."),
    base_dir: Path = typer.Option(Path("/Library/Atlas"), "--base-dir", help="Atlas root directory."),
    hours: int = typer.Option(24, "--hours", help="Summary lookback window in hours."),
    json_output: bool = typer.Option(False, "--json", help="Print structured JSON summary."),
) -> None:
    """Print an owner-record-built daily summary (never reads untrusted outside text)."""
    from atlas.employees.cli_ops import emp_summary

    try:
        out = emp_summary(employee=name, base_dir=base_dir, hours=hours)
    except Exception as exc:  # noqa: BLE001
        console.print(f"[red]{redact_secrets(str(exc))}[/red]")
        raise typer.Exit(1)
    if json_output:
        payload = {k: v for k, v in out.items() if k != "text"}
        typer.echo(redact_secrets(json.dumps(payload, indent=2)))
    else:
        typer.echo(redact_secrets(str(out["text"])))


@emp_app.command("open")
def emp_open_cmd(
    name: str = typer.Argument(..., help="Employee slug."),
    base_dir: Path = typer.Option(Path("/Library/Atlas"), help="Atlas root directory."),
) -> None:
    """Print the owner-accessible employee work folder path."""
    from atlas.employees.cli_ops import emp_open

    try:
        work_dir = emp_open(employee=name, base_dir=base_dir)
    except Exception as exc:  # noqa: BLE001
        console.print(f"[red]{redact_secrets(str(exc))}[/red]")
        raise typer.Exit(1)
    typer.echo(str(work_dir))


@emp_app.command("hire")
def emp_hire_cmd(
    name: str = typer.Argument(..., help="Employee slug."),
    client: str = typer.Option(..., "--client", help="Client identifier."),
    role: str = typer.Option("swe", "--role", help="Role template identifier."),
    listed_person: list[int] = typer.Option([], "--listed-person", help="Numeric user ID allowed to assign work."),
    target: list[str] = typer.Option([], "--target", help="Approved repo or URL target."),
    days: int = typer.Option(30, "--days", help="Hire validity window in days."),
    key_id: str | None = typer.Option(None, "--key-id", help="Owner signing key ID."),
    base_dir: Path = typer.Option(Path("/Library/Atlas"), "--base-dir", help="Atlas root directory."),
    report: bool = typer.Option(False, "--report", help="Also build and write provisioning report."),
    role_pack: Path | None = typer.Option(None, "--role-pack", help="Role pack folder to sign and install (default: role-packs/juno)."),
) -> None:
    """Compile employee role settings, sign the role pack, and sign the initial hire record."""
    from atlas.employees.cli_ops import emp_hire

    try:
        out = emp_hire(
            employee=name,
            client=client,
            role=role,
            listed_people=tuple(listed_person),
            targets=tuple(target),
            duration_days=days,
            key_id=key_id,
            base_dir=base_dir,
            apply_provisioning_report=report,
            role_pack_source=role_pack,
        )
    except Exception as exc:  # noqa: BLE001
        console.print(f"[red]{redact_secrets(str(exc))}[/red]")
        raise typer.Exit(1)
    typer.echo(redact_secrets(json.dumps(out, indent=2, default=str)))


@emp_app.command("suspend")
def emp_suspend_cmd(
    name: str = typer.Argument(..., help="Employee slug."),
    reason: str = typer.Option("Owner suspended employee via CLI", "--reason", help="Suspension reason."),
    key_id: str | None = typer.Option(None, "--key-id", help="Owner signing key ID."),
    base_dir: Path = typer.Option(Path("/Library/Atlas"), "--base-dir", help="Atlas root directory."),
) -> None:
    """Suspend an employee immediately (signed L1 record)."""
    from atlas.employees.cli_ops import emp_suspend

    try:
        out = emp_suspend(employee=name, reason=reason, key_id=key_id, base_dir=base_dir)
    except Exception as exc:  # noqa: BLE001
        console.print(f"[red]{redact_secrets(str(exc))}[/red]")
        raise typer.Exit(1)
    typer.echo(redact_secrets(json.dumps(out, indent=2, default=str)))


@emp_app.command("resume")
def emp_resume_cmd(
    name: str = typer.Argument(..., help="Employee slug."),
    reason: str = typer.Option(..., "--reason", help="Why the employee is resuming."),
    ttl_seconds: int = typer.Option(3600, "--ttl-seconds", "--seconds", help="Resume decision window in seconds (max 3600)."),
    key_id: str | None = typer.Option(None, "--key-id", help="Owner signing key ID."),
    base_dir: Path = typer.Option(Path("/Library/Atlas"), "--base-dir", help="Atlas root directory."),
) -> None:
    """Sign a resume decision and clear suspension state (owner terminal only)."""
    from atlas.employees.cli_ops import emp_resume

    try:
        out = emp_resume(employee=name, reason=reason, duration_seconds=ttl_seconds, key_id=key_id, base_dir=base_dir)
    except Exception as exc:  # noqa: BLE001
        console.print(f"[red]{redact_secrets(str(exc))}[/red]")
        raise typer.Exit(1)
    typer.echo(redact_secrets(json.dumps(out, indent=2, default=str)))


@emp_app.command("offboard")
def emp_offboard_cmd(
    name: str = typer.Argument(..., help="Employee slug."),
    reason: str = typer.Option("offboarding", "--reason", help="Offboarding reason."),
    attested_by: str = typer.Option("", "--attested-by", help="Owner attestation name."),
    key_id: str | None = typer.Option(None, "--key-id", help="Owner signing key ID."),
    base_dir: Path = typer.Option(Path("/Library/Atlas"), "--base-dir", help="Atlas root directory."),
    records_root: Path | None = typer.Option(None, "--records-root", help="Retained offboarding records directory."),
) -> None:
    """Run staged L2 offboarding (Steps 1-8) for a managed employee."""
    import atlas.employees.cli_ops as emp_cli

    try:
        broker = emp_cli.build_owner_broker_for_employee(
            employee=name,
            base_dir=base_dir,
            key_id=key_id,
            records_root=records_root,
        )
        out = emp_cli.emp_offboard(
            employee=name,
            reason=reason,
            attested_by=attested_by,
            broker=broker,
            key_id=key_id,
            base_dir=base_dir,
            records_root=records_root,
        )
    except Exception as exc:  # noqa: BLE001
        console.print(f"[red]{redact_secrets(str(exc))}[/red]")
        raise typer.Exit(1)
    typer.echo(redact_secrets(json.dumps(out, indent=2, default=str)))
    if not out.get("ok"):
        raise typer.Exit(1)


@app.command("emp-worker")
def emp_worker_cmd(
    employee: str = typer.Option(..., "--employee", help="Employee slug."),
    control_dir: Path | None = typer.Option(None, "--control-dir", help="Employee control directory."),
    employee_id: str | None = typer.Option(None, "--employee-id", help="Optional employee immutable ID override."),
    role: str | None = typer.Option(None, "--role", help="Optional role identifier override."),
    employee_root: Path | None = typer.Option(None, "--employee-root", help="Optional employee root override."),
    owner_uid: int | None = typer.Option(None, "--owner-uid", help="Optional owner POSIX UID override."),
    owner_keys_path: Path | None = typer.Option(None, "--owner-keys", help="Optional owner public keys JSON path."),
    socket_path: Path | None = typer.Option(None, "--socket", help="Optional control Unix socket path."),
    max_iterations: int | None = typer.Option(None, "--max-iterations", help="Optional bounded loop iterations."),
) -> None:
    """Run the headless resident employee daemon worker."""
    from atlas.employees.cli_ops import run_emp_worker

    try:
        code = run_emp_worker(
            employee=employee,
            control_dir=control_dir,
            employee_id=employee_id,
            role=role,
            employee_root=employee_root,
            owner_uid=owner_uid,
            owner_keys_path=owner_keys_path,
            socket_path=socket_path,
            max_iterations=max_iterations,
        )
    except Exception as exc:  # noqa: BLE001
        console.print(f"[red]{redact_secrets(str(exc))}[/red]")
        raise typer.Exit(1)
    raise typer.Exit(code)


def _build(provider: str | None, model: str | None):
    settings = load_settings()
    if provider:
        settings.provider = provider
    if model:
        settings.model = model
    client = build_client(settings.provider, settings.model, temperature=settings.temperature, reasoning_effort=settings.model_options.reasoning_effort)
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
        stream_output=_print_live,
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
        except Exception as exc:  # noqa: BLE001 - K2: never a traceback, never the exception's own text
            console.print(report_unexpected(exc, "chat"), style="red", markup=False, highlight=False)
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
        stream_output=_print_live,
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
    except Exception as exc:  # noqa: BLE001 - K2: never a traceback, never the exception's own text
        console.print(report_unexpected(exc, "run"), style="red", markup=False, highlight=False)
        raise typer.Exit(1)
    agent.end_session()
    console.print(Markdown(reply or "(no reply)"))


def _money(value) -> str:
    if value is None:
        return "unknown"
    return f"${value:,.4f}" if value < 1 else f"${value:,.2f}"


@app.command()
def usage(
    days: int = typer.Option(30, "--days", min=1, max=3660, help="How many days back to count."),
) -> None:
    """Show token usage and estimated cost (counts only; no content is recorded)."""
    from rich.table import Table

    from .usage import summary

    settings = load_settings()
    data = summary(settings, days=days)
    total = data["total"]
    if not total["calls"]:
        console.print(f"No model calls recorded in the last {days} days.")
        return
    table = Table(title=f"Token usage, last {days} days")
    for column in ("Model", "Calls", "Input", "Cached input", "Output", "of which reasoning", "Estimated cost"):
        table.add_column(column, justify="left" if column == "Model" else "right")
    for m in data["models"]:
        name = m["model"] + (" (local)" if m["local"] else "")
        cost = _money(m["cost_usd"]) if m["priced"] else "no price set"
        table.add_row(name, f"{m['calls']:,}", f"{m['input']:,}", f"{m['cached']:,}", f"{m['output']:,}",
                      f"{m['reasoning']:,}", cost)
    table.add_row("Total", f"{total['calls']:,}", f"{total['input']:,}", f"{total['cached']:,}",
                  f"{total['output']:,}", f"{total['reasoning']:,}", _money(total["cost_usd"]), style="bold")
    console.print(table)
    if not total["cost_complete"]:
        console.print("Some models have no price, so the total is incomplete. "
                      'Set one under [usage.prices."<model>"] in config.toml (US dollars per million tokens).')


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
        stream_output=_print_live,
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
        console.print(report_unexpected(exc, "model command"), style="red", markup=False, highlight=False)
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
        stream_output=_print_live,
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
        console.print(report_unexpected(exc, "model command"), style="red", markup=False, highlight=False)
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
    try:
        version = None
        if enabled:
            skill = store.load(name)
            version = skill.version
            if skill.kind == 'tool':
                from atlas.skills.tool import proposal_preview
                if not sys.stdin.isatty():
                    console.print("A terminal is required to review and enable tools.")
                    raise typer.Exit(1)
                console.print(Text(proposal_preview(skill, None)))
                if not typer.confirm("Enable this tool? Calls will still ask every time.", default=False):
                    return
                version = skill.version
        store.set_enabled(name, enabled, version=version)
    except SkillError as exc:
        console.print(Text(str(exc)))
        raise typer.Exit(1)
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
        set_secret(name, value, settings=load_settings())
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


@contextmanager
def _holding_service_lock(settings):
    """Hold the one-Atlas lock for a hand-started command's whole run.

    Checking the lock is not enough: a background service started a moment
    later would run a second scheduler or bot alongside this one. Whoever
    holds the lock (a hand-started command or the service) is the one Atlas.
    """
    from atlas.service.common import ALREADY_RUNNING, ServiceError, hold_service_lock

    try:
        with hold_service_lock(settings):
            yield
    except ServiceError:
        console.print(f"[red]{ALREADY_RUNNING}[/red]")
        raise typer.Exit(1) from None


@service_app.command("install")
def service_install() -> None:
    """Make Atlas start when you log in, and keep it running in the background."""
    from atlas.service.common import ServiceError
    from atlas.service.manage import install_service

    settings = load_settings()
    try:
        lines = install_service(settings)
    except ServiceError as exc:
        console.print(f"[red]{escape(str(exc))}[/red]")
        raise typer.Exit(1)
    for line in lines:
        # Plain English only: paths and words are shown literally, never
        # read as console markup.
        console.print(escape(line))


@service_app.command("uninstall")
def service_uninstall() -> None:
    """Stop Atlas's background service and remove everything install wrote."""
    from atlas.service.common import ServiceError
    from atlas.service.manage import uninstall_service

    settings = load_settings()
    try:
        lines = uninstall_service(settings)
    except ServiceError as exc:
        console.print(f"[red]{escape(str(exc))}[/red]")
        raise typer.Exit(1)
    for line in lines:
        console.print(escape(line))


@service_app.command("status")
def service_status_command() -> None:
    """Whether Atlas starts at login, whether it's running, and where its log is."""
    from atlas.service.common import ServiceError
    from atlas.service.manage import service_status

    try:
        text = service_status(load_settings())
    except ServiceError as exc:
        console.print(f"[red]{escape(str(exc))}[/red]")
        raise typer.Exit(1)
    console.print(escape(text))


@service_app.command("run")
def service_run() -> None:
    """Run Atlas in the background: cockpit, scheduler, Telegram bot and
    notifications in one process. The service manager starts this."""
    from atlas.service.run import run_service

    settings = load_settings()
    code = run_service(settings)
    if code:
        raise typer.Exit(code)


@phone_app.command("on")
def phone_on() -> None:
    """Turn phone access on: check the private network and serve the cockpit to it."""
    from atlas.phone.access import PhoneError, turn_on

    try:
        lines = turn_on(load_settings())
    except PhoneError as exc:
        console.print(f"[red]{escape(str(exc))}[/red]")
        raise typer.Exit(1)
    for line in lines:
        console.print(line)


@phone_app.command("off")
def phone_off() -> None:
    """Turn phone access off and undo everything turning it on set up."""
    from atlas.phone.access import PhoneError, turn_off

    try:
        lines = turn_off(load_settings())
    except PhoneError as exc:
        console.print(f"[red]{escape(str(exc))}[/red]")
        raise typer.Exit(1)
    for line in lines:
        console.print(line)


@phone_app.command("add")
def phone_add() -> None:
    """Make a one-time pairing code (shown once, here) for a new phone."""
    import time

    from atlas.phone.access import PhoneError, is_phone_on, phone_address
    from atlas.phone.pairing import create_code

    settings = load_settings()
    if not is_phone_on(settings):
        console.print("[red]Phone access is off. Turn it on with `atlas phone on` first.[/red]")
        raise typer.Exit(1)
    try:
        code = create_code(settings, now=time.time())
    except ValueError as exc:
        # The door closed between the check above and making the
        # code (an `off` finished in between): say so, plainly.
        console.print(f"[red]{escape(str(exc))}[/red]")
        raise typer.Exit(1) from exc
    console.print(f"Open {phone_address(settings)} on the phone, then enter this code within five minutes:")
    console.print(f"[bold]{code}[/bold]")
    console.print("The code works once. It is not written down anywhere else.")


@phone_app.command("remove")
def phone_remove(name: str = typer.Argument(..., help="The phone's name, as listed by `atlas phone status`.")) -> None:
    """Sign one phone out (its push subscription goes with it)."""
    from atlas.phone.devices import PhoneStore, phone_db_path

    settings = load_settings()
    removed = PhoneStore(phone_db_path(settings)).revoke_by_name(name)
    if not removed:
        console.print(f"[red]No signed-in phone named {name}. See `atlas phone status`.[/red]")
        raise typer.Exit(1)
    console.print(f"Signed out {name}. It will need a new pairing code to come back.")


@phone_app.command("status")
def phone_status_command() -> None:
    """Whether phone access is on, its address, and the signed-in phones."""
    from atlas.phone.access import phone_status

    console.print(phone_status(load_settings()))


@app.command()
def telegram() -> None:
    """Run the Telegram bot (needs Telegram config + a bot token)."""
    settings = load_settings()
    with _holding_service_lock(settings):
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


def _at_terminal() -> bool:
    """A person typing at a terminal; a command run by Atlas, or any script, has no terminal for its input."""
    import sys
    return sys.stdin.isatty()


def _when(ts) -> str:
    import time as _time
    return _time.strftime("%d %b %Y, %H:%M", _time.localtime(ts)) if ts else "unknown"


@app.command()
def suspend(reason: str = typer.Option(..., "--reason", "-r", help="Why, in a few words.")) -> None:
    """Suspend Atlas: everything it's doing stops, and nothing runs until you resume it."""
    from atlas.lifecycle.suspension import SuspensionError, suspend as do_suspend

    settings = load_settings()
    try:
        record = do_suspend(settings, reason, by="terminal")
    except SuspensionError as exc:
        console.print(f"[red]{escape(str(exc))}[/red]")
        raise typer.Exit(1)
    console.print(f"[bold]Atlas is suspended[/bold] since {_when(record.since)}: {escape(record.reason)}")
    console.print("Resume it with [bold]atlas resume --reason \"…\"[/bold] or in the cockpit.")


@app.command()
def resume(reason: str = typer.Option(..., "--reason", "-r", help="Why it's safe to carry on.")) -> None:
    """Resume Atlas after a suspension. Background tasks it stopped stay stopped; resume them yourself."""
    from atlas.lifecycle.suspension import SuspensionError, resume as do_resume

    if not _at_terminal():
        # A person types this at a terminal; a command run by Atlas (or any script) has no terminal.
        console.print("[red]atlas resume needs a person at a terminal. Run it yourself, or resume in the cockpit."
                      "[/red]")
        raise typer.Exit(1)
    settings = load_settings()
    try:
        do_resume(settings, reason, by="terminal")
    except SuspensionError as exc:
        console.print(f"[red]{escape(str(exc))}[/red]")
        raise typer.Exit(1)
    console.print("[bold]Atlas is running again.[/bold]")


@app.command()
def status() -> None:
    """Whether Atlas is suspended, and this month's spend against the budget."""
    from atlas.lifecycle.suspension import status as suspension_status
    from atlas.lifecycle.triggers import budget_status

    settings = load_settings()
    s = suspension_status(settings)
    if s.suspended:
        who = f"the {s.trigger} trigger" if s.by == "trigger" else f"you ({s.by})"
        console.print(f"[bold red]Suspended[/bold red] since {_when(s.since)} by {who}: {escape(s.reason)}")
    else:
        console.print("[bold green]Running[/bold green]")
    from atlas.lifecycle.offboard import offboarding_status

    ob = offboarding_status(settings)
    if ob["active"]:
        console.print(f"[bold yellow]Offboarding[/bold yellow] ({escape(ob['status'])}): {escape(ob['reason'])}")
    b = budget_status(settings)
    if b["budget_usd"] > 0:
        note = "" if b["complete"] else " (some models have no price, so this is incomplete)"
        console.print(f"This month: ${b['spend_usd']:.2f} of the ${b['budget_usd']:g} budget{note}")


def _read_tty_line(prompt: str, *, tty_path: str = "/dev/tty") -> str:
    """Read confirmation directly from the controlling terminal, refusing pipes.

    Opens separate read and write streams on POSIX because ``/dev/tty`` is non-seekable
    and Python's buffered ``r+`` mode rejects non-seekable character devices.
    """
    if os.environ.get("ATLAS_RUNNING_COMMAND"):
        raise RuntimeError("A command Atlas runs cannot confirm offboarding.")
    if os.name == "nt":
        if not _at_terminal():
            raise RuntimeError("atlas offboard needs a person at an interactive console.")
        return input(prompt).strip()
    try:
        with open(tty_path, "w", encoding="utf-8") as tty_out, open(tty_path, "r", encoding="utf-8") as tty_in:
            tty_out.write(prompt)
            tty_out.flush()
            return tty_in.readline().strip()
    except OSError as exc:
        raise RuntimeError("atlas offboard needs a person at an interactive terminal (/dev/tty).") from exc


@app.command()
def offboard(
    plan_only: bool = typer.Option(False, "--plan", help="Show what offboarding will do without changing anything."),
    export_dir: str = typer.Option("", "--export-dir", help="Folder where the scrubbed export archive is written."),
    records_dir: str = typer.Option("", "--records-dir", help="Override the records folder for this offboarding."),
    keep_key: list[str] = typer.Option([], "--keep-key", help="Key name kept for your own use (removed from Atlas, not revoked)."),
    reason: str = typer.Option("offboarding", "--reason", "-r", help="Why Atlas is being offboarded."),
) -> None:
    """Remove Atlas completely and prove nothing is left (lifecycle L2)."""
    import secrets as _secrets
    from atlas.lifecycle.offboard import run_offboard
    from atlas.lifecycle.offboard_plan import OffboardError, build_plan
    from atlas.lifecycle.records_volume import RecordsVolumeError

    if os.environ.get("ATLAS_RUNNING_COMMAND"):
        console.print("[red]A command Atlas runs cannot start or advance offboarding.[/red]")
        raise typer.Exit(1)

    settings = load_settings()
    try:
        plan = build_plan(
            settings,
            records_root=Path(records_dir).expanduser() if records_dir else None,
            export_dir=Path(export_dir).expanduser() if export_dir else None,
            keep_keys=list(keep_key),
        )
    except (OffboardError, RecordsVolumeError) as exc:
        console.print(f"[red]{escape(str(exc))}[/red]")
        raise typer.Exit(1)

    from atlas.lifecycle.offboard_ops import _WORKSPACE_CONTROL_ITEMS

    ws_files = plan.get("workspace_files") or {}
    locs = plan.get("locations") or {}
    effective_kept = sorted(set(plan.get("kept_keys") or []) | set(plan.get("pending_keep_keys") or []))
    revoke_keys_list = [k for k in (plan.get("key_names") or []) if k not in set(effective_kept)]

    def _fmt_list(items: list[str]) -> str:
        if not items:
            return "  (none)"
        return "\n".join(f"  - {escape(x)}" for x in items)

    wipe_targets_list: list[str] = []
    for p in (
        [plan.get("state_dir", ""), plan.get("browser_dir", "")]
        + list(locs.get("config_dirs") or [])
        + list(locs.get("state_dirs") or [])
        + list(locs.get("legacy_dirs") or [])
        + list(locs.get("extra_files") or [])
    ):
        if p and p not in wipe_targets_list:
            wipe_targets_list.append(p)

    ws_control_targets: list[str] = []
    ws_bases = [plan.get("workspace", "")] + list(locs.get("legacy_workspaces") or [])
    for b_str in ws_bases:
        if not b_str:
            continue
        bp = Path(b_str)
        for ctrl in _WORKSPACE_CONTROL_ITEMS:
            cand = bp / ctrl
            if os.path.lexists(cand):
                s_cand = str(cand)
                if s_cand not in ws_control_targets:
                    ws_control_targets.append(s_cand)

    temp_targets = list(plan.get("temp_paths") or [])
    shared_envs = list(locs.get("shared_env_files") or [])
    atlas_created_files = list(ws_files.get("atlas_created") or [])
    atlas_created_dirs = list(ws_files.get("atlas_created_dirs") or [])
    resuming_note = " [resuming in-progress offboarding]" if plan.get("status") == "in progress" else ""

    summary_lines = [
        f"[bold]Atlas Offboarding Plan[/bold]{resuming_note}",
        f"Target: [cyan]{escape(plan['target_id'])}[/cyan] ({escape(plan['mode'])})",
        f"Records folder: {escape(plan['records_dir'])}",
        f"Export folder:  {escape(plan['export_dir'])}",
        f"Retain until:   {escape(plan['delete_by'])}",
        f"Keys to revoke ({len(revoke_keys_list)}): {escape(', '.join(revoke_keys_list) or '(none)')}",
        f"Keys marked kept ({len(effective_kept)}): {escape(', '.join(effective_kept) or '(none)')}",
        f"Directories & config files to remove ({len(wipe_targets_list)}):",
        _fmt_list(wipe_targets_list),
        f"Workspace control files/folders to remove ({len(ws_control_targets)}):",
        _fmt_list(ws_control_targets),
        f"Temporary Atlas folders to remove ({len(temp_targets)}):",
        _fmt_list(temp_targets),
    ]
    if shared_envs:
        summary_lines.append(f"Shared .env files (Atlas keys stripped only, {len(shared_envs)}):")
        summary_lines.append(_fmt_list(shared_envs))
    summary_lines.append(f"Atlas-created workspace files to delete ({len(atlas_created_files)}):")
    summary_lines.append(_fmt_list(atlas_created_files))
    if atlas_created_dirs:
        summary_lines.append(f"Atlas-created workspace folders removed if empty ({len(atlas_created_dirs)}):")
        summary_lines.append(_fmt_list(atlas_created_dirs))
    summary_lines.append(
        f"Workspace files kept: {len(ws_files.get('changed_by_atlas', []))} changed by Atlas, "
        f"{len(ws_files.get('changed_while_atlas_worked', []))} changed while Atlas worked, "
        f"{len(ws_files.get('not_atlas', []))} other"
    )
    console.print(Panel.fit("\n".join(summary_lines), border_style="yellow"))
    if plan_only:
        return

    code = _secrets.token_hex(3).upper()
    try:
        typed_name = _read_tty_line("Your name to attest offboarding: ")
        typed_code = _read_tty_line(f"Type {code} to start offboarding (cannot be resumed): ")
    except RuntimeError as exc:
        console.print(f"[red]{escape(str(exc))}[/red]")
        raise typer.Exit(1)
    if not typed_name or typed_code.upper() != code:
        console.print("[red]Confirmation did not match. Nothing was changed.[/red]")
        raise typer.Exit(1)

    try:
        result = run_offboard(settings, plan, attested_by=typed_name, reason=reason, by="terminal")
    except (OffboardError, RecordsVolumeError) as exc:
        console.print(f"[red]{escape(str(exc))}[/red]")
        raise typer.Exit(1)

    if not result.ok:
        console.print(f"[red]Offboarding paused at stage '{escape(result.stage)}': {escape(result.detail)}[/red]")
        for item in result.items:
            console.print(f"  - {escape(item)}")
        console.print("Atlas remains suspended and cannot be resumed. Re-run `atlas offboard` after resolving the items above.")
        raise typer.Exit(1)
    console.print(f"[bold green]Offboarding complete.[/bold green] Certificate written to {escape(result.plan['records_dir'])}")


@records_app.command("purge")
def records_purge(
    dry_run: bool = typer.Option(False, "--dry-run", help="List expired records without deleting them."),
    records_dir: str = typer.Option("", "--records-dir", help="Override the records folder to purge."),
) -> None:
    """Delete expired offboarding records and log each deletion in purge-ledger.jsonl."""
    from atlas.lifecycle.offboard_ops import purge_expired_records

    if os.environ.get("ATLAS_RUNNING_COMMAND"):
        console.print("[red]A command Atlas runs cannot purge records.[/red]")
        raise typer.Exit(1)
    settings = load_settings()
    root = Path(records_dir).expanduser() if records_dir else settings.records_root
    purged = purge_expired_records(root, dry_run=dry_run)
    if not purged:
        console.print("No expired records to purge.")
        return
    verb = "Would purge" if dry_run else "Purged"
    for item in purged:
        console.print(f"{verb} {escape(item['target_id'])} (delete_by {escape(item['delete_by'])})")


@app.command()
def schedule() -> None:
    """Run scheduled jobs and the heartbeat (blocks)."""
    settings = load_settings()
    with _holding_service_lock(settings):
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
    # --print-login only reads and prints the login link; it starts no
    # server, so it stays available while the background service runs
    # (install and status point the user at it). Serving holds the lock.
    lock = nullcontext() if print_login else _holding_service_lock(settings)
    with lock:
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
        client = build_client(settings.provider, settings.model, temperature=settings.temperature)  # one-shot command: no reasoning-effort (keeps the configured-temperature contract)
    except ProviderError as exc:
        console.print(f"[red]{escape(str(exc))}[/red]")
        raise typer.Exit(1)
    try:
        text = distill(client, settings, days)
    except Suspended as exc:
        console.print(str(exc), style="red", markup=False, highlight=False)
        raise typer.Exit(1)
    except ModelError as exc:
        console.print(sanitize(exc.message), style="red", markup=False, highlight=False)
        raise typer.Exit(1)
    except httpx.HTTPError as exc:
        console.print(f"request failed: {sanitize(str(exc))}", style="red", markup=False, highlight=False)
        raise typer.Exit(1)
    except Exception as exc:  # noqa: BLE001 - categorical output only
        console.print(report_unexpected(exc, "model command"), style="red", markup=False, highlight=False)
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
    from atlas.memory_never import drop_blocked_additions
    proposal = drop_blocked_additions(settings, current, proposal)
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
        except Suspended as exc:
            console.print(str(exc), style="red", markup=False, highlight=False)
            raise typer.Exit(1)
        except (MemoryProposalError, OSError) as exc:
            console.print(f"[red]cannot stage the proposal: {escape(str(exc))}[/red]")
            raise typer.Exit(1)
        except ValueError as exc:
            from atlas.job_approvals import UNREADABLE
            if str(exc) != UNREADABLE:
                raise
            console.print(UNREADABLE, style="red", markup=False, highlight=False)
            raise typer.Exit(1) from None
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
    try:
        path = save(settings, proposal)
    except Suspended as exc:  # suspended while you read the diff
        console.print(str(exc), style="red", markup=False, highlight=False)
        raise typer.Exit(1)
    console.print(f"[green]Updated[/green] {path}")


def _say_queue_unreadable() -> None:
    """Print the one sentence and stop. Never a traceback, never the file."""
    from atlas.job_approvals import UNREADABLE

    console.print(UNREADABLE, style="red", markup=False, highlight=False)
    raise typer.Exit(1)


@approvals_app.command("list")
def approvals_list() -> None:
    """List pending approvals across cockpit, tasks, Telegram, memory and scheduler."""
    from atlas.approvals import ApprovalStore
    from atlas.job_approvals import read_pending

    settings = load_settings()
    pending, ok = read_pending(settings)
    if not ok:
        _say_queue_unreadable()
    live_pending, live_ok = ApprovalStore(settings).read_pending(live_only=True)
    if not live_ok:
        _say_queue_unreadable()
    seen = {str(r.get("id")) for r in pending if r.get("id")}
    for rec in live_pending:
        if str(rec.get("id")) not in seen:
            pending.append(rec)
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
    from atlas.job_approvals import UNREADABLE, get
    from atlas.memory_maintenance import resolve_proposal_approval

    settings = load_settings()
    try:
        resolved, refusal = resolve_proposal_approval(settings, approval_id, decision)
    except ValueError as exc:
        if str(exc) != UNREADABLE:
            raise
        _say_queue_unreadable()
        return
    if not resolved and refusal is not None:  # refused before anything was decided (Atlas is suspended)
        console.print(f"[red]{escape(refusal)}[/red]")
        raise typer.Exit(1)
    if not resolved:
        console.print(f"[red]No pending approval with id {approval_id}.[/red]")
        raise typer.Exit(1)
    if refusal is not None:
        console.print(f"[red]not applied: {escape(refusal)}[/red]")
        raise typer.Exit(1)
    try:
        record = get(settings, approval_id) or {}
    except ValueError as exc:
        if str(exc) != UNREADABLE:
            raise
        record = {}  # decided already; only the wording below needs the record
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
    from atlas.job_approvals import UNREADABLE, get

    try:
        record = get(load_settings(), approval_id)
    except ValueError as exc:
        if str(exc) != UNREADABLE:
            raise
        _say_queue_unreadable()
        return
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
        client = build_client(settings.provider, settings.model, temperature=settings.temperature)  # one-shot command: no reasoning-effort (keeps the configured-temperature contract)
    except ProviderError as exc:
        console.print(f"[red]{escape(str(exc))}[/red]")
        raise typer.Exit(1)
    try:
        result = run_triage(client, text, target, settings=settings)
    except Suspended as exc:
        console.print(str(exc), style="red", markup=False, highlight=False)
        raise typer.Exit(1)
    except ModelError as exc:
        console.print(sanitize(exc.message), style="red", markup=False, highlight=False)
        raise typer.Exit(1)
    except httpx.HTTPError as exc:
        console.print(f"request failed: {sanitize(str(exc))}", style="red", markup=False, highlight=False)
        raise typer.Exit(1)
    except Exception as exc:  # noqa: BLE001 - categorical output only
        console.print(report_unexpected(exc, "model command"), style="red", markup=False, highlight=False)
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
    effort = settings.model_options.reasoning_effort
    console.print(f"reasoning   : [cyan]{effort or 'default (not sent)'}[/cyan]")
    if effort and settings.provider not in ("openai", "anthropic"):
        console.print("  [yellow]this provider ignores the reasoning-effort setting[/yellow]")
    try:
        from atlas.agent.request import build_first_request

        _req = build_first_request(settings)
        console.print("\n[bold]First request size[/bold] (rough count: characters / 4)")
        _labels = {"instructions": "instructions", "environment": "environment", "tools": "tool names needing your OK",
                   "skills": "skills", "macos": "macOS permissions", "persona": "persona files", "memory": "memory and daily notes"}
        for _part, _chars in _req.parts.items():
            if _chars:
                console.print(f"  {_labels.get(_part, _part):<28} {_chars:>6} chars  ~{_req.rough_tokens(_chars)} tokens")
        console.print(f"  {'tool definitions':<28} {_req.tool_chars:>6} chars  ~{_req.rough_tokens(_req.tool_chars)} tokens")
        console.print(f"  {'fixed part, total':<28} {_req.total_chars:>6} chars  ~{_req.rough_tokens(_req.total_chars)} tokens")
    except Exception:  # noqa: BLE001 - doctor must still report the rest
        console.print("  [yellow]could not measure the first request[/yellow]")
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
        f"deny paths  : {', '.join(str(p) for p in settings.deny_roots()) or '(none)'}"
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


def _hangup_acts_like_ctrl_c() -> None:
    """Closing Atlas's terminal stops it the way Ctrl-C does, so it stops its commands too.

    Commands run in their own process group (to stop them as a whole), so the terminal's
    hangup no longer reaches them directly. Started with ``nohup`` (hangups ignored), the
    choice is kept.
    """
    import signal

    if hasattr(signal, "SIGHUP") and signal.getsignal(signal.SIGHUP) is signal.SIG_DFL:
        signal.signal(signal.SIGHUP, signal.default_int_handler)


def main() -> None:
    _hangup_acts_like_ctrl_c()
    _safe_console_streams()
    install_log_redaction()
    try:
        from atlas.providers.errors import set_error_log

        from atlas.secrets import register_known_secrets

        settings = load_settings()
        # Unexpected errors are logged to the state folder, never printed with a traceback.
        set_error_log(settings.state_dir / "errors.log")
        # Every Atlas secret is masked here, even ones this command never uses.
        register_known_secrets(settings)
    except Exception:  # noqa: BLE001 - a broken config is reported by the command itself
        pass

    app()


if __name__ == "__main__":
    main()
