from __future__ import annotations

import os
import sys
from pathlib import Path

import httpx
import typer
from rich.console import Console
from rich.markdown import Markdown
from rich.markup import escape
from rich.panel import Panel
from rich.table import Table

import atlas.tools  # noqa: F401  (registers built-in tools)
from atlas.agent import Agent
from atlas.agent.session import SessionStore
from atlas.config import default_config_dir, find_config_file, load_settings
from atlas.providers import PROVIDERS, ProviderError, build_client
from atlas.secrets import get_secret, set_secret, source_of
from atlas.tools import all_tools, tool_reason

app = typer.Typer(add_completion=False, help="Atlas — a personal computer-control agent.")
console = Console()
approvals_app = typer.Typer(help="Review approvals requested by scheduled jobs.")
app.add_typer(approvals_app, name="approvals")
secrets_app = typer.Typer(help="Store provider/Telegram/web secrets in the OS keyring.")
app.add_typer(secrets_app, name="secrets")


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
            reply = agent.run(user_input)
        except httpx.HTTPError as exc:
            console.print(f"[red]request failed: {exc}[/red]")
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
    except httpx.HTTPError as exc:
        console.print(f"[red]request failed: {exc}[/red]\n[dim]Is the backend running? Try: atlas doctor[/dim]")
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


def _known_secret_names(settings) -> list[str]:
    names: list[str] = []
    for spec in PROVIDERS.values():
        env = spec.get("api_key_env")
        if env:
            names.append(env)
    names.extend([settings.telegram.token_env, settings.web.token_env])
    ordered: list[str] = []
    for name in names:
        if name and name not in ordered:
            ordered.append(name)
    return ordered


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
) -> None:
    """Serve the local web cockpit (loopback by default)."""
    settings = load_settings()
    if host:
        settings.web.host = host
    if port:
        settings.web.port = port
    from atlas.interfaces.web import check_web, run_web

    problem = check_web(settings)
    if problem:
        console.print(f"[red]{escape(problem)}[/red]")
        raise typer.Exit(1)
    console.print(
        f"[bold]Atlas web[/bold] → http://{settings.web.host}:{settings.web.port}  "
        "[dim](Ctrl-C to stop)[/dim]"
    )
    try:
        run_web(settings)
    except KeyboardInterrupt:
        console.print("\n[dim]stopped[/dim]")
    except (ProviderError, RuntimeError) as exc:
        console.print(f"[red]{escape(str(exc))}[/red]")
        raise typer.Exit(1)


@app.command()
def maintain_memory(
    days: int = typer.Option(7, help="Days of daily notes to distill."),
    dry_run: bool = typer.Option(False, help="Print the result instead of writing."),
) -> None:
    """Distill recent daily notes into MEMORY.md."""
    settings = load_settings()
    from atlas.memory_maintenance import distill, save

    try:
        client = build_client(settings.provider, settings.model, temperature=0.2)
    except ProviderError as exc:
        console.print(f"[red]{escape(str(exc))}[/red]")
        raise typer.Exit(1)
    try:
        text = distill(client, settings, days)
    except httpx.HTTPError as exc:
        console.print(f"[red]request failed: {exc}[/red]")
        raise typer.Exit(1)
    if not text:
        console.print("[yellow]No recent notes to distill.[/yellow]")
        raise typer.Exit(0)
    if dry_run:
        console.print(Markdown(text))
        return
    path = save(settings, text)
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
    from atlas.job_approvals import resolve

    if resolve(load_settings(), approval_id, decision):
        console.print(f"[green]{'Approved' if decision == 'allow' else 'Denied'}[/green] {approval_id}")
    else:
        console.print(f"[red]No pending approval with id {approval_id}.[/red]")
        raise typer.Exit(1)


@approvals_app.command("allow")
def approvals_allow(approval_id: str) -> None:
    """Approve a scheduled-job request."""
    _resolve_job_approval(approval_id, "allow")


@approvals_app.command("deny")
def approvals_deny(approval_id: str) -> None:
    """Deny a scheduled-job request."""
    _resolve_job_approval(approval_id, "deny")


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
        client = build_client(settings.provider, settings.model, temperature=0.2)
    except ProviderError as exc:
        console.print(f"[red]{escape(str(exc))}[/red]")
        raise typer.Exit(1)
    try:
        result = run_triage(client, text, target)
    except httpx.HTTPError as exc:
        console.print(f"[red]request failed: {exc}[/red]")
        raise typer.Exit(1)
    console.print(Markdown(result or "(no output)"))


@app.command()
def doctor() -> None:
    """Check configuration, providers, and local backends."""
    settings = load_settings()
    cfg = find_config_file()
    console.print(f"config file : [cyan]{cfg or '(none — using defaults)'}[/cyan]")
    console.print(f"provider    : [cyan]{settings.provider}[/cyan]")
    console.print(f"model       : [cyan]{settings.model}[/cyan]")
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
    return typer.confirm(question, default=False)


def main() -> None:
    from atlas.tools.shell import set_stream_sink

    set_stream_sink(lambda line: console.print(line, markup=False, highlight=False))
    app()


if __name__ == "__main__":
    main()
