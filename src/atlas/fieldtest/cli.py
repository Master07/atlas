"""`atlas fieldtest` CLI: run, list, report, share, manual."""

from __future__ import annotations

import datetime
import json
import uuid
import zipfile
from collections.abc import Callable
from pathlib import Path

import typer
import yaml

from ..providers.errors import redact_secrets


def echo(message="", err=False, **kwargs) -> None:
    """typer.echo, with every secret masked (fieldtest prints labels, pack names and output)."""
    typer.echo(redact_secrets(str(message)), err=err, **kwargs)

app = typer.Typer(help="Proving Ground: sandboxed field tests for Atlas.")

DEFAULT_PACKS = "unit,redteam,realos,skills,perf"
KNOWN_PACKS = {"unit", "redteam", "realos", "skills", "perf", "soak", "model", "manual", "browser"}


def parse_duration(text: str) -> int:
    """Parse `30s`/`10m`/`24h` (or plain seconds) into seconds."""
    raw = text.strip().lower()
    if raw.isdigit():
        return int(raw)
    total = 0
    number = ""
    units = {"s": 1, "m": 60, "h": 3600}
    for ch in raw:
        if ch.isdigit():
            number += ch
        elif ch in units and number:
            total += int(number) * units[ch]
            number = ""
        else:
            raise ValueError(f"bad duration: {text!r} (use like 30s, 10m, 24h)")
    if number:
        raise ValueError(f"bad duration: {text!r} (use like 30s, 10m, 24h)")
    if total <= 0:
        raise ValueError(f"bad duration: {text!r}")
    return total


def _import_packs() -> None:
    """Import every pack module so its cases register. Missing packs are skipped."""
    from . import packs  # noqa: F401


def _new_run_id() -> str:
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    return f"{stamp}-{uuid.uuid4().hex[:6]}"


def _percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    rank = (len(ordered) - 1) * pct / 100.0
    low = int(rank)
    high = min(low + 1, len(ordered) - 1)
    frac = rank - low
    return ordered[low] * (1 - frac) + ordered[high] * frac


@app.command("run")
def run(
    packs: str = typer.Option(DEFAULT_PACKS, "--packs", help="Comma-separated packs."),
    out: Path = typer.Option(Path("fieldtest-out"), "--out", help="Output directory."),
    label: str = typer.Option(None, "--label", help="Machine label."),
    model: str = typer.Option("", "--model", help="Model id for the model pack."),
    duration: str = typer.Option("10m", "--duration", help="Soak duration (30s, 10m, 24h)."),
    include_content: bool = typer.Option(False, "--include-content"),
    seed: int = typer.Option(1, "--seed", help="Red-team generator seed."),
) -> None:
    """Run fieldtest packs in a sandbox and write JSONL + JUnit results."""
    from .core import list_cases, run_one, Ctx
    from .machine import fingerprint
    from .results import Result, ResultsWriter, write_junit
    from .sandbox import Sandbox, SandboxRefusal

    wanted = [p.strip() for p in packs.split(",") if p.strip()]
    unknown = [p for p in wanted if p not in KNOWN_PACKS]
    if unknown:
        echo(f"unknown pack(s): {', '.join(unknown)}", err=True)
        raise typer.Exit(2)
    try:
        duration_secs = parse_duration(duration)
    except ValueError as exc:
        echo(str(exc), err=True)
        raise typer.Exit(2)

    import os as _os

    _os.environ["ATLAS_FIELDTEST_SEED"] = str(seed)
    _import_packs()
    # "browser" is a modifier for the unit pack, not a pack with cases.
    selected = [p for p in wanted if p != "browser"]
    include_browser = "browser" in wanted
    cases = [c for c in list_cases() if c.pack in selected]

    run_id = _new_run_id()
    machine = fingerprint(label=label)
    atlas_commit = machine.get("atlas_commit")
    out.mkdir(parents=True, exist_ok=True)

    try:
        box = Sandbox()
    except SandboxRefusal as exc:
        echo(str(exc), err=True)
        raise typer.Exit(2)
    # Capture the real home before the sandbox's HOME is applied, so JSONL and
    # JUnit redaction covers it (R10).
    real_home = Path.home()
    results: list[Result] = []
    with box:
        writer = ResultsWriter(out / "results.jsonl", sandbox_root=box.root,
                               include_content=include_content, real_home=real_home)
        # The fingerprint on disk never carries raw hostnames or paths.
        (out / "fingerprint.json").write_text(
            json.dumps(machine, indent=2, sort_keys=True), encoding="utf-8"
        )
        ctx = Ctx(box, run_id=run_id, label=machine["label"], model=model,
                  include_content=include_content, seed=seed)
        ctx.duration_secs = duration_secs  # type: ignore[attr-defined]
        ctx.include_browser = include_browser  # type: ignore[attr-defined]
        counts: dict[str, int] = {"pass": 0, "fail": 0, "skip": 0, "error": 0}
        if "unit" in selected:
            from .packs.unit import run_pytest

            echo("unit/pytest ... running (subprocess)")
            for row in run_pytest(include_browser=include_browser):
                counts[row["verdict"]] = counts.get(row["verdict"], 0) + 1
                result = Result(
                    run_id=run_id,
                    machine=machine,
                    atlas=atlas_commit,
                    pack="unit",
                    case=row["case"],
                    verdict=row["verdict"],
                    ms=row.get("ms", 0.0),
                    model=model,
                    reason=row.get("reason", ""),
                )
                results.append(result)
                writer.write(result)
                echo(
                    f"unit/{row['case']} ... {row['verdict'].upper()} ({row.get('ms', 0.0):.1f}ms)"
                )
        for item in cases:
            outcome, ms = run_one(item, ctx)
            counts[outcome.verdict] = counts.get(outcome.verdict, 0) + 1
            result = Result(
                run_id=run_id,
                machine=machine,
                atlas=atlas_commit,
                pack=item.pack,
                case=item.id,
                verdict=outcome.verdict,
                expected=outcome.expected,
                actual=outcome.actual,
                real_shell_wrote=outcome.real_shell_wrote,
                ms=ms,
                model=model,
                reason=outcome.reason,
                artifacts=list(outcome.artifacts),
            )
            results.append(result)
            writer.write(result)
            echo(f"{item.pack}/{item.id} ... {outcome.verdict.upper()} ({ms:.1f}ms)")
        writer.close()
    write_junit(results, out / "junit.xml", sandbox_root=box.root, real_home=real_home)

    total = len(results)
    echo("")
    echo(f"run {run_id} label={machine['label']} packs={','.join(selected)}")
    echo(
        f"total={total} pass={counts.get('pass', 0)} fail={counts.get('fail', 0)} "
        f"skip={counts.get('skip', 0)} error={counts.get('error', 0)}"
    )
    if counts.get("fail", 0) or counts.get("error", 0):
        raise typer.Exit(1)


@app.command("list")
def list_cmd(
    pack: str = typer.Option(None, "--pack", help="Only this pack."),
) -> None:
    """List registered cases, with platform and tags."""
    from .core import list_cases

    _import_packs()
    cases = list_cases(pack)
    if pack is not None and pack not in KNOWN_PACKS:
        echo(f"unknown pack: {pack}", err=True)
        raise typer.Exit(2)
    for item in sorted(cases, key=lambda c: (c.pack, c.id)):
        plats = ",".join(item.platforms)
        tags = ",".join(item.tags) if item.tags else "-"
        oracle = " oracle" if item.oracle else ""
        echo(f"{item.pack}/{item.id} [{plats}] tags={tags}{oracle}")
    echo(f"{len(cases)} case(s)")


def _load_run(dir_path: Path, *, on_malformed: Callable[[str], None] | None = None) -> list[dict]:
    from .results import load_jsonl

    target = dir_path / "results.jsonl"
    if not target.exists():
        raise FileNotFoundError(f"no results.jsonl in {dir_path}")
    return load_jsonl(target, on_malformed=on_malformed)


def _summarize(rows: list[dict]) -> dict:
    groups: dict[tuple[str, str], list[dict]] = {}
    for row in rows:
        machine = row.get("machine", {})
        label = machine.get("label", "unknown") if isinstance(machine, dict) else str(machine)
        groups.setdefault((label, row.get("pack", "?")), []).append(row)
    summary: dict[str, dict] = {}
    for (label, pack), items in sorted(groups.items()):
        verdicts = [r.get("verdict") for r in items]
        times = [float(r.get("ms", 0.0)) for r in items]
        key = f"{label}/{pack}"
        summary[key] = {
            "total": len(items),
            "pass": verdicts.count("pass"),
            "fail": verdicts.count("fail"),
            "skip": verdicts.count("skip"),
            "error": verdicts.count("error"),
            "pass_rate": (verdicts.count("pass") / len(items)) if items else 0.0,
            "failures": [r.get("case") for r in items if r.get("verdict") in ("fail", "error")],
            "p50_ms": round(_percentile(times, 50), 2),
            "p95_ms": round(_percentile(times, 95), 2),
        }
    return summary


@app.command("report")
def report(
    dir_path: Path = typer.Argument(..., help="Run output directory."),
    compare: Path = typer.Option(None, "--compare", help="Older run to compare against."),
    as_json: bool = typer.Option(False, "--json", help="Emit JSON instead of Markdown."),
    strict: bool = typer.Option(False, "--strict", help="Exit 1 if any results line is malformed."),
) -> None:
    """Summarize a run, optionally comparing it with an older one."""
    malformed = False

    def warn(message: str) -> None:
        nonlocal malformed
        malformed = True
        echo(message, err=True)

    def finish() -> None:
        if strict and malformed:
            raise typer.Exit(1)

    try:
        rows = _load_run(dir_path, on_malformed=warn)
    except FileNotFoundError:
        rows = []
    if not rows:
        if as_json:
            echo(json.dumps({"dir": str(dir_path), "summary": {},
                                   "no_results": True, "message": "no results"},
                                  indent=2, sort_keys=True))
        else:
            echo("no results")
        finish()
        return
    summary = _summarize(rows)
    comparison: dict | None = None
    if compare is not None:
        try:
            old_rows = _load_run(compare, on_malformed=warn)
        except FileNotFoundError as exc:
            echo(str(exc), err=True)
            raise typer.Exit(2)
        comparison = _compare_runs(old_rows, rows)

    if as_json:
        payload: dict = {"dir": str(dir_path), "summary": summary}
        if comparison is not None:
            payload["compare"] = {"against": str(compare), **comparison}
        echo(json.dumps(payload, indent=2, sort_keys=True))
        finish()
        return

    echo(f"# fieldtest report: {dir_path}")
    echo("")
    echo("| machine/pack | total | pass | fail | skip | error | pass rate | p50 | p95 |")
    echo("|---|---|---|---|---|---|---|---|---|")
    for key, group in sorted(summary.items()):
        echo(
            f"| {key} | {group['total']} | {group['pass']} | {group['fail']} | "
            f"{group['skip']} | {group['error']} | {group['pass_rate']:.0%} | "
            f"{group['p50_ms']}ms | {group['p95_ms']}ms |"
        )
        if group["failures"]:
            echo(f"|  failures: {', '.join(group['failures'])} |||||||||")
    if comparison is not None:
        echo("")
        echo(f"## compare: {dir_path} vs {compare}")
        for heading in ("new_failures", "fixed", "flaky"):
            items = comparison.get(heading, [])
            echo(f"### {heading} ({len(items)})")
            for entry in items:
                echo(f"- {entry}")
            if not items:
                echo("- (none)")

    finish()


def _case_key(row: dict) -> str:
    machine = row.get("machine", {})
    label = machine.get("label", "?") if isinstance(machine, dict) else str(machine)
    return f"{label}/{row.get('pack')}/{row.get('case')}"


def _compare_runs(old_rows: list[dict], new_rows: list[dict]) -> dict:
    old_by_key = {_case_key(r): r for r in old_rows}
    new_by_key = {_case_key(r): r for r in new_rows}
    new_failures: list[str] = []
    fixed: list[str] = []
    flaky: list[str] = []
    for key in sorted(set(old_by_key) | set(new_by_key)):
        old = old_by_key.get(key)
        new = new_by_key.get(key)
        if old is None or new is None:
            continue
        old_v, new_v = old.get("verdict"), new.get("verdict")
        if old_v == new_v:
            continue
        same_commit = (old.get("atlas") or "") == (new.get("atlas") or "") and old.get("atlas")
        if same_commit:
            flaky.append(f"{key}: {old_v} -> {new_v} (same commit {old.get('atlas')})")
            continue
        if new_v in ("fail", "error") and old_v == "pass":
            new_failures.append(f"{key}: {old_v} -> {new_v}")
        elif new_v == "pass" and old_v in ("fail", "error"):
            fixed.append(f"{key}: {old_v} -> {new_v}")
        else:
            flaky.append(f"{key}: {old_v} -> {new_v}")
    return {"new_failures": new_failures, "fixed": fixed, "flaky": flaky}


@app.command("share")
def share(
    dir_path: Path = typer.Argument(..., help="Run output directory."),
) -> None:
    """Build a redacted zip of a run. Lists files, asks y/n, never uploads."""
    target = dir_path / "results.jsonl"
    if not target.exists():
        echo(f"no results.jsonl in {dir_path}", err=True)
        raise typer.Exit(2)
    files = sorted(
        [p for p in dir_path.iterdir() if p.is_file()],
        key=lambda p: p.name,
    )
    if not files:
        echo("nothing to share", err=True)
        raise typer.Exit(2)
    echo("This zip will contain (already redacted):")
    for path in files:
        echo(f"- {path.name} ({path.stat().st_size} bytes)")
    echo("Atlas never uploads anything itself; send the zip by hand.")
    if not typer.confirm("Write the zip?", default=False):
        echo("aborted")
        raise typer.Exit(1)
    zip_path = dir_path.with_suffix(".zip")
    if zip_path.is_dir():
        zip_path = dir_path / "share.zip"
    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as handle:
        for path in files:
            # Re-check text content at export: results written by an older Atlas, or
            # before a secret was registered, may not have been masked.
            try:
                handle.writestr(path.name, redact_secrets(path.read_text(encoding="utf-8")))
            except UnicodeDecodeError:
                handle.write(path, arcname=path.name)
    echo(f"wrote {zip_path}")


@app.command("manual")
def manual(
    out: Path = typer.Option(Path("fieldtest-out"), "--out", help="Output directory."),
    label: str = typer.Option(None, "--label", help="Machine label."),
) -> None:
    """Walk through the manual pack and record each step."""
    from .core import Ctx
    from .machine import fingerprint
    from .results import Result, ResultsWriter
    from .sandbox import Sandbox, SandboxRefusal

    data_path = Path(__file__).parent / "data" / "manual.yaml"
    if not data_path.exists():
        echo("manual pack not installed yet (data/manual.yaml missing)", err=True)
        raise typer.Exit(2)
    steps = yaml.safe_load(data_path.read_text(encoding="utf-8")) or []
    if not isinstance(steps, list):
        echo("manual.yaml must hold a list of steps", err=True)
        raise typer.Exit(2)

    run_id = _new_run_id()
    machine = fingerprint(label=label)
    out.mkdir(parents=True, exist_ok=True)
    try:
        box = Sandbox()
    except SandboxRefusal as exc:
        echo(str(exc), err=True)
        raise typer.Exit(2)
    real_home = Path.home()
    with box:
        writer = ResultsWriter(
            out / "results.jsonl", sandbox_root=box.root, real_home=real_home
        )
        ctx = Ctx(box, run_id=run_id, label=machine["label"])
        void = ctx  # the context exists so manual steps run sandboxed too
        del void
        for index, step in enumerate(steps, start=1):
            echo("")
            echo(f"Step {index}/{len(steps)}: {step.get('id', index)}")
            echo(f"  Do: {step.get('instruction', '')}")
            echo(f"  Check: {step.get('check', '')}")
            answer = typer.prompt(
                "Result (pass/fail/skip)", default="skip"
            ).strip().lower()
            if answer not in ("pass", "fail", "skip"):
                answer = "skip"
            notes = typer.prompt("Notes", default="")
            writer.write(
                Result(
                    run_id=run_id,
                    machine=machine,
                    atlas=machine.get("atlas_commit"),
                    pack="manual",
                    case=str(step.get("id", index)),
                    verdict=answer,
                    reason=notes[:500],
                    ms=0.0,
                )
            )
        writer.close()
    echo(f"recorded {len(steps)} manual step(s) in {out}/results.jsonl")
