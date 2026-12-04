"""Cockpit screen data. No execution endpoints live here."""
from __future__ import annotations

from dataclasses import asdict
from pathlib import Path
from datetime import datetime, timezone
import sys
from typing import Any

from fastapi import HTTPException, Body

from .. import __version__, job_approvals
from ..config import find_config_file, default_config_dir
from ..platform.base import effective_platform
from ..safety import decide
from ..skills.model import SkillError, SkillNotFound, render
from ..skills.runtime import coerce_inputs, _step_args
from ..skills.store import SkillStore
from ..tools import all_tools


def install_read_routes(app, settings):
    store = SkillStore(settings)

    @app.exception_handler(SkillError)
    async def invalid_skill(request, exc):
        from starlette.responses import JSONResponse
        return JSONResponse({'detail': str(exc)}, status_code=404 if isinstance(exc, SkillNotFound) else 400)

    @app.get('/api/skills')
    def skills():
        out = []
        for summary in store.list_skills():
            item = asdict(summary)
            try:
                loaded = store.load(summary.name)
                item['allowed_tools'] = loaded.allowed_tools
                item['kind'] = loaded.kind
                item['ever_enabled'] = store.has_been_enabled(summary.name)
            except SkillError:
                item['allowed_tools'] = []
                item['kind'] = 'steps'
            out.append(item)
        return {'skills': out}

    def review_fields(loaded, path):
        from ..skills.manifest import parse_manifest
        from ..skills.runner import sandbox_command, TOOLHOST
        data = {'kind': loaded.kind, 'version': loaded.version}
        if loaded.kind == 'tool':
            _, state, reason = sandbox_command(
                [sys.executable, '-I', '-S', str(TOOLHOST)], settings.state_dir / 'tool-preview')
            data.update(name=loaded.name, description=loaded.description,
                        enabled=store.is_enabled(loaded.name), ever_enabled=store.has_been_enabled(loaded.name),
                        manifest=parse_manifest(loaded.manifest.encode('utf-8')), code=loaded.code,
                        os_sandbox={'state': state, 'reason': reason},
                        date=datetime.fromtimestamp(path.stat().st_mtime, timezone.utc).isoformat())
        return data

    @app.get('/api/skills/{name}')
    def skill(name: str):
        loaded = store.load(name)
        return dict(rendered=render(loaded), versions=store.history(name),
                    **review_fields(loaded, store.skill_path(name)))

    @app.get('/api/skills/{name}/versions/{version}')
    def skill_version(name: str, version: int):
        loaded = store.load_version(name, version)
        path = store.history_dir / name / f'v{version}' / 'SKILL.md'
        return dict(rendered=render(loaded), **review_fields(loaded, path))

    @app.post('/api/skills/{name}/enable')
    def enable(name: str, body: Any = Body(default=None)):
        skill = store.load(name)
        version = skill.version
        if skill.kind == 'tool':
            if not isinstance(body, dict) or body.get('confirm') is not True:
                raise HTTPException(409, 'Tool enabling requires confirm: true after code review')
            version = body.get('version')
            if type(version) is not int or version != skill.version:
                raise HTTPException(409, 'Tool version changed or is missing; review the current version')
        try:
            store.set_enabled(name, True, version=version)
        except SkillError as exc:
            raise HTTPException(409, str(exc)) from None
        return {'ok': True}

    @app.post('/api/skills/{name}/disable')
    def disable(name: str):
        store.set_enabled(name, False)
        return {'ok': True}

    @app.post('/api/skills/{name}/test')
    def test_skill(name: str, body: dict):
        skill = store.load(name)
        values = coerce_inputs(skill, body.get('inputs'))
        available, why = store._availability(skill)
        tools = {t.name:t for t in all_tools()}
        steps = []
        for index, step in enumerate(skill.steps):
            args = _step_args(step.tool, step.args, values, effective_platform())
            from ..tools.paths import workspace_args
            args = workspace_args(step.tool, args, settings.workspace)
            tool = tools.get(step.tool)
            if not available or not store.is_enabled(name):
                verdict, reason = 'deny', why or 'skill disabled'
            elif tool is None:
                verdict, reason = 'deny', 'tool unavailable on this platform'
            elif skill.allowed_tools is not None and step.tool not in skill.allowed_tools and step.tool != 'skill_use':
                verdict, reason = 'deny', 'outside skill allowed_tools'
            else:
                verdict, reason = decide(tool, args, settings)
            steps.append(dict(tool=step.tool, args=args, verdict=verdict, reason=reason))
            if step.save_as:
                values[step.save_as] = f'<output of step {index+1}>'
        return {'steps': steps, 'dry_run': True}

    @app.get('/api/memory')
    def memory():
        try:
            text = settings.memory_file.read_text(encoding='utf-8')
        except FileNotFoundError:
            text = ''
        pending, ok = job_approvals.read_pending(settings)
        body = {'text': text, 'size': len(text.encode('utf-8')),
                'proposal_pending': bool(ok and any(r.get('kind') == 'memory_proposal' for r in pending))}
        if not ok:
            body['note'] = job_approvals.UNREADABLE
        return body

    @app.get('/api/jobs')
    def jobs():
        from ..scheduler import describe_job
        from apscheduler.triggers.cron import CronTrigger
        from datetime import datetime
        try:
            lines = (settings.state_dir/'jobs.log').read_text(encoding='utf-8').splitlines()
        except FileNotFoundError:
            lines = []
        from .. import job_approvals
        pending, ok = job_approvals.read_pending(settings)
        waiting: dict[str, list[str]] = {}
        if ok:
            for record in pending:
                name = record.get("job_name")
                if isinstance(name, str) and name and record.get("kind") != "memory_proposal":
                    waiting.setdefault(name, []).append(str(record.get("id")))
        result = []
        for job in settings.jobs:
            item = describe_job(job)
            item["waiting"] = waiting.get(job.name, [])
            trigger = CronTrigger.from_crontab(job.cron)
            next_fire = trigger.get_next_fire_time(None, datetime.now().astimezone())
            item['next_fire_time'] = next_fire.isoformat() if next_fire else None
            item['last_result'] = next((line for line in reversed(lines) if f'[{job.name}]' in line), None)
            result.append(item)
        body = {'jobs': result}
        if not ok:
            body['note'] = job_approvals.UNREADABLE
        return body

    @app.get('/api/policy')
    def policy():
        from ..policy_view import describe_policy
        from ..safety.policy import protected_paths
        from ..secrets import known_secret_names, source_of
        p = settings.policy
        return dict(mode=p.mode, shell_allowlist=p.shell_allowlist,
                    allowed_roots=[str(p) for p in settings.allowed_roots()],
                    deny_paths=[str(p) for p in settings.deny_roots()],
                    protected_paths=[str(p) for p in protected_paths(settings)],
                    browser_allowlist=p.browser_allowlist, app_allowlist=p.app_allowlist,
                    allow_browser=p.allow_browser, security_enabled=p.security_enabled,
                    surfaces=settings.surfaces.model_dump(), provider=settings.provider,
                    model=settings.model, platform=effective_platform(), version=__version__,
                    config_file=str(find_config_file() or default_config_dir()/'config.toml'),
                    secrets={name: source_of(name) or 'unset' for name in known_secret_names(settings)},
                    **describe_policy(settings))

    @app.get('/api/fieldtest/summary')
    def fieldtest_summary(dir: str | None = None):
        from ..fieldtest.cli import _load_run, _summarize
        try:
            path = Path(dir).expanduser().resolve() if dir else (settings.state_dir/'fieldtest').resolve()
            roots = (settings.state_dir.resolve(), settings.workspace.resolve())
            target = (path/'results.jsonl').resolve()
        except (OSError, ValueError, RuntimeError):
            raise HTTPException(400, 'invalid results directory')
        if not any(path.is_relative_to(r) and target.is_relative_to(r) for r in roots):
            raise HTTPException(400, 'directory outside state dir and workspace')
        try:
            rows = _load_run(path, on_malformed=lambda _:None)
        except FileNotFoundError:
            rows = []
        return {'dir': str(path), 'summary': _summarize(rows), 'no_results': not rows}
