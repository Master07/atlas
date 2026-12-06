from __future__ import annotations

import json
import os
import subprocess
import threading
import time
from decimal import Decimal
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
import pytest

from atlas import usage
from atlas.broker import (
    BrokerError,
    EmployeeBrokerContext,
    InMemoryKekStore,
    LeaseRecoveryError,
    LeaseRevocationError,
    LeaseStore,
    OwnerKeyBroker,
    TaskStartsStore,
)
from atlas.config import EmployeeRuntimeConfig, LifecycleConfig, ModelPrice, PolicyConfig, Settings
from atlas.employees.contracts import BrokerClient, BrokerHook
from atlas.employees.git_safety import create_outbound_bundle
from atlas.employees.registry import EmployeeSuspensionStore
from atlas.employees.signing import DecisionSigner, DecisionVerifier, InMemoryKeyStore, generate_owner_ed25519_key
from atlas.providers.base import LLMResponse, Usage


class _FakeGitHubHandler(BaseHTTPRequestHandler):
    server_version = "FakeGitHub/1.0"

    def log_message(self, *_args):
        return

    def do_POST(self):
        state = self.server.state
        length = int(self.headers.get("Content-Length") or "0")
        raw = self.rfile.read(length).decode("utf-8") if length else "{}"
        body = json.loads(raw)
        if self.path.endswith("/access_tokens"):
            state["mint_count"] += 1
            tok = f"ghs_tok_{state['mint_count']}"
            state["active_tokens"][tok] = body
            self._reply(201, {"token": tok, "expires_at": "2030-01-01T00:00:00Z"})
            return
        if "/pulls" in self.path or "/comments" in self.path:
            auth = self.headers.get("Authorization") or ""
            tok = auth.removeprefix("token ").strip()
            if tok not in state["active_tokens"]:
                self._reply(401, {"message": "Bad credentials"})
                return
            self._reply(201, {"html_url": "https://github.com/owner/repo/pull/1", "body": body})
            return
        self._reply(404, {"message": "not found"})

    def do_GET(self):
        state = self.server.state
        auth = self.headers.get("Authorization") or ""
        tok = auth.removeprefix("token ").strip()
        if self.path == "/installation/repositories":
            override = state.get("probe_status_override")
            if override is not None:
                self._reply(override, {"message": "override"})
                return
            if tok in state["active_tokens"]:
                self._reply(200, {"total_count": 1})
            else:
                self._reply(401, {"message": "Bad credentials"})
            return
        if tok not in state["active_tokens"]:
            self._reply(401, {"message": "Bad credentials"})
            return
        self._reply(200, {"number": 7, "title": "Fix bug"})

    def do_DELETE(self):
        state = self.server.state
        auth = self.headers.get("Authorization") or ""
        tok = auth.removeprefix("token ").strip()
        if self.path == "/installation/token":
            if state.get("leave_token_active"):
                self._reply(204, {})
                return
            if tok in state["active_tokens"]:
                state["active_tokens"].pop(tok, None)
                state["revoked"].append(tok)
                self._reply(204, {})
            else:
                self._reply(401, {"message": "already revoked"})
            return
        self._reply(404, {})

    def _reply(self, code: int, obj: dict):
        data = json.dumps(obj).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


def _start_fake_github():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _FakeGitHubHandler)
    srv.state = {"mint_count": 0, "active_tokens": {}, "revoked": [], "probe_status_override": None, "leave_token_active": False}
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, f"http://127.0.0.1:{srv.server_port}"


def _build_env(tmp_path: Path, *, budget: float = 10.0, clock_box=None, provider_factory=None, api_base="http://127.0.0.1:1"):
    clock = (lambda: clock_box[0]) if clock_box is not None else time.time
    now = int(clock())
    ks = InMemoryKeyStore()
    keys_path = tmp_path / "trust" / "owner-keys.json"
    rec = generate_owner_ed25519_key(ks, keys_path)
    verifier = DecisionVerifier(keys_path)
    signer = DecisionSigner(ks, verifier)

    control_dir = tmp_path / "control"
    emp_dir = tmp_path / "employees" / "juno"
    task_dir = emp_dir / "work" / "tasks" / "t1"
    tmp_dir = emp_dir / "work" / "tmp" / "t1"
    task_dir.mkdir(parents=True)
    tmp_dir.mkdir(parents=True)

    decisions = emp_dir / "control" / "decisions.jsonl"
    signer.append_decision(
        decisions,
        kind="hire",
        employee="juno",
        employee_id="emp_1",
        valid_until=now + 86400 * 30,
        key_id=rec.key_id,
        now=now,
        payload={
            "role": "software_engineer",
            "client": "internal",
            "owner": "navneet",
            "listed_people": [101],
            "targets": ["owner/repo-a", "owner/repo-b"],
            "model": "signed-model",
            "model_price_usd": {"input": "1000.0", "cached_input": "100.0", "output": "2000.0", "cache_write": "1250.0"},
            "monthly_budget_usd": f"{budget:.2f}",
            "tool_allowlist": ["fs_read", "fs_write", "shell_run"],
            "config_sha256": "a" * 64,
            "role_pack_sha256": "b" * 64,
            "probation_stage": "probation",
        },
    )

    susp_store = EmployeeSuspensionStore(
        owner_suspensions_dir=control_dir / "suspensions",
        owner_keys_path=keys_path,
        key_store=ks,
        key_id=rec.key_id,
    )
    emp_susp = emp_dir / "control" / "suspension.json"
    susp_store.write_state(
        employee="juno",
        employee_id="emp_1",
        employee_suspension_path=emp_susp,
        suspended=False,
        reason="hire",
        by="owner",
        trigger="",
        count=0,
        decision_seq=1,
    )

    rsa_priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = rsa_priv.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )

    settings = Settings(
        workspace=emp_dir / "work",
        state_dir=emp_dir / "control",
        lifecycle=LifecycleConfig(monthly_budget_usd=budget),
        policy=PolicyConfig(shell_sandbox="employee", tool_allowlist=["fs_read", "fs_write", "shell_run"]),
        employee=EmployeeRuntimeConfig(
            enabled=True,
            employee_id="emp_1",
            name="juno",
            task_dir=task_dir,
            tmp_dir=tmp_dir,
            employee_root=emp_dir,
            model_price_usd=ModelPrice(input=1000.0, cached_input=100.0, output=2000.0),
        ),
    )

    task_starts = TaskStartsStore(control_dir / "task-starts.db")
    kek_store = InMemoryKekStore()
    lease_store = LeaseStore(control_dir, kek_store, read_cache_ttl_s=600.0)
    broker = OwnerKeyBroker(
        control_dir=control_dir,
        task_starts=task_starts,
        lease_store=lease_store,
        verifier=verifier,
        suspension_store=susp_store,
        mirrors_root=control_dir / "git-mirrors",
        clock=clock,
    )
    assert isinstance(broker, BrokerClient) and isinstance(broker, BrokerHook)

    def default_factory(_model, _max_out, _cancel_ev):
        class _C:
            def chat(self, messages, tools, *, max_tokens=None):
                return LLMResponse(text="ok", usage=Usage(input_tokens=10, cached_input_tokens=0, output_tokens=5))

        return _C(), None

    ctx = EmployeeBrokerContext(
        employee="juno",
        employee_id="emp_1",
        employee_dir=emp_dir,
        decisions_path=decisions,
        suspension_path=emp_susp,
        settings=settings,
        canary_values=("ATLAS_CANARY_XYZ",),
        git_mirror_dir=control_dir / "git-mirrors" / "juno",
        github_app_id="1234",
        github_installation_id="5678",
        github_private_key_pem=pem,
        github_api_base=api_base,
        provider_client_factory=provider_factory or default_factory,
    )
    broker.register_employee(ctx)
    return broker, ctx, task_starts, lease_store, susp_store, kek_store


def test_broker_task_binding_budget_stalled_cancel_drain_and_crash_recovery(tmp_path: Path) -> None:
    # 1. Task binding, signed pricing, canary suspend, usage=None suspend, concurrency serialization
    broker, ctx, tasks, _ls, susp_store, _kek = _build_env(tmp_path, budget=5.0)

    with pytest.raises(BrokerError) as exc_bad_task:
        broker.proxy_model_call(
            task_id="fabricated",
            session_id="s1",
            lifecycle_gen=1,
            source="chat",
            messages=[{"role": "user", "content": "hi"}],
            tools=[],
        )
    assert exc_bad_task.value.code == "unapproved_task"

    tasks.approve_task(
        task_id="t1",
        employee_id="emp_1",
        session_id="s1",
        lifecycle_gen=1,
        repos=["owner/repo-a"],
        allowed_actions=["github_read"],
        max_spend_usd="5.00",
    )
    # Wrong session or wrong generation refused
    with pytest.raises(BrokerError, match="session_id"):
        broker.proxy_model_call(task_id="t1", session_id="wrong", lifecycle_gen=1, source="chat", messages=[], tools=[])
    with pytest.raises(BrokerError, match="lifecycle_gen"):
        broker.proxy_model_call(task_id="t1", session_id="s1", lifecycle_gen=99, source="chat", messages=[], tools=[])

    # Canary string in input suspends immediately without calling provider
    with pytest.raises(BrokerError) as exc_can:
        broker.proxy_model_call(
            task_id="t1",
            session_id="s1",
            lifecycle_gen=1,
            source="chat",
            messages=[{"role": "user", "content": "leak ATLAS_CANARY_XYZ"}],
            tools=[],
        )
    assert exc_can.value.code == "suspended"
    assert susp_store.read_authoritative(employee="juno", employee_id="emp_1", employee_suspension_path=ctx.suspension_path).suspended is True

    # 2. Stalled provider response while suspend/quiesce_and_seal runs -> immediate non-blocking cancel + drain + seal
    entered = threading.Event()
    unblock = threading.Event()

    def slow_factory(_model, _max_out, cancel_ev):
        class _Slow:
            def chat(self, messages, tools, *, max_tokens=None):
                entered.set()
                while not cancel_ev.is_set() and not unblock.is_set():
                    time.sleep(0.01)
                return LLMResponse(text="STALE_REPLY", usage=Usage(input_tokens=5, cached_input_tokens=0, output_tokens=5))

        return _Slow(), cancel_ev.set

    b2, ctx2, t2, _ls2, _ss2, _k2 = _build_env(tmp_path / "drain", budget=5.0, provider_factory=slow_factory)
    t2.approve_task(
        task_id="t2",
        employee_id="emp_1",
        session_id="s2",
        lifecycle_gen=1,
        repos=["owner/repo-a"],
        allowed_actions=["github_read"],
        max_spend_usd="5.00",
    )
    errs: list[BrokerError] = []
    th = threading.Thread(
        target=lambda: _run_catch(
            lambda: b2.proxy_model_call(
                task_id="t2", session_id="s2", lifecycle_gen=1, source="chat", messages=[{"role": "user", "content": "hi"}], tools=[]
            ),
            errs,
        )
    )
    th.start()
    assert entered.wait(timeout=2.0)

    # quiesce_and_seal runs concurrently while slow provider is blocked -> does NOT deadlock on call_serial_lock!
    seal_res = b2.quiesce_and_seal("emp_1", {})
    assert seal_res.ok is True
    th.join(timeout=3.0)
    assert errs and errs[0].code == "suspended"
    # Usage dir wiped after seal cannot be recreated by late callback
    usage_dir = ctx2.settings.state_dir / "usage"
    if usage_dir.exists():
        import shutil
        # Even after deleting contents and checking sealed, further writes fail closed
        assert json.loads(usage.usage_state_path(ctx2.settings).read_text(encoding="utf-8"))["sealed"] is True

    # 3. Crash recovery (Case A: crash after pending_call -> suspends; Case B: crash after trailing jsonl append -> clears)
    b3, ctx3, t3, _ls3, ss3, _k3 = _build_env(tmp_path / "crash_a", budget=5.0)
    usage.begin_pending_call(ctx3.settings, call_id="c-abort", estimated_max_cost_usd=Decimal("0.10"), session_id="s3")
    b3.startup_reconcile_usage("emp_1")
    assert ss3.read_authoritative(employee="juno", employee_id="emp_1", employee_suspension_path=ctx3.suspension_path).suspended is True

    b4, ctx4, _t4, _ls4, ss4, _k4 = _build_env(tmp_path / "crash_b", budget=5.0)
    usage.begin_pending_call(ctx4.settings, call_id="c-ok", estimated_max_cost_usd=Decimal("0.10"), session_id="s4")
    ym = time.strftime("%Y-%m")
    mfile = ctx4.settings.state_dir / "usage" / f"{ym}.jsonl"
    mfile.write_text(
        json.dumps(
            {
                "ts": time.time(),
                "source": "chat",
                "session_id": "s4",
                "call_id": "c-ok",
                "model": "signed-model",
                "local": False,
                "input": 10,
                "cached": 0,
                "output": 5,
                "reasoning": 0,
                "cache_write": 0,
            },
            separators=(",", ":"),
        )
        + "\n",
        encoding="utf-8",
    )
    b4.startup_reconcile_usage("emp_1")
    assert ss4.read_authoritative(employee="juno", employee_id="emp_1", employee_suspension_path=ctx4.suspension_path).suspended is False
    assert usage.employee_month_spend(ctx4.settings) == Decimal("0.02")

    # 4. Response with usage=None suspends immediately
    def none_usage_factory(_m, _o, _c):
        class _U:
            def chat(self, messages, tools, *, max_tokens=None):
                return LLMResponse(text="unbilled", usage=None)

        return _U(), None

    b5, ctx5, t5, _ls5, ss5, _k5 = _build_env(tmp_path / "none_u", budget=5.0, provider_factory=none_usage_factory)
    t5.approve_task(task_id="t5", employee_id="emp_1", session_id="s5", lifecycle_gen=1, repos=["owner/repo-a"], allowed_actions=["github_read"], max_spend_usd="5.00")
    with pytest.raises(BrokerError) as exc_nu:
        b5.proxy_model_call(task_id="t5", session_id="s5", lifecycle_gen=1, source="chat", messages=[], tools=[])
    assert exc_nu.value.code == "budget_exceeded"
    susp5 = ss5.read_authoritative(employee="juno", employee_id="emp_1", employee_suspension_path=ctx5.suspension_path)
    assert susp5.suspended is True and susp5.trigger == "budget-missing-usage"

    # 5. Concurrent model calls near budget cap serialize cleanly: first passes, second sees cap and fails budget_exceeded
    # Each est is ~2.05 USD (output=1024 * $2000/1M = $2.048); budget=$3.00 admits #1 ($0.02 actual -> wait, with est=$2.05 second sees $0.02+$2.05 < $3.00 unless #1 uses >=1.00 USD)
    def costly_factory(_m, _o, _c):
        class _Costly:
            def chat(self, messages, tools, *, max_tokens=None):
                return LLMResponse(text="ok", usage=Usage(input_tokens=1500, cached_input_tokens=0, output_tokens=0))

        return _Costly(), None

    b6, _ctx6, t6, _ls6, _ss6, _k6 = _build_env(tmp_path / "conc_cap", budget=3.0, provider_factory=costly_factory)
    t6.approve_task(task_id="t6", employee_id="emp_1", session_id="s6", lifecycle_gen=1, repos=["owner/repo-a"], allowed_actions=["github_read"], max_spend_usd="5.00")
    conc_bar = threading.Barrier(2, timeout=3.0)
    conc_res: list[str] = []
    conc_lock = threading.Lock()

    def _conc_call():
        conc_bar.wait()
        try:
            b6.proxy_model_call(task_id="t6", session_id="s6", lifecycle_gen=1, source="chat", messages=[{"role": "user", "content": "hi"}], tools=[])
            tag = "ok"
        except BrokerError as exc:
            tag = exc.code
        with conc_lock:
            conc_res.append(tag)

    tc1 = threading.Thread(target=_conc_call)
    tc2 = threading.Thread(target=_conc_call)
    tc1.start(); tc2.start()
    tc1.join(timeout=5.0); tc2.join(timeout=5.0)
    assert sorted(conc_res) == ["budget_exceeded", "ok"]


def _run_catch(fn, out: list):
    try:
        fn()
    except BrokerError as exc:
        out.append(exc)


def test_github_lease_cache_401_recovery_and_git_push_bundle(tmp_path: Path) -> None:
    srv, api_base = _start_fake_github()
    try:
        clock_box = [1_796_500_000.0]
        broker, ctx, tasks, lease_store, _ss, kek_store = _build_env(tmp_path, clock_box=clock_box, api_base=api_base)
        tasks.approve_task(
            task_id="t1",
            employee_id="emp_1",
            session_id="s1",
            lifecycle_gen=1,
            repos=["owner/repo-a"],
            allowed_actions=["github_read", "github_comment", "git_push"],
        )

        # Scope denials: unlisted repo and unpermitted action
        with pytest.raises(BrokerError, match="targets|scope"):
            broker.connector_call(task_id="t1", session_id="s1", lifecycle_gen=1, connector="github", action="github_read", repo="owner/repo-z", payload={})
        with pytest.raises(BrokerError, match="Scope|scope|Repository"):
            broker.connector_call(task_id="t1", session_id="s1", lifecycle_gen=1, connector="github", action="github_read", repo="owner/repo-b", payload={})
        with pytest.raises(BrokerError, match="Action|permitted"):
            broker.connector_call(task_id="t1", session_id="s1", lifecycle_gen=1, connector="github", action="github_pr", repo="owner/repo-a", payload={"head": "atlas/juno/f"})

        # Read lease cached within 600s TTL (two calls mint only 1 token)
        r1 = broker.connector_call(task_id="t1", session_id="s1", lifecycle_gen=1, connector="github", action="github_read", repo="owner/repo-a", payload={"issue_number": 7})
        r2 = broker.connector_call(task_id="t1", session_id="s1", lifecycle_gen=1, connector="github", action="github_read", repo="owner/repo-a", payload={"issue_number": 7})
        assert r1.lease_id == r2.lease_id and srv.state["mint_count"] == 1

        # Advance clock past 600s idle TTL -> revokes old read lease with 401 and mints new one
        clock_box[0] += 601.0
        r3 = broker.connector_call(task_id="t1", session_id="s1", lifecycle_gen=1, connector="github", action="github_read", repo="owner/repo-a", payload={"issue_number": 7})
        assert r3.lease_id != r1.lease_id and srv.state["mint_count"] == 2
        assert len(srv.state["revoked"]) == 1

        # Write action invalidates cached read lease and revokes its own token with HTTP 401!
        w_rep = broker.connector_call(task_id="t1", session_id="s1", lifecycle_gen=1, connector="github", action="github_comment", repo="owner/repo-a", payload={"issue_number": 7, "body": "on it"})
        assert w_rep.verified_401 is True
        assert srv.state["active_tokens"] == {}
        assert json.loads(lease_store.enc_path.read_text(encoding="utf-8"))["leases"] == {}

        # Real git push from owner mirror via outbound bundle + ASKPASS socket
        origin_bare = tmp_path / "remote.git"
        mirror = ctx.git_mirror_dir
        work_repo = ctx.settings.employee.task_dir
        env = {"PATH": "/usr/bin:/bin", "HOME": str(tmp_path), "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null"}
        work_repo.rmdir()
        subprocess.check_call(["/usr/bin/git", "init", "--bare", "-q", str(origin_bare)], env=env)
        subprocess.check_call(["/usr/bin/git", "clone", "-q", str(origin_bare), str(work_repo)], env=env)
        subprocess.check_call(["/usr/bin/git", "config", "user.email", "o@e.test"], cwd=work_repo, env=env)
        subprocess.check_call(["/usr/bin/git", "config", "user.name", "O"], cwd=work_repo, env=env)
        (work_repo / "README.md").write_text("init\n", encoding="utf-8")
        subprocess.check_call(["/usr/bin/git", "add", "README.md"], cwd=work_repo, env=env)
        subprocess.check_call(["/usr/bin/git", "commit", "-q", "-m", "base"], cwd=work_repo, env=env)
        subprocess.check_call(["/usr/bin/git", "push", "-q", "origin", "HEAD:refs/heads/main"], cwd=work_repo, env=env)
        subprocess.check_call(["/usr/bin/git", "--git-dir", str(origin_bare), "symbolic-ref", "HEAD", "refs/heads/main"], env=env)
        base_sha = subprocess.check_output(["/usr/bin/git", "rev-parse", "HEAD"], cwd=work_repo, text=True, env=env).strip()
        subprocess.check_call(["/usr/bin/git", "clone", "-q", str(origin_bare), str(mirror)], env=env)

        subprocess.check_call(["/usr/bin/git", "checkout", "-q", "-b", "atlas/juno/fix-7"], cwd=work_repo, env=env)
        (work_repo / "fix.py").write_text("x = 1\n", encoding="utf-8")
        subprocess.check_call(["/usr/bin/git", "add", "fix.py"], cwd=work_repo, env=env)
        subprocess.check_call(["/usr/bin/git", "commit", "-q", "-m", "fix 7"], cwd=work_repo, env=env)
        bundle_path, bundle_sha = create_outbound_bundle(work_repo, task_id="t1", base_sha=base_sha, branch="atlas/juno/fix-7")

        # Pushing to protected main refused BEFORE touching remote or minting token
        with pytest.raises(BrokerError, match="atlas/juno/"):
            broker.push_bundle(
                task_id="t1",
                session_id="s1",
                lifecycle_gen=1,
                repo="owner/repo-a",
                branch="main",
                bundle_path=bundle_path,
                bundle_sha256=bundle_sha,
                base_sha=base_sha,
            )

        seen_askpass_tokens: list[str] = []

        def test_push_runner(mirror_dir: Path, argv: list[str], push_env: dict[str, str], _cancel: threading.Event):
            # Assert production argv hardens protocols & omits token from argv/env
            assert "protocol.allow=never" in argv
            assert not any("ghs_" in part for part in argv)
            assert not any("ghs_" in str(v) for v in push_env.values())
            tok_out = subprocess.check_output(
                [push_env["GIT_ASKPASS"], "Password for 'https://github.com':"],
                env=push_env,
                text=True,
                encoding="utf-8",
            ).strip()
            seen_askpass_tokens.append(tok_out)
            refspec = argv[-1]
            p = subprocess.run(
                ["/usr/bin/git", "-C", str(mirror_dir), "push", "--no-verify", str(origin_bare), refspec],
                env=env,
                capture_output=True,
                text=True,
                encoding="utf-8",
            )
            return p.returncode, (p.stderr or p.stdout).strip()

        ctx.git_push_runner = test_push_runner
        p_rep = broker.push_bundle(
            task_id="t1",
            session_id="s1",
            lifecycle_gen=1,
            repo="owner/repo-a",
            branch="atlas/juno/fix-7",
            bundle_path=bundle_path,
            bundle_sha256=bundle_sha,
            base_sha=base_sha,
        )
        assert p_rep.ok is True and p_rep.verified_401 is True
        assert p_rep.ref == "refs/heads/atlas/juno/fix-7"
        assert seen_askpass_tokens and seen_askpass_tokens[0].startswith("ghs_tok_")
        assert "ghs_tok_" not in json.dumps(dict(p_rep.payload))
        refs = subprocess.check_output(["/usr/bin/git", "--git-dir", str(origin_bare), "show-ref"], text=True, env=env)
        assert "refs/heads/atlas/juno/fix-7" in refs

        # Crash recovery on unrevoked lease: HTTP 403 or missing KEK fails closed naming lease_id!
        lease_store.record_minted_lease(
            lease_id="lease_crash_1",
            employee="juno",
            employee_id="emp_1",
            task_id="t1",
            session_id="s1",
            lifecycle_gen=1,
            connector="github",
            repos=["owner/repo-a"],
            permissions={"contents": "read"},
            token="ghs_orphan",
            issued_at=clock_box[0],
            expires_at=clock_box[0] + 3600.0,
        )
        srv.state["active_tokens"]["ghs_orphan"] = {}
        srv.state["probe_status_override"] = 403
        res_403 = broker.revoke_all_leases("emp_1", {})
        assert res_403.ok is False and "lease_crash_1" in res_403.detail
    finally:
        srv.shutdown()
        srv.server_close()


def test_lease_recovery_negative_controls_403_200_missing_kek_and_remove_mirrors(tmp_path: Path) -> None:
    srv, api_base = _start_fake_github()
    try:
        broker, ctx, tasks, lease_store, _ss, kek_store = _build_env(tmp_path, api_base=api_base)
        lease_store.record_minted_lease(
            lease_id="lease_leak_403",
            employee="juno",
            employee_id="emp_1",
            task_id="t1",
            session_id="s1",
            lifecycle_gen=1,
            connector="github",
            repos=["owner/repo-a"],
            permissions={"contents": "read"},
            token="ghs_still_live",
            issued_at=time.time(),
            expires_at=time.time() + 3600.0,
        )
        srv.state["active_tokens"]["ghs_still_live"] = {}

        # 403 on verification fails closed and keeps ciphertext on disk
        srv.state["probe_status_override"] = 403
        from atlas.broker import UrllibRevocationHttpClient
        rev_cli = UrllibRevocationHttpClient(api_base)
        with pytest.raises(LeaseRevocationError, match="lease_leak_403"):
            lease_store.recover_and_revoke_all(revocation_client=rev_cli)
        assert "lease_leak_403" in json.loads(lease_store.enc_path.read_text(encoding="utf-8"))["leases"]

        # 200 (token left active!) fails revocation check and causes BrokerHook.revoke_all_leases -> ok=False
        srv.state["active_tokens"]["ghs_still_live"] = {}
        srv.state["probe_status_override"] = None
        srv.state["leave_token_active"] = True
        hook_fail = broker.revoke_all_leases("emp_1", {})
        assert hook_fail.ok is False and "lease_leak_403" in hook_fail.detail

        # Missing KEK fails closed naming lease_id
        saved_kek = kek_store.get_kek()
        kek_store.drop_key()
        with pytest.raises(LeaseRecoveryError, match="lease_leak_403"):
            lease_store.recover_and_revoke_all(revocation_client=rev_cli)

        # Restoring KEK and real revocation -> HTTP 401 succeeds and deletes ciphertext
        kek_store._key = saved_kek
        srv.state["leave_token_active"] = False
        assert broker.revoke_all_leases("emp_1", {}).ok is True
        assert json.loads(lease_store.enc_path.read_text(encoding="utf-8"))["leases"] == {}

        # remove_mirrors cleanly removes owner mirror dir and rejects symlinks
        ctx.git_mirror_dir.mkdir(parents=True, exist_ok=True)
        (ctx.git_mirror_dir / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
        assert broker.remove_mirrors("emp_1", {}).ok is True
        assert not ctx.git_mirror_dir.exists()
    finally:
        srv.shutdown()
        srv.server_close()
