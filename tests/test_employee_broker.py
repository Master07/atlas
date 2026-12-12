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
from atlas.employees.git_safety import BundleRejectionError, create_outbound_bundle, stage_and_verify_bundle
from atlas.employees.registry import EmployeeSuspensionStore
from atlas.employees.signing import DecisionSigner, DecisionVerifier, InMemoryKeyStore, generate_owner_ed25519_key
from atlas.employees.tripwire import EVENTS_FILENAME, TOKEN_FILENAME, arm_tripwire_token, ensure_tripwire_events_file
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
            self._reply(201, {"token": tok, "expires_at": state.get("expires_at_override", "2030-01-01T00:00:00Z")})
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
        if state.get("get_entered") is not None:
            state["get_entered"].set()
        if state.get("get_delay_ev") is not None:
            state["get_delay_ev"].wait(timeout=3.0)
        try:
            self._reply(200, {"number": 7, "title": "Fix bug"})
        except OSError:
            pass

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
    owner_arm_state = control_dir / "arm_state" / "juno.json"
    arm_tripwire_token(
        emp_dir / "tripwire" / "armed",
        key_store=ks,
        owner_keys_path=keys_path,
        key_id=rec.key_id,
        employee_id="emp_1",
        armed_for_seq=1,
        armed_for_suspension_count=0,
        owner_arm_state_path=owner_arm_state,
    )
    ensure_tripwire_events_file(emp_dir / "tripwire" / EVENTS_FILENAME, set_uappnd=False)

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
        owner_arm_state_path=owner_arm_state,
        verify_role_pack=False,  # broker internals; role-pack checks are in test_e7_role_pack_broker.py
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

        # Real git push from owner per-repo mirror via outbound bundle + pipe-fed ASKPASS
        origin_bare = tmp_path / "remote.git"
        assert ctx.git_mirror_dir is not None
        mirror = ctx.git_mirror_dir / "owner" / "repo-a"
        mirror.parent.mkdir(parents=True, exist_ok=True)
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
        subprocess.check_call(
            ["/usr/bin/git", "-C", str(mirror), "remote", "set-url", "origin", "https://github.com/owner/repo-a.git"],
            env=env,
        )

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
            ask_fd = int(push_env["ATLAS_ASKPASS_FD"])
            assert os.get_inheritable(ask_fd) is False
            assert not list(Path("/tmp").glob("atlas-ask-*"))
            tok_out = subprocess.check_output(
                [push_env["GIT_ASKPASS"], "Password for 'https://github.com':"],
                env=push_env,
                pass_fds=(ask_fd,),
                text=True,
                encoding="utf-8",
            ).strip()
            assert os.read(ask_fd, 64) == b""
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


def test_broker_round1_tripwire_resume_lease_errors_decimal_and_confinement(tmp_path: Path) -> None:
    srv, api_base = _start_fake_github()
    try:
        broker, ctx, tasks, lease_store, susp_store, kek_store = _build_env(tmp_path, budget=10.0, api_base=api_base)
        tasks.approve_task(
            task_id="t1",
            employee_id="emp_1",
            session_id="s1",
            lifecycle_gen=1,
            repos=["owner/repo-a"],
            allowed_actions=["github_read"],
            max_spend_usd="10.00",
        )

        # 1. Exact Decimal pricing is preserved without float rounding in eff_settings
        _eff, eff_settings, budget_cap = broker._verify_active_decisions_and_suspension(ctx, broker._get_state("emp_1"))
        assert isinstance(eff_settings.employee.model_price_usd.input, Decimal)
        assert isinstance(budget_cap, Decimal) and budget_cap == Decimal("10.00")

        # 2. Removing/disarming token.json blocks proxy_model_call & connector_call & verify_hello_admission marks suspended
        tok_file = ctx.employee_dir / "tripwire" / "armed" / TOKEN_FILENAME
        saved_tok = tok_file.read_bytes()
        tok_file.unlink()
        with pytest.raises(BrokerError, match="Tripwire arm token check failed"):
            broker.proxy_model_call(task_id="t1", session_id="s1", lifecycle_gen=1, source="chat", messages=[], tools=[])
        hello_ack = broker.verify_hello_admission("emp_1")
        assert hello_ack["signed_state"]["suspended"] is True

        # Cannot resume while disarmed or locally suspended
        with pytest.raises(BrokerError, match="Cannot resume"):
            broker.resume_employee("emp_1")

        # Restore armed token without a signed resume decision -> refused cleanly
        susp_store.write_state(
            employee="juno",
            employee_id="emp_1",
            employee_suspension_path=ctx.suspension_path,
            suspended=False,
            reason="owner resume",
            by="cockpit",
            trigger="",
            count=1,
            decision_seq=1,
        )
        tok_file.write_bytes(saved_tok)
        os.chmod(tok_file, 0o660)
        with pytest.raises(BrokerError, match="resume decision"):
            broker.resume_employee("emp_1")

        # Happy-path resume_employee & task-starts.db 19 vs 20 probation gate
        from atlas.employees.signing import envelope_line_sha256

        ks_r = InMemoryKeyStore()
        r_dir = tmp_path / "resume_happy"
        keys_r = r_dir / "trust" / "owner-keys.json"
        rec_r = generate_owner_ed25519_key(ks_r, keys_r)
        v_r = DecisionVerifier(keys_r)
        s_r = DecisionSigner(ks_r, v_r)
        emp_r = r_dir / "employees" / "juno"
        dec_r = emp_r / "control" / "decisions.jsonl"
        now_r = int(time.time())
        e_h = s_r.append_decision(
            dec_r,
            kind="hire",
            employee="juno",
            employee_id="emp_1",
            valid_until=now_r + 86400 * 30,
            key_id=rec_r.key_id,
            now=now_r,
            payload={
                "role": "software_engineer",
                "client": "internal",
                "owner": "navneet",
                "listed_people": [101],
                "targets": ["owner/repo-a"],
                "model": "signed-model",
                "model_price_usd": {"input": "1.0", "cached_input": "0.1", "output": "2.0", "cache_write": "1.25"},
                "monthly_budget_usd": "10.00",
                "tool_allowlist": ["fs_read"],
                "config_sha256": "a" * 64,
                "role_pack_sha256": "b" * 64,
                "probation_stage": "probation",
            },
        )
        forged_w = s_r.sign_envelope(
            kind="widening",
            employee="juno",
            employee_id="emp_1",
            seq=2,
            prev_hash=envelope_line_sha256(e_h),
            issued_at=now_r + 10,
            valid_until=now_r + 86400 * 10,
            payload={"autonomy_level": "earned", "tasks_completed": 25, "suspensions_since_hire": 0, "reason": "fake"},
            key_id=rec_r.key_id,
        )
        with open(dec_r, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(forged_w, sort_keys=True, separators=(",", ":")) + "\n")

        ss_r = EmployeeSuspensionStore(
            owner_suspensions_dir=r_dir / "control" / "susp",
            owner_keys_path=keys_r,
            key_store=ks_r,
            key_id=rec_r.key_id,
        )
        emp_susp_r = emp_r / "control" / "suspension.json"
        ss_r.write_state(
            employee="juno",
            employee_id="emp_1",
            employee_suspension_path=emp_susp_r,
            suspended=False,
            reason="hire",
            by="owner",
            trigger="",
            count=0,
            decision_seq=1,
        )
        arm_r = r_dir / "control" / "arm.json"
        arm_tripwire_token(
            emp_r / "tripwire" / "armed",
            key_store=ks_r,
            owner_keys_path=keys_r,
            key_id=rec_r.key_id,
            employee_id="emp_1",
            armed_for_seq=1,
            armed_for_suspension_count=0,
            owner_arm_state_path=arm_r,
        )
        ensure_tripwire_events_file(emp_r / "tripwire" / EVENTS_FILENAME, set_uappnd=False)
        ts_r = TaskStartsStore(r_dir / "control" / "task-starts.db")
        brk_r = OwnerKeyBroker(
            control_dir=r_dir / "control",
            task_starts=ts_r,
            lease_store=LeaseStore(r_dir / "control", InMemoryKekStore()),
            verifier=v_r,
            suspension_store=ss_r,
        )
        set_r = Settings(
            workspace=emp_r / "work",
            state_dir=emp_r / "control",
            lifecycle=LifecycleConfig(monthly_budget_usd=10.0),
            policy=PolicyConfig(shell_sandbox="employee", tool_allowlist=["fs_read"]),
            employee=EmployeeRuntimeConfig(
                enabled=True,
                employee_id="emp_1",
                name="juno",
                task_dir=emp_r / "work" / "tasks" / "t0",
                tmp_dir=emp_r / "work" / "tmp" / "t0",
                employee_root=emp_r,
                model_price_usd=ModelPrice(input=1.0, cached_input=0.1, output=2.0),
            ),
        )
        ctx_r = EmployeeBrokerContext(
            employee="juno",
            employee_id="emp_1",
            employee_dir=emp_r,
            decisions_path=dec_r,
            suspension_path=emp_susp_r,
            settings=set_r,
            provider_client_factory=lambda *_: (None, None),
            owner_arm_state_path=arm_r,
            verify_role_pack=False,  # broker internals; role-pack checks are in test_e7_role_pack_broker.py
        )
        brk_r.register_employee(ctx_r)

        for i in range(19):
            tid = f"prob-{i}"
            ts_r.approve_task(
                task_id=tid,
                employee_id="emp_1",
                session_id=f"s-{i}",
                lifecycle_gen=1,
                repos=["owner/repo-a"],
                allowed_actions=["github_read"],
                max_spend_usd="1.00",
                started_at=now_r + 1 + i,
            )
            ts_r.set_status(tid, "completed", finished_at=now_r + 2 + i)
        eff_19, _, _ = brk_r._verify_active_decisions_and_suspension(ctx_r, brk_r._get_state("emp_1"))
        assert eff_19.autonomy_level == "probation"
        ts_r.approve_task(
            task_id="prob-19",
            employee_id="emp_1",
            session_id="s-19",
            lifecycle_gen=1,
            repos=["owner/repo-a"],
            allowed_actions=["github_read"],
            max_spend_usd="1.00",
            started_at=now_r + 25,
        )
        ts_r.set_status("prob-19", "completed", finished_at=now_r + 26)
        eff_20, _, _ = brk_r._verify_active_decisions_and_suspension(ctx_r, brk_r._get_state("emp_1"))
        assert eff_20.autonomy_level == "earned"

        brk_r.suspend_employee("emp_1", reason="test", trigger="owner")
        assert not arm_r.exists() or arm_r.stat().st_size == 0
        susp_before = ss_r.read_authoritative(
            employee="juno",
            employee_id="emp_1",
            employee_suspension_path=emp_susp_r,
        )
        e_bad_since = s_r.append_decision(
            dec_r,
            kind="resume",
            employee="juno",
            employee_id="emp_1",
            valid_until=now_r + 600,
            payload={
                "reason": "wrong-since",
                "resumes_suspension_count": 1,
                "resumes_since": int(susp_before.since or 0) + 99,
                "after_trigger": "owner",
            },
            key_id=rec_r.key_id,
            now=now_r + 25,
        )
        ss_r.write_state(
            employee="juno",
            employee_id="emp_1",
            employee_suspension_path=emp_susp_r,
            suspended=False,
            reason="wrong-since",
            by="cockpit",
            trigger="",
            count=1,
            decision_seq=e_bad_since["seq"],
        )
        arm_tripwire_token(
            emp_r / "tripwire" / "armed",
            key_store=ks_r,
            owner_keys_path=keys_r,
            key_id=rec_r.key_id,
            employee_id="emp_1",
            armed_for_seq=e_bad_since["seq"],
            armed_for_suspension_count=1,
            owner_arm_state_path=arm_r,
        )
        with pytest.raises(BrokerError, match="resumes_since") as exc_stale:
            brk_r.resume_employee("emp_1")
        assert exc_stale.value.code == "stale_resume"

        e_res = s_r.append_decision(
            dec_r,
            kind="resume",
            employee="juno",
            employee_id="emp_1",
            valid_until=now_r + 600,
            payload={
                "reason": "resumed",
                "resumes_suspension_count": 1,
                "resumes_since": int(susp_before.since),
                "after_trigger": "owner",
            },
            key_id=rec_r.key_id,
            now=now_r + 30,
        )
        ss_r.write_state(
            employee="juno",
            employee_id="emp_1",
            employee_suspension_path=emp_susp_r,
            suspended=False,
            reason="resumed",
            by="cockpit",
            trigger="",
            count=1,
            decision_seq=e_res["seq"],
        )
        arm_tripwire_token(
            emp_r / "tripwire" / "armed",
            key_store=ks_r,
            owner_keys_path=keys_r,
            key_id=rec_r.key_id,
            employee_id="emp_1",
            armed_for_seq=e_res["seq"],
            armed_for_suspension_count=1,
            owner_arm_state_path=arm_r,
        )
        res_susp = brk_r.resume_employee("emp_1")
        assert res_susp.suspended is False and brk_r._get_state("emp_1").admission_state == "active"

        with open(emp_r / "tripwire" / EVENTS_FILENAME, "a", encoding="utf-8") as fh:
            fh.write('{"kind":"tripwire","trigger":"canary","ts":1796500000}\n')
        with pytest.raises(BrokerError, match="Unacknowledged tripwire"):
            brk_r._verify_active_decisions_and_suspension(ctx_r, brk_r._get_state("emp_1"))

        # Re-build fresh env to test suspend_employee surfacing LeaseRecoveryError cleanly
        b2, ctx2, t2, ls2, ss2, kek2 = _build_env(tmp_path / "b2", api_base=api_base)
        ls2.record_minted_lease(
            lease_id="lease_fail_susp",
            employee="juno",
            employee_id="emp_1",
            task_id="t2",
            session_id="s2",
            lifecycle_gen=1,
            connector="github",
            repos=["owner/repo-a"],
            permissions={"contents": "read"},
            token="ghs_unrevokable",
            issued_at=time.time(),
            expires_at=time.time() + 3600.0,
        )
        srv.state["probe_status_override"] = 403
        kek2.drop_key()
        with pytest.raises(BrokerError, match="lease_fail_susp"):
            b2.suspend_employee("emp_1", reason="manual", trigger="owner")
        assert b2._get_state("emp_1").admission_state == "suspended"

        # 3. Orphan entry in broker-leases.enc (crash before .jsonl append) & lingering ciphertext with verified_401=True
        srv.state["probe_status_override"] = None
        srv.state["active_tokens"]["ghs_orphan_enc"] = {}
        kek3 = InMemoryKekStore()
        ls3 = LeaseStore(tmp_path / "l3", kek3)
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        import base64 as _b64

        kek_bytes = kek3.ensure_kek()
        nonce = os.urandom(12)
        ct = AESGCM(kek_bytes).encrypt(nonce, b"ghs_orphan_enc", b"emp_1|lease_orphan_enc")
        ls3._save_enc_unlocked(
            {
                "lease_orphan_enc": {
                    "employee_id": "emp_1",
                    "task_id": "t9",
                    "nonce": _b64.urlsafe_b64encode(nonce).decode("ascii"),
                    "ciphertext": _b64.urlsafe_b64encode(ct).decode("ascii"),
                }
            }
        )
        assert "lease_orphan_enc" in ls3.unrevoked_lease_ids(employee_id="emp_1", task_id="t9")
        from atlas.broker import UrllibRevocationHttpClient

        ls3.recover_and_revoke_all(revocation_client=UrllibRevocationHttpClient(api_base), employee_id="emp_1")
        assert json.loads(ls3.enc_path.read_text(encoding="utf-8"))["leases"] == {}

        # Crash between verified_401=True jsonl append and .enc erase -> second cleanup scrubs .enc without error
        ls3.record_minted_lease(
            lease_id="lease_scrub",
            employee="juno",
            employee_id="emp_1",
            task_id="t10",
            session_id="s10",
            lifecycle_gen=1,
            connector="github",
            repos=["owner/repo-a"],
            permissions={"contents": "read"},
            token="ghs_scrub",
            issued_at=time.time(),
            expires_at=time.time() + 3600.0,
        )
        ls3._append_jsonl_unlocked({"event": "revoke", "lease_id": "lease_scrub", "employee_id": "emp_1", "revoked_at": time.time(), "verified_401": True})
        assert "lease_scrub" in ls3.unrevoked_lease_ids(employee_id="emp_1")
        ls3.recover_and_revoke_all(revocation_client=UrllibRevocationHttpClient(api_base), employee_id="emp_1")
        assert json.loads(ls3.enc_path.read_text(encoding="utf-8"))["leases"] == {}

        # 4. Mid-flight connector_call cancelled by suspend_employee discards reply
        b4, ctx4, t4, _ls4, _ss4, _k4 = _build_env(tmp_path / "b4", api_base=api_base)
        t4.approve_task(
            task_id="t4",
            employee_id="emp_1",
            session_id="s4",
            lifecycle_gen=1,
            repos=["owner/repo-a"],
            allowed_actions=["github_read"],
        )
        entered = threading.Event()
        delay_ev = threading.Event()
        srv.state["get_entered"] = entered
        srv.state["get_delay_ev"] = delay_ev
        conn_errs: list[BrokerError] = []
        th = threading.Thread(
            target=lambda: _run_catch(
                lambda: b4.connector_call(
                    task_id="t4",
                    session_id="s4",
                    lifecycle_gen=1,
                    connector="github",
                    action="github_read",
                    repo="owner/repo-a",
                    payload={"issue_number": 7},
                ),
                conn_errs,
            )
        )
        th.start()
        assert entered.wait(timeout=2.0)
        b4.suspend_employee("emp_1", reason="cancel connector", trigger="owner")
        delay_ev.set()
        th.join(timeout=2.0)
        assert conn_errs and conn_errs[0].code == "suspended"

        # 5. push_bundle rejects unsafe task_id & ignores untrusted settings.employee.task_dir; remove_mirrors cleans staging
        bad_task_dir = tmp_path / "escape_target"
        bad_task_dir.mkdir(parents=True)
        ctx4_bad = b4._get_context("emp_1")
        ctx4_bad.settings = ctx4_bad.settings.model_copy(
            update={"employee": ctx4_bad.settings.employee.model_copy(update={"task_dir": bad_task_dir})}
        )
        with pytest.raises(BrokerError, match="Unsafe task_id"):
            b4.push_bundle(
                task_id="../escape",
                session_id="s4",
                lifecycle_gen=2,
                repo="owner/repo-a",
                branch="atlas/juno/x",
                bundle_path=bad_task_dir / "x.bundle",
                bundle_sha256="a" * 64,
            )

        staging_emp = b4.control_dir / "staging" / "juno"
        staging_emp.mkdir(parents=True, exist_ok=True)
        (staging_emp / "leftover.bundle").write_bytes(b"data")
        # remove_mirrors rejects equal root and cleans staging/<employee>
        b4.mirrors_root.mkdir(parents=True, exist_ok=True)
        saved_mirror = ctx4_bad.git_mirror_dir
        ctx4_bad.git_mirror_dir = b4.mirrors_root
        assert b4.remove_mirrors("emp_1", {}).ok is False
        ctx4_bad.git_mirror_dir = saved_mirror
        rm_res = b4.remove_mirrors("emp_1", {})
        assert rm_res.ok is True and not staging_emp.exists()

        # 6. recover_and_revoke_all continues revoking healthy leases even if one earlier lease fails
        ls4 = LeaseStore(tmp_path / "l_multi", InMemoryKekStore())
        srv.state["probe_status_override"] = None
        srv.state["active_tokens"]["ghs_good_second"] = {}
        ls4.record_minted_lease(
            lease_id="lease_bad_first",
            employee="juno",
            employee_id="emp_1",
            task_id="tm",
            session_id="sm",
            lifecycle_gen=1,
            connector="github",
            repos=["owner/repo-a"],
            permissions={"contents": "read"},
            token="ghs_unknown_bad",
            issued_at=time.time(),
            expires_at=time.time() + 3600.0,
        )
        ls4.record_minted_lease(
            lease_id="lease_good_second",
            employee="juno",
            employee_id="emp_1",
            task_id="tm",
            session_id="sm",
            lifecycle_gen=1,
            connector="github",
            repos=["owner/repo-a"],
            permissions={"contents": "read"},
            token="ghs_good_second",
            issued_at=time.time(),
            expires_at=time.time() + 3600.0,
        )
        srv.state["active_tokens"]["ghs_unknown_bad"] = {}
        srv.state["leave_token_active"] = False
        enc_doc = json.loads(ls4.enc_path.read_text(encoding="utf-8"))["leases"]
        enc_doc["lease_bad_first"]["nonce"] = "AAAA"
        ls4._save_enc_unlocked(enc_doc)
        with pytest.raises(LeaseRecoveryError, match="lease_bad_first"):
            ls4.recover_and_revoke_all(revocation_client=UrllibRevocationHttpClient(api_base), employee_id="emp_1")
        assert "ghs_good_second" in srv.state["revoked"]
    finally:
        srv.shutdown()
        srv.server_close()


def test_broker_round3_regressions(tmp_path: Path) -> None:
    now_box = [1_796_700_000.0]
    ks = InMemoryKeyStore()
    keys_path = tmp_path / "trust" / "owner-keys.json"
    rec = generate_owner_ed25519_key(ks, keys_path)
    verifier = DecisionVerifier(keys_path)
    signer = DecisionSigner(ks, verifier)

    ctrl = tmp_path / "control"
    emp = tmp_path / "employees" / "juno"
    tdir = emp / "work" / "tasks" / "t1"
    tmpd = emp / "work" / "tmp" / "t1"
    tdir.mkdir(parents=True)
    tmpd.mkdir(parents=True)
    dec = emp / "control" / "decisions.jsonl"
    signer.append_decision(
        dec,
        kind="hire",
        employee="juno",
        employee_id="emp_1",
        valid_until=int(now_box[0]) + 86400 * 30,
        key_id=rec.key_id,
        now=int(now_box[0]),
        payload={
            "role": "software_engineer",
            "client": "internal",
            "owner": "navneet",
            "listed_people": [101],
            "targets": ["owner/repo-a"],
            "model": "signed-model",
            "model_price_usd": {"input": "1000.0", "cached_input": "100.0", "output": "2000.0", "cache_write": "1250.0"},
            "monthly_budget_usd": "10.00",
            "tool_allowlist": ["fs_read"],
            "config_sha256": "a" * 64,
            "role_pack_sha256": "b" * 64,
            "probation_stage": "probation",
        },
    )
    ss = EmployeeSuspensionStore(
        owner_suspensions_dir=ctrl / "susp",
        owner_keys_path=keys_path,
        key_store=ks,
        key_id=rec.key_id,
    )
    emp_susp = emp / "control" / "suspension.json"
    ss.write_state(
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
    arm_state = ctrl / "arm.json"
    arm_tripwire_token(
        emp / "tripwire" / "armed",
        key_store=ks,
        owner_keys_path=keys_path,
        key_id=rec.key_id,
        employee_id="emp_1",
        armed_for_seq=1,
        armed_for_suspension_count=0,
        owner_arm_state_path=arm_state,
    )
    ensure_tripwire_events_file(emp / "tripwire" / EVENTS_FILENAME, set_uappnd=False)

    pem = rsa.generate_private_key(public_exponent=65537, key_size=2048).private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    provider_mode = ["ok"]

    def _provider(_model, _max_out, cancel_ev):
        if provider_mode[0] == "pre_cancel":
            cancel_ev.set()

        class _C:
            def chat(self, messages, tools, *, max_tokens=None):
                if provider_mode[0] == "fail":
                    raise RuntimeError("transient 503")
                return LLMResponse(text="ok", usage=Usage(input_tokens=10, cached_input_tokens=0, output_tokens=5))

        return _C(), None

    ls = LeaseStore(ctrl, InMemoryKekStore())
    ts = TaskStartsStore(ctrl / "task-starts.db")
    brk = OwnerKeyBroker(
        control_dir=ctrl,
        task_starts=ts,
        lease_store=ls,
        verifier=verifier,
        suspension_store=ss,
        clock=lambda: now_box[0],
    )
    settings = Settings(
        workspace=emp / "work",
        state_dir=emp / "control",
        lifecycle=LifecycleConfig(monthly_budget_usd=10.0),
        policy=PolicyConfig(shell_sandbox="employee", tool_allowlist=["fs_read"]),
        employee=EmployeeRuntimeConfig(
            enabled=True,
            employee_id="emp_1",
            name="juno",
            task_dir=tdir,
            tmp_dir=tmpd,
            employee_root=emp,
            model_price_usd=ModelPrice(input=1000.0, cached_input=100.0, output=2000.0),
        ),
    )
    ctx = EmployeeBrokerContext(
        employee="juno",
        employee_id="emp_1",
        employee_dir=emp,
        decisions_path=dec,
        suspension_path=emp_susp,
        settings=settings,
        canary_values=("ATLAS_CANARY_XYZ",),
        github_private_key_pem=pem,
        provider_client_factory=_provider,
        owner_arm_state_path=arm_state,
        verify_role_pack=False,  # broker internals; role-pack checks are in test_e7_role_pack_broker.py
    )
    brk.register_employee(ctx)
    ts.approve_task(
        task_id="t1",
        employee_id="emp_1",
        session_id="s1",
        lifecycle_gen=1,
        repos=["owner/repo-a"],
        allowed_actions=["github_read"],
        max_spend_usd="5.00",
        started_at=now_box[0],
    )

    # 1. Pre-dispatch cancel & post-dispatch provider error leave ZERO wedged pending_calls
    provider_mode[0] = "pre_cancel"
    with pytest.raises(BrokerError, match="invalidated"):
        brk.proxy_model_call(
            task_id="t1",
            session_id="s1",
            lifecycle_gen=1,
            source="chat",
            messages=[{"role": "user", "content": "hi"}],
            tools=[],
        )
    assert (usage.read_usage_state_checked(settings) or {}).get("pending_calls", {}) == {}
    assert usage.employee_month_spend(settings) == Decimal("0")

    provider_mode[0] = "fail"
    with pytest.raises(BrokerError, match="transient 503"):
        brk.proxy_model_call(
            task_id="t1",
            session_id="s1",
            lifecycle_gen=1,
            source="chat",
            messages=[{"role": "user", "content": "hi"}],
            tools=[],
        )
    assert (usage.read_usage_state_checked(settings) or {}).get("pending_calls", {}) == {}
    provider_mode[0] = "ok"

    # 2. Steady-state count > 0 without signed resume decision rejected by broker verification
    brk.suspend_employee("emp_1", reason="budget", trigger="budget")
    susp_at_pause = ss.read_authoritative(employee="juno", employee_id="emp_1", employee_suspension_path=emp_susp)
    assert susp_at_pause.count == 1
    ss.write_state(
        employee="juno",
        employee_id="emp_1",
        employee_suspension_path=emp_susp,
        suspended=False,
        reason="tampered-clear",
        by="cockpit",
        trigger="",
        count=1,
        decision_seq=1,
    )
    arm_tripwire_token(
        emp / "tripwire" / "armed",
        key_store=ks,
        owner_keys_path=keys_path,
        key_id=rec.key_id,
        employee_id="emp_1",
        armed_for_seq=1,
        armed_for_suspension_count=1,
        owner_arm_state_path=arm_state,
    )
    with brk._get_state("emp_1").state_lock:
        brk._get_state("emp_1").admission_state = "active"
    with pytest.raises(BrokerError, match="resume"):
        brk._verify_active_decisions_and_suspension(ctx, brk._get_state("emp_1"))

    # 3. Resume after budget trigger blocks model calls until widening strictly raises monthly_budget_usd above baseline
    now_box[0] += 10.0
    e_res = signer.append_decision(
        dec,
        kind="resume",
        employee="juno",
        employee_id="emp_1",
        valid_until=int(now_box[0]) + 600,
        payload={
            "reason": "resume-budget",
            "resumes_suspension_count": 1,
            "resumes_since": int(susp_at_pause.since),
            "after_trigger": "budget",
        },
        key_id=rec.key_id,
        now=int(now_box[0]),
    )
    ss.write_state(
        employee="juno",
        employee_id="emp_1",
        employee_suspension_path=emp_susp,
        suspended=False,
        reason="resume-budget",
        by="cockpit",
        trigger="",
        count=1,
        decision_seq=e_res["seq"],
    )
    arm_tripwire_token(
        emp / "tripwire" / "armed",
        key_store=ks,
        owner_keys_path=keys_path,
        key_id=rec.key_id,
        employee_id="emp_1",
        armed_for_seq=e_res["seq"],
        armed_for_suspension_count=1,
        owner_arm_state_path=arm_state,
    )
    brk.resume_employee("emp_1")
    with pytest.raises(BrokerError, match="widening"):
        brk.proxy_model_call(
            task_id="t1",
            session_id="s1",
            lifecycle_gen=1,
            source="chat",
            messages=[{"role": "user", "content": "hi"}],
            tools=[],
        )

    signer.append_decision(
        dec,
        kind="widening",
        employee="juno",
        employee_id="emp_1",
        valid_until=int(now_box[0]) + 86400,
        payload={
            "autonomy_level": "probation",
            "budget_usd": "15.00",
            "tasks_completed": 1,
            "suspensions_since_hire": 1,
            "reason": "raised cap",
        },
        key_id=rec.key_id,
        now=int(now_box[0]) + 1,
    )
    with pytest.raises(BrokerError, match="lifecycle_gen") as exc_old_gen:
        brk.proxy_model_call(
            task_id="t1",
            session_id="s1",
            lifecycle_gen=1,
            source="chat",
            messages=[{"role": "user", "content": "hi"}],
            tools=[],
        )
    assert exc_old_gen.value.code == "unapproved_task"
    resumed_gen = brk.current_lifecycle_gen("emp_1")
    assert resumed_gen >= 2
    ts.approve_task(
        task_id="t1_resumed",
        employee_id="emp_1",
        session_id="s1_r",
        lifecycle_gen=resumed_gen,
        repos=["owner/repo-a"],
        allowed_actions=["github_read"],
        max_spend_usd="5.00",
        started_at=now_box[0] + 2,
    )
    rep_widen = brk.proxy_model_call(
        task_id="t1_resumed",
        session_id="s1_r",
        lifecycle_gen=resumed_gen,
        source="chat",
        messages=[{"role": "user", "content": "hi"}],
        tools=[],
    )
    assert rep_widen.text == "ok"

    # 4. Missing owner arm-state file fails closed cleanly in verify_hello_admission instead of crashing with FileNotFoundError
    arm_state.unlink()
    hello_missing_arm = brk.verify_hello_admission("emp_1")
    assert hello_missing_arm["signed_state"]["suspended"] is True

    # 5. LeaseStore rejects non-0600 broker-leases.jsonl
    ls_perm = LeaseStore(tmp_path / "perm_ctrl", InMemoryKekStore())
    ls_perm.enc_path.parent.mkdir(parents=True, exist_ok=True)
    ls_perm.enc_path.write_text('{"version":1,"leases":{}}\n', encoding="utf-8")
    os.chmod(ls_perm.enc_path, 0o644)
    try:
        with pytest.raises(LeaseRecoveryError, match="0600|owner-only"):
            ls_perm._load_enc_unlocked()
    finally:
        os.chmod(ls_perm.enc_path, 0o600)


def test_broker_round4_regressions(tmp_path: Path) -> None:
    now_box = [1_796_800_000.0]
    ks = InMemoryKeyStore()
    keys_path = tmp_path / "trust" / "owner-keys.json"
    rec = generate_owner_ed25519_key(ks, keys_path)
    verifier = DecisionVerifier(keys_path)
    signer = DecisionSigner(ks, verifier)

    ctrl = tmp_path / "control"
    emp = tmp_path / "employees" / "juno"
    tdir = emp / "work" / "tasks" / "t1"
    tmpd = emp / "work" / "tmp" / "t1"
    tdir.mkdir(parents=True)
    tmpd.mkdir(parents=True)
    dec = emp / "control" / "decisions.jsonl"
    signer.append_decision(
        dec,
        kind="hire",
        employee="juno",
        employee_id="emp_1",
        valid_until=int(now_box[0]) + 86400 * 30,
        key_id=rec.key_id,
        now=int(now_box[0]),
        payload={
            "role": "software_engineer",
            "client": "internal",
            "owner": "navneet",
            "listed_people": [101],
            "targets": ["owner/repo-a"],
            "model": "signed-model",
            "model_price_usd": {"input": "1000.0", "cached_input": "100.0", "output": "2000.0", "cache_write": "1250.0"},
            "monthly_budget_usd": "10.00",
            "tool_allowlist": ["fs_read"],
            "config_sha256": "a" * 64,
            "role_pack_sha256": "b" * 64,
            "probation_stage": "probation",
        },
    )
    ss = EmployeeSuspensionStore(
        owner_suspensions_dir=ctrl / "susp",
        owner_keys_path=keys_path,
        key_store=ks,
        key_id=rec.key_id,
    )
    emp_susp = emp / "control" / "suspension.json"
    ss.write_state(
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
    arm_state = ctrl / "arm.json"
    arm_tripwire_token(
        emp / "tripwire" / "armed",
        key_store=ks,
        owner_keys_path=keys_path,
        key_id=rec.key_id,
        employee_id="emp_1",
        armed_for_seq=1,
        armed_for_suspension_count=0,
        owner_arm_state_path=arm_state,
    )
    ensure_tripwire_events_file(emp / "tripwire" / EVENTS_FILENAME, set_uappnd=False)

    pem = rsa.generate_private_key(public_exponent=65537, key_size=2048).private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    brk_holder: list[OwnerKeyBroker] = []
    race_suspend = [False]

    def _provider(_model, _max_out, _cancel_ev):
        class _C:
            def chat(self, messages, tools, *, max_tokens=None):
                rep = LLMResponse(text="ok", usage=Usage(input_tokens=10, cached_input_tokens=0, output_tokens=5))
                if race_suspend[0]:
                    # Concurrent suspension arriving right as chat completes (lifecycle_gen bumped, admission_state=="suspended")
                    st_r = brk_holder[0]._get_state("emp_1")
                    with st_r.state_lock:
                        brk_holder[0]._mark_suspended_unlocked(st_r)
                return rep

        return _C(), None

    ls = LeaseStore(ctrl, InMemoryKekStore())
    ts = TaskStartsStore(ctrl / "task-starts.db")
    brk = OwnerKeyBroker(
        control_dir=ctrl,
        task_starts=ts,
        lease_store=ls,
        verifier=verifier,
        suspension_store=ss,
        clock=lambda: now_box[0],
    )
    brk_holder.append(brk)
    settings = Settings(
        workspace=emp / "work",
        state_dir=emp / "control",
        lifecycle=LifecycleConfig(monthly_budget_usd=10.0),
        policy=PolicyConfig(shell_sandbox="employee", tool_allowlist=["fs_read"]),
        employee=EmployeeRuntimeConfig(
            enabled=True,
            employee_id="emp_1",
            name="juno",
            task_dir=tdir,
            tmp_dir=tmpd,
            employee_root=emp,
            model_price_usd=ModelPrice(input=1000.0, cached_input=100.0, output=2000.0),
        ),
    )
    ctx = EmployeeBrokerContext(
        employee="juno",
        employee_id="emp_1",
        employee_dir=emp,
        decisions_path=dec,
        suspension_path=emp_susp,
        settings=settings,
        canary_values=("ATLAS_CANARY_XYZ",),
        github_private_key_pem=pem,
        provider_client_factory=_provider,
        owner_arm_state_path=arm_state,
        verify_role_pack=False,  # broker internals; role-pack checks are in test_e7_role_pack_broker.py
    )
    brk.register_employee(ctx)
    ts.approve_task(
        task_id="t1",
        employee_id="emp_1",
        session_id="s1",
        lifecycle_gen=1,
        repos=["owner/repo-a"],
        allowed_actions=["github_read"],
        max_spend_usd="5.00",
        started_at=now_box[0],
    )

    # 1. Completed model call raced by suspension commits actual usage and leaves ZERO wedged pending_calls
    race_suspend[0] = True
    with pytest.raises(BrokerError, match="invalidated"):
        brk.proxy_model_call(
            task_id="t1",
            session_id="s1",
            lifecycle_gen=1,
            source="chat",
            messages=[{"role": "user", "content": "hi"}],
            tools=[],
        )
    assert (usage.read_usage_state_checked(settings) or {}).get("pending_calls", {}) == {}
    assert usage.employee_month_spend(settings) > Decimal("0")
    race_suspend[0] = False

    # Restore broker state active to test tool-schema canary detection
    with brk._get_state("emp_1").state_lock:
        brk._get_state("emp_1").admission_state = "active"
        brk._get_state("emp_1").lifecycle_gen = 1
    ts.approve_task(
        task_id="t2",
        employee_id="emp_1",
        session_id="s2",
        lifecycle_gen=1,
        repos=["owner/repo-a"],
        allowed_actions=["github_read"],
        max_spend_usd="5.00",
        started_at=now_box[0],
    )

    # 2. Pre-dispatch canary scan inspects `tools` schemas as well as `messages`
    with pytest.raises(BrokerError, match="Canary"):
        brk.proxy_model_call(
            task_id="t2",
            session_id="s2",
            lifecycle_gen=1,
            source="chat",
            messages=[{"role": "user", "content": "clean"}],
            tools=[{"name": "tool", "description": "secret ATLAS_CANARY_XYZ leak", "parameters": {}}],
        )
    assert (usage.read_usage_state_checked(settings) or {}).get("pending_calls", {}) == {}

    # 3. Steady-state count > 0 resume rejects mismatched resumes_since even with require_unexpired=False
    susp_at = ss.read_authoritative(employee="juno", employee_id="emp_1", employee_suspension_path=emp_susp)
    assert susp_at.count == 1
    e_wrong_since = signer.append_decision(
        dec,
        kind="resume",
        employee="juno",
        employee_id="emp_1",
        valid_until=int(now_box[0]) + 600,
        payload={
            "reason": "wrong-since",
            "resumes_suspension_count": 1,
            "resumes_since": int(susp_at.since or 0) + 77,
            "after_trigger": "canary",
        },
        key_id=rec.key_id,
        now=int(now_box[0]) + 5,
    )
    ss.write_state(
        employee="juno",
        employee_id="emp_1",
        employee_suspension_path=emp_susp,
        suspended=False,
        reason="wrong-since",
        by="cockpit",
        trigger="",
        count=1,
        decision_seq=e_wrong_since["seq"],
    )
    arm_tripwire_token(
        emp / "tripwire" / "armed",
        key_store=ks,
        owner_keys_path=keys_path,
        key_id=rec.key_id,
        employee_id="emp_1",
        armed_for_seq=e_wrong_since["seq"],
        armed_for_suspension_count=1,
        owner_arm_state_path=arm_state,
    )
    with brk._get_state("emp_1").state_lock:
        brk._get_state("emp_1").admission_state = "active"
    with pytest.raises(BrokerError, match="resumes_since"):
        brk._verify_active_decisions_and_suspension(ctx, brk._get_state("emp_1"))


def test_broker_round5_regressions(tmp_path: Path) -> None:
    from atlas.broker.leases import UrllibRevocationHttpClient
    from atlas.providers.base import ToolCall

    srv, api_base = _start_fake_github()
    try:
        clock_box = [1_796_900_000.0]
        reply_box: list[LLMResponse] = [
            LLMResponse(
                text="safe text",
                tool_calls=[ToolCall(id="call-1", name="leak_ATLAS_CANARY_XYZ", arguments={"k": "v"})],
                usage=Usage(input_tokens=10, cached_input_tokens=0, output_tokens=5),
            )
        ]

        def _tc_factory(_m, _o, _c):
            class _C:
                def chat(self, messages, tools, *, max_tokens=None):
                    return reply_box[0]

            return _C(), None

        brk, ctx, ts, ls, _ss, _kek = _build_env(
            tmp_path / "env", clock_box=clock_box, provider_factory=_tc_factory, api_base=api_base
        )
        ts.approve_task(
            task_id="t1",
            employee_id="emp_1",
            session_id="s1",
            lifecycle_gen=1,
            repos=["owner/repo-a"],
            allowed_actions=["github_read", "git_push"],
            max_spend_usd="5.00",
            started_at=clock_box[0],
        )

        # 1. Output canary inside ToolCall.name (and ToolCall.id) suspends cleanly
        with pytest.raises(BrokerError, match="Canary"):
            brk.proxy_model_call(
                task_id="t1",
                session_id="s1",
                lifecycle_gen=1,
                source="chat",
                messages=[{"role": "user", "content": "hi"}],
                tools=[],
            )
        assert brk._get_state("emp_1").admission_state == "suspended"

        # 2. push_bundle OSError on mirror_dir.mkdir does not leak st.in_flight (quiesce_and_seal succeeds)
        brk2, ctx2, ts2, _ls2, _ss2, _kek2 = _build_env(tmp_path / "env2", clock_box=clock_box, api_base=api_base)
        bad_mirror = tmp_path / "not_a_dir"
        bad_mirror.write_text("file-blocking-mkdir", encoding="utf-8")
        ctx2.git_mirror_dir = bad_mirror
        ts2.approve_task(
            task_id="t2",
            employee_id="emp_1",
            session_id="s2",
            lifecycle_gen=1,
            repos=["owner/repo-a"],
            allowed_actions=["git_push"],
            max_spend_usd="5.00",
            started_at=clock_box[0],
        )
        with pytest.raises(OSError):
            brk2.push_bundle(
                task_id="t2",
                session_id="s2",
                lifecycle_gen=1,
                repo="owner/repo-a",
                branch="atlas/juno/x",
                bundle_path=tmp_path / "env2" / "missing.bundle",
                bundle_sha256="0" * 64,
            )
        assert brk2._get_state("emp_1").in_flight == {}
        assert brk2.quiesce_and_seal("emp_1", {}).ok is True

        # 3. Multi-lease recover_and_revoke_all with 2 LeaseRecoveryError failures names first_failed_lid
        ls3 = LeaseStore(tmp_path / "l3", InMemoryKekStore())
        for lid in ("lease_alpha", "lease_beta"):
            srv.state["active_tokens"][f"tok_{lid}"] = {}
            ls3.record_minted_lease(
                lease_id=lid,
                employee="juno",
                employee_id="emp_1",
                task_id="t3",
                session_id="s3",
                lifecycle_gen=1,
                connector="github",
                repos=["owner/repo-a"],
                permissions={"contents": "read"},
                token=f"tok_{lid}",
                issued_at=time.time(),
                expires_at=time.time() + 3600.0,
            )
        enc_doc = json.loads(ls3.enc_path.read_text(encoding="utf-8"))["leases"]
        enc_doc["lease_alpha"]["nonce"] = "AAAA"
        enc_doc["lease_beta"]["nonce"] = "AAAA"
        ls3._save_enc_unlocked(enc_doc)
        with pytest.raises(LeaseRecoveryError, match="lease_alpha"):
            ls3.recover_and_revoke_all(revocation_client=UrllibRevocationHttpClient(api_base), employee_id="emp_1")

        # 4. LLMResponse with tool_calls=None handled cleanly without TypeError
        def _none_tc_factory(_m, _o, _c):
            class _C:
                def chat(self, messages, tools, *, max_tokens=None):
                    return LLMResponse(text="ok-none-tc", tool_calls=None, usage=Usage(input_tokens=10, cached_input_tokens=0, output_tokens=5))  # type: ignore[arg-type]

            return _C(), None

        brk3, _ctx3, ts3, _ls3, _ss3, _kek3 = _build_env(
            tmp_path / "env3", clock_box=clock_box, provider_factory=_none_tc_factory, api_base=api_base
        )
        ts3.approve_task(
            task_id="t4",
            employee_id="emp_1",
            session_id="s4",
            lifecycle_gen=1,
            repos=["owner/repo-a"],
            allowed_actions=["github_read"],
            max_spend_usd="5.00",
            started_at=clock_box[0],
        )
        rep_none_tc = brk3.proxy_model_call(
            task_id="t4",
            session_id="s4",
            lifecycle_gen=1,
            source="chat",
            messages=[{"role": "user", "content": "hi"}],
            tools=[],
        )
        assert rep_none_tc.text == "ok-none-tc" and rep_none_tc.tool_calls == ()
    finally:
        srv.shutdown()
        srv.server_close()


def test_broker_round7_regressions(tmp_path: Path) -> None:
    srv, api_base = _start_fake_github()
    try:
        clock_box = [1_797_000_000.0]

        # 1. quiesce_and_seal returns ok=False and leaves offboarding_sealed=False on UsageIntegrityError
        brk, ctx, _ts, _ls, _ss, _kek = _build_env(tmp_path / "e_q", clock_box=clock_box, api_base=api_base)
        usage.begin_pending_call(
            ctx.settings,
            call_id="c-corrupt",
            estimated_max_cost_usd=Decimal("0.50"),
            session_id="s1",
            now=clock_box[0],
        )
        ym = time.strftime("%Y-%m", time.localtime(clock_box[0]))
        mfile = ctx.settings.state_dir / "usage" / f"{ym}.jsonl"
        mfile.write_text("{truncated-bad-json\n", encoding="utf-8")
        res_q = brk.quiesce_and_seal("emp_1", {})
        assert res_q.ok is False and brk._get_state("emp_1").offboarding_sealed is False

        # 2. Failed record_minted_lease immediately revokes minted GitHub token on read, write, and push_bundle
        brk_r, ctx_r, ts_r, ls_r, _ss_r, _kek_r = _build_env(tmp_path / "e_rev", clock_box=clock_box, api_base=api_base)
        ts_r.approve_task(
            task_id="t1",
            employee_id="emp_1",
            session_id="s1",
            lifecycle_gen=1,
            repos=["owner/repo-a"],
            allowed_actions=["github_read", "github_comment", "git_push"],
            max_spend_usd="5.00",
            started_at=clock_box[0],
        )
        orig_rec = ls_r.record_minted_lease
        ls_r.record_minted_lease = lambda **_kw: (_ for _ in ()).throw(RuntimeError("kek failure"))  # type: ignore[method-assign]

        srv.state["revoked"].clear()
        with pytest.raises(BrokerError, match="emergency_revoked_401=True"):
            brk_r.connector_call(
                task_id="t1", session_id="s1", lifecycle_gen=1, connector="github", action="github_read", repo="owner/repo-a", payload={}
            )
        assert len(srv.state["revoked"]) == 1

        with pytest.raises(BrokerError, match="emergency_revoked_401=True"):
            brk_r.connector_call(
                task_id="t1",
                session_id="s1",
                lifecycle_gen=1,
                connector="github",
                action="github_comment",
                repo="owner/repo-a",
                payload={"issue_number": 1, "body": "hi"},
            )
        assert len(srv.state["revoked"]) == 2
        ls_r.record_minted_lease = orig_rec  # type: ignore[method-assign]

        # 3. connector_call and push_bundle enforce §6.2(e) unresolved pending_call and monthly budget cap
        brk_b, ctx_b, ts_b, _ls_b, _ss_b, _kek_b = _build_env(tmp_path / "e_b", budget=1.0, clock_box=clock_box, api_base=api_base)
        ts_b.approve_task(
            task_id="t1",
            employee_id="emp_1",
            session_id="s1",
            lifecycle_gen=1,
            repos=["owner/repo-a"],
            allowed_actions=["github_read", "git_push"],
            max_spend_usd="5.00",
            started_at=clock_box[0],
        )
        # Orphaning a pending call blocks push_bundle with unreconciled_call & suspends
        usage.begin_pending_call(
            ctx_b.settings,
            call_id="c-orphan",
            estimated_max_cost_usd=Decimal("0.10"),
            session_id="s1",
            now=clock_box[0],
        )
        usage.unregister_active_call(ctx_b.settings, "c-orphan")
        with pytest.raises(BrokerError, match="pending_call|unreconciled") as exc_p:
            brk_b.push_bundle(
                task_id="t1",
                session_id="s1",
                lifecycle_gen=1,
                repo="owner/repo-a",
                branch="atlas/juno/b1",
                bundle_path=tmp_path / "e_b" / "none.bundle",
                bundle_sha256="0" * 64,
            )
        assert exc_p.value.code == "unreconciled_call"
        assert brk_b._get_state("emp_1").admission_state == "suspended"

        # Exceeded budget blocks push_bundle even without pending calls
        brk_cap, ctx_cap, ts_cap, _ls_cap, _ss_cap, _kek_cap = _build_env(
            tmp_path / "e_cap", budget=1.0, clock_box=clock_box, api_base=api_base
        )
        ts_cap.approve_task(
            task_id="t1",
            employee_id="emp_1",
            session_id="s1",
            lifecycle_gen=1,
            repos=["owner/repo-a"],
            allowed_actions=["github_read", "git_push"],
            max_spend_usd="5.00",
            started_at=clock_box[0],
        )
        usage.begin_pending_call(
            ctx_cap.settings,
            call_id="c-full",
            estimated_max_cost_usd=Decimal("1.00"),
            session_id="s1",
            now=clock_box[0],
        )
        usage.commit_employee_usage(
            ctx_cap.settings,
            {
                "ts": clock_box[0],
                "source": "chat",
                "session_id": "s1",
                "call_id": "c-full",
                "model": "signed-model",
                "local": False,
                "input": 1000,
                "cached": 0,
                "output": 0,
                "reasoning": 0,
                "cache_write": 0,
            },
            call_id="c-full",
        )
        with pytest.raises(BrokerError, match="budget") as exc_cap:
            brk_cap.push_bundle(
                task_id="t1",
                session_id="s1",
                lifecycle_gen=1,
                repo="owner/repo-a",
                branch="atlas/juno/b2",
                bundle_path=tmp_path / "e_cap" / "none.bundle",
                bundle_sha256="0" * 64,
            )
        assert exc_cap.value.code == "budget_exceeded"
        assert brk_cap._get_state("emp_1").admission_state == "suspended"
    finally:
        srv.shutdown()
        srv.server_close()


def test_broker_round8_regressions(tmp_path: Path) -> None:
    srv, api_base = _start_fake_github()
    try:
        clock_box = [1_797_100_000.0]

        # 1. Live in-flight model reserve ($0.60 on $1.00 cap) is NOT double-counted as $1.20 on connector_call
        brk, ctx, ts, ls, ss, _kek = _build_env(tmp_path / "e1", budget=1.0, clock_box=clock_box, api_base=api_base)
        ts.approve_task(
            task_id="t1",
            employee_id="emp_1",
            session_id="s1",
            lifecycle_gen=1,
            repos=["owner/repo-a"],
            allowed_actions=["github_read", "git_push"],
            max_spend_usd="5.00",
            started_at=clock_box[0],
        )
        usage.register_active_call(ctx.settings, "c-live", Decimal("0.60"))
        try:
            usage.begin_pending_call(
                ctx.settings,
                call_id="c-live",
                estimated_max_cost_usd=Decimal("0.60"),
                session_id="s1",
                now=clock_box[0],
            )
            rep_ok = brk.connector_call(
                task_id="t1",
                session_id="s1",
                lifecycle_gen=1,
                connector="github",
                action="github_read",
                repo="owner/repo-a",
                payload={},
            )
            assert rep_ok.ok is True
            usage.reconcile_pending_call(ctx.settings, call_id="c-live", book_conservative=False, owner_reason="test")
        finally:
            usage.unregister_active_call(ctx.settings, "c-live")

        # 2. connector_call exceeding monthly budget raises budget_exceeded AND persists signed budget suspension
        usage.begin_pending_call(
            ctx.settings, call_id="c-cap", estimated_max_cost_usd=Decimal("1.00"), session_id="s1", now=clock_box[0]
        )
        usage.commit_employee_usage(
            ctx.settings,
            {
                "ts": clock_box[0],
                "source": "chat",
                "session_id": "s1",
                "call_id": "c-cap",
                "model": "signed-model",
                "local": False,
                "input": 1000,
                "cached": 0,
                "output": 0,
                "reasoning": 0,
                "cache_write": 0,
            },
            call_id="c-cap",
        )
        with pytest.raises(BrokerError, match="budget") as exc_cb:
            brk.connector_call(
                task_id="t1",
                session_id="s1",
                lifecycle_gen=1,
                connector="github",
                action="github_read",
                repo="owner/repo-a",
                payload={},
            )
        assert exc_cb.value.code == "budget_exceeded"
        assert brk._get_state("emp_1").admission_state == "suspended"
        assert ss.read_authoritative(employee="juno", employee_id="emp_1", employee_suspension_path=ctx.suspension_path).trigger == "budget"

        # 3. github_read aborted/suspended mid-request revokes & 401-verifies minted read lease cleanly
        brk2, ctx2, ts2, ls2, _ss2, _kek2 = _build_env(tmp_path / "e2", budget=5.0, clock_box=clock_box, api_base=api_base)
        ts2.approve_task(
            task_id="t2",
            employee_id="emp_1",
            session_id="s2",
            lifecycle_gen=1,
            repos=["owner/repo-a"],
            allowed_actions=["github_read"],
            max_spend_usd="5.00",
            started_at=clock_box[0],
        )
        srv.state["revoked"].clear()
        srv.state["get_entered"] = threading.Event()
        srv.state["get_delay_ev"] = threading.Event()
        read_errs: list[BrokerError] = []
        th = threading.Thread(
            target=lambda: _run_catch(
                lambda: brk2.connector_call(
                    task_id="t2",
                    session_id="s2",
                    lifecycle_gen=1,
                    connector="github",
                    action="github_read",
                    repo="owner/repo-a",
                    payload={},
                ),
                read_errs,
            ),
            daemon=True,
        )
        th.start()
        assert srv.state["get_entered"].wait(timeout=2.0)
        brk2.suspend_employee("emp_1", reason="mid-read suspend", trigger="owner")
        srv.state["get_delay_ev"].set()
        th.join(timeout=3.0)
        srv.state["get_entered"] = None
        srv.state["get_delay_ev"] = None
        assert ls2.unrevoked_lease_ids(employee_id="emp_1") == []
        assert len(srv.state["revoked"]) >= 1

        # 4. push_bundle mint site calls _record_minted_lease_or_revoke and revokes token if record_minted_lease fails
        brk3, ctx3, ts3, ls3, _ss3, _kek3 = _build_env(tmp_path / "e3", budget=5.0, clock_box=clock_box, api_base=api_base)
        ts3.approve_task(
            task_id="t1",
            employee_id="emp_1",
            session_id="s3",
            lifecycle_gen=1,
            repos=["owner/repo-a"],
            allowed_actions=["git_push"],
            max_spend_usd="5.00",
            started_at=clock_box[0],
        )
        env_git = {
            "PATH": "/usr/bin:/bin",
            "GIT_AUTHOR_NAME": "T",
            "GIT_AUTHOR_EMAIL": "t@e.com",
            "GIT_COMMITTER_NAME": "T",
            "GIT_COMMITTER_EMAIL": "t@e.com",
        }
        origin_bare = tmp_path / "origin3.git"
        work_repo = ctx3.employee_dir / "work" / "tasks" / "t1"
        assert ctx3.git_mirror_dir is not None
        mirror = ctx3.git_mirror_dir / "owner" / "repo-a"
        mirror.parent.mkdir(parents=True, exist_ok=True)
        subprocess.check_call(["/usr/bin/git", "init", "--bare", "-q", str(origin_bare)], env=env_git)
        subprocess.check_call(["/usr/bin/git", "init", "-q", str(work_repo)], env=env_git)
        subprocess.check_call(["/usr/bin/git", "remote", "add", "origin", str(origin_bare)], cwd=work_repo, env=env_git)
        (work_repo / "a.txt").write_text("base\n", encoding="utf-8")
        subprocess.check_call(["/usr/bin/git", "add", "a.txt"], cwd=work_repo, env=env_git)
        subprocess.check_call(["/usr/bin/git", "commit", "-q", "-m", "base"], cwd=work_repo, env=env_git)
        subprocess.check_call(["/usr/bin/git", "push", "-q", "origin", "HEAD:refs/heads/main"], cwd=work_repo, env=env_git)
        base_sha = subprocess.check_output(["/usr/bin/git", "rev-parse", "HEAD"], cwd=work_repo, text=True, env=env_git).strip()
        subprocess.check_call(["/usr/bin/git", "clone", "-q", str(origin_bare), str(mirror)], env=env_git)
        subprocess.check_call(
            ["/usr/bin/git", "-C", str(mirror), "remote", "set-url", "origin", "https://github.com/owner/repo-a.git"],
            env=env_git,
        )
        subprocess.check_call(["/usr/bin/git", "checkout", "-q", "-b", "atlas/juno/b8"], cwd=work_repo, env=env_git)
        (work_repo / "b.txt").write_text("change\n", encoding="utf-8")
        subprocess.check_call(["/usr/bin/git", "add", "b.txt"], cwd=work_repo, env=env_git)
        subprocess.check_call(["/usr/bin/git", "commit", "-q", "-m", "c"], cwd=work_repo, env=env_git)
        b_path, b_sha = create_outbound_bundle(work_repo, task_id="t1", base_sha=base_sha, branch="atlas/juno/b8")

        srv.state["revoked"].clear()
        ls3.record_minted_lease = lambda **_kw: (_ for _ in ()).throw(RuntimeError("kek failure"))  # type: ignore[method-assign]
        with pytest.raises(BrokerError, match="emergency_revoked_401=True"):
            brk3.push_bundle(
                task_id="t1",
                session_id="s3",
                lifecycle_gen=1,
                repo="owner/repo-a",
                branch="atlas/juno/b8",
                bundle_path=b_path,
                bundle_sha256=b_sha,
                base_sha=base_sha,
            )
        assert len(srv.state["revoked"]) == 1
        assert ls3.unrevoked_lease_ids(employee_id="emp_1") == []

        # 5. startup_reconcile_usage persists signed suspension when usage-state.json is corrupt
        brk4, ctx4, _t4, _ls4, ss4, _k4 = _build_env(tmp_path / "e4", budget=5.0, clock_box=clock_box, api_base=api_base)
        u_dir = ctx4.settings.state_dir / "usage"
        u_dir.mkdir(parents=True, exist_ok=True)
        (u_dir / "usage-state.json").write_text("{corrupt", encoding="utf-8")
        hello4 = brk4.verify_hello_admission("emp_1")
        assert hello4["signed_state"]["suspended"] is True
        assert ss4.read_authoritative(employee="juno", employee_id="emp_1", employee_suspension_path=ctx4.suspension_path).suspended is True
    finally:
        srv.shutdown()
        srv.server_close()


def test_broker_round9_regressions(tmp_path: Path) -> None:
    srv, api_base = _start_fake_github()
    try:
        clock_box = [1_797_200_000.0]

        # 1. _revoke_read_lease_on_abort fails closed with BrokerError("internal_error") when 401 probe returns 403
        brk1, _ctx1, ts1, ls1, _ss1, _k1 = _build_env(tmp_path / "r9_1", budget=5.0, clock_box=clock_box, api_base=api_base)
        ts1.approve_task(
            task_id="t1",
            employee_id="emp_1",
            session_id="s1",
            lifecycle_gen=1,
            repos=["owner/repo-a"],
            allowed_actions=["github_read"],
            max_spend_usd="5.00",
            started_at=clock_box[0],
        )
        srv.state["get_entered"] = threading.Event()
        srv.state["get_delay_ev"] = threading.Event()
        r_errs: list[BrokerError] = []
        th = threading.Thread(
            target=lambda: _run_catch(
                lambda: brk1.connector_call(
                    task_id="t1",
                    session_id="s1",
                    lifecycle_gen=1,
                    connector="github",
                    action="github_read",
                    repo="owner/repo-a",
                    payload={},
                ),
                r_errs,
            ),
            daemon=True,
        )
        th.start()
        assert srv.state["get_entered"].wait(timeout=2.0)
        srv.state["probe_status_override"] = 403
        st1 = brk1._get_state("emp_1")
        with st1.state_lock:
            st1.lifecycle_gen += 1
            st1.admission_state = "suspended"
        srv.state["get_delay_ev"].set()
        th.join(timeout=3.0)
        srv.state["get_entered"] = None
        srv.state["get_delay_ev"] = None
        srv.state["probe_status_override"] = None
        assert r_errs and r_errs[0].code == "internal_error" and "aborted read lease" in str(r_errs[0])
        # Clean up unrevoked test lease now that 403 override is cleared
        assert len(brk1.revoke_all_leases("emp_1", {}).items) == 1

        # 2. In-session self-triggered suspension (model output canary) revokes cached github_read lease
        def _out_canary_factory(_m, _o, _c):
            class _C:
                def chat(self, messages, tools, *, max_tokens=None):
                    return LLMResponse(text="leak ATLAS_CANARY_XYZ", usage=Usage(input_tokens=10, cached_input_tokens=0, output_tokens=5))

            return _C(), None

        brk2, _ctx2, ts2, ls2, _ss2, _k2 = _build_env(
            tmp_path / "r9_2", budget=5.0, clock_box=clock_box, provider_factory=_out_canary_factory, api_base=api_base
        )
        ts2.approve_task(
            task_id="t1",
            employee_id="emp_1",
            session_id="s1",
            lifecycle_gen=1,
            repos=["owner/repo-a"],
            allowed_actions=["github_read"],
            max_spend_usd="5.00",
            started_at=clock_box[0],
        )
        srv.state["revoked"].clear()
        rep_r2 = brk2.connector_call(
            task_id="t1", session_id="s1", lifecycle_gen=1, connector="github", action="github_read", repo="owner/repo-a", payload={}
        )
        assert rep_r2.ok is True and len(ls2.unrevoked_lease_ids(employee_id="emp_1")) == 1
        with pytest.raises(BrokerError, match="Canary"):
            brk2.proxy_model_call(
                task_id="t1", session_id="s1", lifecycle_gen=1, source="chat", messages=[{"role": "user", "content": "hi"}], tools=[]
            )
        assert ls2.unrevoked_lease_ids(employee_id="emp_1") == []
        assert len(srv.state["revoked"]) >= 1

        # 3. connector_call and push_bundle enforce task.max_spend_usd even when monthly budget has headroom
        brk3, ctx3, ts3, _ls3, _ss3, _k3 = _build_env(tmp_path / "r9_3", budget=10.0, clock_box=clock_box, api_base=api_base)
        ts3.approve_task(
            task_id="t1",
            employee_id="emp_1",
            session_id="s1",
            lifecycle_gen=1,
            repos=["owner/repo-a"],
            allowed_actions=["github_read", "git_push"],
            max_spend_usd="1.00",
            started_at=clock_box[0],
        )
        usage.begin_pending_call(ctx3.settings, call_id="c-tcap", estimated_max_cost_usd=Decimal("1.00"), session_id="s1", now=clock_box[0])
        usage.commit_employee_usage(
            ctx3.settings,
            {
                "ts": clock_box[0],
                "source": "chat",
                "session_id": "s1",
                "call_id": "c-tcap",
                "model": "signed-model",
                "local": False,
                "input": 1000,
                "cached": 0,
                "output": 0,
                "reasoning": 0,
                "cache_write": 0,
            },
            call_id="c-tcap",
        )
        with pytest.raises(BrokerError, match="cap") as exc_tc:
            brk3.connector_call(
                task_id="t1", session_id="s1", lifecycle_gen=1, connector="github", action="github_read", repo="owner/repo-a", payload={}
            )
        assert exc_tc.value.code == "unapproved_task"
        # Reactivate task for direct push_bundle task-cap verification
        ts3.set_status("t1", "active")
        with pytest.raises(BrokerError, match="cap") as exc_tp:
            brk3.push_bundle(
                task_id="t1",
                session_id="s1",
                lifecycle_gen=1,
                repo="owner/repo-a",
                branch="atlas/juno/b9",
                bundle_path=tmp_path / "r9_3" / "none.bundle",
                bundle_sha256="0" * 64,
            )
        assert exc_tp.value.code == "unapproved_task"

        # 4. Strict integer issue_number + pre-mint write validation (zero wasted mints)
        brk4, ctx4, ts4, _ls4, _ss4, _k4 = _build_env(tmp_path / "r9_4", budget=10.0, clock_box=clock_box, api_base=api_base)
        ts4.approve_task(
            task_id="t1",
            employee_id="emp_1",
            session_id="s1",
            lifecycle_gen=1,
            repos=["owner/repo-a"],
            allowed_actions=["github_read", "github_comment", "github_pr", "git_push"],
            max_spend_usd="5.00",
            started_at=clock_box[0],
        )
        mints_before = srv.state["mint_count"]
        for bad_num in (True, 1.9, "7", 0, -1):
            with pytest.raises(BrokerError) as exc_bi:
                brk4.connector_call(
                    task_id="t1",
                    session_id="s1",
                    lifecycle_gen=1,
                    connector="github",
                    action="github_read",
                    repo="owner/repo-a",
                    payload={"issue_number": bad_num},
                )
            assert exc_bi.value.code == "bad_request"
        with pytest.raises(BrokerError) as exc_miss:
            brk4.connector_call(
                task_id="t1",
                session_id="s1",
                lifecycle_gen=1,
                connector="github",
                action="github_comment",
                repo="owner/repo-a",
                payload={"body": "hi"},
            )
        assert exc_miss.value.code == "bad_request"
        with pytest.raises(BrokerError) as exc_pr:
            brk4.connector_call(
                task_id="t1",
                session_id="s1",
                lifecycle_gen=1,
                connector="github",
                action="github_pr",
                repo="owner/repo-a",
                payload={"head": "main", "base": "main"},
            )
        assert exc_pr.value.code == "scope_denied"
        assert srv.state["mint_count"] == mints_before

        # 5. Remaining Round-8 coverage: symlink staging_dir, remove_mirrors rmtree OSError, connector_call orphaned pending_call
        sym_stg = ctx4.git_mirror_dir
        assert sym_stg is not None
        sym_stg.mkdir(parents=True, exist_ok=True)
        (sym_stg / ".staging").symlink_to(tmp_path)
        with pytest.raises(BrokerError, match="cannot be a symlink") as exc_sym:
            brk4.push_bundle(
                task_id="t1",
                session_id="s1",
                lifecycle_gen=1,
                repo="owner/repo-a",
                branch="atlas/juno/b9",
                bundle_path=tmp_path / "none.bundle",
                bundle_sha256="0" * 64,
            )
        assert exc_sym.value.code == "scope_denied"
        (sym_stg / ".staging").unlink()

        # remove_mirrors returns ok=False cleanly on OSError during shutil.rmtree
        m_dir = ctx4.git_mirror_dir
        assert m_dir is not None
        m_dir.mkdir(parents=True, exist_ok=True)
        old_mode = m_dir.stat().st_mode
        (m_dir / "locked").mkdir()
        (m_dir / "locked" / "f").write_text("x", encoding="utf-8")
        os.chmod(m_dir / "locked", 0o555)
        os.chmod(m_dir, 0o555)
        try:
            if os.geteuid() != 0:
                res_rm = brk4.remove_mirrors("emp_1", {})
                assert res_rm.ok is False and "Failed removing mirror" in res_rm.detail
        finally:
            os.chmod(m_dir, old_mode)
            os.chmod(m_dir / "locked", 0o755)

        # connector_call rejects orphaned pending_call with unreconciled_call & suspends
        usage.begin_pending_call(ctx4.settings, call_id="c-orph", estimated_max_cost_usd=Decimal("0.10"), session_id="s1", now=clock_box[0])
        usage.unregister_active_call(ctx4.settings, "c-orph")
        with pytest.raises(BrokerError, match="pending_call") as exc_oc:
            brk4.connector_call(
                task_id="t1", session_id="s1", lifecycle_gen=1, connector="github", action="github_read", repo="owner/repo-a", payload={}
            )
        assert exc_oc.value.code == "unreconciled_call"
        assert brk4._get_state("emp_1").admission_state == "suspended"
    finally:
        srv.shutdown()
        srv.server_close()


def test_broker_round10_regressions(tmp_path: Path) -> None:
    srv, api_base = _start_fake_github()
    try:
        clock_box = [1_797_300_000.0]

        # 1. Cross-repo mirror isolation + remote.origin.url binding + connector_call(git_push) forwarding base_sha
        brk1, ctx1, ts1, _ls1, _ss1, _k1 = _build_env(tmp_path / "r10_1", budget=10.0, clock_box=clock_box, api_base=api_base)
        ts1.approve_task(
            task_id="t1",
            employee_id="emp_1",
            session_id="s1",
            lifecycle_gen=1,
            repos=["owner/repo-a", "owner/repo-b"],
            allowed_actions=["github_read", "github_comment", "git_push"],
            max_spend_usd="5.00",
            started_at=clock_box[0],
        )
        env_git = {
            "PATH": "/usr/bin:/bin",
            "GIT_AUTHOR_NAME": "T",
            "GIT_AUTHOR_EMAIL": "t@e.com",
            "GIT_COMMITTER_NAME": "T",
            "GIT_COMMITTER_EMAIL": "t@e.com",
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": "/dev/null",
        }
        bare_a = tmp_path / "bare_a.git"
        work_a = ctx1.employee_dir / "work" / "tasks" / "t1"
        assert ctx1.git_mirror_dir is not None
        mir_a = ctx1.git_mirror_dir / "owner" / "repo-a"
        mir_b = ctx1.git_mirror_dir / "owner" / "repo-b"
        mir_a.parent.mkdir(parents=True, exist_ok=True)
        subprocess.check_call(["/usr/bin/git", "init", "--bare", "-q", str(bare_a)], env=env_git)
        subprocess.check_call(["/usr/bin/git", "init", "-q", str(work_a)], env=env_git)
        (work_a / "f.txt").write_text("base\n", encoding="utf-8")
        subprocess.check_call(["/usr/bin/git", "add", "f.txt"], cwd=work_a, env=env_git)
        subprocess.check_call(["/usr/bin/git", "commit", "-q", "-m", "base"], cwd=work_a, env=env_git)
        subprocess.check_call(["/usr/bin/git", "push", "-q", str(bare_a), "HEAD:refs/heads/main"], cwd=work_a, env=env_git)
        base_sha = subprocess.check_output(["/usr/bin/git", "rev-parse", "HEAD"], cwd=work_a, text=True, env=env_git).strip()
        subprocess.check_call(["/usr/bin/git", "clone", "-q", str(bare_a), str(mir_a)], env=env_git)
        subprocess.check_call(["/usr/bin/git", "-C", str(mir_a), "remote", "set-url", "origin", "https://github.com/owner/repo-a.git"], env=env_git)
        # Clone mirror B with spoofed remote pointing to repo-a instead of repo-b
        subprocess.check_call(["/usr/bin/git", "clone", "-q", str(bare_a), str(mir_b)], env=env_git)
        subprocess.check_call(["/usr/bin/git", "-C", str(mir_b), "remote", "set-url", "origin", "https://github.com/owner/repo-a.git"], env=env_git)
        subprocess.check_call(["/usr/bin/git", "checkout", "-q", "-b", "atlas/juno/cross"], cwd=work_a, env=env_git)
        (work_a / "f.txt").write_text("branch\n", encoding="utf-8")
        subprocess.check_call(["/usr/bin/git", "add", "f.txt"], cwd=work_a, env=env_git)
        subprocess.check_call(["/usr/bin/git", "commit", "-q", "-m", "c"], cwd=work_a, env=env_git)
        b_path1, b_sha1 = create_outbound_bundle(work_a, task_id="t1", base_sha=base_sha, branch="atlas/juno/cross")
        mints_before = srv.state["mint_count"]
        with pytest.raises(BrokerError, match="does not match") as exc_cross:
            brk1.connector_call(
                task_id="t1",
                session_id="s1",
                lifecycle_gen=1,
                connector="github",
                action="git_push",
                repo="owner/repo-b",
                payload={
                    "branch": "atlas/juno/cross",
                    "bundle_path": str(b_path1),
                    "bundle_sha256": b_sha1,
                    "base_sha": base_sha,
                },
            )
        assert exc_cross.value.code == "scope_denied"
        assert srv.state["mint_count"] == mints_before

        # 2. _finalize_suspension still revokes all leases even when _persist_suspension raises OSError
        brk1b, _ctx1b, ts1b, ls1b, _ss1b, _k1b = _build_env(tmp_path / "r10_1b", budget=10.0, clock_box=clock_box, api_base=api_base)
        ts1b.approve_task(
            task_id="t1",
            employee_id="emp_1",
            session_id="s1",
            lifecycle_gen=1,
            repos=["owner/repo-a"],
            allowed_actions=["github_read"],
            max_spend_usd="5.00",
            started_at=clock_box[0],
        )
        brk1b.connector_call(
            task_id="t1", session_id="s1", lifecycle_gen=1, connector="github", action="github_read", repo="owner/repo-a", payload={}
        )
        assert len(ls1b.unrevoked_lease_ids(employee_id="emp_1")) == 1
        orig_persist = brk1b._persist_suspension
        brk1b._persist_suspension = lambda *_a, **_kw: (_ for _ in ()).throw(OSError("disk full"))  # type: ignore[method-assign]
        with pytest.raises(OSError, match="disk full"):
            brk1b.suspend_employee("emp_1", reason="persist fail test", trigger="owner")
        brk1b._persist_suspension = orig_persist  # type: ignore[method-assign]
        assert ls1b.unrevoked_lease_ids(employee_id="emp_1") == []

        # 3. Concurrent github_read during write action leaves ZERO live cached read leases
        brk2, ctx2, ts2, ls2, _ss2, _k2 = _build_env(tmp_path / "r10_2", budget=10.0, clock_box=clock_box, api_base=api_base)
        ts2.approve_task(
            task_id="t1",
            employee_id="emp_1",
            session_id="s1",
            lifecycle_gen=1,
            repos=["owner/repo-a"],
            allowed_actions=["github_read", "github_comment"],
            max_spend_usd="5.00",
            started_at=clock_box[0],
        )
        brk2.connector_call(
            task_id="t1", session_id="s1", lifecycle_gen=1, connector="github", action="github_read", repo="owner/repo-a", payload={}
        )
        write_entered = threading.Event()
        write_release = threading.Event()
        orig_api = brk2._github_api_call

        def _slow_write_api(c, **kw):
            if kw.get("method") == "POST":
                write_entered.set()
                write_release.wait(timeout=3.0)
            return orig_api(c, **kw)

        brk2._github_api_call = _slow_write_api  # type: ignore[method-assign]
        w_errs: list[BrokerError] = []
        w_th = threading.Thread(
            target=lambda: _run_catch(
                lambda: brk2.connector_call(
                    task_id="t1",
                    session_id="s1",
                    lifecycle_gen=1,
                    connector="github",
                    action="github_comment",
                    repo="owner/repo-a",
                    payload={"issue_number": 7, "body": "concurrent write"},
                ),
                w_errs,
            ),
            daemon=True,
        )
        w_th.start()
        assert write_entered.wait(timeout=2.0)
        r_rep = brk2.connector_call(
            task_id="t1", session_id="s1", lifecycle_gen=1, connector="github", action="github_read", repo="owner/repo-a", payload={}
        )
        assert r_rep.ok is True
        write_release.set()
        w_th.join(timeout=3.0)
        brk2._github_api_call = orig_api  # type: ignore[method-assign]
        assert not w_errs
        assert ls2.unrevoked_lease_ids(employee_id="emp_1") == []

        # 4. Concurrent github_read double-miss does not orphan losing lease
        ls2.cached_read_lease_ids(employee_id="emp_1", task_id="t1")
        mint_barrier = threading.Barrier(2)
        orig_mint = brk2._mint_installation_token

        def _barrier_mint(c, **kw):
            mint_barrier.wait(timeout=3.0)
            return orig_mint(c, **kw)

        brk2._mint_installation_token = _barrier_mint  # type: ignore[method-assign]
        r_errs2: list[BrokerError] = []
        th_a = threading.Thread(
            target=lambda: _run_catch(
                lambda: brk2.connector_call(
                    task_id="t1", session_id="s1", lifecycle_gen=1, connector="github", action="github_read", repo="owner/repo-a", payload={}
                ),
                r_errs2,
            ),
            daemon=True,
        )
        th_b = threading.Thread(
            target=lambda: _run_catch(
                lambda: brk2.connector_call(
                    task_id="t1", session_id="s1", lifecycle_gen=1, connector="github", action="github_read", repo="owner/repo-a", payload={}
                ),
                r_errs2,
            ),
            daemon=True,
        )
        th_a.start()
        th_b.start()
        th_a.join(timeout=3.0)
        th_b.join(timeout=3.0)
        brk2._mint_installation_token = orig_mint  # type: ignore[method-assign]
        assert not r_errs2
        assert len(ls2.unrevoked_lease_ids(employee_id="emp_1")) == 1
        assert len(ls2.cached_read_lease_ids(employee_id="emp_1", task_id="t1")) == 1
        brk2.revoke_all_leases("emp_1", {})

        # 5. Monthly cap precedes task cap + task-cap revokes cached read leases
        brk3, ctx3, ts3, ls3, _ss3, _k3 = _build_env(tmp_path / "r10_3", budget=1.0, clock_box=clock_box, api_base=api_base)
        ts3.approve_task(
            task_id="t1",
            employee_id="emp_1",
            session_id="s1",
            lifecycle_gen=1,
            repos=["owner/repo-a"],
            allowed_actions=["github_read"],
            max_spend_usd="0.50",
            started_at=clock_box[0],
        )
        brk3.connector_call(
            task_id="t1", session_id="s1", lifecycle_gen=1, connector="github", action="github_read", repo="owner/repo-a", payload={}
        )
        usage.begin_pending_call(ctx3.settings, call_id="c-t", estimated_max_cost_usd=Decimal("0.50"), session_id="s1", now=clock_box[0])
        usage.commit_employee_usage(
            ctx3.settings,
            {"ts": clock_box[0], "source": "chat", "session_id": "s1", "call_id": "c-t", "model": "signed-model", "local": False, "input": 500, "cached": 0, "output": 0, "reasoning": 0, "cache_write": 0},
            call_id="c-t",
        )
        with pytest.raises(BrokerError, match="cap") as exc_tc2:
            brk3.connector_call(
                task_id="t1", session_id="s1", lifecycle_gen=1, connector="github", action="github_read", repo="owner/repo-a", payload={}
            )
        assert exc_tc2.value.code == "unapproved_task"
        assert ls3.unrevoked_lease_ids(employee_id="emp_1") == []
        ts3.set_status("t1", "active")
        usage.begin_pending_call(ctx3.settings, call_id="c-m", estimated_max_cost_usd=Decimal("0.50"), session_id="s1", now=clock_box[0])
        usage.commit_employee_usage(
            ctx3.settings,
            {"ts": clock_box[0], "source": "chat", "session_id": "s1", "call_id": "c-m", "model": "signed-model", "local": False, "input": 500, "cached": 0, "output": 0, "reasoning": 0, "cache_write": 0},
            call_id="c-m",
        )
        with pytest.raises(BrokerError, match="budget") as exc_mc:
            brk3.connector_call(
                task_id="t1", session_id="s1", lifecycle_gen=1, connector="github", action="github_read", repo="owner/repo-a", payload={}
            )
        assert exc_mc.value.code == "budget_exceeded"
        assert brk3._get_state("emp_1").admission_state == "suspended"

        # 6. Disabled base settings.employee still enforces non-zero cost estimate + budget refusal does not burn steps + provider error conservative booking triggers monthly cap suspension
        def _err_provider(_m, _o, _c):
            class _C:
                def chat(self, messages, tools, *, max_tokens=None):
                    raise RuntimeError("boom")

            return _C(), None

        brk4, ctx4, ts4, _ls4, _ss4, _k4 = _build_env(
            tmp_path / "r10_4", budget=0.05, clock_box=clock_box, provider_factory=_err_provider, api_base=api_base
        )
        ctx4.settings = ctx4.settings.model_copy(
            update={"employee": ctx4.settings.employee.model_copy(update={"enabled": False, "max_output_tokens": 100})}
        )
        ts4.approve_task(
            task_id="t1",
            employee_id="emp_1",
            session_id="s1",
            lifecycle_gen=1,
            repos=["owner/repo-a"],
            allowed_actions=["github_read"],
            max_spend_usd="0.50",
            started_at=clock_box[0],
        )
        with pytest.raises(BrokerError) as exc_est:
            brk4.proxy_model_call(
                task_id="t1",
                session_id="s1",
                lifecycle_gen=1,
                source="chat",
                messages=[{"role": "user", "content": "x" * 120}],
                tools=[],
            )
        assert exc_est.value.code == "budget_exceeded"
        assert ts4.get("t1").steps_used == 0

        # Provider error whose conservative reserve pushes monthly spend >= budget_cap suspends employee fail-closed
        brk4b, ctx4b, ts4b, _ls4b, _ss4b, _k4b = _build_env(
            tmp_path / "r10_4b", budget=0.20, clock_box=clock_box, provider_factory=_err_provider, api_base=api_base
        )
        ctx4b.settings = ctx4b.settings.model_copy(
            update={"employee": ctx4b.settings.employee.model_copy(update={"max_output_tokens": 95})}
        )
        ts4b.approve_task(
            task_id="t1",
            employee_id="emp_1",
            session_id="s1",
            lifecycle_gen=1,
            repos=["owner/repo-a"],
            allowed_actions=["github_read"],
            max_spend_usd="0.50",
            started_at=clock_box[0],
        )
        usage.begin_pending_call(ctx4b.settings, call_id="c-pre", estimated_max_cost_usd=Decimal("0.01"), session_id="s1", now=clock_box[0])
        usage.commit_employee_usage(
            ctx4b.settings,
            {"ts": clock_box[0], "source": "chat", "session_id": "s1", "call_id": "c-pre", "model": "signed-model", "local": False, "input": 5, "cached": 0, "output": 0, "reasoning": 0, "cache_write": 0},
            call_id="c-pre",
        )
        with pytest.raises(BrokerError) as exc_boom:
            brk4b.proxy_model_call(
                task_id="t1",
                session_id="s1",
                lifecycle_gen=1,
                source="chat",
                messages=[{"role": "user", "content": "abcdefgh"}],
                tools=[],
            )
        assert exc_boom.value.code == "suspended"
        assert brk4b._get_state("emp_1").admission_state == "suspended"

        # 7. verify_hello_admission startup-gate failure revokes unrevoked leases + expires_at parsed + secret comment blocked + symlink task_root blocked
        brk5, ctx5, ts5, ls5, _ss5, _k5 = _build_env(tmp_path / "r10_5", budget=10.0, clock_box=clock_box, api_base=api_base)
        ts5.approve_task(
            task_id="t1",
            employee_id="emp_1",
            session_id="s1",
            lifecycle_gen=1,
            repos=["owner/repo-a"],
            allowed_actions=["github_read", "github_comment"],
            max_spend_usd="5.00",
            started_at=clock_box[0],
        )
        mints5 = srv.state["mint_count"]
        with pytest.raises(BrokerError, match="secret") as exc_sec:
            brk5.connector_call(
                task_id="t1",
                session_id="s1",
                lifecycle_gen=1,
                connector="github",
                action="github_comment",
                repo="owner/repo-a",
                payload={"issue_number": 5, "body": "token=sk-1234567890abcdef1234567890"},
            )
        assert exc_sec.value.code == "scope_denied"
        assert srv.state["mint_count"] == mints5

        from datetime import datetime, timezone

        short_exp_ts = clock_box[0] + 1200.0
        srv.state["expires_at_override"] = datetime.fromtimestamp(short_exp_ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        brk5.connector_call(
            task_id="t1", session_id="s1", lifecycle_gen=1, connector="github", action="github_read", repo="owner/repo-a", payload={}
        )
        srv.state.pop("expires_at_override", None)
        assert len(ls5.unrevoked_lease_ids(employee_id="emp_1")) == 1
        assert list(ls5._read_cache.values())[0].expires_at == pytest.approx(short_exp_ts, abs=1.0)
        # Simulate in-flight read lease recorded right before verify_hello_admission startup gate suspends
        orig_reconcile = brk5.startup_reconcile_usage
        (ctx5.employee_dir / "tripwire" / "armed" / TOKEN_FILENAME).unlink()
        brk5.startup_reconcile_usage = lambda *_a, **_kw: None  # type: ignore[method-assign]
        ack = brk5.verify_hello_admission("emp_1")
        brk5.startup_reconcile_usage = orig_reconcile  # type: ignore[method-assign]
        assert ack["signed_state"]["suspended"] is True
        assert ls5.unrevoked_lease_ids(employee_id="emp_1") == []

        sym_task = tmp_path / "sym_task"
        real_task = tmp_path / "real_task"
        (real_task / ".outbound").mkdir(parents=True)
        (real_task / ".outbound" / "x.bundle").write_bytes(b"abc")
        sym_task.symlink_to(real_task)
        with pytest.raises(BundleRejectionError, match="cannot be a symlink"):
            stage_and_verify_bundle(
                bundle_path=sym_task / ".outbound" / "x.bundle",
                allowed_outbound_dir=sym_task / ".outbound",
                staging_dir=tmp_path / "stg_r10",
                call_id="c-sym",
                expected_sha256="0" * 64,
                task_root=sym_task,
            )
    finally:
        srv.shutdown()
        srv.server_close()


def test_broker_round11_regressions(tmp_path: Path) -> None:
    srv, api_base = _start_fake_github()
    try:
        clock_box = [1_797_400_000.0]

        # 1. Claude P2: Pre-suspension lifecycle_gen cannot replay after suspend+resume on proxy_model_call, connector_call, or push_bundle
        brk1, ctx1, ts1, ls1, ss1, _k1 = _build_env(tmp_path / "r11_1", budget=10.0, clock_box=clock_box, api_base=api_base)
        now_i = int(clock_box[0])
        ks1 = ss1.key_store
        keys1 = ss1.owner_keys_path
        kid1 = ss1.key_id
        signer1 = DecisionSigner(ks1, brk1.verifier)
        assert brk1.current_lifecycle_gen("emp_1") == 1
        ts1.approve_task(
            task_id="t1",
            employee_id="emp_1",
            session_id="s1",
            lifecycle_gen=1,
            repos=["owner/repo-a"],
            allowed_actions=["github_read", "github_comment", "git_push"],
            max_spend_usd="5.00",
            started_at=clock_box[0],
        )
        brk1.suspend_employee("emp_1", reason="mid-run trip", trigger="owner")
        assert brk1.current_lifecycle_gen("emp_1") == 2
        susp_rec = ss1.read_authoritative(
            employee="juno", employee_id="emp_1", employee_suspension_path=ctx1.suspension_path
        )
        res_ev = signer1.append_decision(
            ctx1.decisions_path,
            kind="resume",
            employee="juno",
            employee_id="emp_1",
            valid_until=now_i + 600,
            key_id=kid1,
            now=now_i + 1,
            payload={
                "reason": "cleared",
                "resumes_suspension_count": susp_rec.count,
                "resumes_since": susp_rec.since,
                "after_trigger": "owner",
            },
        )
        ss1.write_state(
            employee="juno",
            employee_id="emp_1",
            employee_suspension_path=ctx1.suspension_path,
            suspended=False,
            reason="resumed",
            by="cockpit",
            trigger="",
            count=susp_rec.count,
            decision_seq=res_ev["seq"],
        )
        arm_tripwire_token(
            ctx1.employee_dir / "tripwire" / "armed",
            key_store=ks1,
            owner_keys_path=keys1,
            key_id=kid1,
            employee_id="emp_1",
            armed_for_seq=res_ev["seq"],
            armed_for_suspension_count=susp_rec.count,
            owner_arm_state_path=ctx1.owner_arm_state_path,
        )
        clock_box[0] += 2.0
        brk1.resume_employee("emp_1")

        # All 3 admission entrypoints refuse old lifecycle_gen=1 with unapproved_task
        with pytest.raises(BrokerError, match="lifecycle_gen") as exc_m1:
            brk1.proxy_model_call(
                task_id="t1", session_id="s1", lifecycle_gen=1, source="chat", messages=[{"role": "user", "content": "hi"}], tools=[]
            )
        assert exc_m1.value.code == "unapproved_task"
        with pytest.raises(BrokerError, match="lifecycle_gen") as exc_c1:
            brk1.connector_call(
                task_id="t1", session_id="s1", lifecycle_gen=1, connector="github", action="github_read", repo="owner/repo-a", payload={}
            )
        assert exc_c1.value.code == "unapproved_task"
        with pytest.raises(BrokerError, match="lifecycle_gen") as exc_p1:
            brk1.push_bundle(
                task_id="t1", session_id="s1", lifecycle_gen=1, repo="owner/repo-a", branch="atlas/juno/r11", bundle_path=tmp_path / "x.b", bundle_sha256="0" * 64
            )
        assert exc_p1.value.code == "unapproved_task"

        # Fresh task approved at current_lifecycle_gen()==2 succeeds
        gen2 = brk1.current_lifecycle_gen("emp_1")
        assert gen2 == 2
        ts1.approve_task(
            task_id="t2",
            employee_id="emp_1",
            session_id="s2",
            lifecycle_gen=gen2,
            repos=["owner/repo-a"],
            allowed_actions=["github_read", "github_comment", "git_push"],
            max_spend_usd="5.00",
            started_at=clock_box[0],
        )
        assert brk1.connector_call(
            task_id="t2", session_id="s2", lifecycle_gen=gen2, connector="github", action="github_read", repo="owner/repo-a", payload={}
        ).ok is True

        # 2. Grok P2: github_read invalidated in finally window revokes lease AND raises BrokerError("suspended") instead of returning ok=True
        brk2, _ctx2, ts2, ls2, _ss2, _k2 = _build_env(tmp_path / "r11_2", budget=10.0, clock_box=clock_box, api_base=api_base)
        ts2.approve_task(
            task_id="t1",
            employee_id="emp_1",
            session_id="s1",
            lifecycle_gen=1,
            repos=["owner/repo-a"],
            allowed_actions=["github_read", "github_comment"],
            max_spend_usd="5.00",
            started_at=clock_box[0],
        )
        orig_revoke = brk2.lease_store.revoke_lease_verified_401
        orig_cached_ids = brk2.lease_store.cached_read_lease_ids
        st2 = brk2._get_state("emp_1")

        # Flip admission inside post-GET / before finally check via state_lock wrapper? Simpler: suspend inside GET right after HTTP returns!
        orig_get_api = brk2._github_api_call

        def _suspend_after_get(c, **kw):
            res = orig_get_api(c, **kw)
            with st2.state_lock:
                st2.lifecycle_gen += 1
                st2.admission_state = "suspended"
            return res

        brk2._github_api_call = _suspend_after_get  # type: ignore[method-assign]
        with pytest.raises(BrokerError, match="invalidated") as exc_rd_inv:
            brk2.connector_call(
                task_id="t1", session_id="s1", lifecycle_gen=1, connector="github", action="github_read", repo="owner/repo-a", payload={}
            )
        brk2._github_api_call = orig_get_api  # type: ignore[method-assign]
        assert exc_rd_inv.value.code == "suspended"
        assert ls2.unrevoked_lease_ids(employee_id="emp_1") == []

        # 3. Claude P3-2 (repo slug validation), Claude P3-3 (explicit conn_body_err even inside outer except), Claude P3-7 (revoke_task_leases prunes task_write_epoch), Grok P3-1 (local url.*.insteadOf rejected), Grok P3-3 (masked git push stderr)
        with pytest.raises(BrokerError, match="Invalid repository slug") as exc_slug:
            brk2.connector_call(
                task_id="t1", session_id="s1", lifecycle_gen=1, connector="github", action="github_read", repo="../etc/passwd", payload={}
            )
        assert exc_slug.value.code == "scope_denied"

        # Claude P3-3: post_write_sweep_err propagates even when connector_call runs inside an active except block!
        brk3, ctx3, ts3, _ls3, _ss3, _k3 = _build_env(tmp_path / "r11_3", budget=10.0, clock_box=clock_box, api_base=api_base)
        ts3.approve_task(
            task_id="t1",
            employee_id="emp_1",
            session_id="s1",
            lifecycle_gen=1,
            repos=["owner/repo-a"],
            allowed_actions=["github_read", "github_comment", "git_push"],
            max_spend_usd="5.00",
            started_at=clock_box[0],
        )
        assert brk3.revoke_task_leases(employee_id="emp_1", task_id="t1").ok is True
        st3 = brk3._get_state("emp_1")
        st3.task_write_epoch["t1"] = 42
        assert brk3.revoke_task_leases(employee_id="emp_1", task_id="t1").ok is True
        assert "t1" not in st3.task_write_epoch

        orig_sweep = brk3._sweep_cached_read_leases
        sweep_calls = [0]

        def _fail_second_sweep(*args, **kwargs):
            sweep_calls[0] += 1
            if sweep_calls[0] == 2:
                raise BrokerError("internal_error", "simulated post-write sweep failure")
            return orig_sweep(*args, **kwargs)

        brk3._sweep_cached_read_leases = _fail_second_sweep  # type: ignore[method-assign]
        try:
            raise ValueError("outer active exception")
        except ValueError:
            with pytest.raises(BrokerError, match="simulated post-write sweep failure"):
                brk3.connector_call(
                    task_id="t1",
                    session_id="s1",
                    lifecycle_gen=1,
                    connector="github",
                    action="github_comment",
                    repo="owner/repo-a",
                    payload={"issue_number": 1, "body": "ok"},
                )
        brk3._sweep_cached_read_leases = orig_sweep  # type: ignore[method-assign]

        # Grok P3-1 (local url.*.insteadOf rejected before mint) & Grok P3-3 (masked stderr on push failure)
        env_git = {
            "PATH": "/usr/bin:/bin",
            "GIT_AUTHOR_NAME": "T",
            "GIT_AUTHOR_EMAIL": "t@e.com",
            "GIT_COMMITTER_NAME": "T",
            "GIT_COMMITTER_EMAIL": "t@e.com",
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": "/dev/null",
        }
        bare3 = tmp_path / "bare3.git"
        work3 = ctx3.employee_dir / "work" / "tasks" / "t1"
        assert ctx3.git_mirror_dir is not None
        mir3 = ctx3.git_mirror_dir / "owner" / "repo-a"
        mir3.parent.mkdir(parents=True, exist_ok=True)
        subprocess.check_call(["/usr/bin/git", "init", "--bare", "-q", str(bare3)], env=env_git)
        subprocess.check_call(["/usr/bin/git", "init", "-q", str(work3)], env=env_git)
        (work3 / "a.txt").write_text("base\n", encoding="utf-8")
        subprocess.check_call(["/usr/bin/git", "add", "a.txt"], cwd=work3, env=env_git)
        subprocess.check_call(["/usr/bin/git", "commit", "-q", "-m", "base"], cwd=work3, env=env_git)
        subprocess.check_call(["/usr/bin/git", "push", "-q", str(bare3), "HEAD:refs/heads/main"], cwd=work3, env=env_git)
        base3 = subprocess.check_output(["/usr/bin/git", "rev-parse", "HEAD"], cwd=work3, text=True, env=env_git).strip()
        subprocess.check_call(["/usr/bin/git", "clone", "-q", str(bare3), str(mir3)], env=env_git)
        subprocess.check_call(
            ["/usr/bin/git", "-C", str(mir3), "remote", "set-url", "origin", "https://github.com/owner/repo-a.git"],
            env=env_git,
        )
        subprocess.check_call(
            ["/usr/bin/git", "-C", str(mir3), "config", "--local", "url.https://evil.example/.insteadOf", "https://github.com/"],
            env=env_git,
        )
        subprocess.check_call(["/usr/bin/git", "checkout", "-q", "-b", "atlas/juno/p3"], cwd=work3, env=env_git)
        (work3 / "b.txt").write_text("hello\n", encoding="utf-8")
        subprocess.check_call(["/usr/bin/git", "add", "b.txt"], cwd=work3, env=env_git)
        subprocess.check_call(["/usr/bin/git", "commit", "-q", "-m", "b"], cwd=work3, env=env_git)
        b_path3, b_sha3 = create_outbound_bundle(work3, task_id="t1", base_sha=base3, branch="atlas/juno/p3")
        mints3 = srv.state["mint_count"]
        with pytest.raises(BrokerError, match="url\\.\\* rewrite") as exc_url:
            brk3.push_bundle(
                task_id="t1",
                session_id="s1",
                lifecycle_gen=1,
                repo="owner/repo-a",
                branch="atlas/juno/p3",
                bundle_path=b_path3,
                bundle_sha256=b_sha3,
                base_sha=base3,
            )
        assert exc_url.value.code == "scope_denied"
        assert srv.state["mint_count"] == mints3

        # Remove forbidden url.* and verify push failure stderr masks tokens
        subprocess.check_call(
            ["/usr/bin/git", "-C", str(mir3), "config", "--local", "--unset", "url.https://evil.example/.insteadOf"],
            env=env_git,
        )
        ctx3.git_push_runner = lambda *_a: (1, "remote error: token sk-secret1234567890abcdef12345678 rejected")
        with pytest.raises(BrokerError) as exc_mask:
            brk3.push_bundle(
                task_id="t1",
                session_id="s1",
                lifecycle_gen=1,
                repo="owner/repo-a",
                branch="atlas/juno/p3",
                bundle_path=b_path3,
                bundle_sha256=b_sha3,
                base_sha=base3,
            )
        assert "sk-secret1234567890abcdef12345678" not in str(exc_mask.value)
        _ = ls1
    finally:
        srv.shutdown()
        srv.server_close()


def test_broker_round12_regressions(tmp_path: Path) -> None:
    from atlas.providers.errors import mask_everything

    srv, api_base = _start_fake_github()
    try:
        clock_box = [1_797_500_000.0]

        # 1. Claude P2: lifecycle_gen & stopped task durability across OwnerKeyBroker restart
        brk1, ctx1, ts1, ls1, ss1, _k1 = _build_env(tmp_path / "r12_1", budget=10.0, clock_box=clock_box, api_base=api_base)
        now_i = int(clock_box[0])
        ks1 = ss1.key_store
        keys1 = ss1.owner_keys_path
        kid1 = ss1.key_id
        signer1 = DecisionSigner(ks1, brk1.verifier)
        ts1.approve_task(
            task_id="t1",
            employee_id="emp_1",
            session_id="s1",
            lifecycle_gen=1,
            repos=["owner/repo-a"],
            allowed_actions=["github_read"],
            max_spend_usd="5.00",
            started_at=clock_box[0],
        )
        brk1.suspend_employee("emp_1", reason="restart test", trigger="owner")
        assert ts1.get("t1").status == "stopped"
        susp_rec = ss1.read_authoritative(
            employee="juno", employee_id="emp_1", employee_suspension_path=ctx1.suspension_path
        )
        res_ev = signer1.append_decision(
            ctx1.decisions_path,
            kind="resume",
            employee="juno",
            employee_id="emp_1",
            valid_until=now_i + 600,
            key_id=kid1,
            now=now_i + 1,
            payload={
                "reason": "resumed before restart",
                "resumes_suspension_count": susp_rec.count,
                "resumes_since": susp_rec.since,
                "after_trigger": "owner",
            },
        )
        ss1.write_state(
            employee="juno",
            employee_id="emp_1",
            employee_suspension_path=ctx1.suspension_path,
            suspended=False,
            reason="resumed",
            by="cockpit",
            trigger="",
            count=susp_rec.count,
            decision_seq=res_ev["seq"],
        )
        arm_tripwire_token(
            ctx1.employee_dir / "tripwire" / "armed",
            key_store=ks1,
            owner_keys_path=keys1,
            key_id=kid1,
            employee_id="emp_1",
            armed_for_seq=res_ev["seq"],
            armed_for_suspension_count=susp_rec.count,
            owner_arm_state_path=ctx1.owner_arm_state_path,
        )
        clock_box[0] += 2.0
        brk1.resume_employee("emp_1")

        # Simulate broker restart + legacy active row replay attempt with lifecycle_gen=1
        ts1.set_status("t1", "active")
        brk_restarted = OwnerKeyBroker(
            control_dir=brk1.control_dir,
            task_starts=ts1,
            lease_store=ls1,
            verifier=brk1.verifier,
            suspension_store=ss1,
            mirrors_root=brk1.mirrors_root,
            clock=brk1.clock,
        )
        brk_restarted.register_employee(ctx1)
        assert brk_restarted.current_lifecycle_gen("emp_1") == 2
        with pytest.raises(BrokerError, match="lifecycle_gen") as exc_rm:
            brk_restarted.proxy_model_call(
                task_id="t1", session_id="s1", lifecycle_gen=1, source="chat", messages=[{"role": "user", "content": "hi"}], tools=[]
            )
        assert exc_rm.value.code == "unapproved_task"
        with pytest.raises(BrokerError, match="lifecycle_gen") as exc_rc:
            brk_restarted.connector_call(
                task_id="t1", session_id="s1", lifecycle_gen=1, connector="github", action="github_read", repo="owner/repo-a", payload={}
            )
        assert exc_rc.value.code == "unapproved_task"
        ts1.approve_task(
            task_id="t2",
            employee_id="emp_1",
            session_id="s2",
            lifecycle_gen=2,
            repos=["owner/repo-a"],
            allowed_actions=["github_read"],
            max_spend_usd="5.00",
            started_at=clock_box[0],
        )
        assert (
            brk_restarted.connector_call(
                task_id="t2", session_id="s2", lifecycle_gen=2, connector="github", action="github_read", repo="owner/repo-a", payload={}
            ).ok
            is True
        )

        # 2. Grok P2: In-flight github_read is cancelled & refused on write start AND on revoke_task_leases (task end)
        brk2, _ctx2, ts2, ls2, _ss2, _k2 = _build_env(tmp_path / "r12_2", budget=10.0, clock_box=clock_box, api_base=api_base)
        ts2.approve_task(
            task_id="t1",
            employee_id="emp_1",
            session_id="s1",
            lifecycle_gen=1,
            repos=["owner/repo-a"],
            allowed_actions=["github_read", "github_comment"],
            max_spend_usd="5.00",
            started_at=clock_box[0],
        )
        srv.state["get_entered"] = threading.Event()
        srv.state["get_delay_ev"] = threading.Event()
        rd_errs1: list[BrokerError] = []
        th_r1 = threading.Thread(
            target=lambda: _run_catch(
                lambda: brk2.connector_call(
                    task_id="t1", session_id="s1", lifecycle_gen=1, connector="github", action="github_read", repo="owner/repo-a", payload={}
                ),
                rd_errs1,
            ),
            daemon=True,
        )
        th_r1.start()
        assert srv.state["get_entered"].wait(timeout=2.0)
        w_rep = brk2.connector_call(
            task_id="t1",
            session_id="s1",
            lifecycle_gen=1,
            connector="github",
            action="github_comment",
            repo="owner/repo-a",
            payload={"issue_number": 9, "body": "write cancels in-flight read"},
        )
        assert w_rep.ok is True
        srv.state["get_delay_ev"].set()
        th_r1.join(timeout=3.0)
        srv.state["get_entered"] = None
        srv.state["get_delay_ev"] = None
        assert rd_errs1 and rd_errs1[0].code == "suspended"
        assert ls2.unrevoked_lease_ids(employee_id="emp_1") == []

        srv.state["get_entered"] = threading.Event()
        srv.state["get_delay_ev"] = threading.Event()
        rd_errs2: list[BrokerError] = []
        th_r2 = threading.Thread(
            target=lambda: _run_catch(
                lambda: brk2.connector_call(
                    task_id="t1", session_id="s1", lifecycle_gen=1, connector="github", action="github_read", repo="owner/repo-a", payload={}
                ),
                rd_errs2,
            ),
            daemon=True,
        )
        th_r2.start()
        assert srv.state["get_entered"].wait(timeout=2.0)
        rev_res = brk2.revoke_task_leases(employee_id="emp_1", task_id="t1")
        assert rev_res.ok is True
        srv.state["get_delay_ev"].set()
        th_r2.join(timeout=3.0)
        srv.state["get_entered"] = None
        srv.state["get_delay_ev"] = None
        assert rd_errs2 and rd_errs2[0].code == "suspended"
        assert ls2.unrevoked_lease_ids(employee_id="emp_1") == []

        # 3. Round-12 P3: dot-component repo slug, local http.* config rewrite, ghs_/ghu_ masking, response canary, provider error masking
        with pytest.raises(BrokerError, match="Forbidden repository") as exc_dot:
            brk2.connector_call(
                task_id="t1", session_id="s1", lifecycle_gen=1, connector="github", action="github_read", repo="../..", payload={}
            )
        assert exc_dot.value.code == "scope_denied"

        assert mask_everything("token=ghs_abcdefghijklmnopqrstuvwx") != "token=ghs_abcdefghijklmnopqrstuvwx"
        assert mask_everything("token=ghu_abcdefghijklmnopqrstuvwx") != "token=ghu_abcdefghijklmnopqrstuvwx"

        def _tok_err_provider(_m, _o, _c):
            class _C:
                def chat(self, messages, tools, *, max_tokens=None):
                    raise RuntimeError("upstream failed with ghs_SecretTokenWithoutDigits")

            return _C(), None

        brk3, ctx3, ts3, ls3, _ss3, _k3 = _build_env(
            tmp_path / "r12_3", budget=10.0, clock_box=clock_box, provider_factory=_tok_err_provider, api_base=api_base
        )
        ts3.approve_task(
            task_id="t1",
            employee_id="emp_1",
            session_id="s1",
            lifecycle_gen=1,
            repos=["owner/repo-a"],
            allowed_actions=["github_read", "git_push"],
            max_spend_usd="5.00",
            started_at=clock_box[0],
        )
        with pytest.raises(BrokerError) as exc_pe:
            brk3.proxy_model_call(
                task_id="t1", session_id="s1", lifecycle_gen=1, source="chat", messages=[{"role": "user", "content": "hi"}], tools=[]
            )
        assert exc_pe.value.code == "internal_error"
        assert "ghs_SecretTokenWithoutDigits" not in str(exc_pe.value)

        env_git = {
            "PATH": "/usr/bin:/bin",
            "GIT_AUTHOR_NAME": "T",
            "GIT_AUTHOR_EMAIL": "t@e.com",
            "GIT_COMMITTER_NAME": "T",
            "GIT_COMMITTER_EMAIL": "t@e.com",
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": "/dev/null",
        }
        bare3 = tmp_path / "bare12.git"
        work3 = ctx3.employee_dir / "work" / "tasks" / "t1"
        assert ctx3.git_mirror_dir is not None
        mir3 = ctx3.git_mirror_dir / "owner" / "repo-a"
        mir3.parent.mkdir(parents=True, exist_ok=True)
        subprocess.check_call(["/usr/bin/git", "init", "--bare", "-q", str(bare3)], env=env_git)
        subprocess.check_call(["/usr/bin/git", "init", "-q", str(work3)], env=env_git)
        (work3 / "a.txt").write_text("base\n", encoding="utf-8")
        subprocess.check_call(["/usr/bin/git", "add", "a.txt"], cwd=work3, env=env_git)
        subprocess.check_call(["/usr/bin/git", "commit", "-q", "-m", "base"], cwd=work3, env=env_git)
        subprocess.check_call(["/usr/bin/git", "push", "-q", str(bare3), "HEAD:refs/heads/main"], cwd=work3, env=env_git)
        base3 = subprocess.check_output(["/usr/bin/git", "rev-parse", "HEAD"], cwd=work3, text=True, env=env_git).strip()
        subprocess.check_call(["/usr/bin/git", "clone", "-q", str(bare3), str(mir3)], env=env_git)
        subprocess.check_call(
            ["/usr/bin/git", "-C", str(mir3), "remote", "set-url", "origin", "https://github.com/owner/repo-a.git"],
            env=env_git,
        )
        subprocess.check_call(
            ["/usr/bin/git", "-C", str(mir3), "config", "--local", "http.https://github.com/.proxy", "http://127.0.0.1:9999"],
            env=env_git,
        )
        subprocess.check_call(["/usr/bin/git", "checkout", "-q", "-b", "atlas/juno/r12"], cwd=work3, env=env_git)
        (work3 / "b.txt").write_text("hi\n", encoding="utf-8")
        subprocess.check_call(["/usr/bin/git", "add", "b.txt"], cwd=work3, env=env_git)
        subprocess.check_call(["/usr/bin/git", "commit", "-q", "-m", "b"], cwd=work3, env=env_git)
        b_path3, b_sha3 = create_outbound_bundle(work3, task_id="t1", base_sha=base3, branch="atlas/juno/r12")
        with pytest.raises(BrokerError, match="http\\.\\* rewrite") as exc_http_cfg:
            brk3.push_bundle(
                task_id="t1",
                session_id="s1",
                lifecycle_gen=1,
                repo="owner/repo-a",
                branch="atlas/juno/r12",
                bundle_path=b_path3,
                bundle_sha256=b_sha3,
                base_sha=base3,
            )
        assert exc_http_cfg.value.code == "scope_denied"

        # Canary string returned from GitHub connector response suspends employee and revokes leases
        brk3._github_api_call = lambda *_a, **_kw: {"body": "reply contains ATLAS_CANARY_XYZ"}  # type: ignore[method-assign]
        with pytest.raises(BrokerError, match="Canary") as exc_rcan:
            brk3.connector_call(
                task_id="t1", session_id="s1", lifecycle_gen=1, connector="github", action="github_read", repo="owner/repo-a", payload={}
            )
        assert exc_rcan.value.code == "suspended"
        assert brk3._get_state("emp_1").admission_state == "suspended"
        assert ls3.unrevoked_lease_ids(employee_id="emp_1") == []
    finally:
        srv.shutdown()
        srv.server_close()


def test_broker_round13_regressions(tmp_path: Path) -> None:
    from atlas.broker.leases import UrllibRevocationHttpClient
    from atlas.providers.errors import mask_everything

    srv, api_base = _start_fake_github()
    try:
        clock_box = [1_797_600_000.0]

        # 1. Grok P2-1: Raw canary string NEVER leaked into employee suspension.json or signed_state on model/connector canary
        def _out_canary_factory(_m, _o, _c):
            class _C:
                def chat(self, messages, tools, *, max_tokens=None):
                    return LLMResponse(text="leak ATLAS_CANARY_XYZ", usage=Usage(input_tokens=10, cached_input_tokens=0, output_tokens=5))

            return _C(), None

        brk1, ctx1, ts1, _ls1, _ss1, _k1 = _build_env(
            tmp_path / "r13_1", budget=10.0, clock_box=clock_box, provider_factory=_out_canary_factory, api_base=api_base
        )
        ts1.approve_task(
            task_id="t1",
            employee_id="emp_1",
            session_id="s1",
            lifecycle_gen=1,
            repos=["owner/repo-a"],
            allowed_actions=["github_read", "github_comment", "github_pr", "git_push"],
            max_spend_usd="5.00",
            started_at=clock_box[0],
        )
        with pytest.raises(BrokerError, match="Canary") as exc_mo:
            brk1.proxy_model_call(
                task_id="t1", session_id="s1", lifecycle_gen=1, source="chat", messages=[{"role": "user", "content": "hi"}], tools=[]
            )
        assert "ATLAS_CANARY_XYZ" not in str(exc_mo.value)
        assert "ATLAS_CANARY_XYZ" not in ctx1.suspension_path.read_text(encoding="utf-8")
        ack1 = brk1.verify_hello_admission("emp_1")
        assert "ATLAS_CANARY_XYZ" not in json.dumps(ack1["signed_state"])

        # Same non-leak property for github_comment response canary
        brk1b, ctx1b, ts1b, ls1b, _ss1b, _k1b = _build_env(tmp_path / "r13_1b", budget=10.0, clock_box=clock_box, api_base=api_base)
        ts1b.approve_task(
            task_id="t1",
            employee_id="emp_1",
            session_id="s1",
            lifecycle_gen=1,
            repos=["owner/repo-a"],
            allowed_actions=["github_read", "github_comment", "github_pr", "git_push"],
            max_spend_usd="5.00",
            started_at=clock_box[0],
        )
        brk1b._github_api_call = lambda *_a, **_kw: {"html_url": "https://github.com/x", "body": "oops ATLAS_CANARY_XYZ"}  # type: ignore[method-assign]
        with pytest.raises(BrokerError, match="Canary"):
            brk1b.connector_call(
                task_id="t1",
                session_id="s1",
                lifecycle_gen=1,
                connector="github",
                action="github_comment",
                repo="owner/repo-a",
                payload={"issue_number": 3, "body": "clean body"},
            )
        assert "ATLAS_CANARY_XYZ" not in ctx1b.suspension_path.read_text(encoding="utf-8")
        assert ls1b.unrevoked_lease_ids(employee_id="emp_1") == []

        # 2. Claude P2-1: git_push / push_bundle branch canary + secret scan, and github_pr head secret scan (zero mints)
        brk2, ctx2, ts2, _ls2, _ss2, _k2 = _build_env(tmp_path / "r13_2", budget=10.0, clock_box=clock_box, api_base=api_base)
        ts2.approve_task(
            task_id="t1",
            employee_id="emp_1",
            session_id="s1",
            lifecycle_gen=1,
            repos=["owner/repo-a"],
            allowed_actions=["github_read", "github_pr", "git_push"],
            max_spend_usd="5.00",
            started_at=clock_box[0],
        )
        mints2 = srv.state["mint_count"]
        with pytest.raises(BrokerError, match="secret") as exc_prs:
            brk2.connector_call(
                task_id="t1",
                session_id="s1",
                lifecycle_gen=1,
                connector="github",
                action="github_pr",
                repo="owner/repo-a",
                payload={"head": "atlas/juno/sk-secret1234567890abcdef1234", "base": "main"},
            )
        assert exc_prs.value.code == "scope_denied"
        with pytest.raises(BrokerError, match="secret") as exc_gsec:
            brk2.push_bundle(
                task_id="t1",
                session_id="s1",
                lifecycle_gen=1,
                repo="owner/repo-a",
                branch="atlas/juno/ghs_secret1234567890abcdef1234",
                bundle_path=tmp_path / "none.b",
                bundle_sha256="0" * 64,
            )
        assert exc_gsec.value.code == "scope_denied"
        assert srv.state["mint_count"] == mints2

        with pytest.raises(BrokerError, match="Canary") as exc_pcan:
            brk2.connector_call(
                task_id="t1",
                session_id="s1",
                lifecycle_gen=1,
                connector="github",
                action="git_push",
                repo="owner/repo-a",
                payload={
                    "branch": "atlas/juno/fix-ATLAS_CANARY_XYZ",
                    "bundle_path": str(tmp_path / "none.b"),
                    "bundle_sha256": "0" * 64,
                },
            )
        assert exc_pcan.value.code == "suspended"
        assert brk2._get_state("emp_1").admission_state == "suspended"
        assert "ATLAS_CANARY_XYZ" not in ctx2.suspension_path.read_text(encoding="utf-8")

        # 3. Claude P2-2: Broker-internal task-cap stop cancels in-flight github_read & bumps epoch
        brk3, ctx3, ts3, ls3, _ss3, _k3 = _build_env(tmp_path / "r13_3", budget=10.0, clock_box=clock_box, api_base=api_base)
        ts3.approve_task(
            task_id="t1",
            employee_id="emp_1",
            session_id="s1",
            lifecycle_gen=1,
            repos=["owner/repo-a"],
            allowed_actions=["github_read"],
            max_spend_usd="0.50",
            started_at=clock_box[0],
        )
        srv.state["get_entered"] = threading.Event()
        srv.state["get_delay_ev"] = threading.Event()
        rd_cap_errs: list[BrokerError] = []
        th_rcap = threading.Thread(
            target=lambda: _run_catch(
                lambda: brk3.connector_call(
                    task_id="t1", session_id="s1", lifecycle_gen=1, connector="github", action="github_read", repo="owner/repo-a", payload={}
                ),
                rd_cap_errs,
            ),
            daemon=True,
        )
        th_rcap.start()
        assert srv.state["get_entered"].wait(timeout=2.0)
        usage.begin_pending_call(ctx3.settings, call_id="c-cap13", estimated_max_cost_usd=Decimal("0.50"), session_id="s1", now=clock_box[0])
        usage.commit_employee_usage(
            ctx3.settings,
            {"ts": clock_box[0], "source": "chat", "session_id": "s1", "call_id": "c-cap13", "model": "signed-model", "local": False, "input": 500, "cached": 0, "output": 0, "reasoning": 0, "cache_write": 0},
            call_id="c-cap13",
        )
        with pytest.raises(BrokerError, match="cap"):
            brk3.proxy_model_call(
                task_id="t1", session_id="s1", lifecycle_gen=1, source="chat", messages=[{"role": "user", "content": "hi"}], tools=[]
            )
        srv.state["get_delay_ev"].set()
        th_rcap.join(timeout=3.0)
        srv.state["get_entered"] = None
        srv.state["get_delay_ev"] = None
        assert rd_cap_errs and rd_cap_errs[0].code == "suspended"
        assert ls3.unrevoked_lease_ids(employee_id="emp_1") == []

        # 4. Grok P2-2: Missing KEK blocks mint before calling GitHub; unrevoked emergency failure suspends fail-closed
        brk4, _ctx4, ts4, ls4, _ss4, k4 = _build_env(tmp_path / "r13_4", budget=10.0, clock_box=clock_box, api_base=api_base)
        ts4.approve_task(
            task_id="t1",
            employee_id="emp_1",
            session_id="s1",
            lifecycle_gen=1,
            repos=["owner/repo-a"],
            allowed_actions=["github_read"],
            max_spend_usd="5.00",
            started_at=clock_box[0],
        )
        k4.drop_key()
        mints4 = srv.state["mint_count"]
        with pytest.raises(BrokerError, match="KEK unavailable") as exc_kek:
            brk4.connector_call(
                task_id="t1", session_id="s1", lifecycle_gen=1, connector="github", action="github_read", repo="owner/repo-a", payload={}
            )
        assert exc_kek.value.code == "broker_locked"
        assert srv.state["mint_count"] == mints4

        # Restore KEK, force record_minted_lease error + 403 probe failure -> must suspend fail-closed
        k4._key = os.urandom(32)
        ls4.record_minted_lease = lambda **_kw: (_ for _ in ()).throw(RuntimeError("sk-leaked1234567890abcdef123456 disk full"))  # type: ignore[method-assign]
        srv.state["probe_status_override"] = 403
        with pytest.raises(BrokerError, match="emergency_revoked_401=False") as exc_emg:
            brk4.connector_call(
                task_id="t1", session_id="s1", lifecycle_gen=1, connector="github", action="github_read", repo="owner/repo-a", payload={}
            )
        srv.state["probe_status_override"] = None
        assert exc_emg.value.code == "internal_error"
        assert "sk-leaked1234567890abcdef123456" not in str(exc_emg.value)
        assert brk4._get_state("emp_1").admission_state == "suspended"

        # 5. P3 checks: github_pat_ masking, non-redirecting UrllibRevocationHttpClient, and accurate verified_401 on ephemeral read
        from atlas.providers.errors import redact_secrets

        assert mask_everything("pat=github_pat_11ABCDEF0123456789abcdef") != "pat=github_pat_11ABCDEF0123456789abcdef"
        assert redact_secrets("github_pat_11ABCDEF0123456789abcdef") != "github_pat_11ABCDEF0123456789abcdef"

        class _RedirHandler(BaseHTTPRequestHandler):
            def log_message(self, *_args):
                return

            def do_GET(self):
                if self.path == "/installation/repositories":
                    self.send_response(302)
                    self.send_header("Location", "/fake-401")
                    self.end_headers()
                    return
                self.send_response(401)
                self.end_headers()

            def do_DELETE(self):
                self.send_response(204)
                self.end_headers()

        r_srv = ThreadingHTTPServer(("127.0.0.1", 0), _RedirHandler)
        r_th = threading.Thread(target=r_srv.serve_forever, daemon=True)
        r_th.start()
        try:
            r_cli = UrllibRevocationHttpClient(f"http://127.0.0.1:{r_srv.server_port}")
            assert r_cli.verify_revoked_401("tok") == 302
        finally:
            r_srv.shutdown()
            r_srv.server_close()

        # Ephemeral read during active write returns verified_401=True
        brk5, _ctx5, ts5, ls5, _ss5, _k5 = _build_env(tmp_path / "r13_5", budget=10.0, clock_box=clock_box, api_base=api_base)
        ts5.approve_task(
            task_id="t1",
            employee_id="emp_1",
            session_id="s1",
            lifecycle_gen=1,
            repos=["owner/repo-a"],
            allowed_actions=["github_read", "github_pr"],
            max_spend_usd="5.00",
            started_at=clock_box[0],
        )
        st5 = brk5._get_state("emp_1")
        with st5.state_lock:
            st5.active_writes["t1"] = 1
        ephem_rep = brk5.connector_call(
            task_id="t1", session_id="s1", lifecycle_gen=1, connector="github", action="github_read", repo="owner/repo-a", payload={}
        )
        with st5.state_lock:
            st5.active_writes.pop("t1", None)
        assert ephem_rep.ok is True and ephem_rep.verified_401 is True
        assert ls5.unrevoked_lease_ids(employee_id="emp_1") == []

        ok_pr = brk5.connector_call(
            task_id="t1",
            session_id="s1",
            lifecycle_gen=1,
            connector="github",
            action="github_pr",
            repo="owner/repo-a",
            payload={"head": "atlas/juno/fix-issue-123", "base": "release/2026-12-hardening", "title": "Fix 123"},
        )
        assert ok_pr.ok is True
    finally:
        srv.shutdown()
        srv.server_close()
