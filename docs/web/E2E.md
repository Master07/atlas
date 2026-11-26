# Cockpit browser tests

Run `uv run pytest -m browser tests/e2e` after installing the project's Python dependencies
and Playwright Chromium. To watch: `ATLAS_E2E_HEADED=1 uv run pytest -m browser tests/e2e`.
No model, credentials or external service is needed. Each test starts the real FastAPI app
on a kernel-assigned 127.0.0.1 port, uses a scripted provider and temp HOME/workspace/state,
and creates a fresh Chromium context. The process folder is a separate empty temp repo.
Never run against your normal Atlas state. The ordinary `-m "not browser"` run skips these.

Coverage: login/token history and storage, logout/401 data clearing; live chat, workspace
writes, approvals, keyboard decisions, taint and busy sessions; approval queues and memory
integrity, history, skills dry runs, hostile Markdown performance, audit privacy and settings;
all routes, CSP, external links and injection handling.

Every test fails on console errors, unhandled page errors and CSP reports. Tests wait for
observable state rather than sleeping. Negative HTTP tests explicitly declare exact URL/status
pairs for Chromium's automatic “Failed to load resource” diagnostics (401/409); all other
console errors, all JavaScript errors and all CSP reports fail. No style props are currently
exempt from the live DOM scan. Failure traces go to `test-results/*.zip` (CI uploads
these); inspect with `uv run playwright show-trace test-results/<test>.zip`.

## Sandbox verification (2026-11-26)

- Frontend: 76 tests passed; local TypeScript `tsc --noEmit` passed.
- Python `pytest -q -m "not browser"`: 1862 passed, 4 skipped, one existing failure:
  `tests/test_p2c_r7.py::test_telegram_fake_returns_full_message` cannot bind its loopback
  HTTP server (`PermissionError: [Errno 1] Operation not permitted`). Excluding that test:
  1862 passed, 4 skipped, zero failures.
- All 33 E2E cases collect. The real-browser attempt (`pytest -q -x -m browser tests/e2e`)
  stops in fixture setup at `sock.bind(('127.0.0.1', 0))` with that same PermissionError.
  No E2E case ran; browser launch was never reached. Run the full suite outside the sandbox.
- An isolated in-process TestClient probe using this scripted provider and the real
  agent/policy/tool confirmed a relative fs_write lands in the workspace and leaves the
  process repo empty. This does not substitute for browser execution.
- No sleep-based waits; each case creates a new context. Provider calls are scripted,
  browser traffic is restricted to the fixture's loopback server, and both HOME and
  Atlas directories are temporary. Pending approvals and model gates are released during
  teardown; a condition waits for agent workers before stopping the server thread.

Two requested expectations need particular attention in the external browser run. The
current `/api/policy` secret metadata contains only `web_token`, so the Settings test's
`OPENAI_API_KEY` assertion will fail until product behavior is completed. The fragment
login path also catches and discards a bad-login error before mounting the app, so the
wrong-fragment test is expected to expose the missing error message. These assertions
remain enabled; this task changes no product code.

Regression mapping:

| P3b bug | Browser guard |
|---|---|
| EventSource GET refused with 403 | `test_live_write_workspace_title_and_audit` (snapshot rescue blocked; SSE 200 required) |
| Token exposed on hash change | `test_pasted_token_and_history` |
| Relative write outside workspace | `test_live_write_workspace_title_and_audit` (resolved approval args, workspace contents, empty repo) |
| Stale data after logout | `test_logout_clears_data_during_relogin`; also `test_rotated_token_clears_session` |
| Markdown freeze | `test_memory_markdown_render_under_two_seconds[brackets/mixed]` |

Collected cases:

```text
tests/e2e/test_chat.py::test_live_write_workspace_title_and_audit
tests/e2e/test_chat.py::test_deny_does_not_write
tests/e2e/test_chat.py::test_approval_keyboard[Control+Enter]
tests/e2e/test_chat.py::test_approval_keyboard[Meta+Enter]
tests/e2e/test_chat.py::test_approval_keyboard[Escape]
tests/e2e/test_chat.py::test_escape_only_focused_pending_card
tests/e2e/test_chat.py::test_shell_has_no_session_grant
tests/e2e/test_chat.py::test_tainted_query_and_no_false_safety
tests/e2e/test_chat.py::test_busy_conflict_and_disabled_composer
tests/e2e/test_login.py::test_login_fragment_and_storage
tests/e2e/test_login.py::test_pasted_token_and_history
tests/e2e/test_login.py::test_wrong_token[fragment]
tests/e2e/test_login.py::test_wrong_token[form]
tests/e2e/test_login.py::test_logout_clears_data_during_relogin
tests/e2e/test_login.py::test_rotated_token_clears_session
tests/e2e/test_safety.py::test_every_screen_dom_safety[chat]
tests/e2e/test_safety.py::test_every_screen_dom_safety[approvals]
tests/e2e/test_safety.py::test_every_screen_dom_safety[history]
tests/e2e/test_safety.py::test_every_screen_dom_safety[skills]
tests/e2e/test_safety.py::test_every_screen_dom_safety[schedules]
tests/e2e/test_safety.py::test_every_screen_dom_safety[memory]
tests/e2e/test_safety.py::test_every_screen_dom_safety[audit]
tests/e2e/test_safety.py::test_every_screen_dom_safety[settings]
tests/e2e/test_safety.py::test_message_and_tool_output_injection
tests/e2e/test_safety.py::test_unknown_hash_is_fixed_text[<script>window.__pwned=1</script>]
tests/e2e/test_safety.py::test_unknown_hash_is_fixed_text[nonsense]
tests/e2e/test_screens.py::test_approval_queues_memory_integrity[False]
tests/e2e/test_screens.py::test_approval_queues_memory_integrity[True]
tests/e2e/test_screens.py::test_history_open_delete_and_busy_guard
tests/e2e/test_screens.py::test_skills_toggle_detail_dry_run_and_teach
tests/e2e/test_screens.py::test_memory_markdown_render_under_two_seconds[brackets]
tests/e2e/test_screens.py::test_memory_markdown_render_under_two_seconds[mixed]
tests/e2e/test_screens.py::test_settings_sources_roots_and_config_path

33 tests collected in 0.02s

```
