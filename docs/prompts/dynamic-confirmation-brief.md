# Dynamic confirmation: shared implementation brief

Read `AGENTS.md`, the **Dynamic confirmation proposal** section of `docs/ROADMAP.md`, and `codevisor/sandbox/confirm_protocol.py` before writing code. `codevisor/sandbox/confirm_protocol.py` is the shared contract. Do not edit it. If you need a change, put it in your final report.

## Owner decisions

1. Dependency plugins come only from owner-supplied ZIPs in `inputs/dependencies/`, named `<slug>.zip` or `<slug>.<version>.zip`. Nothing is downloaded.
2. Confirmation runs automatically after AI triage finishes. It covers findings triaged `likely_true_positive` or `needs_human` that pass `is_testable`, highest priority first, up to `AUTO_LIMIT` (5) per upload. A per-finding button in Studio can run any other testable finding.
3. The upload's selected Claude provider (`claude_code` or `claude_code_opus`) writes specs. Other providers do not run confirmation.
4. Full evidence is saved by the host helper under `confirmations/<revision>/<finding-id>/<UTC yyyymmddTHHMMSSZ>-<run_id[:8]>/` in this project folder. It is kept until the owner deletes it. A compact summary goes into the revision as `.findings-confirm.json`.
5. WordPress: the newest line the plugin supports (`Tested up to` header, major.minor). If the header is missing, use the newest line. Clamp the result to at least `Requires at least` and at most 7.2. PHP follows WordPress core: use 8.3, WordPress's recommended version, when the chosen line supports it and it is at least `Requires PHP`. Otherwise use the lowest version the line supports that is at least `Requires PHP`. If the line has no PHP 8.3 support, use its highest supported version. When the official image tag is missing, try the next candidate. If none fits, report `not_testable/unsupported_environment`.
6. The boundary change in AGENTS.md is adopted. The worker stays `network_mode: none` and never receives Docker access. Only the host helper drives Docker.

WordPress PHP compatibility, from make.wordpress.org (Dec 2026):
7.2: 7.4–8.6 · 7.1, 7.0: 7.4–8.5 · 6.9: 7.2–8.5 · 6.8, 6.7: 7.2–8.4 · 6.6: 7.2–8.3 · 6.5, 6.4: 7.0–8.3 · 6.3: 7.0–8.2 · 6.2, 6.1: 5.6–8.2 · 6.0, 5.9: 5.6–8.1 · 5.8–5.6: 5.6–8.0. Recommended PHP is 8.3, and recommended MariaDB is 10.11 or later.

## File ownership

Four agents work at the same time in this checkout. Create or edit only your own files. Never run git commands that change state (commit, checkout, stash, reset, add). Do not edit `docs/`, `AGENTS.md` or `codevisor/sandbox/confirm_protocol.py`.

| Agent | Owns |
|---|---|
| A sandbox | `codevisor/sandbox/connect_confirm.py`, `codevisor/sandbox/confirm_environment.py`, `codevisor/sandbox/confirm_sandbox.py`, `codevisor/sandbox/confirm_plugin.py`, `docker/confirm/Dockerfile.wp`, `Connect-Confirm.cmd`, `tests/test_confirm_environment.py`, `tests/test_confirm_plugin.py`, `tests/test_confirm_sandbox.py`, `tests/test_connect_confirm.py`, `tests/fixtures/confirm/benign-hello/` |
| B harness | `codevisor/sandbox/confirm_harness.py`, `codevisor/sandbox/confirm_oracles.py`, `codevisor/sandbox/confirm_runner.py`, `docker/confirm/Dockerfile.runner`, `docker/confirm/mu-plugins/`, `tests/test_confirm_harness.py`, `tests/test_confirm_oracles.py`, `tests/test_confirm_runner.py`, `tests/fixtures/confirm/` (except `benign-hello/`) |
| C relay and worker | `codevisor/sandbox/confirm_link.py`, `codevisor/review/review_broker.py`, `codevisor/review/claude_link.py`, `codevisor/review/connect_claude.py`, `codevisor/sandbox/finding_confirm.py`, `codevisor/review/finding_triage.py` (completion hook only), `codevisor/pipeline/backend.py` (`.upload.json` only), `docker/Dockerfile.prod` (broker COPY list only), `tests/test_confirm_link.py`, `tests/test_finding_confirm.py`, additions to `tests/test_review_broker.py`, `tests/test_connect_claude.py`, `tests/test_claude_link.py` |
| D Studio | `codevisor/web/app.py`, `codevisor/web/studio.py`, `codevisor/web/templates/studio_*.html`, `codevisor/web/static/studio.js`, `codevisor/web/static/studio.css`, `codevisor/analysis/vuln_scan.py` (SARIF property only), `tests/test_confirm_studio.py` |

## Interfaces

**1. Sandbox primitives** (A implements `confirm_sandbox.Sandbox`; B relies on duck typing):
- `sandbox.wp(*args, stdin=None, timeout=60) -> str` runs WP-CLI as www-data in the WordPress container, `--path=/var/www/html`. It raises `SandboxError` on a nonzero exit.
- `sandbox.wp_eval(php, payload=None) -> str` runs `wp eval` with code and passes `payload` (JSON-serialisable) through stdin. The PHP reads it with `json_decode(stream_get_contents(STDIN), true)`. Never interpolate data into PHP source.
- `sandbox.http(requests) -> list[dict]` runs `codevisor/sandbox/confirm_runner.py request` inside the runner container. See 2.
- `sandbox.read_file(path) -> bytes | None` and `sandbox.write_file(path, data, mode=0o644)` work inside the WordPress container.
- `sandbox.mark_query_log()` and `sandbox.query_log() -> str` return the MariaDB general log since the last mark.
- `sandbox.listener_hits() -> list[dict]` runs `codevisor/sandbox/confirm_runner.py hits` in the runner.
- `sandbox.users -> {role: user_id}` holds one account per role in `confirm_protocol.ROLES` except anonymous. User names are `cvm_<role>`.
- `sandbox.base_url == "http://wp"` is the only target. WordPress `siteurl` and `home` are `http://wp`.
- `sandbox.log(line)` appends to setup.log.

**2. Runner CLI** (B implements `codevisor/sandbox/confirm_runner.py`, stdlib only, and runs it in the image from `docker/confirm/Dockerfile.runner`; A starts the container and calls it):
- `python -I /runner/confirm_runner.py serve` runs detached on network alias `cvm-listener`. It listens on 0.0.0.0:8080 and appends every request (method, path, query, headers, first 4 KiB of the body) as JSON lines to `/tmp/cvm-hits.jsonl`. It replies 200 `ok`.
- `... request` reads a JSON list of `{label, method, path, query, body, json, headers, cookies}` on stdin. It sends each request to `http://wp` with no redirect following and a 30 s timeout. It writes a JSON list of `{label, status, headers, body, body_truncated, elapsed_ms, error}` to stdout. Body text is capped at 1 MiB and decoded as UTF-8 with replacement.
- `... hits` prints the recorded hits as a JSON list.
- `... egress` tries TCP connects to 1.1.1.1:443, 8.8.8.8:53 and host.docker.internal:80, plus DNS for example.com, each with a 3 s timeout. It prints `{target: "blocked"|"open"}`.

**3. Harness entry** (B implements, A calls):
`confirm_harness.run_test(sandbox, spec, finding, run_id) -> {"result", "reason", "detail", "observations": [{"label","text"}], "evidence": {relpath: str|bytes}}`. `result` and `reason` must be valid under `confirm_protocol.REASONS`. Evidence paths are relative, for example `spec.json`, `fixtures.json`, `requests/01-control.json`, `requests/02-marker.json`, `requests/03-compare.json`, `oracle.json`, `logs/query.log`. A writes them under the run folder, together with its own `summary.json`, `environment.json` and `logs/setup.log`. `confirm_harness.MU_PLUGIN_DIR` is the path of `docker/confirm/mu-plugins/`. A copies its files into `wp-content/mu-plugins/` before activating the plugin.

**4. Host helper link** (A implements the host side in `codevisor/sandbox/connect_confirm.py`; C implements the container side in `codevisor/sandbox/confirm_link.py` inside the review-broker container):
- The host runs `docker exec -i <broker> python -m confirm_link`, with default broker `code-visualizer-review-broker-1`. The streams are JSON lines, following the pattern of `connect_claude.serve` and `claude_link.ClaudeLink`.
- The container writes `"status"`. The host replies `{"helper": "connect_confirm", "version": 1}`. The container polls about every 10 s.
- The container writes `{"kind": "run", "request": <run request>}`. The host replies with one result that passes `confirm_protocol.validate_result`. One run at a time. Timeout: `CONFIRM_TIMEOUT`.
- `confirm_link` listens on the abstract socket `"\0codevisor-confirm"`. Exit code 3 means another helper is already connected.
- Broker HTTP (C): `GET /confirm/status` returns 200 `{"connected": bool}`. `POST /confirm/run` takes a body that is a run request (`validate_run_request`). Replies: 200 with the result, 400 for an invalid body, 404 when no helper is connected, 503 when busy, 502 for a helper failure.

**5. Retained upload.** At intake, C writes `.upload.json` = `{"schema": 1, "file": <archive basename>, "sha256": ..., "bytes": n}` in the revision folder, which already keeps the original upload file. The worker checks the current file against it before every run. The helper (A) reads the archive with `docker exec <worker> cat /app/uploads/user_upload/<revision>/<archive>`. The default worker is `code-visualizer-worker-1`. The read is capped at 64 MiB, the name parts are revalidated with the protocol regexes, and the SHA-256 must equal `archive_sha256`, or the helper returns `not_testable/digest_mismatch`.

**6. Spec via Claude** (C): `POST /spec/<provider>` with body `{"request": confirm_protocol.spec_request(finding, bundle, rejections)}`. The bundle comes from `triage_bundle.bundle_factory`. The reply is 200 `{"spec": ..., "model": ..., "duration_ms": ...}`. The host side in `codevisor/review/connect_claude.py` adds request kind `"spec"`. It reuses the triage MCP tool server for the bundle, `SPEC_SYSTEM`, `spec_schema()`, `spec_prompt()` and `parse_spec()`. The worker runs at most `SPEC_ATTEMPTS` attempts. Each rejection reason, from local validation or from a helper `not_testable/spec_rejected` detail, goes back into the next attempt.

**7. `.findings-confirm.json`** (C writes it through `RevisionStore.install_explorer_artifacts`, like `.findings-triage.json`; D reads it):
```json
{"schema": 1, "report_digest": "<sha256 of .findings.json>",
 "job": {"state": "running|done|stale|model_changed", "provider": "claude_code", "model": "...", "job": "<rq id>",
         "started": 0.0, "finished": null, "requested": 0, "done": 0, "failed": 0, "trigger": "auto|manual"},
 "helper": {"connected": true},
 "findings": {"F…": {"state": "queued|running|done|failed|skipped", "result": "confirmed|…|null", "reason": "…",
   "detail": "…", "attempts": 1, "rejections": ["…"], "spec": {…}, "environment": {…}, "observations": [...],
   "evidence_path": "confirmations/…", "run_id": "…", "model": "…", "duration_ms": 0, "updated": 0.0}}}
```

**8. Worker API** (C exposes in `codevisor/sandbox/finding_confirm.py`, and D calls it):
`enqueue_confirmation(folder, owner, provider, model, *, connection=None, queue=None, finding_ids=None, trigger="auto") -> bool`, `read_confirmation(folder, report_ids=None) -> dict | None`, `confirmation_active(connection, name) -> bool`, `helper_connected(socket_path=None) -> bool`, `select_candidates(report, triage, confirmation, finding_ids=None) -> list[str]`.

## Conventions

- Host-side modules (`codevisor/sandbox/connect_confirm.py`, `codevisor/sandbox/confirm_environment.py`, `codevisor/sandbox/confirm_sandbox.py`, `codevisor/sandbox/confirm_plugin.py`, `codevisor/sandbox/confirm_harness.py`, `codevisor/sandbox/confirm_oracles.py`) use only the standard library and must run under Windows `py -3` as well as Linux. They drive Docker only through the `docker` CLI via `subprocess` with argument lists, never a shell. Unit tests replace the command runner.
- Treat plugin text, headers, archive names and model output as data. Use bounded reads everywhere. Use no host bind mounts in the sandbox.
- Comment code only where another agent needs context.
- Tests use `unittest` in `tests/`. Run them in the image with the checkout mounted. From Git Bash, prefix the command with `MSYS_NO_PATHCONV=1`:
  `docker run --rm --network none -v "E:/Projects/code-visualizer:/app:ro" -w /app codevisor:evidence python -m unittest tests.test_<name> -v`
  Before you finish, also run the whole suite: `... python -m unittest discover -s tests`. Report the counts and any skips.
- Final report: the files you changed, key decisions, the interfaces you exposed or consumed and any deviation from this brief, the exact test commands with results, and open issues.
