# Links to all pages

The table below contains the categories, file paths and purpose to all files within this project. Everytime a new file is created or found in the directory that is not listed, list them and fill in the respective information.


|Category| File path | Purpose |
|---|---|---|
| Package | `codevisor/__init__.py`, `codevisor/*/__init__.py` | Empty package markers. Run modules as `python -m codevisor.<area>.<module>` from the repository root |
| Static analysis | `codevisor/analysis/vld.py` | Compile-only extraction of PHP opcodes through VLD |
| Static analysis | `codevisor/analysis/php_symbols.py` | Declarations and call sites from the tree-sitter PHP grammar |
| Static analysis | `codevisor/analysis/instruction_model.py` | Versioned instruction evidence with source and opcode locations |
| Static analysis | `codevisor/analysis/control_flow.py` | Basic blocks and normal-flow edges for the PHP 8.2 VLD format |
| Static analysis | `codevisor/analysis/cross_file_flow.py` | Value transfers through resolved functions and static methods |
| Static analysis | `codevisor/analysis/review_model.py` | Revision evidence and intraprocedural definition-to-use links |
| Static analysis | `codevisor/analysis/review_assistance.py` | Bounded local evidence packets for human review |
| Static analysis | `codevisor/analysis/variable_references.py` | Exact PHP variable occurrences for source navigation |
| Static analysis | `codevisor/analysis/input_inventory.py` | Source-backed untrusted-input markers (input map) |
| Static analysis | `codevisor/analysis/explorer_index.py` | Read-only navigation index for a revision |
| Static analysis | `codevisor/analysis/entry_points.py` | Web entry points, request guards, authorization findings, code of a plain page that runs only with a session, login checks that are likely but not proven, login checks that the URL can skip or that redirect without `exit`, and reachability (proven paths, and assumed paths through ambiguous method calls) |
| Static analysis | `codevisor/analysis/project_type.py` | Project type of an upload (plugin, standalone application, unsupported) with evidence; for an application also the database API, connection settings, SQL file, web root and URL folder |
| Static analysis | `codevisor/analysis/sql_statements.py` | Collects the SQL statements of an application's database calls, with file and line, for the schema check; reads the statement of one database call for a page test and for stored XSS |
| Static analysis | `codevisor/analysis/stored_values.py` | Reads from an SQL text which column a value is written to and which columns a `SELECT` returns; tables and column types of an SQL file (stored XSS) |
| Static analysis | `codevisor/analysis/page_request.py` | Builds the HTTP request of a page test from a finding and the parsed code of a standalone application: fields, conditions, the SQL statement to look for, the login that it needs, manual steps |
| Static analysis | `codevisor/analysis/page_conditions.py` | Conditions that lead to a place in a PHP page, also from included files and called functions; which of them need a session, which session values a guest can get, login checks that stop nobody on PHP 8, login checks that the URL can skip, and login checks that redirect without `exit` |
| Static analysis | `codevisor/analysis/page_login.py` | Finds the registration and login steps of a standalone application for the session values that a page needs |
| Static analysis | `codevisor/analysis/hook_values.py` | Constant evaluation of WordPress registration arguments |
| Static analysis | `codevisor/analysis/content_exposure.py` | Protected post content returned by unauthenticated WordPress handlers |
| Static analysis | `codevisor/analysis/taint_engine.py` | Source-level taint engine over the tree-sitter AST; for a standalone application also from a database write to the page that prints the column |
| Static analysis | `codevisor/analysis/vuln_rules.py` | Declarative vulnerability catalog for the taint engine |
| Static analysis | `codevisor/analysis/vuln_scan.py` | Vulnerability scan entry point: taint, entry points, authorization, SARIF; leaves out the Composer packages of a standalone application |
| Static analysis | `codevisor/analysis/scan.py` | Headless scan CLI for a PHP file, directory or ZIP |
| Static analysis | `codevisor/analysis/security.py` | Legacy manual security-query traces (classic interface) |
| Static analysis | `codevisor/analysis/routes.py`, `codevisor/analysis/laravel.py` | Framework route hints (classic interface) |
| Pipeline | `codevisor/pipeline/backend.py` | Worker job: extract sources, run VLD, build models, render graphs, publish a revision |
| Pipeline | `codevisor/pipeline/worker.py` | Redis connection for RQ workers |
| Pipeline | `codevisor/pipeline/settings.py` | Upload folder, Redis URL, storage quotas and graph colours |
| Pipeline | `codevisor/pipeline/helper.py` | File-name and graph helpers shared by the classic pages |
| Pipeline | `codevisor/pipeline/revision_store.py` | Upload workspaces, storage quotas and abandoned-revision cleanup (`python -m codevisor.pipeline.revision_store cleanup`) |
| Pipeline | `codevisor/pipeline/archive_intake.py` | Bounded, confined ZIP intake |
| Pipeline | `codevisor/pipeline/explorer_artifacts.py` | Publishes the explorer index, input map, scan and model review for a revision |
| Pipeline | `codevisor/pipeline/finding_evidence.py` | Owner QA observations and decisions for each finding |
| Pipeline | `codevisor/pipeline/rendering.py`, `codevisor/pipeline/dotgraph.py`, `codevisor/pipeline/python_viz.py` | Graph renderer selection, Graphviz output and PyVis output |
| Connector | `codevisor/review/account_service.py` | Compose `accounts` service: CLI sign-in, the list of models that each account can use, and model sockets for Codex/Claude |
| Connector | `codevisor/review/connect_codex.py`, `codevisor/review/connect_claude.py` | Codex and Claude Code CLI calls run by the `accounts` service: model list, access check of a Claude model, reviews |
| Connector | `codevisor/review/codex_link.py`, `codevisor/review/claude_link.py` | Socket clients from the broker to the account model sockets |
| Connector | `codevisor/review/review_broker.py` | Broker HTTP: `/confirm/status`, `/confirm/run`, `/confirm/start`, `/confirm/close`, `/confirm/query-log`, `/confirm/state`, `/confirm/poc`, `/confirm/save-database`, `/spec`, plus review, triage, summary and validator requests |
| Connector | `codevisor/review/review_protocol.py` | Provider names, the format of a model list, and the tool-free model review protocol |
| Connector | `codevisor/review/automatic_review.py` | Bounded model review of flow leads and input markers |
| Connector | `codevisor/review/triage_protocol.py` | Per-finding triage contract: bundle, verdict schema, `TRIAGE_SYSTEM`; `WRITING_STYLE` (ASD-STE100 rule added to every model prompt that writes text for people) |
| Connector | `codevisor/review/triage_bundle.py` | Per-finding evidence bundle for triage, and the bundle for one function review |
| Connector | `codevisor/review/triage_tools.py` | Read-only MCP server (stdio) over one triage bundle |
| Connector | `codevisor/review/validator_protocol.py` | Contract for the review of one project function: kinds, `VALIDATOR_SYSTEM`, validation, saved reviews (`.validators.json`) and the rule for which reviews the engine uses |
| Connector | `codevisor/review/validator_review.py` | Worker job: reviews project validators one at a time, scans again with the usable reviews, then starts the summary and triage; also saves the owner's rejections |
| Connector | `codevisor/review/finding_triage.py` | Worker job: triages saved findings one at a time |
| Connector | `codevisor/review/summary_protocol.py` | Findings summary contract: digest, `SUMMARY_SYSTEM`, summary schema and validation |
| Connector | `codevisor/review/finding_summary.py` | Worker job: writes the findings summary |
| Connector | `codevisor/review/connector_protocol.py` | Account names, operations and Claude return-code check shared by web and accounts |
| Dynamic sandbox | `codevisor/sandbox/connect_confirm.py` | Compose `sandbox` service: serves the broker's socket, reads uploads from the revisions volume, runs a test, starts a standalone application, keeps/closes sandboxes (`--close`, `--list-open`, `--close-all`) |
| Dynamic sandbox | `codevisor/sandbox/confirm_sandbox.py` | Docker lifecycle: `BaseSandbox` (internal network, runner, relay, cleanup) and the WordPress `Sandbox`; MariaDB, WordPress, runner, loopback relay for kept sandboxes (checked from inside the relay container); `dump_database` reads the database of an open application; `read_query_log` reads a kept sandbox's MariaDB query log, optionally filtered; `sandbox_running` tells if a kept sandbox's containers run; `run_script` runs a PoC in a new container on a kept sandbox's network |
| Dynamic sandbox | `codevisor/sandbox/confirm_standalone.py` | `StandaloneSandbox`: web and database containers of a standalone PHP application, SQL import, the application's database account, and the records of sent and refused SQL statements for a page test |
| Dynamic sandbox | `codevisor/sandbox/schema_check.py` | Compares the collected statements with the supplied database through `EXPLAIN` errors on an empty copy; lists the missing tables and columns |
| Dynamic sandbox | `codevisor/sandbox/site_sandbox.py` | Project record (`.project.json`), owner's type choice, settings, setup files and login steps, start plan, and the worker job that starts an application (`.site-sandbox.json`) |
| Dynamic sandbox | `codevisor/sandbox/confirm_environment.py` | Picks WordPress/PHP/MariaDB images from plugin headers, or for a pinned PHP version (newest WordPress with an official image for it; a cached one first); builds the image for standalone applications |
| Dynamic sandbox | `codevisor/sandbox/confirm_plugin.py` | Inspects and repackages the uploaded plugin archive |
| Dynamic sandbox | `codevisor/sandbox/confirm_harness.py` | Turns a spec into fixtures and HTTP requests from fixed templates; records the transcript; captures the spec's screenshot pages and the marker response; reports a PHP fatal during the marker request as `plugin_crashed`; after a confirmed test, finds the page that shows the nonce; `PageRun` tests one page of a standalone application, first on the supplied database and without a login, then with an account that it registers |
| Dynamic sandbox | `codevisor/sandbox/confirm_oracles.py` | Pure oracle functions that decide the result |
| Dynamic sandbox | `codevisor/sandbox/confirm_runner.py` | Runs inside the runner container: request, listener, egress check, relay, headless-Chromium screenshot |
| Dynamic sandbox | `codevisor/sandbox/confirm_protocol.py` | Shared contract: specs (incl. the operator's `manual` steps, `screenshots` and optional `php`), page tests (`script_page`) with their login steps and start plans of standalone applications, run requests (optional operator `php`), `PHP_CHOICES`, results, validation |
| Dynamic sandbox | `codevisor/sandbox/confirm_link.py` | Unix socket between the broker (client) and the sandbox service (server): run, start, close, query-log, state, PoC and save-database requests; validates requests and results |
| Dynamic sandbox | `codevisor/sandbox/finding_confirm.py` | Worker job: asks Claude for specs (a page test of a standalone application uses `page_request.py` and no model), runs them, stores results, transcripts and closed sandboxes |
| Dynamic sandbox | `codevisor/sandbox/poc_script.py` | The reviewed library of a downloadable proof of concept (PoC): login, session check, REST token, nonce from a page, requests, check, cleanup. The downloaded file is this file with a plan in the line `PLAN = None` |
| Dynamic sandbox | `codevisor/sandbox/poc_starter.py` | Starter script of the PoC editor for a finding without a confirmed test. Studio fills the lines `FINDING = None` and `REQUEST = None` |
| Dynamic sandbox | `codevisor/sandbox/script_recorder.py` | Runs in the script container around a script: notes each HTTP request and its answer for the request list of the editor |
| Dynamic sandbox | `codevisor/sandbox/poc_plan.py` | Contract of a PoC plan: validation, rendering of the file, limits of an edited script, run request and run result |
| Dynamic sandbox | `codevisor/sandbox/finding_poc.py` | Builds the plan of a PoC from a confirmed test, applies and saves the owner's values and edited script (`.findings-pocs.json`), and asks the sandbox service for a run |
| Dynamic sandbox | `codevisor/sandbox/operator_tests.py` | The operator's own tests without a finding: name, place, script, last run and result (`.operator-tests.json`) |
| Dynamic sandbox | `docker/confirm/mu-plugins/codevisor-probe.php` | Probe mu-plugin copied into each sandbox |
| Dynamic sandbox | `docker/confirm/Dockerfile.wp`, `docker/confirm/Dockerfile.app`, `docker/confirm/Dockerfile.runner` | Sandbox images: WordPress, standalone PHP applications, and the runner (Chromium for screenshots, `requests` for scripts) |
| Studio | `codevisor/web/app.py` | Flask app; `/studio/<file>/confirm` starts a test (optional `php` for one finding), `/studio/<file>/confirm/<finding>/end` ends a kept sandbox, `/studio/<file>/confirm/<finding>/query-log?q=` shows its query log as text, `/studio/<file>/finding/<finding>/poc` downloads (GET) or saves, runs and resets (POST) a PoC, `/studio/<file>/finding/<finding>/poc/editor` is the live script editor of every finding (GET page, POST JSON), `/studio/<file>/confirm/<finding>/screenshot/<attempt>/<n>` serves a test screenshot; `/studio/<file>/tests` makes an own test and `/studio/<file>/tests/<test>` is its editor and result; `/studio/<file>/project` saves the project type and settings, `/studio/<file>/site/start`, `/site/status`, `/site/end`, `/site/database` (save the database or use the supplied one) and `/site/query-log` control the sandbox of a standalone application |
| Studio | `codevisor/web/studio.py` | View helpers: `confirm_sandbox_view` (links, logins), `confirm_attempts_view` (transcript, screenshots), `confirm_manual_view` (manual steps with run values) |
| Studio | `codevisor/web/templates/` | Jinja pages: Studio (`studio_*.html`), classic pages, explorer and review pages |
| Studio | `codevisor/web/templates/studio_finding_detail.html` | Finding panel: Run dynamic test, sandbox links, Query log, End, "How to verify by hand", screenshots, "What the test used" |
| Studio | `codevisor/web/templates/studio_finding_poc.html` | "Proof of concept" part of the finding panel: download, values form, Run in sandbox, Reset, last run |
| Studio | `codevisor/web/templates/studio_poc_editor.html`, `codevisor/web/static/poc_editor.js` | Live editor of a PoC or an own test: script with line numbers and colours, Run, Save, Reset, Download, output |
| Studio | `codevisor/web/static/script_window.js` | Floating window with the script editor over the other Studio pages of a project: move, resize, hide, F2 to change the focus |
| Studio | `codevisor/web/static/studio.js` | Navigation in a project without a page load: scroll positions, tabs for the open files in Source, finding panel, status of background jobs |
| Studio | `codevisor/web/static/request_list.js` | Request list of the script editor: parameters, answer, Send again, Copy as Python |
| Studio | `codevisor/web/templates/studio_site.html` | Project panel above the findings: Start sandbox, Open site, Query log, End, and the buttons that open the two side sheets; the Issues button has a count |
| Studio | `codevisor/web/templates/studio_own_tests.html` | "My tests" panel below the project panel: list of own tests and the form for a new one |
| Studio | `codevisor/web/templates/studio_site_issues.html` | Issues side sheet: start problems, failed start, database check with one closed row for each table |
| Studio | `codevisor/web/templates/studio_site_settings.html` | Project settings side sheet: type choice, connection settings, setup files, login steps |
| Studio | `codevisor/web/templates/studio_validators.html`, `codevisor/web/templates/studio_validator_macros.html` | "Reviewed functions" page with the function search, and the review card it shares with the finding panel |
| Studio | `codevisor/web/templates/connect_accounts.html`, `codevisor/web/static/connect_panel.js` | Connect accounts panel |
| Studio | `codevisor/web/static/` | Studio and classic CSS/JavaScript, palette and bundled `svg-pan-zoom`; `model_picker.js` fills the model list of the upload form |
| Containers | `Dockerfile` | Single-container development and test image (Flask, Redis, RQ, PHP, VLD, Graphviz) |
| Containers | `docker/Dockerfile.prod` | Production stages: `web`, `worker`, `redis`, `accounts`, `review-broker`, `sandbox` |
| Containers | `docker/Dockerfile.review-model` | Optional local `llama.cpp` model server |
| Containers | `compose.yaml` (`sandbox`), `docker/Dockerfile.prod` (`sandbox` stage) | The sandbox service: Docker CLI + socket, no network, `confirm-socket` volume shared with the broker |
| Containers | `compose.yaml`, `compose.ai.yaml`, `compose.claude.yaml` | Reference stack, local model overlay, legacy Claude API overlay |
| Containers | `docker/*.sh` | Toolchain install, Graphviz wrapper and service start scripts |
| Docs | `README.md`, `AGENTS.md`, `docs/*.md`, `docs/prompts/*.md` | Client overview, engineering rules, architecture, capabilities, status, roadmap, test records, reusable prompts |
| Docs | `docs/taint-traces-lost-findings.md` | Reason for each finding that taint engine version 4 removed on the sample plugins |
| Docs | `docs/taint-checks-lost-findings.md` | Reason for each finding that taint engine version 5 removed on the sample plugins |
| Docs | `docs/prompts/taint-gaps.md` | Plan for the known gaps of the taint engine: milestones A (done), B (built, live review open) and C (built) |
| Docs | `docs/prompts/standalone-sandbox.md` | Plan for dynamic tests of standalone PHP applications: milestones A to D and part E0 (built), part E1 (not built) with test requirements |
| Docs | `docs/prompts/findings-and-storage.md` | Plan and session prompt: grouped findings and names (A), one copy for each ZIP and second model passes (B), compressed project files (C), decisions between versions (D). A is built |
| Docs | `docs/prompts/version-tracking.md` | Plan: compare versions of a program, keep decisions, retest, delete old versions, download new releases, AI checks off by default. Not built |
| Docs | `docs/CLASSIC_INTERFACE.md`, `docs/images/` | Illustrated guide to the classic interface |
| Samples | `samples/php/` | Historical PHP samples (`examples/`, `test-files/`) |
| Samples | `samples/wordpress-plugins/` | Public plugin archives with `PROVENANCE.md` |
| Tests | `tests/` | Unit, integration, browser, smoke and benchmark tests; `tests/fixtures/` holds owned fixtures |

# General Agents behavior

## 1. Code Organization
- Organize code by functionality and responsibility.
- Keep related logic together.
- Do not split code into multiple files solely to reduce file length.
- Avoid excessive directory nesting and unnecessary architectural layers.
- A reader should be able to follow the execution flow without navigating
  through numerous files, wrappers, or abstractions.

## 2. Maintainability
- Optimize for readability rather than cleverness or minimum line count.
- Use descriptive, consistent naming.
- Keep dependencies minimal.
- Maintain clear boundaries between distinct responsibilities.
- Prefer local reasoning: understanding one component should not require
  understanding the entire codebase.

## 3. Codebase Growth
- Reuse existing functionality before introducing new components.
- Consolidate genuinely duplicated logic.
- Remove obsolete, redundant, and unreachable code.
- Fix root causes instead of accumulating workarounds.
- Avoid maintaining multiple implementations of the same functionality.
- Refactor when actual complexity warrants it, not preemptively.

## 4. Implementation Discipline
- Make the smallest coherent change that fully solves the problem.
- Do not introduce unrelated refactoring or unnecessary features.
- Preserve correctness, security, and reliability.
- Validate behavior through appropriate tests.
- Do not sacrifice maintainability for short-term convenience.

## 5. Communication
- Be concise, direct, and technically precise.
- Avoid unnecessary explanations, boilerplate, and repetition.
- Explain significant architectural decisions and trade-offs briefly.
- Prefer implementation over lengthy descriptions of implementation.
- Write all explanations (steps, reasoning, summaries, reports) in ASD-STE100 Simplified Technical English:
  - Use point form. One instruction or one fact per point.
  - Use short sentences: max 20 words for procedures, max 25 words for descriptions.
  - Use the active voice and the imperative for instructions ("Run the tests", not "The tests should be run").
  - Use one word for one meaning. Use the same term for the same thing every time.
  - Use simple, common words. Do not use idioms, metaphors or vague words ("basically", "kind of", "should probably").
  - State the result or condition first, then the cause ("The test fails because the key is missing").
  - Code identifiers, file paths and technical names stay exact; do not simplify them.

## Before Introducing an Abstraction

Ask:
1. What concrete problem does this solve?
2. Is there a simpler implementation?
3. Does this reduce or increase overall cognitive complexity?
4. Is this needed today?
5. Can this be removed without losing functionality or clarity?

If an abstraction cannot be justified, do not introduce it.

Every file, class, function, dependency, and architectural layer must
justify its existence.

# Parent Agent behavior

1. The maximum number of allowed agents is 4 concurrent Sonnet 5.6 running at medium. 
2. If unspecified, analyze the task. If the task is a huge task, assign all 4. Create agents accordingly and do not let them 2 agents edit the same file at the same time.
3. The parent's scope is to:
    - plan for the given task in detail
    - break the task into suitable chunks or milestones for sonnet agents
    - write detailed prompts corresponding to the chunks or milestones allocated for the agent.
    - ensure unit tests and regression testing of each milestone is created and passed
        - Failed tests shall be revised and ensure that the test is valid. The source of failure shall be fixed at it's source rather than changing a perfectly valid test.
    - review and enforce the following coding standards:
        - Write the simplest code that correctly satisfies the requirements.
        - Prefer explicit, straightforward implementations over clever solutions in small features that will not share code with other features.
        - Minimize architectural complexity, indirection, and cognitive overhead
        - Do not introduce complexity to solve hypothetical future problems.
        - Follow KISS, YAHGNI and principals of least abstraction.

# Container Building and Deploying Behavior

- After any fixes that require a container rebuild, rebuild it.
- Take the secret key from an existing running container if required.