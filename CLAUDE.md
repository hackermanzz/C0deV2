# Links to all pages

The table below contains the categories, file paths and purpose to all files within this project. Everytime a new file is created or found in the directory that is not listed, list them and fill in the respective information.


|Category| File path | Purpose |
|---|---|---|
| Dynamic sandbox | `connect_confirm.py` | Compose `sandbox` service: serves the broker's socket, reads uploads from the revisions volume, runs a test, keeps/closes sandboxes (`--close`, `--list-open`, `--close-all`) |
| Dynamic sandbox | `confirm_sandbox.py` | Docker lifecycle: internal network, MariaDB, WordPress, runner, loopback relay for kept sandboxes (checked from inside the relay container); `read_query_log` reads a kept sandbox's MariaDB query log, optionally filtered |
| Dynamic sandbox | `confirm_environment.py` | Picks WordPress/PHP/MariaDB images from plugin headers, or for a pinned PHP version (newest WordPress with an official image for it; a cached one first) |
| Dynamic sandbox | `confirm_plugin.py` | Inspects and repackages the uploaded plugin archive |
| Dynamic sandbox | `confirm_harness.py` | Turns a spec into fixtures and HTTP requests from fixed templates; records the transcript; captures the spec's screenshot pages and the marker response; reports a PHP fatal during the marker request as `plugin_crashed` |
| Dynamic sandbox | `confirm_oracles.py` | Pure oracle functions that decide the result |
| Dynamic sandbox | `confirm_runner.py` | Runs inside the runner container: request, listener, egress check, relay, headless-Chromium screenshot |
| Dynamic sandbox | `confirm_protocol.py` | Shared contract: specs (incl. the operator's `manual` steps, `screenshots` and optional `php`), run requests (optional operator `php`), `PHP_CHOICES`, results, validation |
| Dynamic sandbox | `confirm_link.py` | Unix socket between the broker (client) and the sandbox service (server): run, close and query-log requests; validates requests and results |
| Dynamic sandbox | `finding_confirm.py` | Worker job: asks Claude for specs, runs them, stores results, transcripts and closed sandboxes |
| Dynamic sandbox | `review_broker.py` | Broker HTTP: `/confirm/status`, `/confirm/run`, `/confirm/close`, `/confirm/query-log`, `/spec` |
| Dynamic sandbox | `docker/confirm/mu-plugins/codevisor-probe.php` | Probe mu-plugin copied into each sandbox |
| Dynamic sandbox | `Dockerfile.confirm-wp`, `Dockerfile.confirm-runner` | Sandbox WordPress and runner images (the runner carries Chromium for screenshots) |
| Dynamic sandbox | `compose.yaml` (`sandbox`), `Dockerfile.prod` (`sandbox` stage) | The sandbox service: Docker CLI + socket, no network, `confirm-socket` volume shared with the broker |
| Connector | `account_service.py` | Compose `accounts` service: CLI sign-in and model sockets for Codex/Claude |
| Connector | `triage_protocol.py` | Per-finding triage contract: bundle, verdict schema, `TRIAGE_SYSTEM`; `WRITING_STYLE` (ASD-STE100 rule added to every model prompt that writes text for people) |
| Connector | `summary_protocol.py` | Findings summary contract: digest, `SUMMARY_SYSTEM`, summary schema and validation |
| Connector | `connector_protocol.py` | Account names, operations and Claude return-code check shared by web and accounts |
| Studio | `app.py` | Flask app; `/studio/<file>/confirm` starts a test (optional `php` for one finding), `/studio/<file>/confirm/<finding>/end` ends a kept sandbox, `/studio/<file>/confirm/<finding>/query-log?q=` shows its query log as text, `/studio/<file>/confirm/<finding>/screenshot/<attempt>/<n>` serves a test screenshot |
| Studio | `studio.py` | View helpers: `confirm_sandbox_view` (links, logins), `confirm_attempts_view` (transcript, screenshots), `confirm_manual_view` (manual steps with run values) |
| Studio | `templates/studio_finding_detail.html` | Finding panel: Run dynamic test, sandbox links, Query log, End, "How to verify by hand", screenshots, "What the test used" |
| Studio | `templates/connect_accounts.html`, `static/connect_panel.js` | Connect accounts panel |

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

1. The maximum number of allowed agents is 4 concurrent Sonnet 5.5 running at medium. 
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