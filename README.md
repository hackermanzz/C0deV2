# c0deVisor

c0deVisor is a self-hosted security review workbench for PHP and WordPress code.

- It analyses uploaded source without running it. PHP compiles the code with the VLD extension in lint mode only.
- It finds web entry points, untrusted inputs, taint flows and authorization gaps, and reports them as findings with file and line.
- An optional AI model triages each finding and writes a summary. You choose the model for each upload. Static analysis is the default.
- An optional dynamic test runs one finding in a disposable, offline WordPress sandbox and records the evidence.

Every result links back to the exact source bytes. The tool marks inferred relationships and reports what it cannot analyse.

## Contents

- [Features](#features)
- [Architecture](#architecture)
- [Repository layout](#repository-layout)
- [Quick start](#quick-start)
- [Optional services](#optional-services)
- [Development and tests](#development-and-tests)
- [Security model](#security-model)
- [Documentation](#documentation)

## Features

| Area | What it gives you |
|---|---|
| **Findings** | Taint findings for 11 vulnerability classes, WordPress entry points, missing authorization checks and SARIF export. A summary groups the findings into named issues. |
| **Studio reader** | Source with highlighted inputs, basic blocks, callers and callees, step-by-step flow, a directory call matrix and a security-function catalog. |
| **Input map** | Each request header, query, form, cookie, body and file-upload read, with the filtering, validation or encoding found near it. |
| **Variable trace** | Click a PHP variable to follow its assignments, positional calls and matched returns. |
| **Notes and evidence** | Private notes anchored to code, a notebook for each revision, and an owner decision history for each finding. |
| **AI triage** | Codex (ChatGPT), Claude Code or a local GGUF model. The model reads bounded evidence and gives a verdict for each finding. A verdict is an assessment, not proof. |
| **Proof of concept** | Gives one Python file that repeats a confirmed test, when the HTTP response shows the effect. The file can run in the sandbox first. |
| **Dynamic test** | Runs one finding against WordPress in an offline sandbox. Captures the HTTP transcript, database query log and screenshots. |
| **Projects** | Revisions, resubmission, comparison, storage quotas and cleanup. |

## Architecture

Docker Compose runs each responsibility in a separate container. Only the `web` service publishes a port, and only on `127.0.0.1`.

```mermaid
flowchart LR
    browser([Browser]) -->|127.0.0.1:6969| web
    web -->|jobs| redis[(Redis)]
    redis --> worker
    web & worker -->|Unix socket| broker[review-broker]
    broker -->|Unix socket| accounts
    broker -->|Unix socket| sandbox
    accounts -->|signed-in CLIs| cloud([Codex / Claude])
    sandbox -->|Docker socket| wp[[Disposable WordPress sandbox]]
    broker -.optional.-> model[review-model]
```

| Service | Responsibility | Network |
|---|---|---|
| `web` | Flask application: upload, Studio reader, findings and projects | Localhost port only |
| `worker` | RQ worker: compile-only analysis, indexing and graph rendering | None |
| `redis` | Job queue on a Unix socket | None |
| `review-broker` | Sends bounded review requests to the selected model or sandbox | None |
| `accounts` | Codex and Claude Code CLI sign-in. Stores logins in a private volume | Outbound for sign-in and model calls |
| `sandbox` | Builds and runs the offline WordPress sandboxes. The only service with the Docker socket | None |
| `review-model` | Optional local `llama.cpp` server (`compose.ai.yaml`) | None |

## Repository layout

```
codevisor/            Python package
  analysis/           Static PHP analysis: VLD, tree-sitter symbols, control flow, taint engine, entry points, input map
  pipeline/           Upload intake, worker jobs, revision storage, indexing and graph rendering
  review/             AI review: model protocols, broker, account connectors, finding triage and summaries
  sandbox/            Dynamic test: sandbox service, WordPress environment, test harness and oracles
  web/                Flask application, Studio view helpers, templates/ and static/
docker/               Production Dockerfile, model Dockerfile, start scripts, sandbox images and probe plugin
docs/                 Architecture, capabilities, roadmap, status, test records and the classic interface guide
samples/              Sample PHP projects and public WordPress plugin archives (see PROVENANCE.md)
tests/                Unit, integration, browser and benchmark tests, with fixtures
compose.yaml          Reference stack. compose.ai.yaml adds the local model. compose.claude.yaml enables the legacy API adapter
Dockerfile            Single-container development image (Flask, Redis and workers), also used to run the tests
```

Runtime data is not in Git: `uploads/user_upload/` (revisions), `confirmations/` (dynamic test evidence) and `inputs/dependencies/` (plugin ZIPs that a sandbox needs).

## Quick start

Requirements: Docker Desktop or Docker Engine with Compose v2. Dynamic tests need Docker Engine 28.0 or later (`docker version`). The `accounts` service needs Linux amd64.

1. Build and start the stack.

   ```sh
   docker compose up -d --build --wait
   ```

2. Open <http://127.0.0.1:6969/>. Choose **Open sample** or **New review**, then upload a PHP file or a ZIP archive.

Settings:

| Variable | Default | Effect |
|---|---|---|
| `CODEVISOR_PORT` | `6969` | Host port of the web service |
| `CODEVISOR_SECRET_KEY` | Made at the first start | Session key, 32 characters or more. The `web-state` volume keeps the last key |
| `CODEVISOR_SHARED_OWNER` | Off | Set `1` to show the same saved projects in every browser on this computer |
| `CODEVISOR_GRAPH_RENDERER` | `dotgraph` | Set `python_viz` for interactive graphs |
| `CODEVISOR_WORKER_MEMORY` | `4g` | Memory limit of the worker. A large application needs more than 1 GiB |
| `CODEVISOR_DOCKER_GID` | `0` | Group of the Docker socket for the sandbox service. On Linux, use `stat -c %g /var/run/docker.sock` |
| `STORAGE_OWNER_LIMIT_BYTES` | 1 GiB | Storage quota for each owner |
| `STORAGE_TOTAL_LIMIT_BYTES` | 8 GiB | Storage quota for all owners |

### Saved projects

- Projects stay available after you close the browser, restart Docker or run `docker compose down`.
- Use the same browser and the same address. `localhost` and `127.0.0.1` have separate sessions.
- To see the same projects in every browser and at both addresses, set `CODEVISOR_SHARED_OWNER=1`. Then any local browser or program that opens the app can read and delete all projects. All projects use one owner quota, so also increase `STORAGE_OWNER_LIMIT_BYTES`.
- To move the projects that you saved before this setting, wait until no job runs. Then run the `share` command below. It cannot be undone, so make a backup of the `revisions` volume first.
- The session cookie is valid for one year. Each page renews it.
- To delete projects, choose **Delete** or **Delete all projects** on the Projects page.
- These actions also remove access to the projects: clear the browser cookies, or run `docker compose down --volumes`.

Named volumes keep revisions, the session key, queue state and account sign-ins. To remove old, abandoned revisions:

```sh
docker compose run --rm cleanup --limit 100 --min-age-seconds 3600
```

To move all saved projects to the shared owner:

```sh
docker compose run --rm --entrypoint python cleanup -m codevisor.pipeline.revision_store share
```

## Optional services

### Connect ChatGPT or Claude

1. Open **Settings → Connect accounts** in Studio.
2. Choose **Connect** next to the provider.
   - **ChatGPT (Codex):** enter the displayed device code on the OpenAI page. You may need to enable [device code login](https://developers.openai.com/codex/auth/#login-on-headless-devices) for your workspace.
   - **Claude Code:** follow the Claude link. If Claude shows a one-time code, paste it into the panel and choose **Finish sign-in**.
3. Select the model on the upload form. The list shows each model that your subscription can use.

Connecting Claude sends one short request for each listed model, to find the models in your plan. If your plan changes, choose **Disconnect** and then **Connect**.

Data boundary:

- Codex receives categories, rules, handling labels, call patterns and operation summaries. It does not receive source code.
- Claude reads code from the upload through read-only tools. Anthropic receives what Claude reads, under your Claude plan.
- The summary model receives finding titles, severities and locations only.

The private `account-home` volume keeps the CLI sign-ins. Protect this volume as you protect a password. Anyone with access to the workbench can use a connected plan.

### Local AI model

Add `compose.ai.yaml` to run a local model on Linux amd64. The verified model is [Qwen2.5-1.5B-Instruct Q4_K_M](https://huggingface.co/Qwen/Qwen2.5-1.5B-Instruct-GGUF/blob/dd26da440ef0330c47919d1ecae0966d24022222/qwen2.5-1.5b-instruct-q4_k_m.gguf) (SHA-256 `6a1a2eb6d15622bf3c96857206351ba97e1af16c30d7a74ee38970e434e9407e`). Keep the model file outside the checkout.

```powershell
$env:CODEVISOR_REVIEW_MODEL_FILE = "$env:LOCALAPPDATA/CodeVisualizer/models/qwen2.5-1.5b-instruct-q4_k_m.gguf"
docker compose -f compose.yaml -f compose.ai.yaml up -d --build --wait
```

The model reviews up to eight flow leads and eight input markers for each upload. Static results publish when the model is not available.

### Dynamic test

The `sandbox` service starts with the stack. In a finding, choose **Run dynamic test**.

- The first run for a WordPress and PHP pair builds its image. This build needs network access on the host.
- Each sandbox has no outside network. The service deletes it after the test, unless you keep it for manual checks.
- If the plugin declares `Requires Plugins`, put each dependency in `inputs/dependencies/` as `<slug>.zip` or `<slug>.<version>.zip`.
- Evidence goes to `confirmations/<revision>/<finding>/<time>/`.

Check the service:

```sh
docker compose exec sandbox python -m codevisor.sandbox.connect_confirm --status
```

## Development and tests

The development image runs Flask, Redis and the workers in one container.

```sh
docker build -t codevisor:local .
docker run --rm -p 127.0.0.1:6969:5000 codevisor:local
```

This workspace is temporary. To keep projects, mount a volume at `/app/uploads/user_upload` and pass a stable `SECRET_KEY`.

Run the full test suite in the same image. It needs PHP, VLD and Graphviz, which the image contains.

```sh
docker run --rm --network none codevisor:local python -B -m unittest discover -s tests
```

Run the headless scanner on a file, folder or ZIP:

```sh
docker run --rm --network none -v "$PWD/samples:/samples:ro" codevisor:local python -m codevisor.analysis.scan /samples/php/examples/demo.php --format sarif
```

See [docs/TESTING.md](docs/TESTING.md) for smoke tests, browser tests, benchmarks and recorded results.

## Security model

- Uploaded code is data. Static analysis only compiles it (`php -l` with VLD). It never runs it.
- The worker, broker, queue and sandbox service have no network. All containers drop Linux capabilities, use a read-only root file system and run as a non-root user.
- Uploaded code runs only in a dynamic test, in a disposable WordPress sandbox with no outside network.
- Each revision belongs to the browser session that uploaded it, unless `CODEVISOR_SHARED_OWNER=1`. Every route checks the owner.
- Model output is validated against a fixed schema before Studio shows it.

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the full design and threat boundaries.

## Documentation

| Document | Contents |
|---|---|
| [Architecture](docs/ARCHITECTURE.md) | Request lifecycle, storage format, security boundaries and design decisions |
| [Capabilities](docs/CAPABILITIES.md) | What each area supports, how it is verified and its limits |
| [Status](docs/STATUS.md) | Dated record of changes |
| [Roadmap](docs/ROADMAP.md) | Planned work and technical debt |
| [Testing](docs/TESTING.md) | Test commands and recorded results |
| [Classic interface](docs/CLASSIC_INTERFACE.md) | Illustrated guide to the original upload and graph pages at `/classic` |
| [Engineering guide](AGENTS.md) | Working rules for contributors and coding agents |
