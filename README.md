# c0deVisor

A local workbench for inspecting PHP source, Zend opcode listings and function graphs.

## Try the new workspace

Open [Studio](http://127.0.0.1:6969/) and choose **Open sample**. Select a header or query parameter to see where it enters the code. The theme picker switches between **Soft sage** and **Dim slate**. Your browser remembers the choice.

| View | Use it to |
|---|---|
| Source | Read the highlighted input in context, wrap long lines, page through the file or open the exact saved selection |
| Blocks | Follow a branch from a group of instructions to its possible next blocks. Select a successor or open its first recorded source line |
| Calls | See which functions call the selection and which functions it calls. Open a call site or follow a neighbor |
| Flow | Follow a recorded path one step at a time. Read each reason beside the highlighted source |
| Matrix | Select a directory pair to inspect its call sites. **Other** groups unresolved and ambiguous sites |
| Security | See discovered security functions, counts and source links, including `filter_input` and `htmlspecialchars` |

In **Source**, click a PHP variable or highlight its name and choose **Trace variable**. Each block links to the selected occurrence in context. A read starts there, so choose the assignment to see its other uses. The graph can cross simple assignments, positional calls and matched returns. It stops at unsupported syntax. Use Back to return to the graph. On an older revision, open **Explore** and choose **Run review for this revision** to rebuild the index with its saved provider.

**Security** records PHP names, framework names and simple project wrappers. The model can confirm or question a sample of call patterns. The input map distinguishes observed filtering, validation and encoding from raw reads and missing evidence. Follow a call link in the trace to check the statement. **Result discarded** means the statement ignores the return value. A filter can apply to just one use of a value. Check the other uses separately.

In **Input map**, combine a category with **AI flagged** and open the file and line. **Back to input map** restores your filtered page. The reader keeps the scope search and wrap setting. On desktop, **Full width** hides both sidebars and **Show panels** brings them back.

Each new report shows nearby handling when recognized. A default `filter_input` call alone gives no assurance of sanitization. A selected model suggests a follow-up for each sampled input based on the local observation. Check how the return value is used and what happens on failure. To collect functions on an older revision, open **Explore** and choose **Run review for this revision**. This reuses its saved review provider.

Add a note beside the selected code or flow step. Each saved note links back to its evidence. Use **Projects** to revisit, resubmit, compare or delete saved revisions.

Studio opens static results first and adds model guidance as it arrives. **Also build classic diagrams** waits for the selected model and diagrams before opening the revision. Adding diagrams later requires a new submission. Older indexes may need a fresh upload for Blocks. The [classic upload form](http://127.0.0.1:6969/classic) remains available.

## Run on a shared workstation

Set `CODEVISOR_SECRET_KEY` in your shell or a private Compose environment file. Use a random value of at least 32 characters and reuse it across web restarts. Keep it outside the checkout. From the checkout, run the isolated reference profile.

```sh
docker compose up -d --build
docker compose ps
```

Open [the workbench](http://127.0.0.1:6969/). `CODEVISOR_PORT` changes the host port. Graphviz is the default renderer. Set `CODEVISOR_GRAPH_RENDERER=python_viz` for new interactive graphs. Resubmit a revision if its saved graphs use a different renderer or are missing. The isolated web service provides the saved graphs and revision review. The network-disabled worker processes new submissions. The Graphviz development image also supports source-line regeneration and legacy trace processing.

Choose **Explore** next to a completed revision. Search by scope name or file path, pin scopes you want to revisit, and follow caller, callee, and source-line links. Open **Input map** for source-linked markers of potential untrusted input, including headers, query and form data, cookies, raw bodies, file uploads, and supported WordPress hooks. For an older revision with saved instructions, choose **Prepare Explore index** if needed, then **Run review for this revision**. Completion notices link to the input map when it has markers and to the first flow lead's source and sink when a lead exists.

On **Explore**, start with the potential input count, **HTTP header markers**, or **flagged by AI**. The input map shows how many markers the model reviewed and which ones fell outside the sample. A compiled read means VLD recorded the same global on that file and line. Inspect the linked source to check the key and how the application handles it. The map also recognizes literal header keys in `filter_input(INPUT_SERVER, …)` and single-argument `getenv` calls. A server may populate an environment variable itself.

### Automatic local AI review

Include `compose.ai.yaml` to add the local model on Linux amd64. Set `CODEVISOR_REVIEW_MODEL_FILE` to the absolute path of a local GGUF model. The verified setup uses [Qwen2.5-1.5B-Instruct Q4_K_M](https://huggingface.co/Qwen/Qwen2.5-1.5B-Instruct-GGUF/blob/dd26da440ef0330c47919d1ecae0966d24022222/qwen2.5-1.5b-instruct-q4_k_m.gguf). Its SHA-256 is `6a1a2eb6d15622bf3c96857206351ba97e1af16c30d7a74ee38970e434e9407e`. Keep the model file outside the checkout.

```powershell
$env:CODEVISOR_REVIEW_MODEL_FILE = "$env:LOCALAPPDATA/CodeVisualizer/models/qwen2.5-1.5b-instruct-q4_k_m.gguf"
docker compose --env-file "$env:LOCALAPPDATA/CodeVisualizer/compose.env" -f compose.yaml -f compose.ai.yaml up -d --build --wait
```

The upload and resubmit forms let you choose the review model or **Static analysis only**. When a model is selected, the worker requests guidance for up to eight saved flow leads and eight input markers per upload. **Input map** shows which markers the model flagged and the results of its selected local checks. The checks either verify the source bytes or also reparse the marked syntax. The markers identify places to inspect. Runtime reachability and control of particular values require further evidence. The input map and static flow results publish when model guidance is unavailable. Manual packet exchange remains available under **Manual review exchange and saved suggestions**.

### Connect ChatGPT or Claude

On the Studio home page, **Connect accounts** has a **Connect** button for **ChatGPT** (Codex) and one for **Claude** (Claude Code, which serves both Sonnet and Opus). Press one. If that CLI is already signed in, the model comes up within a few seconds. Otherwise the provider's own sign-in opens in a new window and your browser. Finish it there, and the panel and the upload form's model choices update by themselves. **Disconnect** stops serving the model here and keeps you signed in to the CLI. No API key is stored, and nobody types a command.

One-time setup on each Windows computer: install Docker Desktop with Linux containers, Python 3.11+ with `pythonw.exe` on PATH, and the CLI for each account you want (the [Codex CLI](https://developers.openai.com/codex/cli) or [Claude Code](https://code.claude.com/docs/en/setup)). Then double-click **Install-Connector.cmd** in the project folder. Until the connector is running, the panel shows this step and the buttons are disabled. The standard Compose file includes the private broker. Include `compose.ai.yaml` and the model file setting above to keep the local model too.

The installer registers a limited, current-user task that starts at Windows sign-in and starts it at once. It runs an installed copy of `connector_host.py` from `%LOCALAPPDATA%\CodeVisualizer\Connector`, and it replaces the earlier Codex-only task if one exists. Double-click the installer again after moving the checkout or updating the connector. The connector waits for Docker and never starts Docker. At sign-in it reconnects the accounts you connected before, and it never opens a sign-in by itself. On its very first run it also adopts any CLI that is already signed in. A missing CLI shows **Not installed** with a link to the installation guide.

To remove it, run `.\Install-Connector.cmd -Remove`. This stops and unregisters the task, leaving the installed files and your sign-ins intact. The manual helpers still work without it: **Connect-Codex.cmd**, **Connect-Claude.cmd** and **Connect-Claude-Opus.cmd** (or `py -3 connect_codex.py --model MODEL_ID` and `py -3 connect_claude.py [--opus] [--model MODEL_ID]`). Defaults are `gpt-6.3-astra`, `claude-sonnet-5-5` and `claude-opus-5-5`.

The Codex helper runs [Codex in noninteractive mode](https://developers.openai.com/codex/noninteractive/) on the host. No OpenAI key is needed. The app supplies categories, rules, handling labels, call patterns, operation summaries, call-transfer indicators and batch-local IDs. Source text, paths and account credentials stay out of the review exchange. Anyone who can use this loopback workbench can select the connected account and consume its Codex allowance. Connect only on a trusted workstation. Local or static review remains selected until you explicitly choose Codex.

The legacy Claude adapter is separate. Existing Claude deployments can append `-f compose.claude.yaml` after the base file to restore that broker's network access and existing Claude settings. The default profile leaves it disabled.

Named volumes preserve revisions and broker state when services restart. Use the maintenance command to reclaim abandoned revisions in bounded batches. Its JSON result reports how many revisions it examined and removed.

```sh
docker compose run --rm cleanup --limit 100 --min-age-seconds 3600
docker compose down
```

### Connect Claude

Studio can offer **Claude (Claude Code)** and **Claude Opus (Claude Code)** to check findings. Press **Connect** next to Claude under **Connect accounts** (see [Connect ChatGPT or Claude](#connect-chatgpt-or-claude)). It uses the Claude Code CLI signed in on this workstation, and no API key is used. Each model is a separate choice on the upload form.

**Dynamic confirmation.** With Claude selected, Studio also tests the most likely real findings in a disposable WordPress sandbox with no network, after triage. Start **Connect-Confirm.cmd** beside the Claude helper and leave it running. It is the only part that drives Docker. The first run for a WordPress/PHP pair builds the image, which needs network on this computer. Put ZIPs for plugins named in `Requires Plugins` in `inputs/dependencies/` as `<slug>.zip` or `<slug>.<version>.zip`. Evidence for each run is saved in `confirmations/<revision>/<finding>/<time>/`. Check the helper with `py -3 connect_confirm.py --status`.

**Findings** opens with a **Summary**. The application counts the potential issues and the high, medium and low findings from the saved report. The model you chose writes a short overview and groups the findings into named issues with file and line. A Claude upload writes it automatically, and **Write a summary with Claude** reruns it. The model receives finding titles, severities and locations, not source code. It is an assessment, not proof.

Choose Claude for an upload or resubmission. After the static revision publishes, Claude checks the top 20 findings one by one through read-only tools. **Findings** also has buttons to check the remaining findings or re-check one. Claude reads code from this upload, and what it reads is sent to Anthropic under your Claude plan. Local stays the default and cloud use is an explicit choice for each submission. The verdict is an assessment, not proof.

## Run the development image

From the checkout, build the image and open the local interface.

```sh
docker build -t codevisor:local .
docker run --rm -p 127.0.0.1:6969:5000 codevisor:local
```

Open [the workbench](http://127.0.0.1:6969/) and submit a PHP file or ZIP. The image starts Flask, Redis and the RQ workers. The commands above create an ephemeral workspace. To keep projects across container replacement, mount a named volume at `/app/uploads/user_upload`, pass a stable random `SECRET_KEY` through the environment and retain the browser session cookie. Resubmission creates a new revision and preserves the previous project. Projects created by the older unsigned-cookie version require re-upload to establish ownership.

## Project guide

- [Status and changes](docs/STATUS.md)
- [Architecture, security model and technical decisions](docs/ARCHITECTURE.md)
- [Proposed application revamp and rollout gates](docs/ROADMAP.md#application-revamp-proposal)
- [Capability matrix and analysis limitations](docs/CAPABILITIES.md)
- [Roadmap and technical debt](docs/ROADMAP.md)
- [Testing and benchmarks](docs/TESTING.md)
- [Engineering instructions and reusable prompts](AGENTS.md)
- [Original illustrated interface guide](usage.md)
