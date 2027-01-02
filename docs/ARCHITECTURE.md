# Architecture and security model

## Studio navigation and notebooks

Studio uses one Jinja navigation bar across the reader, project list and notebook. New submissions and unsaved project links request the Findings list explicitly. Direct reader URLs retain their original Source default so existing source anchors keep working. The native detail dialog wraps the existing inspector. The reader still replaces the workspace in place, preserves form drafts and asks Flask to check ownership on each navigation. On revision pages the upload, settings and project dialogs load from the owner’s Studio home on first use. No provider request is needed just to render the bar.

A tab remembers its full revision URL and panel position in session storage. The browser also keeps the last revision path, view and selected numeric navigation fields in local storage. Searches, fragments, full scroll state and notes are excluded from that persistent record. Automatic resume only follows same-origin reader or notebook paths present in the current session’s list of revisions. An explicit projects, settings, upload or job URL bypasses resume.

The project notebook is a private UTF-8 file named `.studio-notebook.txt` in each published revision. The owner and request token checks, storage lock, quota and atomic replacement come from the existing revision store. A digest of the text prevents a stale tab from overwriting a later edit. An identical save is idempotent. Code notes remain separate, with links to their original verified source spans.

## Request and worker lifecycle

1. The Flask handlers in `codevisor/web/app.py` accept multipart uploads and reserve space through `codevisor/pipeline/revision_store.py`. The store assigns a revision ID before saving input. RQ uses the same ID for the job. The browser holds its owner token in a signed session. Three queues select work by input size. Each job has a 900-second execution budget and a 24-hour result lifetime.
2. `backend.resubmit_file` calls `extract_files`. A ZIP goes through `archive_intake.extract_php_archive` into a fresh `source/` subtree. A direct upload uses its submitted file. The worker processes sources in sorted order within one project. RQ provides parallelism across jobs.
3. `vld.generate_vld` invokes PHP CLI in lint mode with VLD enabled and atomically replaces the adjacent listing. `instruction_model.build_model` validates opcode tables and pairs them with Tree-sitter declarations and call sites. `backend.extract_files` projects the typed records to the existing graph JSON. It retains legacy line grouping where available and supplies source rows and a diagnostic for other scopes.
4. Studio publishes static evidence and enqueues optional model work. Classic mode also renders routes and per-scope graphs before publication. It renders the **All** graph when the combined source-line graph fits the rendering budget. Graphviz produces SVG. The optional PyVis viewer uses generated graph data and a bundled script inside an owner-scoped sandboxed iframe. `/status/<job>` checks ownership and reports the initial job outcome. Resubmission creates a fresh revision.
5. `codevisor/web/templates/` and `codevisor/web/static/` implement polling, file lists, source-line graph navigation and query forms. Existing manual traces run synchronously in `codevisor/analysis/security.py` and use their own opcode interpretation. `codevisor/analysis/routes.py` and `codevisor/analysis/laravel.py` collect framework-route hints.

## Files and boundaries

| Per-project path | Purpose |
|---|---|
| Original upload, and `source/` for ZIPs | Raw submission and staged PHP sources. Directories in the ZIP retain their relative hierarchy. Non-PHP members are omitted |
| Adjacent `.txt` and `.json` | VLD listing and file-scope parser output. Root PHP stems colliding with an aggregate use `.php.json` for their parser output |
| `analysis.json` | Schema 1. Ordered project-relative PHP paths, SHA-256 of source bytes and associated function IDs |
| `instructions.json` | Schema 1. Relative sources, revision-local scope keys, numbered opcodes, call resolution records, and diagnostics |
| `control_flow.json` | Schema 1. Scope-local basic blocks, inclusive opcode indices, normal successor targets, branch reasons, and unsupported-transfer diagnostics |
| `review.json` | Schema 1. Source-backed call and definition evidence, scope byte and opcode digests, bounded local def/use links, and uncertainty diagnostics |
| `.explorer.sqlite` | Private, read-only revision index for scope search, exact source anchors, caller and callee pages, and selected-scope model packets |
| `.review-leads.json` | Private candidate paths with file and line anchors, evidence for each step, and coverage limitations |
| `func_file.json`, `functions.json`, `627main.json` | Function navigation index, aggregate functions and page/route records |
| `graphs/` | Generated function, route, aggregate and manual-query diagrams. The private `.All.<ext>.limited` marker records when the aggregate graph exceeded its rendering budget |
| `security.csv`, `security.json` | Legacy manual-query selections, trace state and summaries |
| `.review-notes.json` | Owner-only analyst notes anchored to a revision and byte range, with optional uncertainty and remediation text |
| `.finding-evidence.json` | Private, schema 1 history of owner decisions and QA references. Deleted with the revision |
| `.owner` | Server-side ownership marker published on successful processing. HTTP artifact routes block dot paths |
| `.revision.lease` | OS file lock held by the process writing an in-progress revision |

The upload root contains a private `.revision-store/` directory with a SQLite lifecycle index and a lock that serializes admission, publication, cleanup, and deletion. The worker checks storage again after rendering and publishes the owner marker with an atomic replacement. Cleanup checks the file lease and uses RQ status to protect queued work. An existing owner marker protects a completed revision even if the worker died before committing the index update. Older published projects retain their owner markers and count toward quotas.

`codevisor/pipeline/settings.py` shares the upload root, Redis connection setting and presentation constants. `codevisor/pipeline/worker.py` configures the Redis client. `codevisor/pipeline/rendering.py` reads `CODEVISOR_GRAPH_RENDERER`, with Graphviz as the default. The development image runs Flask, Redis and RQ in one container. The workstation profile uses separate web, worker and Redis containers with named Linux volumes.

## Shared-workstation profile

Each browser has a random owner ID in a signed session cookie. With `CODEVISOR_SHARED_OWNER=1`, `apply_shared_owner` gives every session the ID `shared` instead. When the setting is off, it removes that ID from a session. The cookie is valid for one year, and each page renews it. Status polls do not send the cookie, because a late reply could replace a newer session. `docker/start-web.sh` keeps the signing key in the `web-state` volume and makes a key if none exists. A supplied `CODEVISOR_SECRET_KEY` replaces the saved key. Only the web service mounts this volume, because the worker reads untrusted uploads.

Only the web service publishes a port, bound to the host loopback address. The worker and Redis have no network interface beyond loopback. The web and worker use Redis through a private Unix socket, and Redis persists its queue in a named volume. The web image excludes the PHP and Graphviz executables. It serves previously rendered graphs and review artifacts. New native processing runs in the worker. If a saved graph is missing, the web service shows the aggregate budget diagnostic when applicable and asks for resubmission for other missing graphs. Development Graphviz supports authenticated POST regeneration and the heuristic legacy tracer.

The services run as UID 10001 with dropped capabilities, read-only root filesystems, and `no-new-privileges`. Compose bounds processes and memory and supplies bounded scratch mounts where needed. Native Graphviz worker invocations have a per-command timeout, and the worker has a per-file size limit. The application validates session request tokens on state-changing routes and checks project ownership again before opening artifacts. PyVis frames allow scripts in an opaque origin with an offline policy and no same-origin privilege. Uploaded file contents are served as downloads.

## Decisions and references

### Kept sandboxes and test transcripts

The owner verifies a dynamic test by seeing what ran and by using the same site.
- **Keep flag.** For a single-finding manual run, the worker adds `keep: true` to the run request, and the helper creates every resource with the extra label `codevisor.confirm.keep=1`.
- **Relay.** After the test, the helper starts a relay container from the runner image (`codevisor/sandbox/confirm_runner.py relay <wp address>`). The relay starts on the default bridge with `-p 127.0.0.1::8081`, then joins the run's `--internal` network.
  - WordPress is never attached to a routable network.
  - The sandbox's `wp-config` accepts the browser's `Host` header only when it matches `cvm-<run>.localhost:<port>`. The harness keeps `http://wp`.
  - Each sandbox gets its own `*.localhost` name, so login cookies of different sandboxes and Studio stay apart.
- **Lifetime.** Kept resources survive `sweep()`.
  - A run counts as kept only if its relay container exists, running or stopped. The `sweep()` at service start removes a run that stopped before that. If Docker cannot list the kept runs, `sweep()` removes nothing.
  - Studio asks for the state of an open sandbox (`POST /confirm/state`, then `{"kind": "state", "run_id"}` on the link). If the relay, database or web container does not run, Studio shows **Sandbox stopped**, hides the links and keeps **End**. If the state is not known, Studio shows the sandbox as open. Nothing is removed automatically.
  - **End** goes from Studio to `POST /confirm/close` on the broker, then to the link's `{"kind": "close", "run_id"}`, then to the helper's `close_kept`, which removes by run label. Removing by label lets End work after a helper restart.
  - The link answers busy while a test holds the stream, so End never waits behind a run.
  - Ended run ids go to `.findings-sandboxes.json` through `RevisionStore.update_private_artifact`. The web service never rewrites the worker's `.findings-confirm.json`.
- **Transcript.** Every harness step records the fixed script's name, its JSON input and its output. Session cookies in that output are replaced by `<redacted>`.
  - Every request records its redacted request and its response. The script sources are listed once each.
  - The worker saves each attempt to `.findings-transcripts.json` (up to 4 MB, oldest findings dropped first). This includes plans the validator refused.
  - Studio renders the transcript as escaped text inside `<pre>`.

### State-change checks watch the sink's own effect

On pickybooking 1.0.36, a `wp_trash_post` finding was reported **Confirmed** because an anonymous booking added a `picky_booking` post. Three parts of the check let that through. The post count ignored the requested post type and counted trashed posts, so trashing could not lower it. Any difference at all counted as confirmation. The control request ran after the second measurement and never fed into the decision.

`observe` in a spec now has four fields: `type`, `name`, `key` and `expect`. `expect` is the claimed change: `changed`, `increased`, `decreased` or `removed`. The `state_change` oracle confirms only that change (`confirm_oracles.made_change`), and the detail names the watched state with its before and after values. The observation types are:
- `post_count` counts one post type (`name`). `key` is either one status or null; null means every live status, which excludes trash, auto-draft and inherit.
- `post` watches one post fixture: its status, type, author, title and content hash. `key` gives the fixture's 1-based position, or null for the first post fixture. Post fixtures are now owned by the administrator.
- `option`, `option_key` and `file` are unchanged, except that a missing option now reads as null. A `file` observation can watch only the harness's marker paths.

The new run-time placeholder `{{POST_ID}}` carries the watched post's ID into the request. It is not a marker, and fixture content cannot use it.

`confirm_protocol.SINK_EFFECTS` limits the observation to what the finding's sink can do. For example, `wp_trash_post` and `wp_delete_post` accept only `post` or `post_count` with `removed` or `decreased`. `update_option` accepts only option observations with `changed`. Sinks missing from the table (meta, users, roles, raw `$wpdb`) accept any type and direction.

For `missing_authorization`, `oracle.baseline` describes the plugin's ordinary use of the same request. It is a list of parameter overrides, where null omits a parameter and an empty list repeats the request with control values. The baseline is required when `expect` is `increased`, because a public form legitimately creates posts. The harness measures the state, sends the baseline, measures again, then sends the marker request. If the ordinary use already makes the claimed change, the result is `control_matched`. Otherwise the marker request is measured from the post-baseline state.

The old after-the-fact control request is gone. A replay with different marker values makes the same change, so it could never tell the two apart. Claude's schema, system prompt and request now carry the sink and these rules. The worker and helper reject specs that break them, and the rejection is fed back as a correctable reason. Specs without `expect` are rejected.

### Findings test button

**Run dynamic test** posts to `/studio/<file>/confirm`. The button is usable while the Compose `sandbox` service answers on its socket; otherwise it is disabled with a hint to check that service. The browser sends only a finding id. The worker keeps no Docker access: it waits once, up to 90 s, for the service, then records `helper_unavailable`.

### Owner review evidence

Studio reads the owner's decisions separately from the scanner report and AI assessment. A QA result describes a named check. Only a person chooses a review decision. Neither input changes scoring, ranking, model requests, JSON or SARIF. The form accepts text and fixed choices. It never opens references, installs software or executes submitted code.

`codevisor/pipeline/finding_evidence.py` hashes the revision name, a digest of the report's relative source path and hash map, and the complete finding. This ignores scan timings and model updates. The list shows the latest matching decision. Opening a finding and submitting its form also check the actual files cited by the source, sink and steps. A mismatched report entry stays in history under the same finding ID. A finding that disappears has no detail view. The optional fix link records another owned revision's source map digest. Studio checks ownership and the saved digest again before showing a link. The owner decides whether these revisions are related and whether the change fixed the issue.

`POST /studio/<filename>/evidence` checks the request token, owner, form key and fields. Under the revision-store lock it rechecks publication and the report, then compares the previous entry ID for this finding. Exact retries are harmless. Conflicting submissions get HTTP 409. Quotas apply before atomic replacement. A revision holds at most 512 entries or 512 KiB. Invalid history prevents further writes. The history is local plaintext, so keep secrets out of the form.

### Standalone site removal

The standalone WordPress preview was separate from the existing confirmation workflow and has been retired. Studio should expose no standalone site controls or routes, Compose should publish no preview port, and the account service and existing workflow should remain unchanged. The sandbox for standalone PHP applications is a different feature: it uses the confirmation service and its cleanup. See [Standalone PHP applications](#standalone-php-applications).

### Browser sign-in in Docker

The account launchers and empty providers overlay have been retired. The default Compose configuration must resolve to the same services without the overlay, and both sign-in prompts must remain available on a clean project. The Python provider adapters still run inside Docker.

Acceptance requires a fresh Compose project with no workstation connector to show both Connect buttons. A click must start the selected provider's CLI, show its sign-in instructions only to that browser session and let the user cancel. Only a verified CLI login can enable a model. Restart must preserve successful connections and respect Disconnect. Web and worker must have no access to the CLI home or Docker engine. The worker and review broker stay offline.

The default Compose stack runs the pinned Linux CLIs in a networked `accounts` container without published ports, project files, Docker access or host credentials. Only this service mounts `account-home`. Web uses a private control socket for login. The offline broker sees a separate directory of model sockets and reuses the existing Codex and Claude request validators. Worker receives neither mount. The optional host sandbox still uses the old control stream. A missing account service cannot switch requests to a Windows login.

Studio's request token protects mutations. A hash of the browser's owner ID binds each pending prompt to its initiator. The service accepts a single Claude return code for that attempt over the CLI's stdin. Codex checks the device code through OpenAI. Only allowlisted login links and the Codex device code reach the page. The service discards CLI output, cancels unfinished attempts after ten minutes and checks the CLI's login type before advertising any model. Only CLI login state and per-provider enablement markers persist across restarts. Disconnect removes the marker and leaves the CLI signed in. This is a shared workstation connection. All users of the loopback app can use or reconnect saved plans.

### Automatic Codex connection on Windows

Historical design. The Codex-only task and its forwarding script have been retired.

Acceptance requires a Docker Desktop or Compose start to expose Codex in Studio without the operator launching a command file. Test with the helper started before and after the broker. Restart the broker, keep a file selected during reconnect and verify a real review of a generated header. Only the configured local project may use the connector. It must never start Docker, open a login prompt, change the selected provider or send a review just because the app started. Keep a documented way to turn it off.

The standard Compose file runs the network-disabled broker. The web service and worker share the broker's read-only socket mount. Docker receives no host credentials.

`Codex-Autoconnect.ps1` registers one limited interactive task for the current Windows account and starts it immediately. The task runs an installed copy of `watch_codex.py` with the project directory and Docker executable paths. It waits for Docker Desktop's Linux named pipe, checks running review brokers for this project's Compose working-directory label and attaches by full container ID. If absent, it listens for starts since the snapshot began. A lost stream triggers fresh discovery. Signing out suspends attachment until the next successful ChatGPT login check. The task never initiates a login or a review.

The upload picker checks `/review-models/codex` while disconnected, backing off to 15 seconds and skipping hidden tabs. Only the Codex option and connection notice change. The server still validates availability on submission. The manual command file works independently when automatic connection is disabled.

### Codex with ChatGPT sign-in

Acceptance requires the current workstation's signed-in Codex CLI to review a generated header marker through the normal Studio upload without an OpenAI API key. The input map must show the result of a local evidence check. A disconnected helper or a different authentication method must leave Codex unavailable, preserve static analysis and never fall back to a key. Credentials stay on the host. Only the bounded vocabulary may enter the prompt. The local model and static mode remain independently selectable.

The Windows launcher starts `codevisor/review/connect_codex.py`. It resolves the local CLI, checks `codex login status` and opens a bidirectional `docker exec -i` stream to `codevisor/review/codex_link.py` in the broker. An abstract Unix socket scoped to that container's network namespace advertises one model and accepts validated summaries from `codevisor/review/review_broker.py`. The default broker has networking disabled. No Docker control socket, host credential store or host TCP listener is exposed to the web service or worker.

The helper checks login before each inference and about once a minute while idle. A heartbeat checks the stream every ten seconds. The CLI runs in a fresh temporary directory with a constrained response schema, ephemeral mode, read-only sandbox, ChatGPT-only login and user config, shell, apps, plugins and web search disabled. The host validates inputs and outputs against `codevisor/review/review_protocol.py`. Invalid results and timeouts preserve static evidence. Only validated focus, check and follow-up choices enter the saved review.

The connected ChatGPT account belongs to the workstation operator. All browser sessions with access to that workstation can select it for a submission. Saved revisions remain session-scoped. A successful login check confirms the authentication method. Entitlement to a specific model and remaining usage are established only at review time.

### Source variable navigation and control provenance

The worker reuses the input inventory parse. `codevisor/analysis/variable_references.py` adds occurrence IDs, exact byte ranges, scope IDs and reference links to the existing private SQLite projection. The server verifies owner and digest for each file opened by a graph and for a selected note anchor. Studio maps only exact source tokens to saved occurrences and carries an integer ID in the URL. It does not accept source paths, variable names or model-supplied links as navigation authority. Refreshing review rebuilds the projection under the existing staging and quota checks. Old indexes show the refresh instruction.

Studio splits the source display at verified variable byte ranges before applying syntax colors to the surrounding text. This keeps indexed variables in interpolated strings selectable, including UTF-8 identifiers. Only a complete token contained in the visible segment is eligible. The reader saves the selection ID on the current browser history entry. A return visit looks up that ID among the newly rendered tokens. Other entries and revision-wide panel settings do not inherit the selection.

The graph describes lexical references, independently of the opcode-based Flow leads. A plain local assignment replaces the previous binding. Its right side is read first. A supported call pairs positional arguments with declared parameters. A return link carries a call ID to avoid showing a sibling call's result. Starting in a callee without caller context can show multiple possible callers. Explicit static methods use the project's resolved calls. A direct local construction in a global-namespace file may supply a unique public instance method. Branches, aliases, complex expressions, dynamic dispatch, framework routing, persistent state across requests and effective runtime behavior are outside this projection. Indexing is bounded at 100,000 occurrences and 250,000 links. One graph admits 48 occurrences, 12 files and six nested calls.

Review version 7 records origin and role in the existing control inventory. The worker recognizes a simple project wrapper from one parameter and one direct return of a recognized operation on that parameter. The call record links to the declaration and retains the inner spelling and line. A marker may inherit an observation through a simple local copy used in a recorded call. Only the same revision's catalog supplies these labels. They identify observations, without certifying other uses, successful checks or safe rendering.

Review version 8 adds the immediate use of each recorded call result. After skipping parentheses the worker records a standalone statement, direct return, assignment to a simple local, argument or other expression. A discarded result takes precedence over the operation label. A graph block shows a recorded call only when the file, source digest and argument byte offset match the occurrence. A source selector such as the first argument of `filter_input` cannot supply this link. Assignment targets stay in the private revision. Earlier reports can lack these details until the next review.

Review version 9 merges the short-name match and the resolved wrapper at the same relative path and byte offset. Each call contributes once to the count under the qualified project name, including calls beyond the link limit. The displayed token keeps its source spelling. The first ID remains canonical. A second ID issued by the previous projection is accepted for source links and note submissions, subject to the same owner, scope and digest checks. IDs of later calls can have gaps. An inconclusive declaration retains the unresolved label. The model sees the merged catalog.

The optional model reviews up to four distinct control patterns within the existing 16-record limit. A pattern contains a fixed shape and operation code. No source spelling, argument text or file path is included. The model may confirm the recorded origin and role or abstain. Results are stored per pattern on matching calls. Invalid responses preserve static evidence. The broker and installed Windows connector must share the new protocol with the worker.

Studio and the input map display the saved pattern review beside each matching call. A marker looks up its recorded control ID across the whole revision catalog, independent of the current page. These results stay separate from the model's marker guidance. Pending Studio pages reuse the review status poll and replace labels by control ID, preserving the graph and note form. A pending standalone input map checks the existing owner-scoped status URL. Once the job finishes, the browser requests the same filtered URL and replaces only the evidence panel. It restores the focused link by URL and compensates for height changes using the visible link or first visible marker as an anchor. A failed request leaves the static links available with a retry button. Disabled and finished reports skip polling. Displaying a result requires no additional inference.

### Reader navigation and preliminary checks

Studio keeps the current selection, filters and pages in ordinary links. A same-revision GET replaces the work area and adds a history entry. It cancels superseded requests and ignores late model responses from detached panels. Returning through history reloads the owner-checked HTML and restores panel offsets. Per-tab session storage holds panel positions, fold and wrap settings and a return position for each input map filter and page. Unsaved fields live only in the current reader document, keyed by scope and anchor. Leaving the document requires saving a note to retain its text.

At desktop widths the desk fills the available viewport. The source pane centers the highlighted line and pages beyond 201 lines. The single navigator and inspector allow overflow when their contents exceed the available height. Full width hides both. Small screens use the stacked layout. Input map links select the exact marker in Studio. Exact source also shows a separate 21-line context window.

Review version 6 adds a function inventory under `inputs.controls` in the existing report. The input syntax walk counts recognized named calls and stores the first 512 with their source spelling, relative paths, digests and byte spans. Studio verifies the anchor against the enclosing scope for notes. The Security tab links older reports to the existing explicit review refresh. Refresh reuses the saved provider.

The preliminary check recognizes an input filter, a direct first argument or the same variable in a simple next statement. It distinguishes default or raw reads, unknown configuration, possible validation, sanitization and encoding. The absence of a recognized check is inconclusive. A name match cannot resolve shadowing, accepted values, use of the result or output context. The selected model picks a follow-up from choices constrained by that observation, in the existing batch. The host helper, broker and worker share this vocabulary. PHP, paths, keys and call spelling stay local.

### Open files in Source

`studio.js` keeps one tab for each file: its path, its last URL and its view state (scroll positions, wrap, selected variable). The list is in the session storage of the browser tab, separate for each revision. The server gives only the path, in `data-path` of `.source-tabs`. A tab opens its URL through the normal navigation, so each request still passes the owner and digest checks. Another place in an open file changes the URL of its tab. If the URL of a tab fails, for example because a new scan removed the finding, the tab is removed.

### Default review workspace

Acceptance requires the home page to open Studio, preserve owner-only management and offer a persistent low-glare palette. An owned cross-directory fixture must show an indexed call count, separate unknown targets and a drill-down to the exact call. Each guided step must select the matching source and explain the link or identify missing evidence. Saving a note must retain the workspace selection. While a selected model is held, the owner must be able to read static results, a stranger must be denied and model failure must preserve the static report. Classic uploads remain compatible.

The same workspace serves `/`, `/studio` and the saved revision list. The previous upload form remains at `/classic`. The browser stores the theme locally. The note form includes the effective marker, scope or flow position even when the URL omitted it. The server resolves anchors from the private index or input map and verifies the source again before storing the note.

Flow uses the saved lead, step, scope, path and indexed instruction span. A seven-line window puts the instruction beside its reason. If no path matches the selected input line or scope, the first available path has an explicit notice. Matrix groups recorded calls by caller and unique destination directory in six-row and six-column pages, with an extra column for ambiguous or missing targets. Drill-down reads 24 sites per page. Counts describe recorded sites and say nothing about runtime frequency.

A compact upload stages pending model metadata in the private report. After publication, a separate low-priority RQ job runs against that report's digest with a 180-second budget. The cloud broker checks the selected model ID before sending summaries. Installation checks ownership, the unchanged report and quota under the store lock. Failure leaves the static revision readable. The browser polls the owner-only status endpoint and refreshes the input list and model panel without replacing the source or note editor. A running review can still delay later jobs on a shared worker.

### Studio rendering experiment

Acceptance requires one owned upload to support three interchangeable views. An input selection should highlight exact bytes within several numbered lines, a branch should group instructions into a block with separate labeled successors, and a resolved call should open its neighbor with a link back to the recorded call site. Source and selected scope must stay aligned across views. Older indexes without block data need an explicit limitation. A compact upload must omit prebuilt diagrams while preserving the same static analysis and owner isolation. Classic uploads must still produce graphs. Measure both choices on identical generated inputs.

The original experiment introduced `/studio`. The URL retains the job ID on reload and the view and selection during navigation. A static-only sample takes the same upload path. `render_mode=studio` bypasses the two legacy rendering calls after extraction and records a private `.studio-only` marker before publication. Classic graph requests for that mode return to Studio with an explanation. Requests without a render mode default to classic. Both paths compute the legacy JSON and index before publication. Classic mode waits for selected model work and prebuilt diagrams.

The new reader uses the existing private SQLite index, plus an optional `blocks` table keyed by scope and starting instruction. Existing schema 3 readers can ignore the table. New readers check for it. A selection starts with the first model-flagged input, otherwise the first saved marker or scope. The narrowest containing declaration byte range supplies the scope. Physical line matching selects the first anchored instruction on that line, falling back to the entry block when there is no match. It cannot distinguish multiple operations on one line. The block reader loads one block and up to 12 direct successors, including labels and reasons. Preview text uses up to five distinct lines from the first 64 anchored instructions per block. Previous and next are ordered by instruction number and do not imply an edge.

The web handler verifies owner and file digest before reading excerpts. Source shows up to 201 numbered lines, with clipping at 720 bytes per line. The original anchor remains available separately. Highlight colors provide reading cues only. Calls uses 24 indexed rows per direction and keeps unresolved and ambiguous calls separate from confirmed targets. Each view reads the bounded review report and hashes the selected file. No view constructs the full instruction or control-flow model on request. Older indexes without the block projection retain source and call navigation. A missing index uses the existing Explore preparation path.

### Automatic review and cross-file evidence

An upload should publish review leads with links to both original endpoints. Cross-file evidence connects a recorded direct call's positional value arguments to its callee parameters and connects returned values to the matching call result. Each transfer needs a unique source target, compatible compiled instructions, and digest-backed source anchors. Dynamic dispatch, references, and unsupported call frames remain explicit coverage limits.

A model could infer relationships from full source files, but that design gives it authority over endpoints and requires handling untrusted source text in the prompt. The workbench instead gives a local model a bounded set of structural facts for already established paths. The model supplies review guidance for existing lead IDs. The saved evidence owns the displayed file, line, and range.

The analyzer uses the existing reaching-definitions model for supported local values. It adds operand roles only to direct calls with a single verified source site and a non-nested VLD call frame. Arguments reach the corresponding by-value parameters. A return reached through an argument goes back to that argument's call frame. The trace limits call depth to four frames and evidence paths to 24 steps.

The optional model serves a Unix socket in a volume shared with the worker. Both containers have networking disabled. The model has the socket and GGUF mounts. The worker gives it at most eight lead IDs and an operation sequence with no source text, source names, paths, or project metadata. It accepts only known lead IDs and review-focus values. A missing model or invalid response leaves the deterministic flow evidence available.

Acceptance requires an ordinary queued upload to publish a cross-file lead, a model result, and a notification with both digest-verified links. Benign fixtures must cover argument and return transfers, ambiguous targets, and two callers that pass different values.

### Static method tracing and coverage

Call resolution and value tracing have separate evidence requirements. The tracer can reuse a resolved public static method when VLD provides both a literal class and method name. The qualified pair must match the resolved declaration on the same source line. Argument and return matching use the same positional frame as standalone calls. Existing revisions recover missing argument syntax from the digest-checked source.

Explore reports request-related global references independently from candidate paths. The page also reports how many resolved cross-file call sites qualified for value tracing. An owned fixture must show a known request reference and distinct source and sink links through a static method. A dynamic or named call can leave a request reference visible while producing no supported transfer.

### Input map and selected review model

**Acceptance for input triage.** On an owned PHP upload with zero flow leads, Explore should point directly to potential inputs. Literal HTTP header keys in `$_SERVER`, `filter_input(INPUT_SERVER, …)` and single-argument `getenv` should have exact source links. A process variable must remain distinct from a possible HTTP header. An operator should be able to isolate model flags, see how many markers were reviewed, and distinguish a matching compiled global read on the same file and line from a source-only observation. Model-selected checks must run locally against digest-matched bytes. No uploaded PHP is executed. Provider outages and static-only uploads must retain the input map.

An input map should open at a verified PHP source location even when the value tracer has zero leads. It records syntax evidence for direct globals, headers, raw request bodies, input filters, and selected WordPress entry registrations. A syntax marker identifies where to inspect. It does not establish runtime reachability or the trustworthiness of a value.

The upload selects static analysis only, the local model, or an enabled external provider. The queue carries the provider ID into the revision. An isolated broker accepts bounded structural facts over a private Unix socket. Codex uses the signed-in host connection above. The optional Claude overlay enables network egress and credentials for the legacy Claude adapter. The worker receives neither account credentials nor network access.

The model can flag existing input records and select an anchor or syntax check. The response schema requires a key for every supplied record and lists valid focus and check choices for that record type. The worker validates the response and verifies saved source bytes or independently reparses the anchor against the recorded syntax marker. Acceptance requires zero-lead input records to reach the configured reviewer, verified source navigation, safe rejection of invented IDs, and upload and resubmit requests that use the selected provider.

Review version 9 retains counts for all supported input categories and up to 512 source links. The first marker of a new category displaces the last duplicate when the list is full. IDs follow discovery order and can have gaps. The model sample takes one per category before filling remaining slots, keeping a header when more than eight categories appear. The model receives a category, rule and handling label with each batch-local input ID. The worker groups its checks by relative path and digest. Syntax checks share one fresh parse per file and require an exact category, rule and span match. A stale digest leaves checks unavailable.

For direct request globals, the worker reuses the coverage pass over VLD `FETCH_R` and `FETCH_IS` instructions. A compiled match requires the same global, relative file and physical line. Multiple reads on one line may share this evidence. This check cannot establish an array key or branch execution. Function-based header markers use syntax alone. A header-shaped environment key is only a hint because server configuration determines who sets it. The model does not see header names, literal values or the compiled source location.

### Large-project exploration

The primary revision view should let an analyst search by path or scope name, select a scope, then follow its callers and callees with the original file and line visible. A bounded page of related calls must stay readable without zoom. A local pin list keeps locations from different files together. A source link must still verify the stored byte range and file digest.

Three layouts were considered. A whole-project canvas can draw more nodes through virtualization, but dense edges and labels still compete for space. A file-only dependency map is easier to scan, but it hides individual call sites and combines unrelated scopes. The explorer uses a focused, three-column relationship view. Each step has a path and call-site link, and the next selection fetches another bounded neighborhood. The existing line, route, and aggregate graphs remain available from the explorer.

The worker derives a private SQLite index from the saved instruction and review models. Flask queries at most 24 scope results and 24 call sites in each direction without loading the whole instruction model. The index stores source offsets as integers and compresses each review packet independently. Previous revisions can prepare the index through an owner-approved worker job. The job builds the projection in a private staging directory, then rechecks owner and quota before publishing the index. A resolved call represents a named call relationship. Data flow across that call requires separate evidence.

Review leads use modeled local definition-to-use links from a direct request-global read to `ECHO` in one scope. The explorer shows the file and line at each endpoint and labels the results as potential issues. A selected-scope review packet carries bounded, digest-backed evidence to a model of the analyst's choice, with source excerpts available as a separate download. The analyst can import a structured suggestion with two verified anchors. The workbench labels the imported text as model-suggested and stores it as a revision note. Both operations are explicit and the workbench makes no model service requests.

Acceptance requires navigation and a visible review lead on an owned multi-file fixture, an indexed view of a large saved revision with bounded pages, byte-verified source links, and rejection of suggestions with invalid or stale anchors. A second session must be denied access to the explorer, source evidence, review packets, and write actions.

### Existing architecture

- Use PHP syntax-check mode as the execution guard. The PHP manual specifies that lint compiles without executing the script. Missing VLD then produces an unusable listing and an explicit failure. Both legacy VLD callers now share the same guarded invocation. [PHP CLI manual](https://www.php.net/manual/en/features.commandline.options.php)
- Fix one reference toolchain first. Both image recipes pin a Debian Bookworm Python base digest, the signed Debian archive date, the Python dependency versions, and VLD source revision `2fdbd878ff83c7181910e7789d4a6ffcb68fb254`. Retain VLD branch output for compatibility. Inventory comparison measures runtime versions and source bytes across independent builds. [VLD changelog](https://pecl.php.net/package-changelog.php?package=vld)
- Replace five threads updating shared IDs and JSON with one ordered per-project pass. This preserves the existing navigation format, makes file exceptions reach RQ, and avoids repeated read/modify/write of an expanding aggregate. Large-project performance needs measurement before reintroducing intra-project parallelism.
- Use Tree-sitter 0.25.2 and its PHP grammar 0.25.2 for exact source spans. The parser recovered qualified namespaces, original identifier spelling, class receivers, closures, calls, and mixed HTML on all six source fixtures. Use zero-based half-open byte offsets and one-based lines. VLD instruction spans cover the reported source line when it exists. Synthetic or missing positions have no byte span. [Tree-sitter Node reference](https://tree-sitter.github.io/py-tree-sitter/classes/tree_sitter.Node.html) · [PHP grammar release](https://pypi.org/project/tree-sitter-php/0.25.2/)
- Keep graph ordinals and the existing JSON readers. The adapter links a source row only when its calls agree on one resolved target. The graph page lists each call outcome with a reason. Numeric scope IDs keep same-named declarations separate in Graphviz. Existing manual overlays retain their historical node IDs.
- Derive basic-block leaders and successors from verified opcode formats. VLD's branch summary can repeat targets or group separate returns, so the builder does not treat it as a block table. A backward edge keeps its truth or jump kind. Unknown transfers stop block construction at that instruction and carry a reason. Source navigation checks the stored digest before displaying original bytes. [Pinned Zend VM handlers](https://github.com/php/php-src/blob/php-8.2.36/Zend/zend_vm_def.h)
- Use a bounded local reaching-definitions analysis over verified normal successors. The model joins alternatives at branches, replaces overwritten definitions, and stops propagation when effects are unknown. Slices follow the resulting local def/use edges. The comparison pairs unique named scopes by relative path, kind, and PHP lookup name, then reports scope-byte and opcode changes independently.
- Review notes use the revision-store lock and an atomic file replacement. The owner and source digest are checked for the selected anchor. A repeated note ID with the same content can be retried. The notes file has a per-revision quota and counts toward owner and deployment storage.

### Vulnerability findings

Data flow. `backend.extract_files` calls `explorer_artifacts.write_explorer_artifacts` before the owner marker is published. After the review leads it calls `write_findings`, which reads each source in `instructions["sources"]` through `input_inventory.source_bytes` (digest verified; a mismatch is skipped and counted) and runs `vuln_scan.run_scan`. That calls `taint_engine.scan_project`, `entry_points.discover_entry_points`, `authorization_findings`, `session_check_findings` and `annotate_findings`, then merges, counts and returns one report. `.findings.json` also records the scanned path-to-digest map, so Studio opens source through the same owner and digest check as other views. `prepare_explorer` with a refresh writes the file into its stage directory and installs it with `.review-leads.json` and the index under the revision-store lock and quota check. A scan exception is logged by exception type only and recorded as `"state":"failed"` with a limitation; the revision still publishes. Findings are not sent to any model provider.

Why AST taint beside VLD evidence. VLD opcodes anchor operations to lines but do not keep operand expressions or argument positions. The input map and flow leads therefore stop at selected request reads and resolved calls. The taint engine parses source with the pinned tree-sitter grammar to follow variables through assignments, concatenation, array writes, calls into project functions and sanitizers to a catalog of sinks. The VLD listing remains the compile-only check and the source of scope anchors.

Priority (0..100, `entry_points.priority_score`): severity high 50, medium 30, low 15; plus confidence high 25, medium 15, low 5; plus exposure unauthenticated 25, authenticated 10, possibly unauthenticated 8, possibly authenticated 4, unknown 0; minus 10 when every reaching entry has a capability guard and the path is proven.

Assumed exposure (entry-point schema 2). `_Project.reach` follows only calls with one resolved target. `assumed_reach` also follows an ambiguous method call into each candidate, up to `MAX_CANDIDATES` (3), and keeps only the functions that no proven path reaches. The limit of 3 hops applies to both.

- `annotate_findings` uses the assumed list only if no entry has a proven path to the finding. The exposure is then `possibly_unauthenticated`, `possibly_authenticated` or `unknown`, and each entry has `assumed: true`. A limitation names each guessed call.
- Guards, authorization findings, content findings and the request-read check use `reach`. An assumed path cannot change them.
- `confirm_protocol.testable_entries` skips assumed entries, so they do not start a dynamic test.
- A call that names a class outside the project, `parent::` and `$wpdb` are not followed.

Login checks that stop nobody on PHP 8 (`page_conditions.php8_open_checks`, rule `php.authz.session_check`). A check such as `if (strlen($_SESSION['alogin']) == "")` compares 0 with an empty string for a visitor without a login. PHP 7 says that they are equal. PHP 8 says that they are not, so the page is open.

1. The scan evaluates each condition with an empty session, one time with the rule of PHP 7 and one time with the rule of PHP 8. The check is open if only PHP 7 needs a session.
2. The other branch of the check must stop the page or redirect. A check that only selects a menu is not reported.
3. The scan follows the check from an included file or a called function to the page. It reports nothing if a second check that works protects the same code.
4. There is one finding for each page and check: class `missing_authorization`, CWE-862, severity and confidence high. The source is the page and the sink is the check. A page counts also when it reads no request value (`output_pages`).
5. Exposure uses the rule of PHP 8 for all pages. Thus an open check never gives **login needed**.

Stored values (engine version 6). They are followed only for a standalone application. The worker saves the project type before the scan and gives the scan the tables of the SQL file (`site_sandbox.declared_tables`). Without them, the engine does nothing new.

1. While the code builds an SQL text, each value gets the column where it stands (`analysis/stored_values.py` reads the text before the value). For a prepared statement, the engine uses the place of the placeholder.
2. At the database call, the value goes to a store with the table and the column as its key. This is the same method as for class properties, so it also works through functions.
3. A `SELECT` gives rows with these values under the column name or the alias. Pages are analyzed again when a column that they read gets a new value.
4. A value from the database is followed only for XSS. It is not written a second time.
5. There is one finding for each output and column (rule `php.xss.stored`). `stored.writes` lists the writes. The first one gives the source and the steps.

The confidence is medium at most, and low if the column cannot hold text. `reachability` and the priority belong to the page that writes, because the attacker enters there. `stored.output_reachability` belongs to the page that prints. For this value, a page counts also when it reads no request value and no file includes it (`output_pages`).

Names and rows. `vuln_scan.finding_title` makes the displayed name from the type and the saved title. The saved title does not change, because `finding_evidence.finding_key` and the digest of a PoC plan contain it. Studio, the JSON export and the SARIF message use the displayed name. `app.FindingGroups` makes the rows of the list: a type, its sink files, and the findings of a file. Rows are only a view: findings, IDs and decisions stay separate. A closed file row has no findings in the page. The URL parameter `open` holds the keys of the open file rows (at most 20), so links, reload and background refresh keep them, also without JavaScript. The filter `type` lists the files of one type, and `type` with `file` lists the findings of one file. Both lists have pages of 24.

Notices. `notices` in `.findings.json` holds what this scan left out: limits that it reached, Composer packages, data files, and files that are missing or do not compile. Studio shows only these. `limitations` also holds the general limits of the engines and stays in the JSON export.

Exports. `/studio/<filename>/findings.json` and `/studio/<filename>/findings.sarif` use the owner-only revision folder lookup. SARIF 2.1.0 carries rule IDs, CWE and class tags, sink region with byte offset and length, source as a related location, steps as a code flow and the finding ID as `codeVisualizer/v1`. It contains labels, never source lines.

Traces. A fact is one untrusted value on one array key path. A read keeps only facts whose path matches the key. A write to a literal key, or a check on it, removes only that key. Function summaries keep the key paths that a parameter uses, returns or stores, and each call binds them to its own argument. A key given as an argument is resolved at each call. Paths have at most `MAX_KEY_DEPTH` (3) keys. An unresolved key matches any key, so the engine keeps the flow.

Keys and checks (engine version 5).

- `KEYS` in a key path means the keys of an array. `array_map` with one array cleans the values and keeps this mark, so a printed key is still a flow.
- `fixed_items` finds a list that is a literal array, a class constant or a variable with one write that always runs first. `ex_foreach` then runs the body once for each item, with the literal as the key. The product of nested loops is at most `MAX_LOOP_ROUNDS` (16). If the body can jump out of a round, the state before the round stays possible.
- `check_of` finds project functions that only return a check. `guard_sets` uses the result at the call. If a call has several targets, it uses only what every target checks.
- `open_callbacks` marks each callback in `vuln_rules.CALLBACK_ARGUMENTS` as open. The engine then also reports its traces with an unknown key.

Boundaries. `$this->p` and static property writes from any method, constructor argument or setter feed a per-class summary read by every method of that class and its project subclasses. This is a may-analysis per class, not per instance, so property flows are at most medium confidence. Within one method a direct property assignment is a strong update for later reads. `$obj->p` and `$this->other->p` are unsupported. Unknown non-project functions do not propagate taint. `$var = new Name` in the same scope gives the receiver class. Another ambiguous method or function call is followed into each project declaration of that name, up to `MAX_CANDIDATES` (3). The assumed target travels through call summaries, the finding has low confidence, and a proven flow with the same ID replaces it. Guards are simple and sanitizers are context-insensitive. WordPress hooks are not followed as data flow. Findings are leads for review, not proof of exploitability.

### Project validator reviews

Order. `backend.resubmit_file` queues `validator_review.review_validators` (queue `low`, job `validators-<hash>`) when the upload selects a Claude provider. The job reviews at most 20 candidates, saves each review, scans again and installs the new `.findings.json`. Then it starts the summary and triage. If the review fails, the current findings stay and the next jobs still start. The model never runs in the engine.

Contract. One bundle holds one function, its project callees and at most 5 call sites. It goes to the broker at `POST /validator/<provider>`. The answer has a kind (`returns_clean`, `true_if_safe`, `false_if_safe`, `exits_if_unsafe`, `not_a_validator`), one parameter index, attack classes, confidence, gaps, reasons and evidence. The accounts service, the broker and the worker each validate it with `validator_protocol.parse_review`. The bundle goes to Anthropic under the owner's Claude plan, as in triage.

Use. `validator_protocol.usable` accepts only high confidence, an empty gap list and no rejection. The engine then compares the digest. The digest covers the function and every project function that it can call. An ambiguous call needs a review for each candidate.

Second pass. `run_scan(..., reviews=[...])` marks a fact with the reviewed function and its classes. It does not drop the fact. A finding moves to `suppressed` only if every trace to it has a mark for its class. The mark ends when:

- a function decodes, replaces or deletes text;
- the variable has a second name (reference, `global`, `$GLOBALS`);
- the scope writes to unknown variables (`extract`, `$$name`);
- a jump or an exception can skip the validator.

Without the `reviews` argument, the output is the same as before. `scan.py` has no reviews.

Storage. `.validators.json` holds the job state and the reviews. Writes use the revision lock, owner check, quota and expected digests. The routes are `/studio/<file>/validators`, `/validators/review`, `/validators/reject` and `/validators/status`. A POST needs the owner and the request token. A validator review, triage, summary and dynamic test of one revision exclude each other. Finding IDs do not change, so saved triage, tests and QA decisions stay with their findings.

Prompt injection. Code and comments are untrusted data. The prompt states this, the tools are read-only, and the answer has a fixed schema. A hostile comment can still influence a review. Thus a suppressed finding stays visible in its group and in the exports, and the owner can reject the review.

### Dynamic hook registrations

Many plugins register handlers from tables, for example `foreach ( self::$actions as $action => $data ) self::register( $action, … )`. The hook name is then `$prefix . 'nopriv_' . $action` and the callback is a singleton from `call_user_func( array( $class, 'getInstance' ) )`. Before this change, `entry_points._register` accepted only literal hook names or a literal `wp_ajax_` prefix, so these handlers were invisible to the authorization rules and to reachability.

`hook_values.Evaluator` is a bounded constant evaluator over the tree-sitter AST. It is used only when the hook name is not a literal or the callback is unresolved. It is context-sensitive: each project call site of the enclosing function, up to 3 caller levels, and each iteration of an enclosing `foreach` over a literal array is a separate frame. Hook, callback and enclosing guards are evaluated in the same frame. This keeps an action paired with its handler and lets `if ( $nopriv )` or an earlier `if ( … ) return;` drop a registration when the guard is literally false. Values come from literals, local assignments (last straight-line assignment plus branch assignments whose guards can hold), parameters, class constants, `define()`, properties (defaults and literal assignments across the class, its parents and project subclasses), `new`, `call_user_func` and the `return` expressions of project functions and static methods. Bounds: 16 values per expression, 32 frames, 24 callers per function, 64 array items. Anything outside these rules or bounds is unknown, and the previous diagnostic is kept.

Each evaluated entry carries `inference` (hook and callback expressions, whether the handler was evaluated, whether some contexts were unknown). Authorization findings name the evaluated hook and its source expression in the registration step. A property declared without a default is treated as a placeholder filled by the hierarchy, so its implicit null is not combined with assigned values. Limits: runtime values (`get_option`, request data), properties of other objects, and guards other than simple literal conditions are not evaluated. A registration under another runtime condition may still be listed.

### Protected post content

`content_exposure.content_findings` runs after the authorization pass in `vuln_scan.run_scan` and emits findings with the same schema (class `protected_content_exposure`, rule `php.content.<entry kind>`, CWE-862, matching the CVE-2025-7956 advisory). It considers only entries with `unauthenticated: true` of kind `wp_ajax_nopriv`, `admin_post_nopriv` or `rest_route`, and skips entries with a capability or logged-in guard.

Call graph. The authorization rules keep the 3-hop graph from `entry_points._Project.reach`. This rule needs more depth: in Ajax Search Lite the content query sits 4 calls from the handler, behind a constructor and an overridden method. `_Graph` adds, per function, `new C(…)` → the nearest `__construct` in C's lineage, `$x->m()` when `$x = new C` in the same function, and `$this`/`self`/`static`/`parent` calls → the nearest definition in the lineage plus project subclass overrides. Class lineage and subclasses come from `hook_values.Evaluator`. Bounds: 6 hops, 400 functions per entry.

Reads and protections. A read is a `$wpdb` `get_results`/`get_row`/`get_col`/`get_var` in a function whose string literals mention `post_content`, `get_post_field('post_content', …)` or a `->post_content` read. Template tags such as `get_the_content` check passwords themselves, so they are not reads. A protection anywhere on the tree suppresses the finding: `post_password_required()`, a `->post_password` read, a literal `'has_password' => false` passed straight to `get_posts`/`WP_Query`, or a SQL string restricting `post_password` outside any condition. Order between protection and read is not modelled. One finding is emitted per entry, for its strongest read (query, then field, then property, then fewest hops).

Setting-selected reads. `_path_default` checks each call on the chain from handler to read, and the read itself, for a controlling condition (`_guard_of`). It evaluates the condition with `_Defaults`. Every call site from the parent to the child is considered (`_Graph.call_sites`). A step is off by default only when all of them are guarded off and no other reached unit calls the child. `_Defaults` also resolves `$this->m('k')`, `self::m('k')` and `static::m('k')` when `m` returns an element indexed by its first parameter, and it prefers key sites in that class. Any off-by-default step makes the finding low/low with `read_path: disabled`. Otherwise `read_path` is `enabled` or `unknown`, and severity follows the password filter as before.

Conditional filters. When the only protection is a SQL filter inside `if`/`else`/ternary, the controlling condition is evaluated from literal defaults by `_Defaults`. Array keys are indexed across the project from `$x['k'] = expr` assignments and `'k' => expr` array pairs. Computed assignments win over literal pairs, because a settings mapping overrides a query's literal defaults. All candidates must agree. Supported: literals, `!`, `empty()`, `==`/`!=`/`===`/`!==` and key lookups, up to 4 levels. The finding records the condition and every default it used as steps. Results: filter skipped by default → medium/medium; applied by default → low/low, since only an administrator setting exposes content; unknown → medium/low; no filter at all → medium, with low confidence for property reads. The key index is name-based. An unrelated array with the same key in another file usually makes the default unknown, because disagreeing values become unknown. If that unrelated array is the only literal for the key, it is taken as the default, and the finding's steps show which line was used.

### Model lists of the connected accounts

Acceptance: the model lists offer each model that the connected subscription can use, and no fixed model names. A model outside the plan is not offered.

- **Source of the list.** Codex: `codex debug models`, entries with visibility `list`. OpenAI selects these for the account. Claude: the reply of Claude Code to an `initialize` control request. Neither makes a model request.
- **Access check.** Claude Code also lists models that need usage credits. `connect_claude.check_access` sends one minimal request for each model. Only "requires usage credits", 403 and 404 remove a model. A usage limit or an outage does not.
- **Saved results.** The results are in the account's marker file (`~/.studio-claude`). A restart does not repeat them. **Disconnect** deletes them, so **Connect** checks again, for example after a plan change.
- **Refresh.** The `accounts` service reads the lists again each hour and checks only new models. A failure keeps the last list.
- **Protocol.** One socket serves each account. `status` returns `[{"id", "label"}]`, and the broker's `/providers` returns that list for each provider. Each request names its model. The broker answers 409 for a model that is not in the list.
- **Choice.** The value in a form is `provider:model`. Revisions save the provider and the model separately. The first model, the current Sonnet, is the default for Claude.
- **Old revisions.** The broker accepts the former provider name `claude_code_opus` and serves it from the same account.
- **CLI version.** Claude Code hides a model that needs a newer CLI. Update the pinned version in `docker/Dockerfile.prod` to get it.

### Claude Code provider and AI finding triage

Data path. The worker (`finding_triage.triage_findings`, queue `low`, job `triage-<hash>`) builds one bundle per finding with `triage_bundle.bundle_factory` (one project parse for the job), and posts it over `CODEVISOR_CLOUD_SOCKET` to the broker `POST /triage/claude_code` with `X-Codevisor-Model`. The broker (no network) validates the bundle and forwards it through `codevisor/review/claude_link.py` to the host via a `docker exec` stream. `codevisor/review/connect_claude.py` on the host writes the bundle to a temporary directory and runs `claude -p` with only the bundle MCP tools served by `codevisor/review/triage_tools.py`. The helper returns a JSON verdict. The broker relays it. The worker validates it again with `parse_verdict` against the bundle (finding id, enumerations, text limits, evidence path and line range inside the bundle files) and stores it. A failed validation, a 502 or a timeout fails only that finding.

What leaves the machine. The bundle for the finding being checked: its record, the text of the files selected for it (whole files when small, line windows otherwise, up to 4 MiB), functions, call edges, guards and entry points, plus whatever the model reads through the tools. This is sent to Anthropic under the owner's Claude plan. Nothing is sent unless the owner selects Claude for the upload or presses a check button. Authentication is the host's Claude Code sign-in only. API keys and cloud-provider variables are removed from the helper's environment.

Isolation of the CLI run: `--setting-sources ""`, `--tools ""` (no built-in tools), `--strict-mcp-config` with a single generated config, an explicit `allowedTools` list of the nine bundle tools, `--permission-mode dontAsk`, `--no-session-persistence`, `--disable-slash-commands`, a scrubbed environment (`ANTHROPIC_*`, `CLAUDE_CODE_*` and `CODEVISOR_*` removed) and a temporary working directory that holds nothing else. The CLI itself could not be isolated from built-in plugins or managed policy settings on the host, which still load.

Limits. 20 tool calls and 240 s per finding, a 270 s broker handler, 32 KiB response, 4 MiB bundle, 20 findings per default run and 100 for the remaining findings. One triage job per revision, one finding at a time.

Prompt injection. File contents, comments, strings and tool output are untrusted. The system prompt tells the model to ignore instructions in them, the tools are read-only and scoped to the bundle, and the answer is a fixed schema validated by the worker. Evidence must cite lines inside the bundle. A hostile comment can still bias a verdict, so the UI labels it an AI assessment, not proof, and never suppresses a finding or hides it from exports.

Storage. `.findings-triage.json` (schema 1) holds a job record and per-finding `{state, verdict, model, duration_ms, tool_calls, error_code, updated}`. Each save goes through `RevisionStore.install_explorer_artifacts` (lock, owner check, quota) and is refused when `.findings.json` changed, which stops the job as `stale`. Verdicts stay attached to finding ids when a refresh recomputes the report. A 409 from the broker (model changed) stops the job as `model_changed`.

Ranking. Check first lists up to five: likely real (AI confidence high to low, then priority), then needs human, then unreviewed by priority. Likely false alarms are excluded and sit in a collapsed section. The AI filter (`real`, `human`, `untriaged`, `skip`) composes with the other filters. Evidence links use `at=e<N>` and re-verify the saved digest and line range.

### Dynamic confirmation

Boundary. Analysis of submitted files stays compile-only. The uploaded plugin runs only in a per-run sandbox that the Compose `sandbox` service (`codevisor/sandbox/connect_confirm.py`) creates through the Docker CLI. It is the only service that mounts the Docker socket, which gives it control of Docker Desktop. It runs as uid 10001 with only the root group (the socket is `root:root 0660`), all capabilities dropped, a read-only root and `network_mode: none`. It reads uploads from the `revisions` volume read-only, writes evidence to `./confirmations` and takes requests only from the broker, over a Unix socket on the `confirm-socket` volume (`codevisor/sandbox/confirm_link.py`). The broker mounts that volume read-only and has no network. The worker keeps `network_mode: none` and never receives Docker access. `codevisor/sandbox/confirm_protocol.py` is the shared contract: spec schema and validation, run request, result and reason codes, and limits. The socket validates each run request before the helper sees it and each result before it is returned. No host program, launcher or scheduled task is involved.

Data path. When triage finishes `done`, `finding_triage` queues `finding_confirm.confirm_findings` on `low`. The job picks findings triaged `likely_true_positive` or `needs_human` that pass `is_testable`, highest priority first, up to 5. For each finding it:
1. Checks the retained upload against `.upload.json`, written at intake with the SHA-256.
2. Builds the triage bundle.
3. Asks `POST /spec/<provider>`, where Claude fills `spec_schema()` using the read-only bundle tools.
4. Validates the spec locally.
5. Sends `POST /confirm/run`.

The helper:
1. Revalidates the request.
2. Reads the archive with `docker exec <worker> cat` and refuses a digest mismatch.
3. Finds the plugin root and its headers with `confirm_plugin`.
4. Resolves dependencies from `inputs/dependencies/`.
5. Chooses WordPress and PHP and builds or reuses the images (`confirm_environment`).
6. Runs `confirm_harness.run_test` inside a `confirm_sandbox.Sandbox`.
7. Writes the evidence.

A rejected spec, or a `compare_silent` result, goes back to Claude as a correctable reason. Each job allows 4 attempts. Results are installed after each finding through `RevisionStore.install_explorer_artifacts` as `.findings-confirm.json`, pinned to `.findings.json`. A changed report stops the job as `stale`.

Docker host. The sandbox network uses the gateway mode `isolated`, so the host has no address on it. Docker Engine 28.0 added this mode. Version 27 refuses it, and an older version ignores it without an error. Thus the service reads the network after it creates it. If the network has a gateway, the run stops before a container starts, with a message to update Docker. `docker exec` and the relay do not use this path, so tests, **Open site** and PoC runs work as before.

Sandbox. Each run gets an `--internal` network and three containers labelled `codevisor.confirm=<run>`:
- MariaDB 11.4, with the general log in tmpfs.
- WordPress, derived from the official `wordpress:<line>-php<ver>-apache` image, with WP-CLI and `wp core verify-checksums` at build time.
- The stdlib runner, which sends requests and is the listener `cvm-listener`.

All three run with `--read-only`, tmpfs for writable paths, `--cap-drop ALL` plus a measured minimum (WordPress: CHOWN, DAC_OVERRIDE, FOWNER, SETUID; MariaDB: SETUID, SETGID), `no-new-privileges`, and memory, CPU and pid limits. There are no published ports and no host mounts: files are streamed in through `docker exec`. Before the plugin is used, the runner and the WordPress container both try outbound TCP and DNS, and any success aborts the run. Teardown removes everything by label in `finally`, and the helper sweeps stale labels at start. Images are built on the host before the sandbox exists, the only moment with network.

Harness and oracles. Templates build the request:
- `wp_ajax` and `admin_post`: POST, with the action set by the template.
- `rest_route`: through `?rest_route=` or `/wp-json`.
- `shortcode_render`: creates posts, then GETs their permalinks.

The harness also:
- Computes cookies and nonces for the chosen role's session through `wp eval`, with data passed on stdin, never interpolated.
- Applies fixtures from a fixed menu.
- Sends a control request without the marker, the marker request and, for differential tests, the compare role's request. State-change tests send no such control (see below).

Oracles are pure functions in `codevisor/sandbox/confirm_oracles.py`:
- `differential_content`
- `state_change`
- `query_log` (an SQL lexer over the general log)
- `html_marker`
- `listener`
- `file_read`
- `file_write`
- `unserialize` (an autoloader probe in a must-use plugin)
- `redirect`

Markers are inert: tokens, custom elements, a quote with a comment, internal URLs, scratch paths and serialized probe classes. Templates never delete data or run commands. The model never decides the outcome.

Evidence. Evidence is written to `confirmations/<revision>/<finding>/<UTC>-<run8>/`:
- `summary.json`
- `environment.json` (versions, image IDs and digests, header sources, dependencies, egress result)
- `spec.json`
- `fixtures.json`
- `requests/NN-<label>.json` (cookie values redacted, bodies truncated)
- `oracle.json`
- `logs/`

The same folder level also holds `confirmations/<revision>/index.json`, which lists each run. Each start of a standalone application is also in this list, with `finding` set to `site` and `result` set to `open` or `failed`. Studio shows the compact result, the versions, observations, the spec summary, rejections and the evidence path. SARIF adds `properties["codevisor/confirmation"]`. No result hides a finding.

### Downloadable proof of concept

A confirmed finding can give one Python file that repeats the test against a target that the operator is authorised to test.

- **No generated code.** The file is `poc_script.py`, a fixed and reviewed library, plus one data literal, the plan. No model writes a plan or code. This keeps the decision in the [roadmap](ROADMAP.md#alternatives-considered) against scripts that a model edits.
- **Plan.** `finding_poc.build_poc` makes the plan from the saved spec and transcript. It has the login steps, the request with placeholders, the check and the preconditions. The WordPress login and the login of a standalone application use the same step format.
- **Untrusted data.** The plan comes from uploaded code. `poc_plan.render` writes it as an ASCII-only Python literal, and nowhere else in the file.
- **Checks.** The script decides only from HTTP answers: `html_marker`, `redirect`, `file_read` and `differential_content`. A control request with other values goes first. For `differential_content` it finds a page that repeats its input.
- **Safe defaults.** The script needs `--target`, sends requests only to that address and follows no redirect. It asks before requests that can change data. It reads a password only from `POC_PASSWORD` or a prompt.
- **Run in sandbox.** Studio sends the plan of the generated file, not its code. The broker and the sandbox service validate it, and the service renders the file itself. The file runs in a new container on the internal network of the kept sandbox: no capability, mount or published port, 60 seconds. The container is removed after each run.
- **Nonce from a page.** After a confirmed test, the harness looks for the exact nonce of the session in pages of the sandbox: the start page, fixture posts, admin pages and one post for each shortcode of the plugin. It sends at most 25 GET requests and skips links with an action or a nonce. The plan stores where the nonce is, never its value. The script reads a new nonce there. `--token-page` gives another page.
- **Script editor.** The operator can edit the full file in Studio and run it. This is operator code: no model writes it, and it runs only in the same locked container, never in a CodeVisor service. The state of such a run is "finished" with an exit code. It is never "reproduced", and a saved edit removes the "Verified" badge. Limits: 64 KiB of script, 60 seconds, the last 2 MiB of each output stream.
- **Script for any finding.** Each finding has the editor, also without a confirmed test. The editor then starts with `poc_starter.py`. `finding_poc.starter_script` fills in the page and the field of the source as a first guess, as ASCII-only literals. Such a run request has no plan and must carry the script. The script is saved for that finding in `.findings-pocs.json`. It stays when a later test confirms the finding, and the editor then shows a notice.
- **Sandbox of an editor run.** The editor uses the open sandbox of the finding's own test. Without one, it uses the project sandbox from **Start sandbox** (standalone applications only).
- **Request list.** `script_recorder.py` runs in the script container around the script. It patches `http.client`, which `urllib` and `requests` both use, and notes each request and its answer. The script does not change, and its errors look as if it ran alone. The notes go through stderr between random marks, and `run_script` takes them out of the output. Limits: 25 requests, 16 KiB of a request body, 200 KiB of an answer, 384 KiB together, 96 KiB in the saved last run. The notes come from a container that runs the operator's script, so `poc_plan.clean_requests` checks and cuts them, and the page shows them as text only. They can hold passwords and session cookies of the sandbox.
- **Site address.** In the script container the site is `http://wp/`. `script_recorder.py` also sends connections for `cvm-<run>.localhost` to it, with any port. Thus an address copied from the browser works. The `Host` header does not change.
- **Send again.** The operator can change a request of the list and send it. `finding_poc.request_script` checks the parts and writes a small script, which runs as each other script does. The target is always the application of the sandbox. Nothing is saved.
- **Libraries.** The runner image has `requests` with fixed versions and hashes. The sandbox has no internet, so a script cannot install more.
- **Own tests.** A test for a bug that the scan did not report has no finding. `sandbox/operator_tests.py` saves its name, place, script, last run and result in `.operator-tests.json`. It uses the same editor, run request and sandbox as above, but only the project sandbox. The result (vulnerable, not vulnerable or unclear) comes from the operator and is shown as "Operator". It never becomes a CodeVisor result, and it is not in the JSON and SARIF files. The result holds the SHA-256 of its script, so a later edit shows "Script changed". Limits: 30 tests and 8 MiB for each project. A new upload does not take the tests over.
- **Floating script window.** `web/static/script_window.js` shows the editor page in a frame outside `.work`. Studio replaces only `.work` between its views, so the script, its undo history and a run continue. After a full page load (Notes, a form), the window opens again from `sessionStorage`. Unsaved text is in `localStorage` of the browser until **Save**, **Reset** or **Discard**. The finding panel is not modal while the window is open, because a modal panel blocks the window.
- **Reach of a script.** It reaches the web, database, runner and relay containers of its sandbox. It does not reach the internet or the Docker host. Uploaded code in the sandbox has the same reach.
- **Results stay separate.** A run is an "Operator run" and never changes the result of the finding. "Verified in the sandbox" needs the SHA-256 of the file that reproduced the finding. An edit changes the digest, so the badge goes away until the next run.

Studio gives a reason and no generated proof of concept for: a finding that is not confirmed, a proof that only the server sees (SQL log, listener, probe, file write, state change), a nonce that no page of the test showed, and a marker in the content of the site.

### Standalone PHP applications

These are milestones A to D of the [plan](prompts/standalone-sandbox.md). The owner can start an uploaded PHP application. Automatic tests run on its pages, without and with a login.

Flow:

1. The worker calls `site_sandbox.record_project` before it publishes a revision. `project_type.detect_project` parses the sources and does not run them. The result goes to `.project.json`. Studio detects the type of an older revision when its findings page opens.
2. The owner can change the type, the connection settings, the setup files and the login steps in the **Project settings** side sheet (`POST /studio/<file>/project`). `site_sandbox.site_plan` makes a start plan, or gives the reasons why the application cannot start.
3. `POST /studio/<file>/site/start` queues `site_sandbox.open_site`. The job sends the plan to the broker (`POST /confirm/start`). The broker sends it to the sandbox service.
4. `connect_confirm.Helper.start` checks the archive digest and starts a `StandaloneSandbox`. The state goes to `.site-sandbox.json`.
5. **End** removes the sandbox. A new start ends the earlier sandbox of the same revision first.

Containers. `BaseSandbox` has the network, runner, relay, egress check and cleanup that both sandboxes use.

- `web` (`docker/confirm/Dockerfile.app`: Apache, PHP, `mysqli`, `pdo_mysql`, `gd`, `mbstring`) shares the network of `db` and its socket folder. Thus `localhost`, `127.0.0.1` and a custom host name work, and the application's files do not change.
- The socket folder is a labelled volume in memory. `web` mounts it read-only. No host folder is mounted.
- All containers have a read-only root, no capabilities except `SETUID` and `SETGID`, and limits for memory and processes. Only the relay publishes a port, on `127.0.0.1`.
- A file next to the web root is copied only if the code reads it. Without a URL folder it stays outside the folder that Apache serves. With a URL folder it goes next to that folder, below `html/`, so that `..` from the web root reaches it. A browser can then open it, as on a usual local server.

Setup files. The owner can add at most 3 text files, 64 KiB together, for example the configuration file that an installer writes.

- They are saved in `.project.json`. `site_plan` puts them into the start plan, so **Start sandbox** and each dynamic test use them.
- `confirm_protocol.validate_app` checks them in the worker, the broker and the sandbox service. A path must stay inside the page folder.
- `confirm_standalone.site_files` adds them to the unpacked files. A file with the same path replaces the file of the upload. The saved upload and the scan do not change.
- The record of the test and the sandbox panel name the files, because the application is then not exactly as supplied.

Saved database. An application can need an installer or an upgrade before it works, and each start makes a new database. The owner does that step once in the open sandbox and presses **Save database**.

- The sandbox service reads the database with `mariadb-dump` and the application's own account (`confirm_sandbox.dump_database`). The limits are 32 MiB and 50 seconds.
- It keeps the file in `confirmations/<revision>/saved-database/<SHA-256>.sql`. Only the new file and the one before it stay.
- `.project.json` holds the SHA-256, the size and the time. The start plan carries the SHA-256. The service compares it with the file and imports the file instead of the SQL file, with the same limits and the same confined client.
- **Use the supplied database** removes the setting.
- A confirmed test with a setup file or a saved database has the label "Confirmed with your setup", and never "Confirmed as shipped".

SQL file. It is untrusted.

- It is imported in the `db` container by a client in `--sandbox` and `--binary-mode`. This client cannot run shell commands or read other files. Local file loads are off, and server file access is limited to an empty folder.
- The limits are 32 MiB and 120 seconds. An error stops the start.
- The service then creates the account that the application expects. The harness uses a separate account with a random password.
- The SQL mode follows the server version in the header of the SQL file.
- The import session does not write to the query log. The start fails if the SQL file changed the global settings of the log.

Schema check. It runs at each start with a database, after the SQL import and before the application's files are unpacked.

1. The worker reads the SQL text of each database call (`analysis/sql_statements.py`). A variable in the place of a value becomes `1`. A variable in any other place makes the statement **not checked**. The evaluation has a step limit for each call and for the upload.
2. The start request carries the statements (`schema_check`). A start request can have 1 MiB. Other requests keep the smaller limit.
3. The sandbox service makes an empty copy of the tables in a separate database. A view becomes a table with the same column names.
4. `sandbox/schema_check.py` sends each statement as `EXPLAIN`. The account can only read and write rows of the copy. Each statement is one hexadecimal literal, so it cannot start a second statement. The limits are 2 seconds for a statement, and 60 seconds, 80 rounds and 200 additions for the check.
5. Error 1146 gives a missing table, and error 1054 gives a missing column. The check adds it to the copy and repeats. It adds a column only if its table is clear. It reports all other errors.
6. The copy and its account are removed. The query log is off during the check. The start fails if the log does not start again.

Repair. The first start always uses the supplied database. If the saved report has additions, Studio offers **Add the missing tables and columns**. The sandbox then adds tables with an `id` key and columns of nullable text. It does not change an existing table, column or row, or the application's files. A failed check does not stop a normal start. It stops a repaired start.

The report is in `.site-sandbox.json` (`schema_report`), in `schema.json` of the evidence and in Studio. Studio shows it in the **Issues** side sheet. The count on its button has the start problems, a failed start, the missing tables and columns, and the statements that a repair broke. Statements that the check could not settle are not in the count. Test results and transcripts of a finding have an optional `schema` field. `confirm_protocol.schema_label` makes the label from it.

Page tests. They check SQL injection and direct XSS in a plain PHP page. No model takes part.

1. `analysis/page_request.py` builds the request from the finding and the parsed code. It reads the conditions before the sink and adds the fields that they need. It adds the other fields that the statement uses, with neutral values. In an `INSERT` these fields get a new small number in each request (`{{NEW_VALUE}}`), because the page can refuse a value that it already stored. If a condition needs a session, the request also gets a login (see below).
2. The page is the finding's entry of kind `script`. The specification (template `script_page`) has no path. `confirm_protocol` refuses a path that leaves the upload, a specification for a different entry, and all fields that only WordPress uses.
3. The run request has the specification, the start plan (`app`) and the application's statements (`schema_check`). It can have 1 MiB. The other parts keep the 64 KiB limit.
4. The sandbox starts the application on the supplied database, without a schema check. `confirm_harness.PageRun` sends a neutral request and then the marker request.
5. If the database refuses a statement because a table or a column is missing, the harness adds only what this statement needs. It then repeats both requests with new markers. The result has the label for a repaired database.

Tests with a login. The specification has a `login`: the needed keys of `$_SESSION` and one or two plans. A plan has up to six steps with a method, a page and fields.

1. `analysis/page_conditions.py` finds the checks that stop a page, also in included files and called functions. `header()` without `exit` does not stop a page. The scan uses the same rules: code that runs only with a session shows **login needed**. A session value that a guest can get, such as a cart, does not count as a login.
2. `analysis/page_login.py` finds the page that sets the keys after it reads a password, and the page that inserts into the same table. If there is no such pair, or a CAPTCHA protects a step, the result is `login_unknown` and nothing is sent.
3. The owner can save steps in the project panel. `confirm_protocol.login_steps_problem` accepts only pages of the application and refuses real passwords. The steps of the owner run first, then the steps from the code.
4. The sandbox first sends the test without a login, on the supplied database and without a repair. If this confirms the finding, no login follows.
5. For each plan, the sandbox makes a new account with random values. It opens the page of each step, takes the hidden fields of its form and sends the step. Each plan runs one time. It runs again only after a repair of a table or column that the login needs.
6. The sandbox reads the PHP session file to see that all keys have a value. It never writes one. If no plan works, the result is `login_failed`.
7. The test then runs with the cookies of this session. If the page ends the session, the result is `login_failed` and not **Not reproduced**.

The result has an optional `access` field: the result without login, the result with login, and whose steps worked. Cookies and session ids are hidden in transcripts, logs and evidence. The generated account is shown for a kept sandbox.

SQL check (`query_accepted`). It reads two records of the database for each request: the query log, and the log of refused statements (MariaDB plugin `sql_errlog`). The query log also has statements that failed, so it is not proof alone. A result is **Confirmed** only if all these facts are true:

- The statement in the log is the statement of the finding. Its constant parts must match the code.
- The marker is outside of all strings in this statement.
- The database did not refuse this statement.
- The database also accepted the statement with a neutral value.

The harness causes a known error before and after each request. If one of these errors is not in the log, the log does not work and the test gives no result about the finding.

A page test never says **Not reproduced** if the code did not run. The reasons are `condition_unmet` (the page did not send the statement), `statement_refused` (the database refused it) and `page_crashed` (a PHP fatal error or HTTP 500). `Dockerfile.app` writes PHP fatal errors to a file, also when the page hides errors.

Findings in bundled library folders get no automatic test. The owner can start one by hand.

Passwords. `.project.json` holds the database password of the application, because the start needs it. Studio shows only where the password comes from. The password is not in the logs, the query log or the evidence.

## Resource limits and residual risk

HTTP bodies are capped at 100 MiB. Archive limits are 64 MiB compressed, 10,000 entries, 16 MiB per file, 256 MiB total declared expansion, and a 200:1 compression ratio. Intake validates member names, type, path layout, and actual streamed sizes. Each VLD run allows 30 seconds and 16 MiB of output.

Both renderers skip the **All** graph above 10,000 projected nodes. The count includes two Graphviz nodes per scope and one per source row, dependency, and export. Graphviz layout can exceed its time budget even below this count. The workstation wraps Graphviz invocations with a 120-second timeout, and the Python subprocess for the combined graph has a 300-second deadline. A combined-graph timeout removes partial aggregate files and records the limitation. The revision can then publish with route graphs, individual scope graphs, and full saved analysis. Other renderer errors still fail the job.

`STORAGE_OWNER_LIMIT_BYTES` defaults to 1 GiB per owner token and `STORAGE_TOTAL_LIMIT_BYTES` defaults to 8 GiB per upload root. Set the same limits for the web process and workers. Admission and publication count logical file bytes and outstanding input reservations. Active compiler and renderer output can grow between checks. Filesystem allocation overhead, framework upload spools, and admission for later graph or manual-query writes are outside these checks. The cleanup command reclaims indexed abandoned workspaces in bounded batches and preserves published and unmanaged directories.

PHP and Graphviz run under the worker container's resource bounds in the workstation profile. The worker still has access to the shared revision volume, and native output can grow temporarily between quota checks. Redis persistence has independent storage. The profile assumes local browser-session ownership. Remote hosting and concurrent writes by the development-only legacy tracer remain outside the verified deployment.
