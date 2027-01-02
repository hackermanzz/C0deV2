# Roadmap and technical debt

Keep Flask/RQ, file-backed navigation and the compile-only VLD adapter. The milestones below record the capabilities and evidence for the reference workstation profile.

| Order | Work and dependency | Acceptance evidence |
|---|---|---|
| 1 | M0 recovery and storage controls delivered on the reference image | The recovery smoke kills a workhorse during intake, parsing and rendering. It checks publication, preserved revisions, and bounded cleanup. The revision benchmark records elapsed time, sampled peak worker-tree RSS, and workspace bytes for increasing benign project sizes. See [testing](TESTING.md) |
| 2 | Parser compatibility corpus delivered on the pinned toolchain | Six annotated PHP/VLD pairs and two malformed listings cover namespaces, classes, closures, mixed HTML, calls and branches. The [baseline report](TESTING.md#parser-compatibility-baseline) counts rejected cases and records precise locations, calls, and legacy gaps |
| 3 | Versioned instruction records, project-qualified symbols, and graph adapter delivered | Tree-sitter was checked against all six owned sources. Typed byte spans and call statuses map to original source. The worker keeps existing graph JSON, and the owner-scoped graph shows all three call outcomes. [Instruction model tests](TESTING.md#instruction-model-and-graph-adapter) |
| 4 | Control-flow and source navigation delivered on typed records | Tested normal-flow blocks for branches, returns, loops, short-circuit tests, foreach, and supported switch tables. Source links verify owner, relative path, digest, and byte range. Exception transfers and unsupported operand formats have visible limitations. [Control-flow evidence](TESTING.md#control-flow-and-source-navigation) |
| 5 | Revision-scoped defensive review delivered | Verify local definitions, references, slices, scope comparison, and source-anchored notes and remediation. Tests cover independently reviewed benign cases and conservative boundaries for aliasing, calls, and exceptions. Framework discovery remains heuristic. [Review evidence](TESTING.md#revision-scoped-defensive-review) |
| 6 | Shared-workstation release gate passed on the loopback profile | Verified both renderers in Chrome, owner and request integrity, web/Redis/worker restart recovery, quotas, bounded cleanup, and native-worker isolation. Two clean builds matched runtime inventories and application hashes. [Release evidence and boundaries](TESTING.md#shared-workstation-release-gate) |
| 7 | Indexed revision explorer and potential flow review | Browse large revisions with bounded scope and call pages and browser-local pins. Follow exact file and line anchors. Inspect supported local input-to-output leads and exchange one scope of evidence with a model. [Explorer evidence](TESTING.md#revision-explorer-and-review-leads) |
| 8 | Automatic review of supported cross-file flows | Verify positional argument and matched return flow between resolved PHP functions. Validate a local model response, owner-only review notification, and both exact source links |
| 9 | Source-linked input map and per-submission model selection | Publish input markers with zero flow leads, show the selected model's flags and local checks, and exercise the upload and resubmit pickers in Chrome. Verify both cloud API adapters against simulated responses and record live authentication separately. [Input map evidence](TESTING.md#input-map-and-model-selection) |
| 10 | Input triage and compiled evidence | Preserve late categories, surface flagged inputs in Explore, distinguish environment and header reads, and check direct globals against VLD. [Verification](TESTING.md#input-triage-and-compiled-evidence) |
| 11 | Optional Studio workspace and compact uploads | Compare three ways to read one revision. Check evidence parity and measure both upload paths. [Studio results](TESTING.md#studio-and-compact-rendering) |
| 12 | Default Studio workspace, inline notes and background review | Verify source-linked Flow and Matrix views, both palettes, saved notes and model completion while the owner reads source. [Results](TESTING.md#default-workspace-and-background-review) |
| 13 | Direct Codex connection with the workstation's ChatGPT sign-in | Verify live upload, resubmission, disconnection, local checks and rejection of key fallback. [Results](TESTING.md#codex-with-chatgpt-sign-in) |
| 14 | Browser sign-in in Compose | Fresh Docker project and both CLI prompts verified. Pending live completion with each provider and a signed-in restart. [Checks](TESTING.md#browser-sign-in-in-docker) |
| 15 | Reader continuity, discovered security functions and preliminary model checks | [Reader verification](TESTING.md#reader-navigation-and-security-functions) covers 48 inputs, two filtered pages, a live local review and source-anchored calls. |
| 16 | Selected-variable reference graph and revision control catalog | [Reader and model results](TESTING.md#variable-reference-graph-and-control-catalog) cover exact token selection, copy and call links, method returns and model uncertainty. |
| 17 | Show the immediate use of a recorded call result | [Call result evidence](TESTING.md#call-result-evidence) covers discarded results, assignments, returns and exact argument links. |
| 18 | Select indexed PHP tokens and keep the choice through Back | [Selection checks](TESTING.md#variable-selection-and-history) cover UTF-8 names, interpolation, rejected selections and history. |
| 19 | Count a resolved wrapper once when it shares a recognized name | [Origin checks](TESTING.md#same-name-project-and-php-functions) cover source spelling, totals, previous links, note submission and local model review. |
| 20 | Show saved model classifications beside matching calls | [Pattern review checks](TESTING.md#pattern-review-in-context) cover agreement, uncertainty, unreviewed calls, outages and pending graph updates. |
| 21 | Refresh the filtered input map on review completion | [Live input map checks](TESTING.md#live-input-map) cover failed polling, retry and the position of a focused marker on page two. |
| 22 | Source-level taint engine and rule catalog | `codevisor/analysis/taint_engine.py` and `codevisor/analysis/vuln_rules.py` cover 11 classes. The 31-file `tests/fixtures/vuln_corpus` gave 69 true positives, 0 false positives and 0 false negatives. It was written with the engine, so it is not an independent benchmark. [Results](TESTING.md#vulnerability-findings) |
| 23 | Entry points, guards and authorization findings | `codevisor/analysis/entry_points.py` discovers WordPress AJAX, admin-post, REST, shortcode, hook and script entries, adds missing-authorization and CSRF findings, reachability and priority. 44 tests. [Results](TESTING.md#vulnerability-findings). It also reports login checks that stop nobody on PHP 8. [Results](TESTING.md#login-checks-that-stop-nobody-on-php-8) |
| 24 | Findings view, SARIF export and headless scan | Worker publishes `.findings.json` for classic and compact revisions. Studio **Findings**, owner-only JSON and SARIF downloads and `codevisor/analysis/scan.py` share `codevisor/analysis/vuln_scan.py`. [Results](TESTING.md#vulnerability-findings) |
| 25 | Dynamic confirmation in an offline WordPress sandbox | Automatic after triage for the upload's Claude provider. CVE-2025-7956 confirmed end to end. 24 of 24 owned fixture variants matched. The worker has no Docker access, egress is blocked and teardown leaves no resources. [Results](TESTING.md#dynamic-confirmation) |
| 25 | Property taint across methods | Engine version 2 follows `$this` and static properties across methods, constructors, setters, promoted parameters and project subclasses. [Results](TESTING.md#property-flows-across-methods) |
| 26 | Claude Code provider through the host sign-in | Picker, broker, helper and isolation flags. Simulated broker checks pass. Live sign-in run pending. [Checks](TESTING.md#claude-code-provider-and-ai-finding-triage) |
| 27 | AI triage and check-first ranking | Worker job, progressive results, ranked Findings view, exports. Simulated broker checks pass. Live Claude run and precision against a labeled benchmark pending. [Checks](TESTING.md#claude-code-provider-and-ai-finding-triage) |
| 28 | Ambiguous calls and receiver types | Engine version 3 takes the receiver class from `new` and follows up to 3 candidates of an ambiguous call as low-confidence assumptions. No proven finding changed on 41 sample archives. None of 15 sampled assumed findings was a confirmed flow. [Results](TESTING.md#ambiguous-calls-and-receiver-types) |
| 29 | Exact traces | Engine version 4 follows each untrusted value on its array key path through assignments, checks, calls, returns and properties. Findings on 41 sample archives went from 1,576 to 1,164. 2 of 20 sampled assumed findings are real flows. [Results](TESTING.md#exact-traces) |
| 30 | Checks, fixed keys and callbacks | Engine version 5 understands `array_map` callbacks, loops over fixed lists, simple project checks and registered WordPress callbacks. Findings on 41 sample archives went from 1,164 to 1,115. All 49 removed findings were read and were false. [Results](TESTING.md#checks-fixed-keys-and-callbacks) |
| 31 | Project validators reviewed by Claude | A worker job asks Claude to review project validators. A second scan reads the saved reviews and moves covered findings to "Suppressed by validator". The scan without reviews is identical on 41 sample archives. The live review is open. [Results](TESTING.md#project-validators-reviewed-by-claude) |
| 32 | Exposure through ambiguous calls | Entry-point schema 2 follows an ambiguous method call into at most 3 candidates and shows "possibly unauthenticated" or "possibly authenticated". Proven exposures and authorization findings are identical on 41 sample archives. No finding in the samples leaves `unknown`, because other gaps cause it. [Results](TESTING.md#exposure-of-assumed-findings) |
| 33 | Standalone PHP applications in the sandbox | Milestones A to D of the [plan](prompts/standalone-sandbox.md). Studio detects the project type. The owner can start a PHP application with its MySQL database offline, open it and end it. The known gaps in detection, file layout, cleanup, query log and run index are closed, and Studio shows a stopped sandbox. Milestone B compares the code with the supplied database. Studio lists the missing tables and columns, and the owner can start a repaired database. Milestone C tests SQL injection and XSS findings of pages that need no login, without a model. 40 of the 48 portal findings with a request are confirmed. Milestone D registers an account through the application's own forms and tests pages behind a login. 39 of 40 such portal findings are confirmed. Part E0 connects a database write with the page that prints the value (stored XSS). It adds 88 findings to the portal, and the plugins are identical. [Results](TESTING.md#standalone-applications-in-the-sandbox) |
| 34 | Downloadable proof of concept | Built: script library, download, values form, sandbox run, nonces from a page and the live script editor. [Results](TESTING.md#nonces-and-the-script-editor). Next, in this order: saved login templates (key: project type, component, version range, login form fields) and response-based proof for SQL injection. |
| 35 | Shorter findings list, second model passes and smaller projects | Milestone A of the [plan](prompts/findings-and-storage.md) is built: groups, names and scan notices. [Results](TESTING.md#grouped-findings). Next: one copy for each ZIP and second model passes (B), compressed project files (C), decisions between versions (D). |

**Next refinements.**

- Build part E1 of the [standalone plan](prompts/standalone-sandbox.md): the dynamic test of stored XSS.
- Find a way to test pages of accounts that an application cannot register, such as administrators. 67 SQL injection findings of the portal need it.
- Close the entry-point gaps that keep 189 sample findings at `unknown`: admin menu callbacks, included files, `new` calls, callbacks such as `[$this, $method]`, and `.tpl` entry files. [Measured causes](TESTING.md#exposure-of-assumed-findings)
- Infer receiver types for typed parameters, typed properties and factory methods (`X::instance()`).
- After the user approves it, run the live review of milestone B and compare its answers with a hand review ([plan](prompts/taint-gaps.md)).
- Follow a check result through a variable, a comparison with `true` or `false`, `&&` as a statement, `continue`, and a bare `die;`. [Known gaps](TESTING.md#project-validators-reviewed-by-claude)
- Add second-order sources (`$wpdb->get_*` results, `get_option`, `get_post_meta`) as low-confidence sources.
- Add framework packs: Laravel request and DB facades, Symfony, plain PDO applications.
- Triage findings through the existing bounded review protocol, sending finding IDs and structural facts only.
- Measure precision and recall on an independent labeled benchmark, such as owner-supplied known-CVE WordPress plugin versions.
- Studio records owner decisions and manual fix links. Cross-revision matching remains open. A missing finding alone cannot establish that a fix worked. [Owner review evidence](TESTING.md#owner-review-evidence)

## UI and rendering choices

The [Studio workspace](TESTING.md#studio-workspace-and-notebook) opens new reviews on the list and resumes a saved project when possible. Notebook sharing between revisions remains open. A new tab restores the view and supported numeric anchors. Exact search and scroll restoration is limited to the original tab.

**Live input map acceptance.** Open a filtered, scrolled map during local review of a generated PHP fixture. Once the worker finishes, show both marker and function-pattern results in the same document. Keep the current query, page, focused link and the visible marker's screen position. Keep static links usable if polling fails and issue no new review. Verify the disabled-review path as well.

**Pattern review acceptance.** An owned fixture with one model agreement and one abstention should show the saved result beside the corresponding call in Security, the input map, Source and the variable graph. Distinguish the pattern review from the marker review. Keep unreviewed calls and outages explicit. Refresh pending Studio labels without replacing the graph, source selection or note draft. Reuse the report without sending new source or making another model request.

**Function origin acceptance.** In a generated two-file namespace, count a single project wrapper with a PHP function's short name once, preserve a separate fully qualified PHP call, and keep the original call spelling. Verify the input, graph, declaration link and Security list agree. Preserve earlier control links, note anchors and later IDs after refresh. Check totals when the link cap is reached and keep inconclusive declarations unclassified.

**Variable selection acceptance.** In a generated PHP file, make each indexed UTF-8 name and each interpolated variable independently selectable. Keep literal text and comments inert. After opening a graph, Back should restore the exact selected occurrence even when a different token is the page anchor. A partial or multi-variable highlight must disable tracing. Keep occurrence IDs local to that history entry.

**Call result acceptance.** Using an owned fixture, distinguish a standalone call, a result assigned to a local, and a returned result. Show this syntax at the exact call and on the corresponding source reference. A call on one copy must not label another occurrence. Leave unknown or missing evidence explicit. Keep local variable names out of model requests.

**Variable navigation acceptance.** In a generated multi-file project, select a precise PHP variable occurrence and open its reference graph. Show source, the reason for each assignment, argument and return link, and stops for unsupported syntax. Keep distinct calls, reassignments, scopes and owners separate. Verify known PHP functions and project wrappers in the revision inventory with and without model assistance. Display handling evidence and uncertainty without inferring a vulnerability or a safety verdict.

**Reader acceptance, 2026-12-13.** On a generated long PHP listing, select a lower input and scope without a document reload or a jump in the navigator. Keep search, paging, folds and wrap through navigation. Return from a highlighted marker to the same filtered map position. On desktop the document stays fixed while code scrolls. Long lists and notes must remain reachable. A security functions tab should link supported calls to verified lines, distinguish default filters from explicit processing and explain uncertain cases. The selected model should use bounded handling evidence in its existing sample and suggest a check without receiving source or claiming runtime safety.

Start in [Studio](http://127.0.0.1:6969/) and choose **New review** then **Open sample**. Open **Source** and use **More** to visit Blocks and Calls. Select the query parameter to follow Flow to the output. Use Matrix to find both call sites in the project root.

| Direction | Best question | Cost or limitation | Recommendation |
|---|---|---|---|
| Source with an evidence sidebar | What surrounds this read and how is the value used nearby? | One bounded context window can miss a distant definition. | Default for inputs and exact anchors. Keep line numbers as coordinates. |
| Basic blocks with branch labels | What happens if this condition is false? | A one-step view requires following several links for a long loop. Compiler blocks do not always align with source statements. | Default graph for a function. Keep full opcodes in the detailed review. |
| Caller and callee map | Which code reaches this function and where does it call next? | Static dispatch can be ambiguous. A call does not demonstrate value transfer. | Use for cross-file orientation. Show candidate counts and site evidence. |
| Guided path through one flow lead | How did the analyzer connect this input to this output? | Limited to recorded paths. Matching uses the source line or scope. | Use Flow for step reasons, highlighted source and notes. Check the fallback notice when the selection has no match. |
| Directory dependency matrix | Which parts of a large archive are coupled? | Counts group sites. Unknown destinations have a separate column. | Open a count in Matrix to see the original calls and resolution reasons. |

Use HTML and CSS for these bounded, selectable views. Retain Graphviz for printable overviews. Consider canvas only if profiling a future larger overview shows layout or paint dominates. Test a keyboard-accessible list alongside it. Rendering every source line in a different engine would still leave the operator navigating thousands of nodes.

**Remaining review work.** Measure reference coverage on generated branch, expression and alias cases. Compare catalog disagreement rates with independent source review before expanding the supported wrapper shapes. Verify the updated vocabulary against live cloud providers separately.

**Next measurement.** Compare time to find a header, explain a branch and identify a caller, recording wrong turns and missed limitations. Test small and large revisions with operators. To make classic export available without re-upload, add private staged generation with explicit requests, quota checks and failure recovery.

## Application revamp proposal

**Current delivery.** Compact uploads publish the static workspace before optional model work. Source, input markers, notes, the directory matrix and guided flow are available at that point. Classic submissions still wait for diagrams and model review. Separate per-file progress, model retries, cross-revision dispositions and on-demand diagram export remain proposals. The gates below describe the broader rollout.

### What an operator would do

1. **Submit.** Pick a PHP file or ZIP and choose static, local or a configured provider. Show the exact model ID, what leaves the workstation and the sample limit before upload. Default to a local option. Require an explicit cloud choice on each new submission.
2. **Follow progress.** Keep one row per revision with the current phase, completed file count, skipped files and last useful result. Reloading or opening another tab should restore the same job from the server. Give each job its own bounded polling interval and slow down in background tabs.
3. **Start review.** Open the input map as soon as static evidence publishes. Show a file and category breakdown, separate filters for AI flags and unreviewed inputs, and a clear message when scanning was incomplete. A zero-lead result must still show inputs. A marker should open its highlighted source line with context and offer the enclosing scope, callers and any supported flow. Preserve filters and scroll position on return.
4. **Resolve and revisit.** Add an owner-scoped disposition, notes and a remediation check to each reviewed anchor. On resubmission, group items as unchanged, changed or unmatched using verified source spans and digests. Require confirmation for ambiguous matches. Let an operator retry a failed review or request another bounded batch without recompiling.

### Delivery order and gates

| Step | Change and dependency | Evidence required to advance |
|---|---|---|
| 1. Establish a baseline | Add phase timings around admission, VLD, symbol extraction, flow, input inventory, SQLite, model, each renderer and publication. Record queue wait, source count, artifact bytes, peak worker-tree RSS and lock time. Keep filenames, source and credentials out of telemetry. | Reuse the [revision benchmark](TESTING.md#input-triage-and-compiled-evidence). Add a generated many-scope ZIP, repeated-input fixture, warm storage with many revisions and a delayed model. Time upload to first verified source separately from upload to all stages done. |
| 2. Publish static results first | Add a versioned revision manifest and stage states. Build instructions, control flow, review, inputs and the core Explore index together. Publish after owner and quota checks. Run model review in a separate job over that snapshot. | Hold the model response open. The owner can already read the input map, while a second session receives 403. A timeout, restart or retry preserves the static result. A queued cloud job must stop if the chosen model ID no longer matches configuration. |
| 3. Render on demand | After stage publication works, move scope diagrams, **All**, and compressed per-scope review packets off the initial path. Keep a route preview if measured use warrants it. An explicit request schedules generation. A GET reads state or a ready artifact. | Concurrent requests cause one build. Compare eager and deferred graphs and packet anchors on the same fixtures. Check both renderers, oversized graphs, deletion during generation, stale source and quota refusal. |
| 4. Unify navigation and review | Use the core index to map markers to the narrowest verified scope. Add the review actions above, with category and file counts calculated independently of the displayed page. Add indexed search only if measured substring scans dominate. | In Chrome, reach a header in two selections from Explore, return to the same filtered page, add a note and compare a changed revision. Exercise empty, partial, unavailable and keyboard-only paths. |
| 5. Reduce repeated work | Measure source parsing and full-tree storage scans first. Reuse a per-file syntax pass where possible, keeping model verification independent. Track per-revision artifact bytes and reconcile against disk before replacing scans under the store lock. Consider owner-local compile reuse only after versioned invalidation works. | Match cold and warm outputs including IDs and diagnostics. A file, path or toolchain change invalidates the affected cache. Test concurrent admission, crash recovery, ledger drift, transient scratch limits and old unindexed workspaces. |

### Alternatives and rollout

- **Keep one job and add progress only.** This is the smallest change and useful for measuring stages. It still ties time to first source to the slowest optional work. Use it in step 1.
- **Stage the existing worker pipeline.** Recommended. It allows a usable static revision during review, with explicit handling for partial results. The cost is additional job state and recovery testing.
- **Parallelize parsing or move to separate services.** Revisit only if phase measurements show sustained CPU or queue pressure after deferral. Parallel workers multiply native memory use and require deterministic merging of scope IDs and artifacts.

Compact mode selects staged review. Classic remains the eager path. For future stages, key derived jobs by owner, revision, static manifest digest, stage and settings version. Stage privately, recheck ownership, generation and quota, then atomically install a completed result. Reject stale completions after deletion or replacement. Keep the previous readable generation on failure.

**Proposed release targets.** On the same host and fixtures, cut median time to first source by at least 30% on the many-scope case. Keep the small static upload median within 10% of baseline and never exceed the configured worker memory limit. Collect at least 20 timed repetitions per comparison and report the median and p95. Require matching static evidence, zero cross-session reads and zero unrequested cloud calls. These targets still need measurement.

## Dynamic confirmation proposal

**Status: delivered 2026-12-17 (steps 1–6). See [testing](TESTING.md#dynamic-confirmation) and [architecture](ARCHITECTURE.md#dynamic-confirmation).** The text below is the proposal as approved. Owner answers are recorded after it. A finding is a lead from source analysis. This proposal adds an optional lane that tries to reproduce one finding against a disposable WordPress and records what an independent observer saw. Analysis of the upload stays compile-only. The lane runs the owner's uploaded plugin archive, the same bytes that were analysed, inside a sandbox.

### Boundary change

The analysis pipeline never executes submitted code. The confirmation lane does: it runs the uploaded plugin. A plugin can be malicious, compromised or phone home, so the sandbox, not the analysis pipeline, carries the execution risk.

`AGENTS.md` wording, adopted 2026-12-16 with automatic runs: *Keep analysis of submitted files compile-only through `vld.generate_vld`. The uploaded plugin runs only inside the dynamic confirmation sandbox, after an explicit owner request, with no outside network access. The worker never starts or controls containers.*

### Components

| Component | Responsibility | Boundary |
|---|---|---|
| Host confirmation helper | Receives the revision's retained upload, creates and destroys sandboxes, runs validated specs, collects evidence. Fixed HTTP API over a socket, in the same pattern as `codevisor/review/connect_claude.py` and `codevisor/review/review_broker.py` | The only component with Docker control. The worker stays `network_mode: none` and never receives `docker.sock`, which is root-equivalent on the host |
| Retained upload | Keeps the original uploaded ZIP or PHP file privately in the revision, with its SHA-256, under the existing quota | Never parsed by the worker beyond intake. Handed to the helper only for a confirmation run |
| Plugin root detection | Finds the directory whose PHP file carries a `Plugin Name:` header. A single-file upload with that header is a plugin by itself | No header, or several plugins in one archive, stops with a named reason or asks the owner to pick one |
| Dependency folder | Owner-supplied ZIPs for plugins named in `Requires Plugins`, optionally filled by the helper from the plugin directory with checksum verification | Read by the helper only. See below |
| Environment image | Pinned WordPress, PHP, MariaDB and WP-CLI, built ahead of time with a database snapshot and fixed accounts: anonymous, subscriber, contributor, editor, administrator | Rebuilt only when pins change. Each test restores the snapshot |
| Mechanical setup | Reads `Requires PHP`, `Requires at least` and `Requires Plugins` from the plugin header, selects a matching image, installs dependencies from the dependency folder only, activates the plugin | No model involvement. A missing dependency stops with a named reason |
| Fixtures | A fixed menu of state changes: `create_post`, `create_protected_post`, `set_option`, `create_user`, plugin-specific settings by option name | Each choice is recorded as part of the test |
| Templates and specs | One template per entry kind: `wp_ajax`, `admin_post`, `rest_route`, `shortcode_render`. A typed spec supplies role, parameters, nonce action, marker placement and oracle | The model fills a spec. It never writes or edits code |
| Oracles | Observe the effect from outside the request | The model never decides the outcome |
| Evidence | Toolchain and plugin versions, spec, fixtures, requests, responses, oracle observations, logs | Stored as a private revision artifact through `RevisionStore`, under the existing quota |

### Running the uploaded version

The test runs the exact bytes the scanner analysed, so findings, line numbers and the plugin version agree by construction and no copy needs matching. Two changes make this possible:

- **Retain the original upload.** Intake extracts only `.php` members for analysis, so the analysed tree lacks JavaScript, templates, assets and non-PHP vendor files. The confirmation lane needs the original archive, kept privately beside the revision. Its SHA-256 is recorded, and the helper checks it before installing.
- **Owner uploads a complete plugin.** A ZIP of only the PHP files can be analysed but may not run. The run reports **Not testable: incomplete plugin** when activation fails because files are missing.

The plugin version comes from its own header, not a guess. `Requires PHP` and `Requires at least` select the environment image.

### What still has to be obtained

| Item | When | How |
|---|---|---|
| WordPress core, PHP with extensions, MariaDB, WP-CLI | When the environment image is built | Automated in the image build, pinned by version and digest like the existing images. `wp core verify-checksums` checks core against the published checksums |
| Older core or PHP for an old plugin | When the image is built, one image per supported pair | A small fixed set, for example the current release and one older line. Not per test |
| Plugins named in `Requires Plugins` (for example a WooCommerce extension needs WooCommerce) | Before the run that needs them | The owner places ZIPs in the dependency folder. Optionally the helper downloads a named slug and version on request and verifies it with `wp plugin verify-checksums`. Never the worker, never the sandbox |
| The plugin under test | Already present | The retained upload |

The sandbox has no network at any time, so every item is in place before a test starts.

### Spec and model role

The model receives the finding record and its steps, the template schemas and the fixture menu. It returns one spec such as the following. The parameter name is illustrative, not taken from the plugin:

```json
{"template": "wp_ajax", "action": "ajaxsearchlite_search", "role": "anonymous",
 "nonce": null, "params": {"aslp": "{{MARKER}}"},
 "fixtures": [{"create_protected_post": {"content": "{{MARKER}}"}}],
 "oracle": {"kind": "differential_content", "compare_role": "administrator"}}
```

The helper validates the spec against the template schema, the finding's entry point and the fixture menu. A rejected spec returns a reason the model can correct, with a bounded number of attempts. Every request goes to the sandbox's own WordPress host. The address is fixed by the template and not part of the spec, and the network enforces it.

Authentication does not use the login form. WP-CLI issues a session cookie for the chosen account and computes nonces with `wp eval` for that same session token, because WordPress nonces are tied to both the action and the session. Pages that print a nonce for scraping are a template option, not model code.

### Oracles

| Class | Observation |
|---|---|
| Missing authorization, protected content | The same request as the finding's role and as `compare_role`. Equal effect or equal protected marker in the response means reproduced |
| SQL injection | MariaDB general query log: the marker changes query structure, not just a literal value |
| XSS | The marker appears unescaped in the HTML context named by the sink |
| SSRF | A listener inside the sandbox network receives a request carrying the marker |
| Path traversal, file inclusion, file write | A marker file is read, included or created at the observed path |
| Deserialization | A must-use plugin records that input carrying the marker reached `unserialize` |
| CSRF | The state change succeeds without a valid nonce for an authenticated role |

Payloads are inert markers. Templates never delete data or run commands, even inside the sandbox. Every test also runs a control request without the marker, so a coincidental match is visible.

### Results

| Result | Meaning |
|---|---|
| Confirmed | The oracle observed the effect. Evidence is attached |
| Not reproduced | The oracle saw nothing. Settings, missing data or a wrong spec can cause this. It is not a safety verdict |
| Not testable | The plugin is incomplete, a dependency is missing or the entry kind has no template |
| Harness error | Setup or the sandbox failed. Retryable |

Results show beside the AI triage verdict in **Findings** and as a SARIF result property. No result hides or removes a finding.

### Sandbox isolation

An internal Docker network with no route out, separate from the analysis stack's networks. No host mounts. Read-only image layers with a temporary writable layer. CPU, memory, process and wall-time limits per test. `cap_drop: [ALL]` and `no-new-privileges` where WordPress still runs. Destroy after every test. On Linux hosts consider the gVisor runtime. On Docker Desktop for Windows the WSL2 VM is an additional boundary but not a substitute for the above.

### Delivery order and gates

| Step | Change | Evidence required to advance |
|---|---|---|
| 1. Helper and image | Host helper API, prebuilt pinned image, snapshot restore, mechanical setup from a local ZIP | Install and activate a benign owned plugin. Confirm no outbound connection succeeds from the sandbox, the worker has no Docker access, and teardown leaves no containers or volumes |
| 2. Retained upload and dependencies | Keep the original upload with its digest, detect the plugin root, install dependencies from the folder | A complete plugin installs and activates. A PHP-only ZIP reports an incomplete plugin. A missing dependency and a multi-plugin archive show their named reasons. A changed retained file is refused by digest |
| 3. First template and oracle | `wp_ajax` with the role differential, hand-written specs | Ajax Search Lite 4.13.1 confirmed for CVE-2025-7956. 4.13.2 not reproduced with defaults and confirmed after `set_option` enables the setting. Control requests recorded |
| 4. More oracles | Query log, HTML marker, internal listener, file markers | One owned fixture per class confirmed, and a sanitized twin not reproduced |
| 5. Model-written specs | The model fills specs from finding steps. Validation and correction loop | Run on the benchmark pairs from the static evaluation. Report confirmed, not reproduced and rejected-spec rates. Inject instructions in plugin comments and readme and verify that specs stay within the schema |
| 6. Studio integration | Run button per finding, progress, evidence view, SARIF property | Owner isolation, stale-revision refusal and quota checks in the existing test style |

### Alternatives considered

- **Model edits a copy of a template script.** Rejected. An edited script is model-written code, is hard to review and can be steered by text in the plugin under test.
- **Model supervises setup and dependency installation.** Rejected. Setup becomes unrepeatable, plugin text can inject instructions such as installing a package from a URL, and the sandbox has no network to download from.
- **Model judges success from the response.** Rejected. It produces confident false confirmations. Oracles decide.
- **Download a separate copy from the plugin directory.** Not chosen. The copy would have to be matched file by file against the analysed revision, the slug and version would be inferred, and closed, premium and custom plugins are unavailable. It does not reduce execution risk, because a published plugin is equally untrusted.

### Questions for the owner

1. Dependency plugins: owner-supplied ZIPs only, or also helper downloads by slug and version on request?
2. Should confirmation run automatically for the top findings after triage, or only on a button per finding?
3. Which provider fills specs: the Claude Code provider, the local model, or both?
4. How long should evidence (responses and query logs) be retained, given that it may contain plugin output?
5. Which WordPress and PHP pairs should the prebuilt images cover?

### Owner answers (2026-12-16)

1. Dependencies: owner-supplied ZIPs in `inputs/dependencies/` only. Nothing is downloaded.
2. Runs are automatic after triage: up to 5 findings rated likely real or needs your judgement that have a template. A per-finding button runs any other testable finding.
3. Specs come from the upload's Claude provider (`claude_code`), with the model chosen for the upload.
4. Full evidence stays on this computer under `confirmations/` until the owner deletes it. A compact summary is stored in the revision.
5. WordPress is the newest line the plugin supports (`Tested up to`, falling back to `readme.txt`), clamped to `Requires at least` and 7.2. PHP is 8.3, WordPress's recommendation, when that line supports it and it meets `Requires PHP`. Otherwise it is the nearest supported version. Images are built on demand from official tags and cached.

Deviations from the proposal: each run is a fresh install instead of a snapshot restore. When the more privileged compare role also sees nothing, the oracle returns `not_reproduced/compare_silent`, and the worker gives that to Claude as feedback for another spec, up to 4 attempts.

## Baseline debt and disposition

- **Workstation exposure.** At `d8e1cdf`, uploads shared basename-derived directories, ZIPs used `extractall`, and three VLD call sites interpolated shell commands. The current intake, extraction adapter and fresh project directories replace those paths. Native parsers and renderers still share worker privileges.
- **Job correctness.** Five threads shared global IDs and JSON files, queue reads could wait after exceptions, and aggregate call IDs were offset. A single ordered worker pass, job-local IDs, explicit failures and regression tests address the demonstrated cases. Managed revisions remain private through interrupted work and can be reclaimed by the cleanup command. Operator scheduling and hosts sharing an upload root across filesystems need separate verification.
- **Environment.** The images pin the Python base digest, signed Debian snapshot, Python dependency closure, and VLD revision. Compose supervises the loopback web, worker and Redis services. Clean builds match measured inventories. Bit-for-bit image reproduction and the full OS advisory inventory remain open.
- **Ownership.** The old folder cookie allowed the browser to claim project names. New projects use a signed session and a marker issued by the worker. Cross-session tests cover the current upload/read/delete flow. Legacy projects have no trustworthy owner metadata.
- **Evidence quality.** New revisions use source-backed symbol and call records. The graph still uses line-based presentation edges, and the manual tracer has its own parser. Framework-specific and dynamic PHP behavior require evidence before extending their outputs.
- **Large-project graphs.** The explorer pages scope results and call sites independently of the **All** graph budget. The worker still prepares per-scope legacy artifacts. A summarized directory-level dependency view and deferred legacy layout remain open.
- **Flow coverage.** Leads model selected PHP request reads and output, including supported value transfers through resolved global functions and explicit public static methods. Explore counts direct request references and resolved cross-file calls eligible for tracing. Runtime dispatch, framework-specific input and output, and contextual sanitization need separate evidence.
