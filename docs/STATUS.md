# Engineering status

## 2027-01-01 · Tabs for open files in Source

Each file that the operator opens in Source gets a tab. A tab keeps its scroll position, so a look at another file does not lose the place. A search in the scope list does not move the open file. **Source** on the Findings and Notes pages goes back to the last open file. [Design](ARCHITECTURE.md#open-files-in-source) · [Tests](TESTING.md#tabs-for-open-files)

## 2027-01-01 · Findings in groups, with clear names

The findings list starts with one row for each vulnerability type, for example **Missing authorization**. A type opens to show its files, and a file opens to show its findings. Names have the form `SQL injection - $_POST['id'] reaches $mysqli->query`. The long list of scan limitations is gone from the page; a short notice appears only if a scan left something out. Tickets CAD has 9 rows instead of 36 pages. See the [results](TESTING.md#grouped-findings).

## 2027-01-01 · Script editor in a floating window

**Open in window** is in the list of **My tests**, in the panel of each finding and in the script editor. It opens the editor in a window over the other Studio pages, so the source and the script are visible together. The operator moves, resizes or hides the window, and F2 changes the focus between the script and the page. The window does not show on the input map and **Explore** pages. It opens again on the next Studio page. [Design](ARCHITECTURE.md#downloadable-proof-of-concept) · [Tests](TESTING.md#floating-script-window)

## 2027-01-01 · See and change the requests of a script

The script editor shows each HTTP request of a run with its parameters and its answer. The operator can change a value and send the request again in the sandbox, or copy it as Python. Scripts can use the library `requests`. A sandbox that was open before the update needs a new start for the library. [Design](ARCHITECTURE.md#downloadable-proof-of-concept) · [Tests](TESTING.md#request-list-of-a-script)

## 2027-01-01 · Save the database of an application

An application with an installer or an old SQL file needed the same manual step after each start. The owner now does the step once and presses **Save database**. Each later start and dynamic test uses that database. Result labels say that the application is not as shipped. [Design](ARCHITECTURE.md#standalone-php-applications) · [Tests](TESTING.md#saved-database)

## 2027-01-01 · Own tests and setup files

The operator can test a bug that the scan did not report. **My tests** in the project panel of a standalone application opens the script editor without a finding. The operator runs the script in the project sandbox and sets the result. **Setup files** in the project settings add the files that an installer would write. Not built: own tests for a WordPress plugin, because its sandbox starts only from a finding. [Design](ARCHITECTURE.md#downloadable-proof-of-concept) · [Tests](TESTING.md#own-tests-and-setup-files)

## 2027-01-01 · Script editor for every finding

**Open editor** is now in the panel of every finding, also without a confirmed test. The editor starts with a script that has the page and the field from the code. The operator completes it, saves it with the finding and runs it in an open sandbox. A standalone application can use its project sandbox. A run never changes the result of the finding. Not built: a run for a WordPress finding that has no dynamic test. [Design](ARCHITECTURE.md#downloadable-proof-of-concept) · [Tests](TESTING.md#script-editor-for-every-finding)

## 2026-12-31 · Sandboxes cannot reach the Docker host

Uploaded code and proof of concept scripts could reach a service of the Docker host that listens on all addresses. The sandbox network now has no host address. Dynamic tests need Docker Engine 28.0 or later. With an older version they stop with a message. A sandbox that was open before the update keeps its old network until **End**. [Design](ARCHITECTURE.md#dynamic-confirmation) · [Tests](TESTING.md#no-access-to-the-docker-host)

## 2026-12-31 · Nonces and a live script editor for proofs of concept

A proof of concept can now read a WordPress nonce from a page of the target. **Open editor** in the finding panel opens the full script. The operator can edit it, run it in the kept sandbox and download it. A confirmation from an earlier version needs a new dynamic test before its proof of concept can use a nonce. [Design](ARCHITECTURE.md#downloadable-proof-of-concept) · [Tests](TESTING.md#nonces-and-the-script-editor)

## 2026-12-30 · Downloadable proof of concept, first version

A confirmed finding whose effect is visible in the HTTP response now has a **Proof of concept** part in Studio. The owner can download one Python file, edit its values and run it in the kept sandbox. Not built yet: nonces from a page, saved login templates, response-based proof for SQL injection, and a free script editor. [Design](ARCHITECTURE.md#downloadable-proof-of-concept) · [Tests](TESTING.md#downloadable-proof-of-concept) · [Next steps](ROADMAP.md)

## 2026-12-30 · Standalone applications from upload to dynamic test

Public applications ran through the full stack. More applications start without manual settings, and dynamic tests reach pages behind a front controller and values in table names. Login checks inside called functions are read. An account without a registration page is still the largest gap. [Results and open gaps](TESTING.md#public-applications-through-the-full-stack)

## 2026-12-30 · Scanner checked on 59 public PHP applications

The scan of standalone applications is faster, ranks better and has three new rules. Large applications that did not finish now finish, except ITFlow. The exposure `unauthenticated` is given to less than half as many findings, and a login check that the engine cannot prove is named in the finding. New: unrestricted file upload (CWE-434) and a login check that the URL can skip (CWE-288), and a login check that redirects without `exit` (CWE-698). CodeIgniter request methods are known. [Results and open gaps](TESTING.md#public-standalone-applications)

## 2026-12-29 · Saved projects stay available

Projects stay available after a browser close, a Docker restart and `docker compose down`. Before, the owner ID was in a cookie that the browser deleted when it closed. `CODEVISOR_SECRET_KEY` is now optional. The Projects page has **Delete all projects**. See [Testing](TESTING.md#persistent-sessions).

## 2026-12-29 · Model lists from the connected accounts

The model lists no longer hold fixed models. They show each model that the connected ChatGPT or Claude subscription can use. Claude Code is updated to 2.1.358, because 2.1.352 hides Opus 5.6 and Sonnet 5.6. The unused host stream classes in `claude_link.py` and `codex_link.py` are removed. [Design](ARCHITECTURE.md#model-lists-of-the-connected-accounts) · [Tests](TESTING.md#model-lists-of-the-connected-accounts)

## 2026-12-21 · Repository restructure

The Python modules moved from the repository root into the `codevisor` package: `analysis/`, `pipeline/`, `review/`, `sandbox/` and `web/`. Templates and static files moved to `codevisor/web/`. `Backend.py` is now `codevisor/pipeline/backend.py`.

- Production and model Dockerfiles moved to `docker/`. The sandbox Dockerfiles are `docker/confirm/Dockerfile.wp` and `docker/confirm/Dockerfile.runner`.
- Samples moved to `samples/`. Prompts moved to `docs/prompts/`. The classic guide is `docs/CLASSIC_INTERFACE.md`.
- Service commands use module paths, for example `python -m codevisor.review.review_broker` and `gunicorn codevisor.web.app:app`.
- Removed unused legacy files: `default_const.*`, `default_func.*`, `frameworks2.py`, `quoting.py`, `const.txt`, `funcs.txt`, `example.php`, `output1.json`, `security_vld.txt`, `queue.md`, `.github/FUNDING.yml` and `uploads/Sean/`.

Entries below this one name files by their earlier root-level paths.

## 2026-12-19 · Studio navigation and notebooks

New reviews open on Findings with the detail panel closed. Select a row to open the panel and press Escape to close it. Source and Notes sit beside Findings. More contains the other reader views. The project name opens the switcher. The Studio logo opens project management. Settings holds the theme and account controls. New review opens the file picker.

Studio resumes the last available revision and view in this browser. Notes combines a private notebook for this revision with its existing code notes. The live web service was rebuilt on port 6969. All 717 image tests passed with zero skips. [Verification and limits](TESTING.md#studio-workspace-and-notebook) · [Design](ARCHITECTURE.md#studio-navigation-and-notebooks)

## 2026-12-19 · Host-only model serving removed

`connect_codex.py` and `connect_claude.py` now hold only what the `accounts` service calls: the sign-in checks and the review, triage, spec and summary CLI runs. Removed: the `docker exec … codex_link/claude_link` serve loops, the command-line entry points, Windows CLI discovery (`find_codex`, `find_claude`) and the `CREATE_NO_WINDOW`/`taskkill` process handling. `tests/test_host_imports.py`, which checked that these modules import under Windows Python, is deleted, along with the serve and CLI-discovery tests. Docstrings in the triage and summary contracts now name the accounts service instead of a host helper.

## 2026-12-19 · Dynamic tests run in Docker, no Windows launchers

The sandbox helper now runs as the Compose `sandbox` service, the same way account sign-in moved into `accounts`. **Run dynamic test** works once the stack is up. Nothing is installed or started on Windows. `Connect-Confirm.cmd`, `Install-Connector.cmd`, `Connector-Setup.ps1`, `connector_host.py` and `connector_link.py` are removed, so the project has no `.cmd` or `.ps1` files. The broker's `/connector` routes and Studio's host-connector fallback are gone too.

The service is the only one with the Docker socket. It runs as uid 10001 with only the root group, all capabilities dropped, a read-only root and no network. It reads uploads from the `revisions` volume read-only and writes evidence to `./confirmations` as before. The broker reaches it over a private socket volume. A kept sandbox is now checked from inside its relay container, because the host's loopback port is not reachable from the service.

Live, the `sandbox` image ran as Compose configures it on the `cvm-sqli` fixture with a kept sandbox. The result was **Confirmed** and the evidence was written to the host folder. The kept site answered HTTP 200 on this computer, and End removed all 5 resources. All 719 image tests passed with zero skips. The running stack was not rebuilt. To use the change, run `docker compose up -d --build`. Windows users can delete the old scheduled task named `Code Visualizer - Connector (<SID>)` from Task Scheduler. [Evidence and limits](TESTING.md#sandbox-service-in-docker) · [Design](ARCHITECTURE.md#dynamic-confirmation)

## 2026-12-19 · Standalone site removed

Removed the separate WordPress site, panel and loopback relay. Account connections remain in Studio. The original confirmation workflow and its host launchers are unchanged.

## 2026-12-18 · Connect accounts from the browser

Removed the three manual model launchers, the old Codex setup shortcut and the empty providers overlay. Omit `-f compose.providers.yaml` from older start commands. The remaining Windows launchers support the optional sandbox.

Open [Connect accounts](http://127.0.0.1:6969/#connect-accounts) in Studio and choose ChatGPT (Codex), Claude or both. Follow the provider link and the instructions in that row. Standard Docker Compose includes both CLIs. It needs no Windows helper for account connections. Existing Windows users sign in once in the new Docker environment. A saved CLI login is shared by users of this workstation and remains after Disconnect.

Chrome reached both sign-in prompts on a fresh stack with no host connector. Final authentication and model calls were simulated. All 86 account and provider tests passed. The full suite passed 744 tests with the missing test fixture mounted read-only. [Evidence and limits](TESTING.md#browser-sign-in-in-docker) · [Design](ARCHITECTURE.md#browser-sign-in-in-docker)

## 2026-12-18 · No console windows during dynamic tests

A dynamic test no longer flashes command-prompt windows or takes focus from Studio. The connector runs under `pythonw.exe`, which has no console, and it started the sandbox helper the same way. Each `docker` call the helper made (dozens per test) therefore opened a console window of its own. The connector now starts the helper with the `python.exe` beside it and `CREATE_NO_WINDOW`, so the helper owns one hidden console that every `docker` call shares. Live, during a full kept-sandbox test, a sampler that checked every 100 ms saw 0 new visible console windows, and the test was still **Confirmed**. `test_connector_host` covers the interpreter choice. To use it, run `Install-Connector.cmd` again. A helper that is already running keeps the old behaviour until it exits.

## 2026-12-17 · Kept sandboxes and test transcripts

**Run dynamic test** on one finding now keeps its WordPress sandbox (core and the uploaded plugin, set up as the test left it) open after the test, until the owner presses **End** in the finding panel. The panel shows:
- **Open site**, **Log in** and **wp-admin** links to `http://cvm-<run>.localhost:<port>/`, which works only from this computer.
- The throwaway account for each role.
- **What the test used**, for each attempt:
  - Claude's test plan, including plans the validator refused before anything ran.
  - Placeholder values and fixtures.
  - Every HTTP request and response, with cookies redacted and bodies cut to 16 KB.
  - Each fixed harness PHP script and the JSON input it was given.
  - The oracle's decision and the setup log.

Only single-finding manual runs keep their sandbox. **Test likely-real**, automatic runs and earlier attempts that Claude retried are removed as before. At most 3 sandboxes stay open; past that the test runs and is removed, and the panel says why. Running a finding again ends its earlier sandbox.

WordPress stays on its `--internal` network. A relay container, which runs only `confirm_runner.py relay`, publishes one port on 127.0.0.1 and forwards it to WordPress. Live, from the kept sandbox: `fsockopen 1.1.1.1:443` and DNS were blocked, the login page loaded through the relay with links that follow its address, and End removed all 5 resources. 752 image tests ran with zero skips. The one failure is the pre-existing `test_mu_plugin_dir`.

To use it:
- Rebuild the Compose stack.
- Run `Install-Connector.cmd` again. Until the helper runs the new code, it refuses run requests that carry the keep flag.

[Evidence and limits](TESTING.md#kept-sandboxes-and-transcripts) · [Design](ARCHITECTURE.md#kept-sandboxes-and-test-transcripts)

## 2026-12-17 · State-change tests measure what the finding claims

The dynamic test on pickybooking 1.0.36 reported **Confirmed** for "anonymous visitors can trash posts" (`wp_trash_post` in `Frontend::send_book`). That result was wrong. The test counted every post on the site. The anonymous booking it sent saved one more booking, which is what the form is for, and the count went from 4 to 5. The plugin only trashes the booking that same request created, and only when payment setup fails.

What changed:
- A state-change test now states the change it expects: changed, increased, decreased or removed. It is confirmed only by that change.
- Post counts are limited to one post type and leave out trashed posts.
- A test can watch one specific post that the harness creates and the administrator owns. The request names that post through `{{POST_ID}}`.
- The finding's sink decides what may be watched. A `wp_trash_post` finding must watch a post being removed, or a count falling.
- When a missing-authorization test watches a count rise, it must also send the plugin's ordinary request first. If the ordinary request makes the same change, the result is **Not reproduced**.

The new owned fixture `cvm-public-form` mirrors the pickybooking pattern. Live in the sandbox, the vulnerable variant was **confirmed** (the administrator's post went to trash). The sanitized variant was **not reproduced**, even though it saved a booking. The pickybooking-style count spec was **not reproduced** on both variants, because the ordinary request added the same booking. 679 image tests ran with zero skips. The one failure is the pre-existing `test_mu_plugin_dir`.

To use the fix:
- Rebuild the Compose stack.
- Run `Install-Connector.cmd` again, so Claude gets the new test-plan schema.
- Restart `Connect-Confirm.cmd` if it is running.
- Press **Run dynamic test** on the pickybooking finding to replace its old **Confirmed** record.

[Evidence and limits](TESTING.md#state-change-checks) · [Design](ARCHITECTURE.md#state-change-checks-watch-the-sinks-own-effect)

## 2026-12-17 · Tidier Findings and a Run test button

**Findings** now opens with the Inputs and Scopes tree folded away. A panel button beside the tabs shows it again, and the browser remembers the choice. The header holds the actions as buttons: **Check top 20**, **Test likely-real N**, JSON and SARIF. Filters fold into one control, and each row is one meta line plus `hook → sink file:line`.

A selected finding has a toolbar with **Sink**, **Source**, **Re-check with Claude** and **Run dynamic test**. A finding no template can test, such as command injection or a `wp_hook` entry, shows no test button and says why.

Why dynamic testing did not run: on the pickybooking 1.0.36 revision, Claude rated all 21 findings likely false positives. Automatic selection therefore picked none. The manual button also stayed disabled because `Connect-Confirm.cmd` was not running. The installed connector now starts that helper when **Run dynamic test** is pressed, after one more run of `Install-Connector.cmd`. Only one helper sweeps leftover sandboxes, and only after it owns the broker link. 657 of 658 image tests passed. The one failure, `test_mu_plugin_dir`, already failed before this change because the image leaves out `docker/confirm/`. [Evidence and limits](TESTING.md#findings-sidebar-and-test-button) · [Design](ARCHITECTURE.md#findings-test-button)

## 2026-12-17 · Connect ChatGPT or Claude with one click

**Connect accounts** on the Studio home page now has a **Connect** button for ChatGPT (Codex) and for Claude (Claude Code, Sonnet and Opus together). Nobody types a command. If the CLI is signed in, the model comes up in about a second. If not, the provider's own sign-in opens. **Disconnect** stops serving and keeps the CLI signed in. The panel and the upload form's model choices update by themselves. Each workstation needs one setup step: double-click `Install-Connector.cmd`. It installs a per-user task that replaces the Codex-only auto-connect and serves both providers. At sign-in it reconnects earlier choices without opening a sign-in. The browser can send only an account name and connect or disconnect. A sign-in window opens only after a click, and a missing CLI shows a link to its installation guide.

Verified live against an isolated broker and web container with both CLIs signed in: first-run adoption, then Disconnect and Connect on Claude, with the upload form following. The sign-in window, the missing-CLI path and the installed task were not exercised live. 642 image tests passed with zero skips. [Evidence and limits](TESTING.md#one-click-account-connection) · [Design](ARCHITECTURE.md#one-click-account-connection)

## 2026-12-17 · Fewer false path traversals, setting-aware content findings

File functions no longer report path traversal when the argument starts with a fixed remote host, such as a reCAPTCHA verification URL. The protected-content rule now checks whether the read is only reached after an administrator changes a setting from its default, and reports those reads as low. Across the 18 local archives only two results changed: Contact Form X dropped from 14 findings to 2, and Search In Place moved from medium to low. Ajax Search Lite stayed medium on 4.13.1 and low on 4.13.2. 616 image tests passed with zero skips. [Details](TESTING.md#live-run-on-public-plugins-2026-12-17)

## 2026-12-17 · Dynamic confirmation

When an upload uses Claude, the most likely real findings are now tested automatically in a disposable WordPress sandbox with no network. After AI triage, up to 5 findings rated likely real or needs your judgement are selected, if a test template exists for how their code is reached. Claude writes a test plan as a fixed JSON form. A host helper (`Connect-Confirm.cmd`) installs the exact uploaded archive and runs the plan. An oracle that observes the effect from outside the request decides the outcome. **Findings** shows Confirmed, Not reproduced, Not testable or Harness error beside the AI verdict. **Run confirmation** tests any other testable finding. Evidence is kept on this computer under `confirmations/<revision>/<finding>/<time>/`.

**CVE-2025-7956 was confirmed end to end on Ajax Search Lite 4.13.1.** The flow was: upload, triage, automatic selection, a spec from Claude, then the sandbox. The first spec missed the code path. The oracle reported that even the administrator saw nothing, and Claude's second spec reproduced the exposure. With hand-written specs, 4.13.2 was not reproduced with its defaults and was confirmed after enabling `show_password_protected_posts`. A live run on seven lesser-known WordPress.org plugins produced 49 findings. Triage kept one, and it was confirmed under a non-default setting in Search In Place 1.5.8. That leak appears unreported and is held locally for private disclosure. See [the live run](TESTING.md#live-run-on-public-plugins-2026-12-17). All 24 owned fixture variants gave their expected result: 12 vulnerable confirmed and 12 sanitized not reproduced, across nine oracles. Analysis stays compile-only. Only the sandbox runs the plugin, and the worker has no Docker access. 609 image tests passed with zero skips. [Commands and limits](TESTING.md#dynamic-confirmation)

## 2026-12-16 · Owner review evidence

In **Studio → Findings**, select a finding and choose **Record evidence**. Save an observation, software versions, configuration notes and an existing QA result with its reference. Pick a review decision independently. **Fixed** can link to another revision you own. **Add an update** retains earlier entries. The list shows the latest owner decision alongside the AI assessment. All observations and fix links are manual. Submitted PHP stays compile-only. The standalone image passed 446 tests with zero skips and the desktop and mobile Chrome check. [Commands and limits](TESTING.md#owner-review-evidence)

## 2026-12-15 · Protected post content

A new rule, `protected_content_exposure` (CWE-862, `content_exposure.py`), reports unauthenticated WordPress handlers (`wp_ajax_nopriv_*`, `admin_post_nopriv_*`, public REST routes) that read post content directly with no password-protection check on their call tree. Direct reads are a `$wpdb` query on `post_content`, `get_post_field('post_content')` and `->post_content`. A password filter that applies only under a condition is traced to the literal defaults in the code. **CVE-2025-7956 is now reported on Ajax Search Lite 4.13.1** as a medium finding: the search's `post_password = ''` filter is skipped because `post_password_protected` defaults to 1. On 4.13.2 the same path is a low finding, because `show_password_protected_posts` defaults to 0 and an administrator would have to turn it on. The other nine local plugin archives and wordpress-popup produced no findings for this rule. Whether the content reaches the response is not modelled, and options saved on a site can differ from the code defaults. 439 tests passed with zero skips. [Evidence and limits](TESTING.md#protected-post-content)

## 2026-12-15 · Dynamic hook registrations

Entry discovery no longer skips WordPress hooks whose names are built at run time. `hook_values.py` evaluates hook names, shortcode tags and callbacks through variables, parameters filled by project callers, `foreach` over literal registration tables, class constants, `define()`, properties and functions that return literals. Each caller and loop iteration is evaluated separately, so an action stays paired with its own handler and with guards such as `if ( $nopriv )`. Before this change, registrations like `add_action( $prefix . 'nopriv_' . $action, … )` were only diagnostics, so their handlers never became entry points. On the 11 local plugin archives, non-literal registration diagnostics fell from 84 to 70. Ajax Search Lite 4.13.1 went from 4 to 0, gaining `wp_ajax_nopriv_ajaxsearchlite_search` → `WD_ASL_Search_Handler::handle`.

**CVE-2025-7956 is still not reported as a finding.** That advisory is unauthenticated search results that include password-protected post content. 4.13.2 fixed it by changing a setting's default from on to off, not by changing code. The scanner now reaches the handler but has no rule for protected-content disclosure. 421 tests passed with zero skips. [Evidence and limits](TESTING.md#dynamic-hook-registrations)

## 2026-12-15 · Findings keep their place

Choosing a finding, a filter or a previous/next link no longer returns the Findings list to the top. The selected finding now opens in the widened right-hand panel with **Previous** and **Next**, **Open sink** and **Open source**. Keys: `j`/`k` next and previous, `s` sink, `o` source, `Esc` close. Back from Source centres the selected row. Opened findings are marked **viewed** in this browser only. The priority score has its own column, so `100` no longer covers the title, and filter groups show their names. 409 image tests passed with zero skips. [Verification](TESTING.md#findings-keep-their-place)

## 2026-12-15 · Claude Opus choice and findings summary

Upload and resubmission forms now offer **Claude Opus (Claude Code)** beside **Claude (Claude Code)**. Each model has its own helper: `Connect-Claude.cmd` serves Sonnet 5.5 and `Connect-Claude-Opus.cmd` serves Opus 5.5, both through the workstation's claude.ai sign-in. **Findings** now opens with a **Summary**. The application counts the potential issues and the high, medium and low findings from the saved report. The selected model writes a short overview and groups the findings into named issues with exact file and line, each linking to its findings. The model receives only titles, severities, classes and locations, never source code, and each issue must cite findings that exist. A Claude upload writes the summary automatically. **Write a summary with Claude** reruns it with either model. An owned five-finding PHP upload with Opus selected produced a 3 high, 3 medium, 0 low summary in about 108 s while the Findings check ran. 408 image tests passed with zero skips. [Evidence and boundaries](TESTING.md#claude-opus-and-findings-summary)

## 2026-12-14 · Claude Code provider and AI finding triage

Choosing **Claude (Claude Code)** for an upload or resubmission now checks the top 20 findings one at a time through the workstation's signed-in Claude Code. **Findings** shows a **Check first** panel, groups results as likely real, needs your judgement or not yet reviewed, and folds likely false alarms into **Probably safe to skip (AI)** with a one-line reason. The code Claude reads is sent to Anthropic under your Claude plan. An AI verdict is an assessment, not proof. The live Claude run is pending: the host login expired during development, so only a simulated broker was exercised. 382 image tests passed with zero skips. [Evidence and boundaries](TESTING.md#claude-code-provider-and-ai-finding-triage)

## 2026-12-14 · Property flows across methods

The taint engine (version 2) now follows values stored in `$this` and static properties to reads in other methods of the same class and its project subclasses, including constructor arguments, setters and promoted constructor parameters. Each finding shows the property write and read as steps. Property flows are at most medium confidence because properties are tracked per class, not per instance. The WordPress popup archive gained seven tainted properties and no new findings. All 291 image tests passed with zero skips. [Verification](TESTING.md#property-flows-across-methods)

## 2026-12-14 · Vulnerability findings

Each revision now publishes a private `.findings.json` from a source-level taint engine and an entry-point and authorization pass. **Findings** in Studio lists leads by priority with filters, exact source links, JSON and SARIF downloads. `python scan.py <php|dir|zip>` runs the same scan headless for CI. Findings are leads for review, not proof of exploitability. Older revisions need **Explore** → **Run review for this revision**. Nothing is sent to a model provider. All 276 image tests passed with zero skips. [Evidence and boundaries](TESTING.md#vulnerability-findings)

## 2026-12-13 · Live input map

The standalone input map now shows completed model guidance and function pattern reviews without a page reload. If the status request fails, **Check again** reads the existing review. The map kept the focused link on the same line of the screen in Chrome. All 146 image tests passed with zero skips. [Verification](TESTING.md#live-input-map)

## 2026-12-13 · Pattern review in context

The input map, Source, call detail and variable graph show the recorded model assessment of a function pattern alongside the call. Studio updates pending labels in place. A pattern review cannot establish runtime safety. All 145 image tests passed with zero skips. [Verification](TESTING.md#pattern-review-in-context)

## 2026-12-13 · Same-name project and PHP functions

Security counts a supported project wrapper once even when it shares a PHP or framework function name. Earlier links still open the same call after refresh. For an older report, use **Explore** → **Run review for this revision** with its saved provider. All 144 image tests passed with zero skips. [Verification](TESTING.md#same-name-project-and-php-functions)

## 2026-12-13 · Variable selection and history

Studio now selects indexed UTF-8 names and interpolated variables. Back restores the exact token selected before opening the graph. This reader change works with the existing variable index. All 141 image tests passed with zero skips. [Selection checks](TESTING.md#variable-selection-and-history)

## 2026-12-13 · Call results on variable traces

**Trace variable** now links the exact argument to the recorded operation and shows how the statement uses its result. A standalone call shows **Result discarded** in the input map. Choose **Explore** → **Run review for this revision** to add these details to older reports using their saved provider. All 140 image tests passed with zero skips. [Browser checks and limits](TESTING.md#call-result-evidence)

## 2026-12-13 · Variable references and control catalog

In [Studio](http://127.0.0.1:6969/), select a variable in Source and choose **Trace variable**. For an earlier revision, use **Explore** → **Run review for this revision**. Security records supported project wrappers alongside known calls. Labels show observed handling. They cannot establish safe rendering or dangerous input. All 138 image tests passed with zero skips. Chrome followed ten occurrences across three files. [Verification and limits](TESTING.md#variable-reference-graph-and-control-catalog)

## 2026-12-13 · Studio reader and security functions

[Studio](http://127.0.0.1:6969/) opens input map links in highlighted PHP context. The desktop reader keeps navigation in place and offers **Full width**. **Security** lists matched calls. For older revisions choose **Explore** → **Run review for this revision** to collect them with the saved provider. Preliminary checks cover nearby syntax and cannot confirm runtime safety. All 130 image tests passed with zero skips. Chrome verified a filtered second page, full width, a saved control note and local model guidance. Cloud responses were simulated. [Verification](TESTING.md#reader-navigation-and-security-functions)

## 2026-12-13 · Automatic Codex connection

Start Code Visualizer through Docker Desktop or Compose. The installed Windows task connects this checkout to the signed-in Codex CLI. [Studio](http://127.0.0.1:6969/) enables Codex without refreshing or changing the selected review mode. Broker restart, replacement, removal and reinstallation passed. All 127 image tests passed with zero skips. The Windows logon trigger was inspected without signing out. [Setup and removal](../README.md#connect-chatgpt-or-claude) · [Verification](TESTING.md#automatic-codex-connection)

## 2026-12-13 · Codex through ChatGPT

The signed-in CLI reviewed a generated HTTP header through upload and resubmission and the local anchor check passed. The default broker has no external network or API keys. Local review remains the default here. 123 tests passed with zero skips. [Verification](TESTING.md#codex-with-chatgpt-sign-in)

## 2026-12-13 · Studio is the default

[Open the workbench](http://127.0.0.1:6969/). The five views now include guided Flow and the directory Matrix. Save a note in context and manage revisions from Projects. Soft sage is the default. The theme picker remembers Dim slate. Compact submissions open static results while the selected model works. All 120 tests passed with zero skips. Chrome verified both palettes, the five views, both legacy renderers and draft preservation during a real local review. Cloud responses were simulated. [Verification](TESTING.md#default-workspace-and-background-review)

## 2026-12-13 · Optional Studio workspace

The first Studio release offered multiline source, basic blocks and caller/callee navigation at `/studio`. The 48-file comparison measured 3.22 seconds to the first Studio source response without prebuilt diagrams and 5.37 seconds with them. All 117 tests passed with zero skips. [Evidence and boundaries](TESTING.md#studio-and-compact-rendering)

## 2026-12-13 · Input triage and revamp plan

The loopback workstation now highlights potentially untrusted inputs, HTTP header markers and model flags at the top of Explore. The input map distinguishes filtered headers and environment reads, compares direct request globals with compiled evidence and shows the model sample size. An owned four-input fixture produced three header links and one local model flag with zero flow leads. The image passed 112 tests with zero skips, both queue smoke scripts and both Chrome journeys. Cloud responses were simulated. Live authentication is still pending provider configuration.

[Verification and measurements](TESTING.md#input-triage-and-compiled-evidence) · [Application revamp proposal](ROADMAP.md#application-revamp-proposal). The next dependency is measuring the time spent in each stage before splitting publication of static evidence from optional model and rendering jobs.

## 2026-12-12 · Input map and model selection

Completed revisions now link to an input map independent of potential flow leads. Upload and resubmit forms offer static analysis, local review, and configured OpenAI or Claude review. Chrome verified two input markers and two local model-selected evidence checks on an owned fixture with zero leads. The queue smoke verified both cloud selections through to saved review results with simulated API responses and a simulated outage. Live authentication remains pending because provider credentials and model IDs are unconfigured. [Test results](TESTING.md#input-map-and-model-selection)

## 2026-12-12 · Static method tracing and coverage

Explore now traces supported public static method arguments and returns and shows request references separately from flow leads. A read-only coverage check on the supplied WordPress archive found 26 direct request-related global references and 624 eligible cross-file calls. An owned static-method fixture published a lead with verified source and sink links and local model guidance. [Test results](TESTING.md#static-method-tracing-and-coverage)

## 2026-12-11 · Automatic cross-file review

New uploads check supported PHP arguments and returns across files and automatically request guidance from the local model when configured. The completion notice links to both endpoints of the first lead. The loopback deployment passed Chrome verification with a real local model and an owned two-file fixture. The reference image passed 99 tests and both queue smoke checks. [Test results](TESTING.md#automatic-cross-file-review)

## 2026-12-11 · Revision explorer and review leads

**Explore** is the completed-revision entry point on the loopback deployment. It pages scope search and call relationships, keeps browser-local pins, and links each source anchor to the verified file and line. The WordPress archive opened with 3,356 scopes across 692 files. Chrome verified the explorer and the legacy Graphviz views. All 91 tests and both queue smoke checks passed. The local flow model publishes review leads, and selected-scope packets support an explicit model review exchange. [Test results](TESTING.md#revision-explorer-and-review-leads)

## 2026-12-11 · Large archive graph publication

The loopback deployment published the WordPress popup archive after the worker bounded the optional **All** graph. The revision contains 692 PHP source records and 3,356 individual scope SVGs. The rebuilt image passed 80 tests with zero skips and both Redis/RQ smoke checks. [Test results](TESTING.md#large-archive-graph-publication)

## 2026-12-11 · Shared-workstation release gate

The roadmap gate is complete for the loopback Docker Compose profile. The final build passed 77 tests with zero skips, both Redis/RQ smoke checks, both renderers in Chrome, and the restart and storage checks. Two clean builds matched 192 Debian package versions, 45 Python package versions, and 42 application-file SHA-256 hashes. The image digests differ. [Release evidence](TESTING.md#shared-workstation-release-gate) · [Run guide](../README.md#quick-start)

## 2026-12-09 · Revision-scoped defensive review

New revisions publish local definition and reference evidence, bounded slices, and a scope comparison. Owners can attach notes, uncertainty, and remediation to verified source anchors. The rebuilt checkout passed 71 tests with zero skips, both smoke checks, and an independent queued two-revision review. The next milestone is shared-workstation release verification. [Test results](TESTING.md#revision-scoped-defensive-review)

## 2026-12-09 · Control flow and source navigation

New revisions publish versioned basic blocks and verified normal successors. The graph page separates this evidence from the legacy source-line graph. Source links show exact declarations or call names, or a physical line reported by VLD, after checking the original source digest. The rebuilt image passed 60 tests with zero skips, both smoke checks, and a queued loop and early-return check. The next milestone is revision-scoped defensive review. [Test results](TESTING.md#control-flow-and-source-navigation)

## 2026-12-09 · Versioned instructions and symbols

New revisions publish `instructions.json` alongside the existing graph and navigation files. Original source bytes supply declaration and call spans. VLD supplies numbered instructions and line-level evidence. The graph page explains resolved, ambiguous, and unresolved calls. The reference image passed 48 tests with zero skips, both smoke checks, and an independent queued three-file upload. The next dependency is verified control flow and source navigation. [Test results](TESTING.md#instruction-model-and-graph-adapter)

## 2026-12-09 · Parser compatibility baseline

The pinned-toolchain corpus covers six benign PHP/VLD pairs and two malformed listings. The rebuilt image passed 33 tests with zero skips and both queue smoke checks. The legacy parser matched 9 of 20 scopes, 13 of 26 exact source locations, and 2 of 12 call targets. The next dependency is the versioned instruction and project-wide symbol model. [Reproduction commands and findings](TESTING.md#parser-compatibility-baseline)

## 2026-12-09 · M0 recovery and storage cycle

Uploads now have a managed revision ID and a filesystem lease. The worker rechecks per-owner and deployment-wide storage quotas before publishing the owner marker. The cleanup command reclaims indexed abandoned work in bounded batches. It preserves published, running, queued, and unmanaged projects.

The reference image passed 31 tests with zero skips and both Redis/RQ smoke checks. Killing workhorses during intake, parsing, and rendering left the previous revision readable and interrupted revisions unpublished. Cleanup reclaimed all three test workspaces. The scale check measured three increasing project sizes from upload to completion. See [commands, evidence, and measurements](TESTING.md).

The quota checks cover logical bytes at admission and publication. Transient writer growth and later graph and query writes remain outside those gates.

## 2026-12-09 · Repository baseline and first implementation cycle

Starting revision `d8e1cdf` contained a Flask/Redis application, an opcode-text parser, two graph backends and historical PHP/ZIP samples. Default unittest discovery found zero automated checks. With dependencies installed, a fresh `import app` failed in a circular import. A benign baseline fixture also demonstrated that the aggregate call ID missed its destination by one.

The first implementation cycle delivers an upload-to-graph path on a specific Linux toolchain. PHP runs in lint mode. ZIPs stage PHP sources under an exclusive project tree. Failed intake and compilation reach the worker as errors. Successful revisions carry source-byte hashes, ordered function IDs and graph artifacts. The default web server runs with debug disabled. Project access uses signed sessions, job ownership and a private marker. Existing projects created by the legacy folder cookie need re-upload.

Four GPT-6 Luna agents at medium effort covered opcode extraction, archive intake, the subsystem audit and independent pipeline verification. The integration pass corrected the renderer's worker-context dependency, a dropped source-row reference, the aggregate ID offset and differences between host and container path handling.

## Verification record

| Check | Result |
|---|---|
| Development image and alternate Dockerfile.prod recipe | Built locally. Python 3.11.18, PHP 8.2.36, VLD 0.18.0, Graphviz 2.43.0, Redis 7.0.15, Linux amd64, runtime UID 10001 |
| Linux unittest suite | 20 passed, zero skipped. Includes real compilation with VLD enabled and disabled |
| Isolated queue smoke | Passed with loopback Redis, RQ and Graphviz. Two-file ZIP, served SVG, source digests, session separation, preserved prior revision and unpublished failed submission |
| Default container HTTP startup | A real cookie-aware HTTP client received 200 on the index, 202 on upload, 201 on completion, and 200 on both the function page and aggregate SVG |
| Windows standard-library subset | 16 passed using Python 3.14.2. Full application integration was exercised in Linux |
| Source hygiene | JavaScript syntax check and Git diff whitespace check passed |
| Extraction benchmark | Median 38.29 ms across seven runs of the three-line fixture. See [method and scope](TESTING.md) |

## Open items

The baseline left recovery after worker termination, cumulative disk quotas and larger parser fixtures open. The [matrix](CAPABILITIES.md) describes the limits of the current CFG, dynamic PHP handling and manual data-flow model. Framework accuracy, finding precision and recall, and interactive browser behavior have no release-level verification.

A credential-like GitHub token was removed from the README clone example. The repository history contains the old text. Revocation is an account-owner action and its status is unknown.
