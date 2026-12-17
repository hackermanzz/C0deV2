# Engineering status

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

The roadmap gate is complete for the loopback Docker Compose profile. The final build passed 77 tests with zero skips, both Redis/RQ smoke checks, both renderers in Chrome, and the restart and storage checks. Two clean builds matched 192 Debian package versions, 45 Python package versions, and 42 application-file SHA-256 hashes. The image digests differ. [Release evidence](TESTING.md#shared-workstation-release-gate) · [Run guide](../README.md#run-on-a-shared-workstation)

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
