# Testing and measurements

Build from the checkout after editing. These commands work without bind-mounting the source tree, including on Windows Docker Desktop.

```sh
docker build -t codevisor:local .
docker run --rm --network none codevisor:local python -m unittest discover -s tests -v
docker run --rm --network none -e PYTHONPATH=/app codevisor:local python tests/smoke_queue.py
docker run --rm --network none -e PYTHONPATH=/app codevisor:local python tests/benchmark_pipeline.py
docker run --rm --network none -e PYTHONPATH=/app codevisor:local python tests/smoke_recovery.py
docker run --rm --network none -e PYTHONPATH=/app codevisor:local python tests/benchmark_revisions.py
```

The full suite requires the Flask dependencies, Graphviz, PHP CLI and VLD. The pipeline tests use unittest skips when PHP/VLD is unavailable. Check the skip count before reporting a pass. Archive and VLD wrapper tests use only Python's standard library and can run individually on the host.

## Tabs for open files

2027-01-01. Windows 11 with Docker Desktop, Chrome 159, Playwright 1.66.0. A disposable container of `Dockerfile` ran on port 16969.

| Check | Result |
|---|---|
| Full suite | 1,949 tests, 0 failures |
| `browser_source_tabs.py` | Passed: position of each file, search, Back, Findings, Notes, reload, full width, closing, files with the same name, a saved link that no longer works, 375 pixels |
| `browser_reader.py`, `browser_studio.py` | Passed. Two selectors of `browser_studio.py` were out of date and are corrected |

Not tested: Firefox and Safari.

## Grouped findings

2027-01-01. Windows 11 with Docker Desktop. Milestone A of the [plan](prompts/findings-and-storage.md).

| Check | Result |
|---|---|
| Full suite | 1,949 tests, 0 skips. All passed, except `test_only_a_poc_run_may_be_large` in some full runs (`BrokenPipeError`). Under load it fails in about 5 of 100 runs, also on the code before this change. Load all modules of a container before the first test runs, as `unittest` does. If a runner imports `test_confirm_standalone` later, 3 of its tests can fail. |
| Tickets CAD | 854 findings. The list has 9 type rows instead of 36 pages. The types have 156 file rows |
| 18 saved projects | At most 9 types in a project, and at most 91 files in a type |
| Page time of Tickets CAD, median of 10 | First page 98 ms. Before the change, two runs gave 97 and 100 ms |
| Browser, Tickets CAD (old report) | Open and close of types and files, `j`, `k`, Escape and keyboard focus. The scroll position and the open rows stay |
| Browser, 375 pixels | No sideways scroll |

An earlier layout of the same day had one row for each type and file. Its check on Ultimate Member 2.14.3, with test data as AI results, showed that a simulated refresh keeps the open rows. That check was not repeated for the type rows.

Not tested: Firefox and Safari, and a refresh from a live check. An old report does not name the Composer packages and data files that its scan left out. A new scan of the project adds them.

## Floating script window

2027-01-01. Windows 11 with Docker Desktop.

| Check | Result |
|---|---|
| Full suite | 1,939 tests OK, 0 skips |
| Built-in Chromium browser, owned fixture, fake sandbox answer | The script, its text and a run in progress stayed while the page changed between Findings and Source. Unsaved text came back after a change to Notes and after **Full page**. Move, resize, hide, F2, **Discard** and **Delete test** work. **Run** became available after the sandbox opened on another page |
| Finding panel | It stays usable beside the window |
| Browser, 400 pixels | No sideways scroll |

Not tested: Firefox and Safari. The browser checks were done by hand, so no automatic test covers the window script.

## Request list of a script

2027-01-01. Windows 11 with Docker Desktop, the rebuilt Compose stack.

| Check | Result |
|---|---|
| Full suite | 1,936 tests OK, 0 skips. 1,927 before the change |
| Changed older tests | The result of a run has the requests. The fake Docker of `test_poc_sandbox.py` takes the script out of the recorder. One test prints more, because the kept output is larger |
| Tickets CAD 3.44.7, live | A script with `requests` opened a page, logged in and opened a second page. The list showed the 3 requests. One changed parameter, sent again, gave the page of the new value with the same session |
| First version of the list, live | It kept 4 KiB of an answer, which was only the page head. An answer now has up to 200 KiB and a text view |

`requests` is tested live only, because the test image does not have it. The unit tests use `urllib`.

## Saved database

2027-01-01. Windows 11 with Docker Desktop, the rebuilt Compose stack.

| Check | Result |
|---|---|
| Full suite | 1,927 tests OK, 0 skips. 1,920 before the change |
| Tickets CAD 3.44.7, live | The supplied SQL file is from version 3.43.0, so each start showed an update page. The upgrade of the vendor changes 25 tables. After one upgrade and **Save database**, a new sandbox starts without that page. A dump of its database is identical to the dump of the upgraded one |

Not tested live: a dynamic test of a finding on a saved database, and a database larger than 1 MB (unit tests only).

## Own tests and setup files

2027-01-01. Windows 11 with Docker Desktop, the rebuilt Compose stack.

| Check | Result |
|---|---|
| Full suite | 1,920 tests OK, 0 skips. 1,903 before the change |
| Changed older test | The size limit of the project form. It is higher, because the form also has the setup files |
| Tickets CAD 3.44.7 (public application), live, only through the forms of Studio | The archive has no configuration file, so the sandbox opened its installer before. With one setup file the application starts. An own script for a bug that the scan does not report ran in the project sandbox, with two controls that hold. The database of the sandbox shows the same result |
| Result of the operator | Shown as "Operator: Vulnerable" in the list. The report of the scan did not change |
| Browser, 1000 and 420 pixels | No sideways scroll |

Not tested live: a dynamic test of a finding with a setup file (unit tests only), and a setup file that replaces a file of the upload (unit tests only).

## No access to the Docker host

2026-12-31. Docker 29.10.2 on Linux.

| Check | Result |
|---|---|
| Full suite | 1,858 tests OK, 0 skips. 1,854 before the change |
| Scan of the sandbox network for a listener on all host addresses, live | Before: found at the gateway address. After: not found in 28 of 28 WordPress sandboxes |
| 14 WordPress fixtures, both variants, live | 28 of 28 expected results. This includes `cvm-ssrf` (listener), `cvm-sqli` (query log) and `cvm-file-write` |
| Standalone fixtures, 39 findings in 5 applications, live | Same results with and without the block |
| **Start sandbox** and a page through the relay, live | `connect-localhost`, `connect-loopback`, `sibling-files` and `login-tests` answer |
| Script editor in Chromium, live | Run, edit, download and reset work |

A first version of the check read the gateway with a template. Docker prints `invalid IP` for a missing gateway, so every sandbox stopped. The live run found this. The check now reads JSON.

Not tested: Docker Desktop, a real Docker 27 or older (unit tests only), IPv6 networks (the test host has no IPv6), and the complete Compose stack. The stand-in images of the sections below were used.

## Script editor for every finding

2027-01-01.

| Check | Result |
|---|---|
| Full suite | 1,903 tests OK |
| Fixture `login-tests`, rebuilt Compose stack, live | A finding without a test opened the editor. The starter script and an own script ran in the project sandbox. The own script was saved for that finding only. It reached the application and not the internet |

Not tested live: an unconfirmed WordPress finding (unit tests only).

## Nonces and the script editor

2026-12-31. Milestone 2 of roadmap item 34, and the script editor.

| Check | Result |
|---|---|
| Full suite | 1,854 tests OK, 0 skips. 1,800 before the change |
| New fixture `cvm-nonce-xss`, live | Anonymous. The nonce is in the script of a shortcode. The test found the page, and the PoC reproduced. Sanitized variant with the same page: not reproduced |
| Nonce on an admin page, live | Subscriber. The nonce is in a form field. The PoC logged in, read it and reproduced. Sanitized variant: not reproduced |
| Editor, live in Chromium | Standalone fixture `login-tests`. Run of the generated file, edit, Ctrl+Enter, download, reload, reset. An edit removed the "Verified" badge and reset brought it back. No console error, no sideways scroll at 420 pixels |
| Reach of an edited script, live | `wp`: yes. `example.com` and `1.1.1.1`: no. A listener on all addresses of the Docker host: yes, through the gateway of the internal network. IPv6 was not tested |
| Containers | The `sandbox` and `review-broker` stages build and import. The Compose stack was not started. The stand-in images of the section below were used |

## Downloadable proof of concept

2026-12-30. Milestone 1 of roadmap item 34.

| Check | Result |
|---|---|
| Full suite | 1,800 tests OK, 0 skips. 1,703 before the change. No older test was removed |
| WordPress fixtures, live | The PoC of the vulnerable variant reproduced for `cvm-xss`, `cvm-redirect`, `cvm-file-read`, `cvm-protected-search` and a REST route that needs a subscriber login. The same plan on the sanitized variant: not reproduced, 5 of 5 |
| `cvm-shortcode-xss`, live | Confirmed by the test. Studio gives the reason that the marker is in site content |
| Standalone fixture `login-tests`, `welcome.php`, live | Upload, scan, dynamic test, Studio, broker, sandbox service and PoC container in one chain. The PoC registered, logged in and reproduced. An edit to `welcome-safe.php` was not reproduced. The confirmation record did not change |
| Containers | The `sandbox` and `review-broker` stages build, and their modules import. No container, network or volume of these runs stays |
| Browser | The panel at 1400 and 420 pixels, in both themes. No sideways scroll and no console error |

Limits of the live runs: WordPress 6.8, PHP 8.3 and 8.2. The sandbox images were local stand-ins, because the build machine could not reach all hosts: no WordPress checksum check, no Chromium and no `gd`. The Compose stack was not started. A standalone application in a URL folder has only unit tests.

## Public standalone applications

2026-12-30. Taint engine version 7 compared with version 6 on 33 public PHP applications from GitHub and 26 free projects from phpgurukul.com (management systems, CMSs, shops). The sources are not in the repository.

| Check | Result |
|---|---|
| Full suite | 1,717 tests OK in 75 files, 0 skips. In one earlier run, a test of `test_claude_link.py` failed with a broken pipe under load. It passed 3 of 3 times alone. PHP 8.2 with the pinned VLD, Python 3.11, Graphviz from Ubuntu. The project image was not built, because `snapshot.debian.org` was not reachable |
| Changed older tests | The expected engine version. Three test validators that the engine now understands without a review. Two upload fixtures, now class `file_upload` |
| 30 applications that both versions can scan | 7,908 findings before, 7,922 after. Exposure `unauthenticated`: 6,284 before, 2,844 after |
| Applications that did not finish in 240 s | openSIS (1,690 files) and DomainMOD (3,999 files) finish now, in 70 s and 119 s. ITFlow (4,836 files) still does not finish in 290 s |
| 41 sample plugins | 1,117 findings before, 1,120 after. 17 lost, 20 new. Each lost finding was read, and all 17 are false: 13 values that `preg_replace` cleans, and 4 paths in `tmp_name` |
| Findings that were confirmed on local installs | All are still reported |

**Cause of each change**

| Gap | Change |
|---|---|
| Nested values were evaluated again and again in `page_conditions` | The writes of a scope are read once. This step took more than 200 s for openSIS, now 5 s |
| Composer packages and large data files used the time budget | For a standalone application they are left out. The report lists them as a limitation |
| The project was parsed twice for the entry points | It is parsed once |
| A login function that ends the request was no guard | Exposure `possibly_authenticated`. The finding names the check |
| A sink took the exposure of each page that calls the same request helper | The pages that reach the sink decide |
| A part that starts with `defined('X') || exit` counted as a page | It takes the exposure of the pages that include it |
| `preg_replace` and `preg_match` with a list of harmless characters, `isset($list[$key])`, `filter_input` with a check | Understood as sanitizers or checks |
| `$con`, `$link` and `$conn->real_escape_string()` | Known. An escaped value outside quotes is reported |
| Upload with the extension of the client | New class `file_upload` (CWE-434) |
| Login check with an exception that the URL can meet | New rule `php.authz.url_exception` (CWE-288) |
| Login check that redirects without `exit` | New rule `php.authz.redirect_without_exit` (CWE-698) |
| CodeIgniter 3 and 4 | Request methods and raw query builder conditions are known |

**26 free PHPGurukul projects**

| Check | Result |
|---|---|
| Findings | 1,933 before, 1,921 after. `path_traversal`: 71 before, 28 after. `file_upload`: 37 new |
| Login check that redirects without `exit` | 10 checks in 6 projects. One was run on a local install: a visitor without a login gets the administrator page and can delete a user |
| The same rule on the 41 sample plugins | No finding |

**Open gaps**

- Smarty and other template files are not read.
- A getter with one branch for each key mixes the keys. emlog has about 1,500 false XSS findings for this reason.
- A path in a file name taints the content of the file. Chyrp has about 200 false XSS findings for this reason.
- A view that is included through a path function does not get the variables of the page. One confirmed XSS was missed for this reason.
- No rule for a role column that is written without a level check, a password reset without a token, or an object of another user.
- PHPFusion (2,798 files) still reaches the time budget of 60 s. Its report is partial and says so.
- Routes of CodeIgniter and route tables are no entry points. These findings have the exposure `unknown`.

## Public applications through the full stack

2026-12-30. The Compose stack with local base images: upload in Studio, findings, **Start sandbox**, **Run dynamic test**. No connected account, so no model ran. The applications are the ones of the section above.

| Check | Result |
|---|---|
| Full suite | 1,736 tests OK in 75 files, 0 skips |
| Settings found for an automatic start, 56 applications | 22 before, about 32 after |
| Dynamic tests on 21 free PHPGurukul projects, up to 6 for each | 45 findings confirmed in 14 projects, SQL injection and XSS. The names that were searched match published CVEs in most cases |
| Results without a confirmation | 20 `condition_unmet`, 15 `login_unknown`, 2 `no_request`. Some findings have no test, because of their class |
| OpenDocMan 2.11.0 | Starts without a manual step. The SQL injection of the manual check is confirmed when the database has one user-defined field. With the supplied database, the result is `condition_unmet`: the page does not reach the statement |
| Tickets CAD 3.44.7 | Starts after the owner enters the connection settings. Three findings of the manual check were repeated by hand in this sandbox. Their classes have no automatic test |
| Tickets CAD, exposure `unauthenticated` | 367 of 857 findings before, 119 after |
| OpenDocMan, storage of one revision | 677 MB before, 156 MB after |
| Internet from the sandbox | Blocked in each run |

**Gaps that were closed**

| Gap | Change |
|---|---|
| One file in Latin-1 stopped the upload | The text is decoded with replacement characters |
| Large application stopped the worker (1 GiB) | `CODEVISOR_WORKER_MEMORY`, default 4 GiB |
| Sandbox had no access to the Docker socket on Linux | `CODEVISOR_DOCKER_GID` |
| Composer packages filled the storage quota | Left out at the upload of a standalone application |
| Settings in a sample file, a constructor or a leftover demo file, two SQL files, PHP version in `composer.json` | Detected |
| `alert()` in a page stopped the screenshot for 45 s | Script dialogs do nothing |
| Pages behind a front controller | The request uses the URL of the route |
| `$_GET['a'] ?? ''` and equal forms in a condition | Solved |
| Value in the name of a table | An error about the shortened name is evidence |
| All pages share one database function | The page that reads the source decides the exposure |
| Login check in a called function, or `strlen($_SESSION['id'] == 0)` | Evaluated |

**Open gaps**

- No plan for an account without a registration page. About 1,000 findings in the 26 PHPGurukul projects stop with `login_unknown` for this reason.
- The engine still misses one XSS in emlog that a source review found, and it has no rule for a missing level check.
- No automatic test for `path_traversal`, `file_upload` and `missing_authorization`.
- An application whose installer makes the tables needs an SQL file from the owner.
- The schema check skips statements with a table prefix from `$GLOBALS`.
- A stopped worker keeps its test in the state "running" for about one minute.
- PHP 7.4 and 8.3 images were not built here: `archive.debian.org` was blocked, and only 8.2 and 8.4 base images were prepared.

## Persistent sessions

2026-12-29.

| Check | Result |
|---|---|
| Full suite | 1,703 tests. Two new tests failed because they read `Max-Age`, but Flask sends `Expires`. After the correction of these tests, `test_persistent_session.py` passes (6 tests). The other modules were not run again |
| Separate Compose stack without a key, live | Upload, `down`, `up`: the same cookie opens the project and its findings. A second browser does not see it. **Delete all projects** removes it |
| Running stack | `web` was replaced with its earlier key, then without the variable. The key is the same |

## Standalone applications in the sandbox

2026-12-23. Milestones A to D and part E0 of the [plan](prompts/standalone-sandbox.md). Milestone A: type detection, override, start, SQL import, **Open site** and **End**.

| Check | Result |
|---|---|
| Full suite | 1,182 tests OK, 0 skips. 1,029 before the change. No older test was removed |
| New tests | 153. Deliberate faults were tried in a copy for the new checks. Redundant checks that no test needed were removed |
| Findings on 41 sample plugins and the portal | 1,361 before and after, identical |
| Type of the 41 sample plugins | `wordpress_plugin` for all 41 |
| WordPress fixtures `cvm-sqli` and `cvm-xss`, live | Same results as before: the vulnerable variant is confirmed, the safe variant is not reproduced |
| Fixtures that connect to `localhost` and `127.0.0.1`, live | Both read their row on PHP 7.4, 8.2 and 8.4, with `mysqli` and PDO. Their files are unchanged |
| Request from an application page to the internet, live | Blocked |
| SQL import, live | `source`, `\!`, `system`, `tee`, `LOAD DATA`, `INTO OUTFILE`, a syntax error and a slow statement stop the import. No file is made. `CREATE USER` has an effect only in the database container |
| Cleanup, live | No container, network or volume of these runs stays |

**Portal** (`Online-Shopping-Portal-project-V2.0.zip`, SHA-256 `60bd6985`…, not in the repository). Detected: standalone, `mysqli`, web root `shopping`, database `shopping`, PHP 8.2 and SQL mode from the SQL file. It starts in 17 to 27 seconds when the images exist. A user can register and log in through the address on `127.0.0.1`. All 3,523 files are unchanged. The start also works on PHP 7.4 and 8.4.

**Browser.** Checked at 1024 and 375 pixels with a standalone application, a plugin, a revision without a saved type, and an application with unknown settings. No page scrolls sideways. This used a separate test stack, not the installed services.

Repeat the unit tests with `python -m unittest tests.test_stored_values tests.test_stored_xss tests.test_stored_scan tests.test_stored_studio tests.test_project_type tests.test_site_sandbox tests.test_confirm_standalone tests.test_site_studio tests.test_standalone_protocol tests.test_sql_statements tests.test_schema_check tests.test_page_request tests.test_page_confirmation tests.test_finding_confirm tests.test_confirm_link`.

**Fixes of the known gaps, 2026-12-23.** Seven gaps of milestone A were closed.

| Check | Result |
|---|---|
| Full suite | 1,229 tests OK, 0 skips. 1,182 before. One expected result changed: the place of files next to a web root that has a URL folder |
| Findings on 41 sample plugins and the portal | 1,361 before and after, identical |
| Type, evidence and start plan of the 41 plugins and the portal | Identical. All 41 are `wordpress_plugin` |
| Connection values and themes, 46 more cases by hand | Clear values are read from `new Db(...)` and `$config['x'] = ...`. Values that differ or are unclear give a question to the owner |
| Deliberate faults | Every new check has a fault that makes a test fail |
| WordPress fixtures `cvm-sqli` and `cvm-xss`, live | Same results as before, for the vulnerable and the safe variant |
| `connect-localhost`, `connect-loopback`, `sibling-files` and the portal, live | All open. Files unchanged. The import is not in the query log, and each page request is |
| `sibling-files`, live | The page in `/public/` reads `../config.php`, and `../assets/note.txt` opens in the browser |
| Unfinished and kept sandboxes, live, WordPress and standalone | A simulated sweep removes only the unfinished run. A finished run stays, also when its containers are stopped |
| Browser, 1024 and 375 pixels, separate test stack | A stopped sandbox shows **Sandbox stopped** and **End**, with no link, address or account. **End** removes it. The state of the finding panel used a saved record that was written by hand |

**Milestone B, schema check and repair, 2026-12-23.**

| Check | Result |
|---|---|
| Full suite | 1,300 tests OK, 0 skips. 1,229 before |
| Findings on 41 sample plugins and the portal | 1,361 before and after, identical |
| Deliberate faults | Each of 48 faults in the reader, the check, the repair, the protocol and the record makes a test fail. The Studio part had 33 more |
| B-1 to B-3, B-5, B-7, B-8, B-11 | Pass as unit tests |
| B-4, B-6, B-8, B-9 on MariaDB 11.4, fixture `schema-gaps` | It finds the missing table and its four columns, and the missing column of `notes`. Existing columns and rows are identical after the check and after the repair. 20 hostile or changing statements change nothing, and no second statement runs |
| B-10, fixture `schema-gaps` | `search.php`: Confirmed as shipped. `basket.php`: Confirmed after schema repair. Both safe copies: Not reproduced. A test script sent the requests, because the automatic tests are milestone C |
| B-12, portal | 128 different statements checked, 6 places not checked. 5 missing tables and 34 missing columns, all confirmed by hand in the source. The form on `signup.php` is missing on the supplied database and present after the repair. A test user can register and log in. All 3,523 files are unchanged |
| WordPress fixtures `cvm-sqli` and `cvm-xss`, live | Same results as before, for the vulnerable and the safe variant |
| Query log and cleanup, live | No statement of the check is in the query log. No check database, account, container, network or volume stays |
| Statement reader on the 41 plugins | No error. The slowest takes 17 seconds. Before the step limit, one plugin did not finish in 9 minutes |
| Browser, 1024 and 375 pixels, separate test stack | Supplied start, repaired start and **End** with a standalone application. A plugin and a revision without a saved type show no change. The labels in the finding panel used a record that was written by hand |

The portal's missing tables are `addresses`, `cart`, `ordersdetails`, `tbladmin` and `students`. The last one is not in the plan: `my-account.php` line 32 updates it, which is a defect of the portal. The 6 places that are not checked:

- Two texts are built in a loop (`includes/main-header.php` line 72, `my-cart.php` line 204).
- Three statements in `admin/include/sidebar.php` use `Orders`, and the database has `orders`.
- One statement in `admin/edit-product.php` writes the table name `subcategory` in two ways.

**Milestone C, automatic tests without login, 2026-12-23.** No model takes part. The program builds each request from the finding and the parsed code.

| Check | Result |
|---|---|
| Full suite | 1,420 tests OK, 0 skips. 1,300 before. One older test was replaced: it said that an application has no dynamic test. When live tests ran at the same time, `test_never_falls_back_to_an_api_key` failed once: the broker answers before it reads the request. It passed in four later runs |
| Findings on 41 sample plugins and the portal | 1,361 before and after, identical |
| Deliberate faults | Each of 65 faults makes a test fail. The request builder had 28 more, and the Studio part had its own set |
| C-1 to C-8 | Pass as unit and integration tests |
| C-10, fixture `page-tests`, live | `search.php`, `number.php`, `hello.php`, `register.php`, `profile.php`, `other-statement.php`, a path with spaces and a library page: Confirmed as shipped. `wish.php`: Confirmed after schema repair. `crash.php`: Not testable. `member.php` needs a session, so nothing is sent |
| Safe pages of `page-tests`, live, three times | Not reproduced in all runs: `search-safe`, `number-safe`, `wish-safe`, `hello-safe`, `hello-json`, `profile-safe`, `register-safe` and the safe statement of `other-statement.php` |
| C-9, WordPress fixtures `cvm-sqli` and `cvm-xss`, live | Same results as before, for the vulnerable and the safe variant |
| C-11, `billingcity` in `my-cart.php` of the portal, live | Confirmed as shipped, on PHP 8.2 and with the SQL mode of the SQL file |
| Evidence of 68 confirmed SQL runs | A separate script, which does not use the project code, checked each one. The database accepted the neutral and the marker statement, the marker is outside the quotes, and the label agrees with the database |
| Isolation and cleanup, live | The runner and the application container cannot reach the internet or the host. No container, network or volume of these runs stays |
| Browser, 1024 and 375 pixels, separate test stack | Real tests from the button, with no model connected: supplied, repaired, not reproduced and an unmet condition. A plugin and a revision without a saved type show no change |

**Portal, all SQL injection findings outside library folders.** The program built a request for 48 of 167 findings, and all 48 ran live. 107 need a session, and 12 use `$_FILES`. The 9 XSS findings outside library folders also need a session.

| Result | Findings |
|---|---|
| Confirmed as shipped | 32 |
| Confirmed after schema repair | 8. They need `cart`, `tbladmin`, `ordertrackhistory.canceledBy` or `orders.orderNumber`, which are not in the supplied SQL file |
| Not testable, condition not met | 8. The code runs only when a row in the database agrees with the request |

`bcity` in `checkout.php` and the findings in `bill-ship-addresses.php` need a session. Milestone D tests them.

The first portal run gave a wrong result for `signup.php` line 13. The neutral request stored a user, and the marker request then took the branch for an existing user. The other fields of an `INSERT` now get a new value in each request. The 15 findings with an `INSERT` ran again with this change.

**Milestone D, tests with a login, 2026-12-24.** No model takes part. The program finds the registration and login forms in the code. The sandbox registers an account and logs in through these forms.

| Check | Result |
|---|---|
| Full suite | 1,540 tests OK, 0 skips. 1,420 before. When live tests ran at the same time, two older tests that depend on time failed: `test_never_falls_back_to_an_api_key` and `test_spec_busy_past_the_deadline_is_a_rerunnable_harness_error`. The suite passed again without that load |
| Deliberate faults | 43 faults in the main check, and a set for each of the four parts. Each fault makes a test fail |
| D-1, D-3, D-4, D-5 | Pass as unit and integration tests. D-5 also passed in the browser: a real password, an external address and a password in the address are refused |
| D-2, findings on 41 sample plugins and the portal | 1,361 before and after. All 41 plugins are identical. 156 portal findings change from open to login needed. Their login checks were read by hand. Two findings that need only a filled guest cart stay open |
| D-6 | No session id in 1,162 evidence files of the portal runs. The 80 password values in the requests are all generated by the sandbox |
| D-7, fixture `login-tests`, live | `account.php`, `orders.php`, `welcome.php`: not confirmed without login, Confirmed as shipped with login. `address.php`: Confirmed after schema repair with login. `loose.php`: confirmed without login, because its check does not stop the page. `staff.php`: Not testable, because no page registers a staff account |
| Safe pages of `login-tests`, live, three times | Not reproduced in all 12 runs: `account-safe`, `orders-safe`, `welcome-safe` and `address-safe` |
| D-8, `bill-ship-addresses.php` of the portal, live | All 8 findings: not confirmed without login, Confirmed as shipped with login |
| D-9, `bcity` in `checkout.php` of the portal, live | Confirmed after schema repair, with login. Never confirmed as shipped |
| WordPress fixtures `cvm-sqli` and `cvm-xss`, live | Same results as before |
| Milestone C on the final code, live | 13 cases of `page-tests` and 13 portal requests without login: same results as before |
| Evidence of 112 confirmed SQL runs of milestones C and D | A separate script, which does not use the project code, checked each one and found no problem |
| Isolation and cleanup, live | No access to the internet or the host. No container, network or volume of these runs stays |
| Browser, 1024 and 375 pixels, separate test stack | Tests from the button with steps from the code and with steps of the owner, the login form, a kept sandbox with its account, a plugin and an old revision. The login by hand also works in a kept sandbox |

**Portal, all SQL injection findings outside library folders, after milestone D**

| Result | Findings of 167 |
|---|---|
| Confirmed without login (milestone C) | 40 |
| Confirmed as shipped with login | 17 |
| Confirmed after schema repair with login | 22: `checkout.php`, `manage-addresses.php` and `payment.php` |
| Not testable, condition not met | 8 |
| Not testable, the page stopped with a PHP error | 1: `my-cart.php` line 51 needs a filled cart |
| Not testable, no login | 67 admin pages. The application has no registration for an administrator, and no page sets the session value `aid` that 34 of these findings need |
| Not testable, no request | 12, which use `$_FILES` |

**Milestone E, part E0: stored XSS in the taint engine, 2026-12-24.** Static analysis only. The dynamic test (part E1) is not built.

| Check | Result |
|---|---|
| Full suite | 1,669 tests OK, 0 skips. 1,540 before. Four expected values changed: the engine version is 6 |
| Findings on 41 sample plugins and the portal, without the project type | 1,361 before and after, identical |
| Portal as a standalone application | The 244 findings are identical. 88 stored XSS findings are new |
| Scan time, old and new code side by side on the 8 slowest plugins | 164.5 s and 167.5 s of processor time |
| Comparison with a separate text search that does not use the engine | 190 pairs of a write and an output are in both lists. 32 are only in the search and 20 only in the engine. Each difference was read by hand |
| `admin/manage-users.php` of the portal (E-8, static) | No finding. With `htmlentities` removed in a temporary copy, 11 findings |
| Deliberate faults | 40 in the SQL reader, 40 in the engine, 19 in the wiring and 22 in Studio, plus 31 more in the main check. Each one makes a test fail, except one in Studio that changes no behaviour |
| Fixture `stored-tests` | 8 findings. No safe copy is reported |
| WordPress fixtures, `page-tests` and `login-tests`, live | Same results as before, case by case: 25 cases and 13 safe pages. Nothing stays after the runs |
| Browser, 1024 and 375 pixels, separate test stack | The section **Stored value**, its links, the list and the hint for the dynamic test. An old revision and a plugin show no change. **Run review** adds the 88 findings to an old portal revision |

**Hand review of the 88 portal findings**

| Result | Findings |
|---|---|
| Correct: raw text goes from the write to the output | 71. For 20 of them the table `addresses` is missing in the supplied SQL file |
| False: number column | 14. They have low confidence and show the column type |
| False: `orders.productId` | 3. `array_combine` in `my-cart.php` takes these keys from the session. The engine mixes keys and values of this function |

- `products.productImage1` (3 of the 71) is correct only for the writes in `insert-product.php` and `update-image1.php`. The other two store four characters of the file name.
- Many values are visible only to the user who wrote them, for example the billing address. The scan does not decide this.

Known gaps of stored XSS:

- `my-cart.php` updates the row of the session user, but the statement also runs without a login. The write then shows **no login**, although a guest has no row.
- Two real outputs of `products.productName` are missed (`includes/main-header.php` line 95 and `my-cart.php` line 226). A loop and `substr` build the SQL text.
- Not followed: a value that is read and written again, `INSERT ... SELECT`, `ON DUPLICATE KEY UPDATE`, `UNION`, derived tables, SQL expressions around a value, `sprintf` texts, `$_SESSION`, and variables that an included file prints.
- Not followed: `bind_param` before the variable gets its value, `mysqli_stmt_prepare`, and `$row[1]` after `SELECT *`.
- The scan does not check that the write and the output use the same row.

Known gaps of the tests with a login:

- A login that sets the session in a function or a class is not found. The owner can enter the steps in Studio.
- An account that cannot be registered, such as an administrator, has no test. Studio does not accept a real password, so steps of the owner do not help there.
- PHP sessions must be in the default folder of the image. Another session store gives **Not testable**.
- A login check in a class method is not found. The finding then shows as open.
- A page that sets a session value without a password field makes this value a guest value. A login with only a token thus shows as open.
- After an error in the login form, Studio shows the reason on a separate page. The browser's Back button can lose the typed steps.

Known gaps of the page tests:

- A new value has two digits or more, and the marker of a number has nine. A column that is too small refuses the statement, and the result is **Not testable**.
- A page that writes to `$_GET` or `$_POST` itself can get a request that is not correct.
- There is no request for `$_FILES` and for field names that the code computes. A page that reads the request only with `filter_input` has no page test.
- The additions for one finding can include tables that only an earlier statement of the same page needs.

Known gaps of the schema check:

- A word without quotes, for example `status = Active`, looks like a missing column.
- A column that the code reads only from the result of `SELECT *` is not found.
- A name that differs only in upper and lower case is reported and not repaired. Windows servers accept it.
- An added column can stop an `INSERT` without a column list. Studio lists these statements.
- Types are guesses. An added column is always nullable text.
- After a start that fails, Studio offers the repair again only when that start gave a report with additions.

Known gaps of milestone A:

- Studio asks the owner for connection values that come from `$config = require 'config.php'`, from an array that is passed on as a whole, or from computed keys.
- A connection value can be wrong if a method changes it through a reference parameter, or if a trait declares the constructor. The owner can correct the settings in Studio.
- Files next to a web root that has a URL folder can be opened in the browser of the sandbox, as on a usual local server.
- If the sandbox service does not answer, Studio shows a stopped sandbox as open.
- If someone starts the stopped containers again, Studio shows the sandbox as open, but its data is gone, because it was in memory.

## Login checks that stop nobody on PHP 8

2026-12-29. `if (strlen($_SESSION['alogin']) == "")` stops a visitor on PHP 7 and stops nobody on PHP 8. Before this change the scan already showed the code behind such a check as open, but it did not report the check.

| Check | Result |
|---|---|
| Full suite | 1,690 tests OK, 0 skips. 1,669 before. No older test changed |
| Fixture `session-checks` | 4 findings: `==` and `!=`, both quote types, both operand orders, and a check in an included file. The 4 safe pages give none |
| Student Result Management System 2.0 (not in the repository) | 18 new findings, one for each of the 18 pages with the check. The SQL injection finding is unchanged |
| 41 sample plugins and 10 PHP applications, old and new code | All 1,937 old findings are identical. New findings only in Student Result Management System 2.0 |
| Processor time for these 51 archives | 316 s before, 337 s after, one run each |
| Deliberate faults | 19 in the new code. 18 make a test fail. The other one only removes a filter that saves time |

Known gaps:

- The scan does not read the PHP version of the server. The limitation of each finding tells that the check works on PHP 7.
- Not reported: a check in a class method, a check that only hides a part of a page without a redirect, and code after the check in the same function.
- No dynamic test can check this finding on a standalone application. **Run dynamic test** is not available for it.

Repeat with `python -m unittest tests.test_session_checks tests.test_session_guards tests.test_entry_points tests.test_vuln_scan`.

## Model lists of the connected accounts

2026-12-29. Acceptance: the model lists offer each model that the connected subscription can use. A model outside the plan is not offered and is refused.

| Check | Result |
|---|---|
| Full suite | 1,697 tests OK |
| Queue smoke test (`tests/smoke_queue.py`) | Passed |
| Codex list, live, ChatGPT account | 11 models. Three of them answered a request |
| Claude list, live, Pro account, Claude Code 2.1.358 | 16 models listed, 11 offered. Fable 5, 5.1, 5.2 and Mythos 5.1, 5.2 need usage credits and are not offered |
| Upload with `gpt-6-luna`, live | Review complete |
| Upload with `claude-haiku-5-5`, live | Review, summary and triage complete. The saved model is `claude-haiku-5-5` |
| Upload with `claude-mythos-5-2`, live | Refused with 422 |
| Restart of the `accounts` service, live | Both lists return in about 2 seconds. No model is checked again |

Not run live: a new sign-in, the hourly refresh, and an account of another plan.

Repeat the unit tests with `python -m unittest tests.test_account_service tests.test_connect_claude tests.test_claude_link tests.test_review_broker tests.test_connect_panel tests.test_input_map tests.test_findings_integration`.

## Studio workspace and notebook

2026-12-19. Acceptance required a closed list on new review, a temporary detail panel, a single project bar, a working upload dialog, return to a saved view and owner-only notes kept separately per revision. The baseline image passed the existing saved input note test. The prior reader opened Source after upload and reserved space for an empty inspector.

Docker 29.10.1, Python 3.11.18 and PHP 8.2.36 ran the image checks. The full suite used the existing read-only fixture mount. Chrome 159.0.8154.59 ran on Windows against a disposable web and worker container with separate browser contexts. The browser tests used generated samples and the built-in Greeting example.

```powershell
docker build -q -t codevisor:studio-ui .
docker run --rm --network none --mount "type=bind,source=$PWD\docker\confirm\mu-plugins,target=/app/docker/confirm/mu-plugins,readonly" codevisor:studio-ui python -B -W error::ResourceWarning -m unittest discover -s tests
docker run --rm --network none -e PYTHONPATH=/app codevisor:studio-ui python -B tests/smoke_queue.py
docker run -d --rm --name studio-ui-verify -p 127.0.0.1:16969:5000 codevisor:studio-ui
python tests/browser_studio.py http://127.0.0.1:16969
python tests/browser_reader.py http://127.0.0.1:16969
python tests/browser_variable.py http://127.0.0.1:16969
node tests/browser_evidence.cjs http://127.0.0.1:16969/
docker stop studio-ui-verify
docker build -q -f Dockerfile.prod --target web -t codevisor:studio-ui-web .
```

- The suite passed 717 tests in 132.840 seconds with zero skips. Two assertions originally expected the count in the tab and the map link in a second header. The updated checks verify the actual count in the page heading and the filtered destination under More.
- `test_workspace_navigation_and_project_notebook` passed for two revisions, repeated saves, stale writes, literal markup, length limits, request tokens, private paths and a second owner. `test_home_and_saved_input_notes` verified the notebook link to the same code anchor.
- `browser_studio.py` passed for the new list, slide-over, Escape, both themes, upload and settings dialogs, project switcher, saved notebook, fresh-tab resume, 320 and 390 pixel layouts, note links and classic resubmission. The first reader run lost wrap on return from the input map. Preserving reader preferences separately from exact source positions fixed it. `browser_reader.py`, `browser_variable.py` and `browser_evidence.cjs` passed for history, drafts, keyboard navigation, source selection, manual review records and owner isolation.
- The queue smoke passed for pending and completed jobs, outage, rejected upload, resubmission, ownership and simulated provider runs. Live sign-in, paid model calls, optional local inference and dynamic sandbox runs were outside this UI check. The notebook is limited to 4,000 characters per revision. The UI retains existing owner decisions and AI labels instead of assigning a new reviewed state when a row opens.
- The production image returned the Studio home with its dialog markup. The workstation used the existing private environment file and AI override. The web configuration hash matched the running service before `docker compose --env-file "$env:LOCALAPPDATA/CodeVisualizer/compose.env" -f compose.yaml -f compose.ai.yaml -p code-visualizer up -d --no-deps --build --wait web`. The previous web image is tagged `codevisor:before-studio-ui-4b43691f`. The new service was healthy. Home, workspace CSS and workspace JavaScript all returned HTTP 200 on port 6969. The deployed Flask module, revision template and reader script matched the checkout by SHA-256.

## Sandbox service in Docker

2026-12-19. The dynamic confirmation helper moved from a Windows launcher into the Compose `sandbox` service.

```sh
docker build -t codevisor:sandbox-service .
docker run --rm --network none --mount "type=bind,source=$PWD\docker\confirm\mu-plugins,target=/app/docker/confirm/mu-plugins,readonly" codevisor:sandbox-service python -B -W error::ResourceWarning -m unittest discover -s tests
docker compose build sandbox review-broker
```

- **Full suite.** 719 tests passed in 145.679 s with zero skips. Removing `test_connector_host.py` and `test_connector_link.py` lowered the count from 744.
- **Focused tests.** `test_confirm_link`, `test_connect_confirm`, `test_confirm_keep`, `test_confirm_studio`, `test_connect_panel`, `test_account_service`, `test_review_broker`, `test_confirm_environment`, `test_confirm_sandbox` and `test_host_imports` passed 88 tests. They cover socket validation, busy handling and close, reading uploads from the volume, a real socket round trip through `Helper`, the relay check running inside the relay container, the disabled button and its 409 message with no `.cmd`, and the accounts-only Connect panel.
- **Docker socket access.** Docker Engine 29.10 (Docker Desktop) mounts the socket as `root:root 0660`. Uid 10001 was refused without `--group-add 0` and reached `/_ping` with it, with all capabilities dropped and a read-only root.
- **Live run.** The built `sandbox` image ran as Compose configures it: uid 10001, root group, read-only, no network, the Docker socket, the uploads folder read-only, a socket volume and an evidence bind. A second container acted as the broker, with the socket volume read-only. `status` answered. A kept `cvm-sqli` run returned **Confirmed** (`oracle_observed`) in about 22 s with cached images. Evidence, including `summary.json` and `transcript.json`, appeared in the host folder. `http://cvm-cdcdcdcd.localhost:22061/` answered HTTP 200 from Windows. `close` removed 5 resources and left none labelled with the run.

Not covered:

- The running stack, which still has the old code. It needs the owner's `CODEVISOR_SECRET_KEY` to rebuild.
- A Studio click through a rebuilt stack.
- First-time WordPress image builds from inside the service. Cached images were reused, but `build_runner_image` now sends only `confirm_runner.py` as its context.

## Standalone site removal

2026-12-19. Verified the site was stopped before removing the preview and its relay. Rebuilt only web in the running deployment. Chrome found both account controls and no standalone panel. The former start, stop, status and script URLs returned 404. Compose listed no preview services or port 6970. The original test workflow was unchanged.

```powershell
docker build -t codevisor:web-accounts .
docker run --rm --network none -e PYTHONPATH=/app/tests codevisor:web-accounts python -m unittest test_connect_panel test_account_service
docker run --rm --network none --mount "type=bind,source=$PWD\docker\confirm\mu-plugins,target=/app/docker/confirm/mu-plugins,readonly" codevisor:web-accounts python -m unittest discover -s tests
```

All 14 focused tests passed. The full suite passed 744 tests in 162.138 seconds with zero skips and the existing fixture mounted read-only. No live provider sign-in or confirmation job was performed.

## Independent WordPress sandbox (retired)

The following records the former preview before removal. Its services and dedicated tests are no longer part of this checkout.

2026-12-19, Windows Docker Desktop, Engine 29.10.1, Python 3.11.18 in the image, PHP 8.2.37, WordPress 7.2 with SQLite Database Integration 3.2.1, Chrome 159. Before the change Studio had no independent site controls. The isolated project used a throwaway Compose secret and Playwright on the host.

```powershell
$env:COMPOSE_PROJECT_NAME = 'cv-site-check'
$env:CODEVISOR_PORT = '16983'
$env:CODEVISOR_SITE_PORT = '16984'
docker compose up -d --build --wait web
python tests/browser_site_sandbox.py http://127.0.0.1:16983
docker compose down --volumes
node --check static/site_panel.js
docker build -t codevisor:studio-sandbox .
docker run --rm --network none -e PYTHONPATH=/app/tests codevisor:studio-sandbox python -m unittest -v test_site_sandbox
docker run --rm --network none --mount "type=bind,source=$PWD\docker\confirm\mu-plugins,target=/app/docker/confirm/mu-plugins,readonly" codevisor:studio-sandbox python -m unittest discover -s tests
```

- Chrome passed against the isolated project and the local deployment on port 6969. The site opened, admin login worked, a reload preserved the address, a second browser saw only a busy state, and Stop closed the site. The next start used a different address and returned 404 for the old hostname. The panel fit at 1366 and 390 pixels.
- Docker inspection showed only loopback inside WordPress, a read-only filesystem and two socket mounts. Stop left no temporary database or HTTP socket. A separate run with the lifetime shortened to one second verified the expiry cleanup path. The full hour was not timed.
- All four new image tests passed. They exercise duplicate requests, ownership, cancellation during startup, token and input rejection, a failed start and a missing controller. The original test files were unchanged. All 748 tests passed in 164.765 s with zero skips using the read-only fixture mount described below.

## Browser sign-in in Docker

**Launcher cleanup, 2026-12-18.** Before removal, `docker compose -f compose.yaml config --hash '*'` matched the same command with `-f compose.providers.yaml` added for all five services. After removing the empty overlay, three provider launchers and the Codex setup forwarder, the fresh project and Chrome checks below passed again with the Windows connector absent. Both the local model overlay and the optional Claude API overlay passed `docker compose config --quiet`. The full suite below with the fixture mounted passed 744 tests in 163.930 s with zero skips. The rebuilt image also passed all 31 tests in `docker run --rm --network none -e PYTHONPATH=/app/tests codevisor:web-accounts python -m unittest test_connector_host test_connect_panel test_account_service`. Older commands mentioning retired files are historical records.

2026-12-18 on Windows with Docker Engine 29.10.1, Compose 5.8.1, Python 3.11.18 in the image, Chrome 159.0.8154.59, Codex CLI 0.179.0 and Claude Code 2.1.352.

The previous web page failed the updated missing-service regression in `test_connect_panel.py` because it told users to open a batch file. Commands run from the checkout with a throwaway Compose secret for the isolated project and Playwright on the host:

```powershell
$env:COMPOSE_PROJECT_NAME = 'cv-web-login'
$env:CODEVISOR_PORT = '16983'
docker compose up -d --build --wait
python tests/browser_accounts.py http://127.0.0.1:16983
docker compose down --volumes
node --check static/connect_panel.js
docker build -t codevisor:web-accounts .
docker run --rm --network none codevisor:web-accounts python -m unittest discover -s tests -v
docker run --rm --network none --mount "type=bind,source=$PWD\docker\confirm\mu-plugins,target=/app/docker/confirm/mu-plugins,readonly" codevisor:web-accounts python -m unittest discover -s tests
docker run --rm --network none -e PYTHONPATH=/app/tests codevisor:web-accounts python -m unittest test_account_service test_connect_panel test_connector_host test_connector_link test_codex_login test_connect_claude test_review_broker test_claude_link
```

- **Fresh Compose passed.** Repeated from empty volumes. The isolated broker reported no Windows connector. Chrome reached both real provider prompts, verified the other browser received only a busy state, reloaded the initiating browser, canceled and verified removal of both links. No login code was printed. The Codex CLI emitted a four plus five character code, covered by the parser test.
- **Simulated sign-in and review passed.** `test_account_service.py` drives Flask, the control socket, private model sockets and broker with simulated CLIs. It checks both Claude models, Codex, cancellation, restart from saved state, disconnect, rejected code replay, a second browser, invalid codes, timeout, unavailable service and failed verification. `test_connect_panel.py` covers the page, request tokens and legacy actions. The targeted run passed 86 tests in 32.209 s after the last change to suppress broken-pipe errors on rejected requests.
- **Image suite.** The standard image ran 744 tests in 169.141 s with one existing failure in `test_mu_plugin_dir`, which looks for a file omitted from that image. With only the missing fixture directory mounted read-only, all 744 passed in 163.929 s. Zero skips in both runs. JavaScript syntax and diff whitespace checks passed.
- **Running workstation passed.** Updated only `accounts`, `review-broker` and `web` in the existing Compose project with its local-model overlay. Inspected mounts and network modes. Only accounts had the CLI home. Worker and review broker retained network mode none. Both buttons were enabled, local remained selected and the page fit 1366 and 390 pixel viewports.
- **Unverified.** No personal sign-in, provider usage or live signed-in restart. Login prompts depend on the pinned CLI output formats. The Docker account service has no role in starting the separate host sandbox.

## Kept sandboxes and transcripts

On 2026-12-17, on Windows 11 with Docker Desktop. Acceptance criteria:
- A single-finding manual test leaves a sandbox that the owner can open only on 127.0.0.1.
- WordPress in that sandbox still has no route out.
- End removes every resource of the run.
- The panel shows what the test ran, with no session cookies.

| Check | Command or test | Observed |
|---|---|---|
| Image suite | `docker run --rm --network none codevisor:local python -B -W error::ResourceWarning -m unittest discover -s tests` | 752 tests, 0 skipped, 1 failure: pre-existing `test_mu_plugin_dir` (`.dockerignore` leaves out `docker/confirm/`) |
| Host suites | `py -3 -B -m unittest tests.test_confirm_keep tests.test_confirm_harness tests.test_confirm_sandbox tests.test_connect_confirm tests.test_confirm_environment tests.test_confirm_runner tests.test_confirm_state_change tests.test_confirm_oracles tests.test_host_imports` | 134 OK |
| Live keep | `py -3 -B connect_confirm.py --run-file <cvm-public-form vulnerable, post removed> --archive <zip> --keep` | Confirmed. The result carried `sandbox.state=open`, 5 role logins and a 13 KB transcript (4 harness steps, 1 request). `docker ps` showed only the relay publishing a port, `127.0.0.1:55066->8081/tcp`. |
| Browser | `http://cvm-95c1533c.localhost:55066/wp-login.php` in the app's browser | Login page loaded. Its links use `cvm-95c1533c.localhost:55066` |
| Isolation | PHP `fsockopen("1.1.1.1", 443)` and `gethostbyname("example.com")` inside the kept `wp` container | Both blocked |
| End | `py -3 -B connect_confirm.py --close <run id>` | Removed 5 resources (4 containers, 1 network). `docker ps -a` and `docker network ls` filtered on `codevisor.confirm` were empty afterwards |

`tests/test_confirm_keep.py` covers these cases:
- Sweep skips kept runs, and close removes one run only.
- Only the relay publishes a port, and only on loopback. A sandbox whose relay is not on loopback is torn down.
- The relay forwards traffic both ways.
- Protocol shapes are validated.
- Transcripts contain no cookie values, and large bodies are cut.
- The helper's limit of 3 open sandboxes.
- The Studio views.

`tests/test_confirm_keep_app.py` covers these cases:
- The worker keeps the sandbox only for single-finding manual runs.
- A retried attempt's sandbox is ended.
- Running a finding again ends its earlier sandbox.
- A refused plan is kept in the transcript.
- End needs the owner and the request token.
- End answers 409 while the helper is busy.
- Response bodies are escaped on the page.

Not exercised:
- End through Studio, broker and link with the rebuilt stack and reinstalled connector.
- A Claude-written plan under this change.

Limitations:
- The relay container sits on Docker's default bridge, because Docker cannot publish a port from an `--internal` network. The relay runs only the forwarder in `confirm_runner.py`, and it forwards only to the WordPress address.
- If Docker Desktop restarts, a kept sandbox's containers stop. Studio still lists the sandbox as open until End removes it.
- The test-account passwords are stored in the revision's private confirmation record until the record is replaced.
- `connect_confirm.py --list-open` and `--close-all` find sandboxes whose record was lost.

## State-change checks

On 2026-12-17, on Windows 11 with Docker Desktop. Acceptance: a booking that an anonymous form creates for itself no longer confirms a `wp_trash_post` finding. A visitor who can trash someone else's post is still confirmed. A rising count is not confirmed when the plugin's ordinary use makes the same change.

```powershell
py -3 -B -m unittest tests.test_confirm_oracles tests.test_confirm_state_change tests.test_confirm_harness tests.test_confirm_runner tests.test_host_imports
docker build -q -t codevisor:local .
docker run --rm --network none codevisor:local python -B -W error::ResourceWarning -m unittest discover -s tests
py -3 -B connect_confirm.py --run-file <request.json> --archive <fixture.zip>
```

Results:
- On the host, 91 tests passed.
- In the image, 679 tests ran with 1 failure and zero skips. The failure is the existing `test_mu_plugin_dir`: `.dockerignore` keeps `docker/confirm/` out of the image, and that test fails without this change too. It passes on the host.
- Corpus recall and precision stayed at 1.00 for all 11 classes.

Supporting tests:
- `test_confirm_state_change.py` (15). Covers:
  - The pickybooking spec (`post_count picky_booking`) is rejected for a `wp_trash_post` sink.
  - A rising count needs a baseline.
  - Baseline, observe, `{{POST_ID}}` and fixture rules.
  - The schema and prompt carry the sink.
  - A stateful fake booking plugin gives `oracle_silent` when only its own booking appears, and `confirmed` when the fixture post is trashed.
  - Baseline overrides and omissions, and `control_matched` when ordinary use makes the change.
  - The `cvm-public-form` fixture replay.
- `test_confirm_oracles.py`. Covers:
  - Direction checks.
  - The pickybooking 4 → 5 replay with `expect decreased` gives `oracle_silent`.
  - Trash and deletion count as removed.
  - Non-integer counts never confirm.
  - Bounded details.
- The three existing state-change fixtures now state `expect: changed`.

Live sandbox replays with `connect_confirm.py --run-file`, on WordPress 7.1 with PHP 8.3, took 23–43 s each:

| Fixture and spec | Result |
|---|---|
| `cvm-public-form` vulnerable, `post` removed | **Confirmed**: fixture post went from publish to trash |
| `cvm-public-form` sanitized, `post` removed | Not reproduced (`oracle_silent`), although the form saved a booking |
| `cvm-public-form` vulnerable and sanitized, `post_count cvm_booking increased` with an empty baseline | Not reproduced (`control_matched`): the ordinary request already added a booking (0 → 1) |
| `cvm-authz` vulnerable / sanitized | Confirmed (`"initial"` → marker) / not reproduced (HTTP 403) |

Afterwards, `docker ps -a`, `docker network ls` and `docker volume ls` filtered on `label=codevisor.confirm` printed nothing.

Not exercised:
- A real Claude spec under the new schema.
- The running Compose stack and the installed connector. Both still carry the old code until the owner rebuilds the stack and reruns `Install-Connector.cmd`.
- A fresh run of the pickybooking finding. Its saved **Confirmed** record stays until the test is run again.

## Findings sidebar and test button

On 2026-12-17, on Windows 11 with Docker Desktop. Bind-mounting `D:\` failed in this cycle with `mkdir /run/desktop/mnt/host/d: file exists`, so the suite ran in a freshly built image:

```sh
docker build -q -t codevisor:local .
docker run --rm --network none codevisor:local python -B -W error::ResourceWarning -m unittest discover -s tests
```

Result: 658 tests, 1 failure, zero skips. Recall and precision on the corpus are 1.00 for all 11 classes (74 TP, 0 FP, 0 FN). The failure is `test_confirm_harness.Markers.test_mu_plugin_dir`. It expects `docker/confirm/mu-plugins/codevisor-probe.php`, which `.dockerignore` keeps out of the app image. That test failed before this change, and this change does not touch the harness.

Supporting tests:
- `test_confirm_studio.py`. Covers:
  - **Run dynamic test** for testable findings; an untestable finding shows no button and its POST returns 409.
  - A POST asks the connector to start the `sandbox` service when no helper is linked.
  - **Test likely-real** uses the automatic selection and returns 409 when nothing qualifies.
- `test_finding_confirm.py`. Covers:
  - The job waits once for a helper that links late.
  - A missing helper becomes `helper_unavailable`.
- `test_connector_host.py` and `test_connector_link.py`. Cover:
  - The optional `sandbox` service in reports and commands.
  - `find_sandbox` returns nothing without the script or Docker.
  - A helper that exits within 10 s reports an error.
  - The first run never adopts the sandbox.
- `test_finding_evidence.py` and `test_findings_integration.py`. Cover the compact rows and source links. The integration test now compares the set of `at=` targets, because the toolbar and the scanner steps can link the same span.

Browser check against an owned demo plugin, seeded in a throwaway `codevisor:local` container on `localhost:6970` with Claude patched as connected and the connector off:
- At 1440×900 and 1024×800 the tree starts collapsed and the toggle opens and closes it, with `aria-expanded` following.
- The toolbar and compact rows render correctly.
- The container was removed afterwards.

Not exercised live:
- A real Claude spec or steps request.
- The installed connector starting `Connect-Confirm.cmd`. The running Compose stack was not rebuilt, because that needs the owner's `CODEVISOR_SECRET_KEY`.
- Re-running `Install-Connector.cmd`.

## One-click account connection

On 2026-12-17, on Windows 11 with Docker Desktop 29.10.1 (Linux containers) and host Python 3.15. Acceptance: Studio connects and disconnects ChatGPT (Codex) and Claude (Claude Code, Sonnet and Opus) from a button. The browser exchanges only an account name and an operation. A sign-in window opens only after a click. A restart restores earlier choices without opening a sign-in. The panel and the upload form's model choices follow the connection without a reload.

Automated, in the image with the checkout mounted read-only:

```sh
docker run --rm --network none -v "D:/Projects/C0deV2:/app:ro" -w /app codevisor:local python -B -W error::ResourceWarning -m unittest discover -s tests
```

Result: 642 tests passed, zero skipped. The supporting tests:
- `test_connector_host.py` (13). Uses fake CLIs, sign-in windows and broker streams. Covers:
  - A sign-in window opens with the CLI's scrubbed environment, then both Claude models serve.
  - A signed-in CLI connects without a window.
  - A missing CLI starts nothing.
  - An unfinished sign-in reports `signed_out`.
  - Cancel closes the window, and repeated clicks open one window.
  - Restore never opens a sign-in. The first run adopts only CLIs already signed in.
  - Signing out while serving stops both streams.
  - The control stream applies only fixed commands.
  - Broker discovery is scoped to this checkout and never starts Docker.
- `test_connector_link.py` (7). Uses real Unix sockets with a scripted host on a pipe. Covers:
  - The vocabulary is closed.
  - A Connect is delivered before the next poll.
  - Invalid requests are ignored.
  - An invalid host report disconnects the link.
  - The broker's `/connector` routes return 404 for unknown accounts or operations and 503 without a host.
- `test_connect_panel.py` (9). Covers:
  - The one-time setup notice and disabled buttons without a connector.
  - Per-account states and connected models.
  - No credential fields and no host commands in the panel or the model picker.
  - The request token is required on `POST /connect/<account>/<op>`.
  - Only fixed accounts and operations are forwarded.
  - 503 is returned without a connector.

Live, isolated from the separate `D:\Projects\code-visualizer` Compose stack that was running:
- Built `--target review-broker` and `--target standalone` under test tags.
- Ran the broker with this checkout's Compose labels and no network, and the web on `127.0.0.1:17830`.
- Ran `py -3 -B connector_host.py D:\Projects\C0deV2 <docker.exe> <scratch state dir>`.

Both CLIs were already signed in. Results:
- The open page switched from the setup notice to **Connected · gpt-6.3-astra** and **Connected · claude-sonnet-5-5, claude-opus-5-5** without a reload. That was the first-run adoption.
- **Disconnect** on Claude showed **Disconnecting…** for about 10 s, then **Not connected**. The broker keeps advertising a model until the container-side link's next 10-second status exchange. The upload form then disabled both Claude choices.
- **Connect** showed **Checking sign-in…** and returned both models within about 1 s. The form enabled them again.
- No `docker exec` helper remained after the connector stopped. The test containers, volume and images were removed.

Not exercised live:
- The sign-in window path, because it needs a signed-out CLI on this workstation.
- The `needs_cli` path.
- `Install-Connector.cmd` and its scheduled task, because the installer was not run on this workstation.
- A Windows sign-out and sign-in.
- A real review through a connected model in this cycle. The serving code is the existing helpers', unchanged apart from a hook that hands their stream to the connector.

## Dynamic confirmation

On 2026-12-16 and 2026-12-17, on Windows 11 with Docker Desktop 29.10.1 (Linux containers) and host Python 3.14. The acceptance conditions were:
- CVE-2025-7956 confirmed on Ajax Search Lite 4.13.1, and not reproduced on 4.13.2 with defaults but confirmed after the setting is enabled (roadmap step 3).
- One owned fixture per oracle class confirmed, with its sanitized twin not reproduced (step 4).
- An automatic run from upload to result through the app (steps 5–6).
- No egress, no worker Docker access and clean teardown (step 1).

```powershell
docker run --rm --network none -v "E:/Projects/code-visualizer:/app:ro" -w /app codevisor:evidence python -B -m unittest discover -s tests
py -3 -B -m unittest tests.test_host_imports
py -3 -B connect_confirm.py --run-file <request.json> --archive inputs\wordpress-plugins\ajax-search-lite.4.13.1.zip
docker compose -f compose.yaml -f compose.ai.yaml up -d --build web worker review-broker
.\Connect-Claude.cmd
.\Connect-Confirm.cmd
```

The suite passed 609 tests with zero skips. Sandbox images: `codevisor-confirm-wp:6.8-php8.3` (WordPress 6.8.3, PHP 8.3.28, chosen from Ajax Search Lite's readme `Tested up to: 6.8`), `mariadb:11.4` (11.4.14) and `codevisor-confirm-runner:local`. A run took 20–23 s after the images were cached. After every run, `docker ps -a`, `docker network ls` and `docker volume ls` filtered on `label=codevisor.confirm` printed nothing.

| Check | Observed result |
|---|---|
| Isolation | `egress` from the runner and an `fsockopen` probe from the WordPress container reported `blocked` for 1.1.1.1:443, 8.8.8.8:53, host.docker.internal:80 and DNS for example.com. The worker container has no Docker socket. `test_confirm_sandbox.py` checks the flags: internal network, no `-p` or `-v`, cap drop, labels, teardown on failure, and sweep. |
| CVE-2025-7956, hand-written specs | 4.13.1: **confirmed**. The anonymous search returned the protected post's marker, and the control did not. 4.13.2 with defaults: **not reproduced** (`oracle_silent`). 4.13.2 after `update_option_key asl_options show_password_protected_posts=1`: **confirmed**. The search only runs when `options` carries `customset[]` and `asl_gen[]`, as the plugin's front end sends them. Without them even the administrator gets *No results!* |
| CVE-2025-7956, automatic | Uploaded 4.13.1 through `/upload` with `claude_code` and Studio mode. `.upload.json` matched the provenance SHA-256 `e63a45fd…`. Triage rated 1 of 6 findings likely real, and confirmation started on its own. The first automatic run predated the feedback change and ended `compare_silent` after three attempts: two schema rejections, then a run without the options. After the field rules were added to the prompt and `compare_silent` was fed back, **Run again** gave **confirmed** in 2 attempts. Claude's second spec added the options it found in `class-asl_helpers.php`. Another session received 403 from the status route. |
| Fixture classes | Replayed `tests/fixtures/confirm/*/expected.json` live: 24 of 24 matched. Vulnerable variants were confirmed for state change (wp_ajax authz, REST authz, CSRF), file read, file write, protected search, redirect, shortcode XSS, SQL (`query_log`), SSRF (listener), unserialize (probe) and reflected XSS. Every sanitized twin was not reproduced. The first replay found two defects, both fixed. The protected-search fixture used `WP_Query`, which already hides protected posts from logged-out searches, so it now uses `$wpdb`. Shortcode requests hit a canonical 301 and the control rendered the marker post, so the harness now requests permalinks and gives the control its own post. |
| Host helpers | `connect_claude.py` failed to start on Windows after spec support imported `claude_link` (Unix-only sockets). The validators moved to `confirm_protocol.py`. `test_host_imports.py` now imports every host module with Unix sockets removed, both in the image and on Windows. |
| Studio | In the in-app browser at desktop width and 375 × 812, Findings showed the **Confirmed** badge and the Sandbox facet. The detail panel showed versions, observations, the test plan, the rejected first attempt and the evidence path with **Copy path**. `test_confirm_studio.py` covers every state, reason wording, owner and token checks, stale revisions and the SARIF property. |

### Live run on public plugins (2026-12-17)

Seven lesser-known WordPress.org plugins, with provenance and SHA-256 in `samples/wordpress-plugins/PROVENANCE.md`, were uploaded through `/upload` with `claude_code` and Studio mode. All ran on WordPress 7.0–7.2 with PHP 8.3 images built on demand.

| Plugin | Findings | Triage | Confirmation |
|---|---|---|---|
| search-in-place 1.5.8 | 1 (protected content) | likely real | Automatic: not reproduced with default settings, and the administrator saw the marker, so the path was reached. Hand-written plan with the autocomplete source set to the site: **confirmed**. Details are kept locally in `confirmations/` pending private disclosure |
| contact-form-query 1.9.8 | 2 | 2 likely false alarms (public form handlers) | none queued |
| cp-polls 1.1.0 | 0 | none | none |
| epoll-wp-voting 3.9 | 2 (file inclusion) | 2 likely false alarms (sanitized addon id) | none queued |
| contact-form-x 3.1 | 14 | 14 likely false alarms (11 path traversal on a fixed reCAPTCHA URL) | none queued |
| wedding-party-rsvp 8.5.20 | 27 | 20 likely false alarms (nonce and signed invite links), 7 not triaged (top-20 limit) | none queued |
| quizably 1.2.9 | 3 | 3 likely false alarms | none queued |

The confirmed run exposed a harness defect. When the request carried no placeholder and the marker existed only in fixture content, the control was identical to the marker request, so the result was reported as `control_matched`. The harness now skips that control and records why, and `test_marker_only_in_fixture_skips_identical_control` covers it. The run also exposed two scanner gaps, both now fixed.
- **Fixed remote hosts.** File sinks no longer report path traversal when the argument's leading literal names a remote host and closes it with `/`, `?` or `#` (`vuln_rules.FIXED_REMOTE_URL`). `'https://host' . $x` is still reported, because `$x` could extend the host. `test_fixed_remote_host_is_not_path_sink` covers it.
- **Setting-selected reads.** The protected-content rule now evaluates conditions on every call between handler and read against literal defaults. `$this->getter('key')` resolves to an array key when the getter returns an element indexed by its parameter. Key sites in the getter's own class are preferred. A step counts as off by default only when every call site to the next function is guarded off and no other reached function calls it. Such findings become low/low with `read_path: disabled` and cite the condition and default. Five `SettingSelectedReadTests` cover it, including an unguarded second call site and a second caller.

```powershell
docker run --rm --network none -v "E:/Projects/code-visualizer:/app:ro" -w /app codevisor:evidence python -B -m unittest tests.test_taint_engine tests.test_content_exposure
docker run --rm --network none -v "E:/Projects/code-visualizer:/app:ro" -w /app codevisor:evidence python -B -m unittest discover -s tests
```

The suite passed 616 tests with zero skips. I scanned all 18 local archives with the previous worker image and with the change. Only two results differed. Contact Form X 3.1 lost its 12 path-traversal findings on the reCAPTCHA URL, going from 14 findings to 2. Search In Place 1.5.8 moved from medium to low. Ajax Search Lite stayed medium on 4.13.1 and low on 4.13.2. The first draft wrongly lowered 4.13.1, because it checked only the first call site, while the same `search()` call also runs unguarded in the `else` branch. Checking every call site fixed that.

Limits:
- A plan that misses the code path gives Not reproduced, which is not a safety verdict. `compare_silent` only detects this for differential tests.
- Only `wp_ajax`, `admin_post`, `rest_route` and `shortcode_render` entries have templates.
- cmdi, code_injection, xxe and header_injection have no oracle.
- WordPress lines below 5.6 are not in the table. Dependencies are not resolved recursively.
- Image builds need host network.
- Specs use the owner's Claude plan, and bundle source goes to Anthropic.
- Evidence holds plugin output and stays on this computer.
- The sandbox relies on Docker Desktop's VM and container isolation. gVisor was not used.
- The Opus provider and the 4.13.2 automatic path were not run live.

## Owner review evidence

On 2026-12-16 the existing `codevisor:content` image showed zero elements with ID `finding-evidence` on the owned Findings integration fixture. The acceptance check was to save two dated observations on one finding, keep its QA result independent of its decision, preserve history across navigation and reject another session or a stale form.

```powershell
docker build -f Dockerfile.prod --target standalone -t codevisor:evidence .
docker run --rm --network none codevisor:evidence python -m unittest tests.test_finding_evidence -v
docker run --rm --network none codevisor:evidence python -m unittest discover -s tests
node --check static/studio.js
node --check tests/browser_evidence.cjs
docker run --rm -d --name codevisor-evidence-check -p 127.0.0.1:17829:5000 codevisor:evidence
$env:NODE_PATH = "$HOME\.cache\codex-runtimes\codex-primary-runtime\dependencies\node\node_modules"
node tests/browser_evidence.cjs http://127.0.0.1:17829/
docker stop codevisor-evidence-check
```

Python 3.11.18, PHP 8.2.36 with VLD enabled, Node 24.12.0, Playwright 1.62.1 and Chrome 159.0.8154.59. The focused run passed 7 tests in 1.937 s. The rebuilt image passed all 446 tests in 67.068 s with zero skips. Both JavaScript syntax checks passed.

| Check | Observed result |
|---|---|
| History and decisions | `test_history_retries_and_independent_review` used a compile-only colour function with two synthetic findings. Identical retries saved once, conflicting forms returned 409, markup stayed text, and the original report and JSON export excluded the private entry. |
| Integrity | `test_changed_report_and_source` retained a decision after timing changes, marked it historical after the finding changed and rejected changed source bytes. `test_background_refresh_keeps_selection_and_history` checked the triage and summary refresh URLs with simulated active jobs. |
| Access and storage | `test_owner_and_request_boundaries`, `test_validation_and_limits` and `test_unreadable_history_stays_untouched` covered a second owner, request token, wrong finding, invalid form, size and quota rejection and preservation of malformed history. |
| Revision links | `test_fix_link_requires_another_owned_revision` rejected unrelated owners, self links and missing revisions. The link became unavailable when the target lost its owner marker. |
| Browser | `browser_evidence.cjs` used two disposable **Open sample** revisions. The draft survived Source and Back. Chrome saved a passing QA result while the decision stayed under review, then recorded a manual fix link at 390 × 844 in Dim slate. The history file contained exactly those two entries. A fresh session received 403. |

No real provider or live background job was used in the browser. QA results are typed references. The two sample revisions contain the same PHP, so their link demonstrates a recorded owner decision only. No automated fix verification, cross-revision matching or runtime execution was tested or added. The disposable instance was removed. The existing Compose service was left unchanged.

## Protected post content

```powershell
docker run --rm --network none -v "E:/Projects/code-visualizer:/app:ro" -w /app codevisor:summary python -m unittest discover -s tests
docker build -f Dockerfile.prod --target standalone -t codevisor:content .
docker run --rm --network none codevisor:content python -m unittest discover -s tests
```

| Check | Result |
|---|---|
| Before the change, mounted source | 421 tests OK, 0 skips |
| After the change, mounted source | 439 tests OK, 0 skips |
| Fresh `codevisor:content` image | 439 tests OK, 0 skips |
| New tests | 18 in `tests/test_content_exposure.py`, all inline owned snippets. They cover: an unfiltered `$wpdb` query, `get_post_field('post_content')` and a low-confidence `->post_content` read in a `wp_ajax_nopriv_*` handler; `admin_post_nopriv_*` and a `__return_true` REST route. Suppression by an unconditional `post_password = ''` filter, `post_password_required()` (also in a callee), a `->post_password` check and a literal `'has_password' => false` query argument. No finding for an authenticated `wp_ajax_*` handler, a capability-guarded handler or a REST route with a permission callback. A conditional filter whose default includes protected posts (medium), excludes them (low), depends on `get_option` (unknown) or has disagreeing literal defaults (unknown). A four-hop path through a constructor, a typed local and a subclass override. `run_scan` and SARIF output, and stable IDs |

Corpus: the content rule on each archive in `samples/wordpress-plugins/` ([provenance](../samples/wordpress-plugins/PROVENANCE.md)) and `inputs/wordpress-popup.7.8.14.7.zip`, in the `codevisor:summary` image with source and inputs mounted read-only.

| Archive | Content findings | Priority (rank in report) |
|---|---|---|
| ajax-search-lite 4.13.1 | 1, medium severity, medium confidence, password filter skipped by default | 70 (5th of 6) |
| ajax-search-lite 4.13.2 | 1, low severity, low confidence, password filter applied by default | 45 (5th of 5) |
| the other 9 archives and wordpress-popup 7.8.14.7 | 0 | |

wordpress-popup's full `scan.py` run took 9.4 s, against 8.6–9.1 s in the previous cycle. The rule adds one pass over the unauthenticated entries.

Ajax Search Lite 4.13.1, path checked by hand against the source:
- `class-asl-ajax.php:120` registers `wp_ajax_nopriv_ajaxsearchlite_search` (hook name evaluated, see [dynamic hook registrations](#dynamic-hook-registrations)).
- `WD_ASL_Search_Handler::handle` → `new ASL_Query` (constructor) → `$this->get_posts` → `$_posts->search` (typed local `$_posts = new ASL_Search_CPT`, method inherited from `ASL_Search`) → `$this->do_search` (override in `ASL_Search_CPT`).
- `class-asl-search-cpt.php:107` adds `post_password = ''` only when `!$args['has_password']`. `class-asl_helpers.php:654` sets `has_password` from `$sd['post_password_protected'] == 1`, and `default_options.php:117` sets `'post_password_protected' => 1`. So the filter is skipped by default.
- The sink is the `$wpdb->get_results` at `class-asl-search-cpt.php:644`, in a function that selects `post_content`.

4.13.2 has the same path. The helper assigns `$sd['show_password_protected_posts']`, which defaults to 0, so the filter applies by default. The low finding records that an administrator can still include protected posts. That is intended behaviour after the fix, so it can be dismissed when the option is off.

Not modelled: whether the content read reaches the response; options saved on a real site; reads of post content through functions other than the three listed; query strings built in a different function from the `$wpdb` call; ordering between a check and a read. The older 3-hop call graph used by the authorization rules is unchanged; only this rule uses the extended graph (6 hops, 400 functions, constructors, typed locals, parent methods and subclass overrides).

## Dynamic hook registrations

```powershell
docker run --rm --network none -v "E:/Projects/code-visualizer:/app:ro" -w /app codevisor:summary python -m unittest discover -s tests
docker build -f Dockerfile.prod --target standalone -t codevisor:hooks .
docker run --rm --network none codevisor:hooks python -m unittest discover -s tests
```

| Check | Result |
|---|---|
| Baseline before the change, mounted source | 409 tests OK, 0 skips |
| After the change, mounted source | 421 tests OK, 0 skips |
| New tests | 12 in `tests/test_hook_values.py`, all inline owned snippets. They cover: a registration table with per-iteration handler pairing, an `if ( $nopriv )` guard dropping an admin-only unauthenticated hook, a caller argument choosing a custom prefix, class constant, `define()` and returned-literal hook names, shortcode tags, a subclass property naming a base-class unauthenticated hook, `if`/`else` branch assignments chosen by `is_array`, a runtime value (`get_option`) staying a diagnostic, an 80-frame loop falling back to a diagnostic, stable IDs, and an authorization label that names the evaluated expression |

Corpus: `scan.py` on each archive in `samples/wordpress-plugins/` ([provenance](../samples/wordpress-plugins/PROVENANCE.md)) and `inputs/wordpress-popup.7.8.14.7.zip`, in the worker image with inputs mounted read-only and no network.

| Archive | Non-literal registration diagnostics | Entries | Authorization/CSRF findings |
|---|---|---|---|
| ajax-search-lite 4.13.1 | 4 → 0 | 30 → 66; `wp_ajax_nopriv` 0 → 2 | 2 → 5 |
| ajax-search-lite 4.13.2 | 4 → 0 | 22 → 58; `wp_ajax_nopriv` 0 → 2 | 1 → 4 |
| ai-content-generation 1.2.5 | 24 → 23; `wp_ajax_nopriv_*` suffix 3 → 1 | 65 → 69 | 21 → 21 |
| ai-content-generation 2.1.3 | 5 → 3 | 107 → 109 | 0 → 0 |
| wordpress-popup 7.8.14.7 | 7 → 6 | 186 → 188 | 19 → 19 |
| easy-code-manager 10.58 | 5 → 4 | 23 → 25 | 0 → 0 |
| all 11 archives | 84 → 70 | | |

Elapsed time did not change measurably: wordpress-popup was 8.6–9.1 s against 8.7 s before.

Ajax Search Lite 4.13.1, entries checked by hand:
- `WD_ASL_Ajax::registerAll()` iterates a static table. `register()` builds `$prefix . 'nopriv_' . $action` and resolves `call_user_func( array( $class, 'getInstance' ) )` to the singleton's class. The scan now lists `wp_ajax_nopriv_ajaxsearchlite_search` → `WD_ASL_Search_Handler::handle`.
- No unauthenticated entry is created for `ajaxsearchlite_preview` or `asl_maintenance_admin_ajax`, because their table rows set `nopriv` to false.
- `ajax_search.php` calls `registerAll( true )`, which adds the custom `ASL_*` hooks as `wp_hook`.
- 9 handlers stay unresolved. They name classes absent from the plugin, such as `WD_ASL_Autocomplete_Handler`, which `class_exists` would reject at run time.

New lead (module report): `update_option` reachable from the unauthenticated search handler through `asl_generate_html_results` → `StringTranslations::save`. The path is real when Polylang is active. It saves plugin-generated translation strings, not request values, so its impact is low. It is not CVE-2025-7956.

WP Wand 1.2.5: the vendored `WP_Async_Request` builds `wp_ajax_nopriv_` from `$this->identifier`. That property is assigned in the constructor from `$prefix` and the subclass's `$action`. Its `wp_ajax_nopriv_*` placeholder is now `wp_ajax_nopriv_wp_async_request` and `wp_ajax_nopriv_wp_background_process`. The remaining diagnostics are mostly a vendored test file and properties of other objects (`$this->client->slug`), which are not followed.

Not detected: CVE-2025-7956 (Ajax Search Lite ≤ 4.13.1). Unauthenticated `ajaxsearchlite_search` returns excerpts of password-protected posts while `post_password_protected` defaults to 1. 4.13.2 renamed the option to `show_password_protected_posts` with default 0. The query code is the same in both versions. The scan now reaches the handler in both versions, but no rule models protected-content disclosure, and a static rule could not tell 4.13.1 from 4.13.2 except through the option default.

## Findings keep their place

```powershell
docker run --rm --network none -v "E:/Projects/code-visualizer:/app:ro" -w /app codevisor:summary python -m unittest discover -s tests
```

409 tests passed, zero skipped. `test_findings_integration.FindingsIntegrationTests.test_selected_finding_opens_beside_the_list` checks that the detail renders in the inspector rather than in the list, the current row carries its finding id, the priority sits outside the title link, Close drops the selection, and the filter groups are labelled. `test_detail_and_source_links_open_the_exact_span` still finds one sink link, one source link and one link per step.

Cause of the jump: `remember()` in `static/studio.js` returned panel state without the main pane offset, so every in-place navigation set the list to `scrollTop = 0`. The detail was also inserted above the list, which moved the rows below it.

Browser pane, after rebuilding `web`, on an owned generated fixture (40 WordPress AJAX handlers, each with one SQL and one echo sink, 80 findings, static only):

| Check at 1440×900 | Result |
|---|---|
| Scroll list to 2500 px, click a row | List stayed at 2500 px; row stayed at the same screen position (432.95 px); detail opened in the inspector |
| `j`, then `k` | Moved to the next and back; previous row marked viewed; list followed with `nearest` |
| `s`, then **Back to finding** | Source view opened; on return the selected row was visible |
| Click a Class filter | List offset unchanged |
| `Esc` | Detail closed |
| 768×1024 stacked layout | Opening scrolled to the detail; Close returned to the same row |

Not checked: a live Claude triage refresh while a detail is open (`refreshFindings` now replaces both the list and the detail), the Dim slate palette, and keyboard use with a screen reader.

## Vulnerability findings

Verified 2026-12-14 on Docker Desktop Linux amd64 with Python 3.11, PHP 8.2.36, pinned VLD 0.18.0 and Tree-sitter PHP 0.25.2. The fast loop mounts the checkout read-only. The final gate uses a fresh image.

```powershell
docker run --rm --network none -v "E:/Projects/code-visualizer:/app:ro" -w /app codevisor:workspace python -m unittest tests.test_vuln_scan tests.test_findings_integration -v
docker build -f Dockerfile.prod --target standalone -t codevisor:findings .
docker run --rm --network none codevisor:findings python -m unittest discover -s tests
docker run --rm --network none -e PYTHONPATH=/app codevisor:findings python tests/smoke_queue.py
docker run --rm --network none -v "E:/Projects/code-visualizer/inputs:/inputs:ro" codevisor:findings python scan.py /inputs/wordpress-popup.7.8.14.7.zip --fail-on none
```

| Check | Result |
|---|---|
| Fresh image, full suite | 276 tests OK, 0 skips. `tests/test_studio.py` now expects `.findings.json` among the artifacts a Studio page reads |
| New tests | `test_vuln_scan.py` (13: merge and counts, SARIF keys, level mapping, fingerprints, byte regions, no source text, CLI directory, ZIP and file, exit codes, symlink and non-PHP skipping) and `test_findings_integration.py` (7: compact and classic publication before the owner marker, filters and 404s, exact-span links, owner-only exports, missing report message and refresh, forced scan failure, digest mismatch) |
| Queue smoke | `smoke_queue.py` passed: Redis/RQ, graph, manifest, owner isolation, resubmit, failed upload; progressive Studio; provider adapters (simulated) |
| Corpus (module report) | `tests/fixtures/vuln_corpus`, 31 files written with the engine: 69 true positives, 0 false positives, 0 false negatives across 11 classes. Not an independent benchmark |
| `inputs/wordpress-popup.7.8.14.7.zip` through `scan.py` | 692 PHP files, 692 parsed, 0 syntax-error files, 3,291 scopes, 4,523 project calls resolved and 9,699 unknown. Facade time 8.7 s, 11.9 s wall including extraction, in the container with the input mounted read-only and no network. 0 taint findings (module report: 4 false positives fixed, in `array_map` callback summaries and an `in_array` plus `wp_die` guard). 186 entries (wp_hook 131, wp_ajax 43, wp_ajax_nopriv 6, shortcode 3, rest_route 2, script 1), 5 unresolved handlers, 19 authorization or CSRF findings (17 missing_authorization, 2 csrf; 7 high, 12 medium; 13 unauthenticated). `--fail-on high` exited 1, `--fail-on none` exited 0 |
| Manual sample of the 19 (module report) | 2 true positives (nonce but no capability check before `delete_option` or `update_option` in `dismiss_notification`), 2 intended-public patterns, 2 false positives (a custom OAuth validator not recognized as a guard; a view template classified as a script) |

Limits. These results show the pipeline, views and exports work on owned fixtures and one plugin. Precision and recall on real vulnerabilities are not measured. Boundaries are listed in [architecture](ARCHITECTURE.md#vulnerability-findings). Browser checks of the Findings tab were not run.

## Property flows across methods

```powershell
docker build -f Dockerfile.prod --target standalone -t codevisor:findings .
docker run --rm --network none codevisor:findings python -m unittest discover -s tests
```

| Check | Result |
|---|---|
| Fresh image, full suite | 291 tests OK, 0 skips. `test_vuln_scan.py` and `test_findings_integration.py` now expect taint engine version 2 |
| New tests | 15 `PropertyTests` in `test_taint_engine.py`: constructor write read in a method declared earlier, cross-file `new C(...)`, setter, static property, subclass read, sanitizer before the write, same-named property in an unrelated class, promoted constructor parameter, exact write and read step spans |
| Corpus | 36 files written with the engine, including five property fixtures: 74 true positives, 0 false positives, 0 false negatives. Not an independent benchmark |
| Independent probe | A generated file not written by the engine author: a `$_GET` constructor argument stored by `Base` and included by subclass `Page::show` was reported at medium confidence with steps through `Base::__construct`, the property write and the read. A literal overwrite before an `include` in the same method and an unrelated class with the same property name produced no finding |
| `inputs/wordpress-popup.7.8.14.7.zip`, in memory (module report) | 2.6 s (2.1 s before). Seven tainted property summaries from `$_COOKIE`, `$_REQUEST` and `filter_input`. None reach a catalog sink, so zero taint findings |

Limits. Properties are per class, so a value written for one instance can appear on another. A path that skips a strong local write in one branch does not see class-level facts. `new $var`, receiver type inference and properties of other objects remain open.

## Ambiguous calls and receiver types

2026-12-22. Taint engine version 3. The commands are in the [task plan](prompts/taint-call-forking.md#8-commands). The suite ran as parallel module shards in separate containers.

| Check | Result |
|---|---|
| Full suite | 838 tests OK, 0 skips. 816 tests OK before the change |
| New tests | 22 `CallForkingTests` in `test_taint_engine.py`. Two older tests that stated the previous behaviour have new expectations |
| Corpus | 41 files, including five new fixtures: 78 true positives, 0 false positives, 0 false negatives. Not an independent benchmark |
| Proven findings on 41 sample archives | All 1,101 earlier findings are present with identical content. No archive is truncated |
| New findings on the sample archives | 475: 430 assumed (all low confidence) and 45 from `new` receiver types. 26 archives have no new finding |
| Scan time, sum over 41 archives | 256.0 s before, 269.6 s after. The maximum is 40.6 s (`duplicator.5.3.0`) |
| Calls | 16,950 call sites followed as assumptions. 6,602 call sites over the cap |
| Assumed findings by cap | Cap 1: 360. Cap 2: 394. Cap 3: 430 |

| Plugin | Before | After | Assumed | From `new` | Seconds before, after |
|---|---|---|---|---|---|
| `ajax-search-lite.4.14.10` | 11 | 35 | 24 | 0 | 5.8, 5.1 |
| `duplicator.1.3.26` | 132 | 133 | 0 | 1 | 7.1, 9.1 |
| `duplicator.5.3.0` | 47 | 301 | 254 | 0 | 44.4, 40.6 |
| `easy-code-manager.10.58` | 9 | 36 | 0 | 27 | 1.1, 1.1 |
| `kiwi-social-share.2.0.10` | 16 | 84 | 68 | 0 | 2.7, 3.1 |
| `paid-memberships-pro.2.9.7` | 107 | 118 | 0 | 11 | 16.1, 21.5 |
| `paid-memberships-pro.3.2.2` | 94 | 98 | 0 | 4 | 17.9, 23.9 |
| `quizably.1.2.9` | 3 | 33 | 30 | 0 | 1.9, 2.2 |
| `ultimate-member.2.14.3` | 129 | 131 | 2 | 0 | 19.9, 22.6 |
| `ultimate-member.2.8.2` | 22 | 24 | 2 | 0 | 16.2, 14.4 |
| `wordpress-popup.7.8.14.7` | 21 | 27 | 6 | 0 | 26.0, 30.1 |
| `wp-advanced-search.3.3.9.4` | 33 | 43 | 9 | 1 | 1.6, 1.8 |
| `wp-advanced-search.3.3.9` | 33 | 43 | 9 | 1 | 1.7, 1.9 |
| `wp-fastest-cache.1.2.1` | 98 | 107 | 9 | 0 | 2.1, 1.9 |
| `wp-gdpr-compliance.1.4.2` | 11 | 28 | 17 | 0 | 1.3, 1.1 |

**Manual review.** A seeded random sample of 20 new findings, one or two for each plugin with new findings.

- 1 of 20 is a real flow: the `scan-path` value reaches `scandir` in Duplicator 1.3.26, behind a nonce and a capability check. It comes from a `new` receiver.
- 18 of 20 are false. The causes are merged array keys (11), a validator that the engine does not recognize (5) and a parameter that the called code ignores or uses only in arithmetic (2). The [trace plan](prompts/taint-traces.md) covers the first cause.
- 1 of 20 is not established (`HTTP_HOST` in the Fast Cache script path).
- 15 of the 20 are assumed findings. None of those 15 is a confirmed real flow.
- The assumed target was wrong in 1 of 15 (`$repos['quizzes']->count()` followed into `LeadRepository::count()`). Most false results come from older engine limits, not from the choice of target.
- Outside the sample, one assumed finding was checked and is a real flow: `$_GET["url"]` reaches `wp_remote_get` through `$GLOBALS["wp_fastest_cache"]->wpfc_remote_get()` in WP Fastest Cache 1.2.1.

Limits. The sample is small and is spread over plugins, so it is not a precision measurement. `entry_points.py` has its own resolver, so 315 of the 430 assumed findings show exposure `unknown`. Saved revisions keep their old findings until the owner runs the review again.

## Exact traces

2026-12-22. Taint engine version 4. The [plan](prompts/taint-traces.md) states the rules. The suite ran as parallel parts in separate containers. Both engines scanned the sample archives at the same time, with 6 worker processes each.

| Check | Result |
|---|---|
| Full suite | 885 tests OK, 0 skips. 838 tests OK before the change |
| Changed older tests | `test_literal_key_strong_update_and_nested_key` states the new key rule. The bundle fixture uses `strlen`, because `is_numeric($_GET['n'])` now protects that key |
| Corpus | 47 files, including six new fixtures: 82 true positives, 0 false positives, 0 false negatives. Not an independent benchmark |
| Findings on 41 sample archives | 1,576 before, 1,164 after: 439 removed, 27 new. No archive is truncated |
| Assumed findings | 430 before, 167 after |
| Findings present in both versions | Same IDs and same confidence. The steps now name the array key |
| Scan time, sum over 41 archives | 446 s before, 467 s after (+5%). The maximum is 83 s (`duplicator.5.3.0`) in both versions |
| Taint engine CPU time alone | 117 s before, 160 s after (+37%). Entry-point analysis uses most of the full scan time |
| Larger limits | More analyses per function, or more facts, keys and effects, give identical findings |

**Removed findings.** 287 are assumed, 133 medium, 18 low and 1 high. The [removed findings](taint-traces-lost-findings.md) page gives the reason for each one.

**Manual review.**

- The one removed finding with high confidence was false.
- 20 of 20 random removed findings were false.
- 2 of 20 random remaining assumed findings are real data flows. Both are the Duplicator setting `override_ajax_url`, which an administrator saves and which reaches `wp_remote_get`.
- 18 of those 20 are false. The causes are project validators, whitelists and escaping functions that the engine does not know, arithmetic, and keys from loop variables.
- The 27 new findings were hidden before by the limit on facts per variable. Most are low-confidence assumed findings in Kiwi Social Share. They were not reviewed one by one.

| Plugin | Before | After | Assumed before, after | Removed | New | CPU seconds before, after |
|---|---|---|---|---|---|---|
| `ai-content-generation.1.2.5` | 21 | 21 | 0, 0 | 0 | 0 | 1.6, 1.8 |
| `ai-content-generation.1.2.6` | 14 | 14 | 0, 0 | 0 | 0 | 2.2, 1.5 |
| `ai-content-generation.2.1.3` | 2 | 1 | 0, 0 | 1 | 0 | 5.8, 6.5 |
| `ajax-search-lite.4.13.1` | 6 | 6 | 0, 0 | 0 | 0 | 6.6, 8.2 |
| `ajax-search-lite.4.13.2` | 5 | 5 | 0, 0 | 0 | 0 | 6.0, 5.9 |
| `ajax-search-lite.4.14.10` | 35 | 31 | 24, 24 | 4 | 0 | 11.9, 12.2 |
| `ays-chatgpt-assistant.2.7.4` | 32 | 32 | 0, 0 | 0 | 0 | 6.5, 5.8 |
| `ays-chatgpt-assistant.2.7.5` | 10 | 10 | 0, 0 | 0 | 0 | 5.1, 4.3 |
| `ays-chatgpt-assistant.2.8.7` | 9 | 9 | 0, 0 | 0 | 0 | 6.4, 6.2 |
| `contact-form-query.1.9.8` | 2 | 2 | 0, 0 | 0 | 0 | 0.9, 0.8 |
| `contact-form-x.3.1` | 2 | 2 | 0, 0 | 0 | 0 | 1.8, 2.0 |
| `cp-polls.1.1.0` | 0 | 0 | 0, 0 | 0 | 0 | 2.1, 2.3 |
| `duplicator.1.3.26` | 133 | 72 | 0, 0 | 63 | 2 | 14.6, 13.9 |
| `duplicator.5.3.0` | 301 | 103 | 254, 59 | 198 | 0 | 81.7, 82.6 |
| `easy-code-manager.10.58` | 36 | 7 | 0, 0 | 29 | 0 | 2.0, 1.7 |
| `epoll-wp-voting.3.9` | 14 | 14 | 0, 0 | 0 | 0 | 2.1, 2.0 |
| `hash-form.1.1.0` | 26 | 26 | 0, 0 | 0 | 0 | 4.9, 5.2 |
| `hash-form.1.5.2` | 11 | 6 | 0, 0 | 5 | 0 | 7.0, 10.5 |
| `kiwi-social-share.2.0.10` | 84 | 44 | 68, 40 | 64 | 24 | 7.3, 6.8 |
| `kiwi-social-share.2.1.9.1` | 0 | 0 | 0, 0 | 0 | 0 | 1.1, 0.9 |
| `loginizer.1.6.3` | 36 | 36 | 0, 0 | 0 | 0 | 2.0, 1.7 |
| `paid-memberships-pro.2.9.7` | 118 | 118 | 0, 0 | 1 | 1 | 26.1, 24.4 |
| `paid-memberships-pro.3.2.2` | 98 | 92 | 0, 0 | 6 | 0 | 30.1, 33.3 |
| `pms-pretty-recipes.0.2.15` | 1 | 1 | 0, 0 | 0 | 0 | 4.3, 4.0 |
| `quizably.1.2.9` | 33 | 4 | 30, 1 | 29 | 0 | 3.1, 3.3 |
| `search-in-place.1.5.8` | 1 | 1 | 0, 0 | 0 | 0 | 0.8, 0.6 |
| `simple-embed-code.2.6.5` | 0 | 0 | 0, 0 | 0 | 0 | 0.2, 0.1 |
| `simple-file-list.4.2.2` | 25 | 25 | 0, 0 | 0 | 0 | 1.4, 1.6 |
| `social-warfare.3.5.2` | 26 | 26 | 0, 0 | 0 | 0 | 4.5, 5.5 |
| `social-warfare.4.5.6` | 6 | 6 | 0, 0 | 0 | 0 | 2.3, 3.5 |
| `ultimate-member.2.14.3` | 131 | 128 | 2, 0 | 3 | 0 | 33.8, 39.1 |
| `ultimate-member.2.8.2` | 24 | 22 | 2, 0 | 2 | 0 | 24.9, 31.2 |
| `wedding-party-rsvp.8.5.20` | 27 | 25 | 0, 0 | 2 | 0 | 7.9, 10.9 |
| `wordpress-popup.7.8.14.7` | 27 | 19 | 6, 0 | 8 | 0 | 43.5, 42.7 |
| `wp-advanced-search.3.3.9` | 43 | 43 | 9, 9 | 0 | 0 | 3.2, 2.9 |
| `wp-advanced-search.3.3.9.4` | 43 | 43 | 9, 9 | 0 | 0 | 2.4, 3.6 |
| `wp-fastest-cache.1.2.1` | 107 | 99 | 9, 9 | 8 | 0 | 3.8, 3.5 |
| `wp-gdpr-compliance.1.4.2` | 28 | 27 | 17, 16 | 1 | 0 | 1.8, 1.8 |
| `wp-gdpr-compliance.2.0.23` | 0 | 0 | 0, 0 | 0 | 0 | 3.5, 3.9 |
| `wp-statistics.13.0.7` | 42 | 28 | 0, 0 | 14 | 0 | 37.2, 38.0 |
| `wp-statistics.14.17.3` | 17 | 16 | 0, 0 | 1 | 0 | 27.0, 26.4 |

Limits. The samples are small, so they are not a precision measurement. Two objects of one class share their properties. A key computed at run time or taken from a loop variable is any key. Saved revisions keep their old findings until they are scanned again.

## Checks, fixed keys and callbacks

2026-12-22. Taint engine version 5, milestone A of the [plan](prompts/taint-gaps.md). The suite ran as parallel parts in separate containers. Both engines scanned the sample archives at the same time, with 6 worker processes each.

| Check | Result |
|---|---|
| Full suite | 920 tests OK, 0 skips. 885 tests OK before the change |
| New tests | 34 `CheckAndKeyTests` and one key-path test in `test_taint_engine.py`. When the first 33 `CheckAndKeyTests` ran on version 4, 28 did not pass |
| Changed older tests | Only the engine version number |
| Corpus | 55 files, including eight new fixtures: 91 true positives, 0 false positives, 0 false negatives. Not an independent benchmark |
| Findings on 41 sample archives | 1,164 before, 1,115 after: 49 removed, 0 new. No archive is truncated |
| Assumed findings | 167 before, 143 after |
| Exposure of the assumed findings | `unknown` 93 before, 69 after. `unauthenticated` 74 in both |
| Findings present in both versions | Same IDs, confidence and exposure. The steps changed in 9 |
| Scan time, sum over 41 archives | 333.3 s before, 333.8 s after. The maximum is 59.2 s before and 58.4 s after (`duplicator.5.3.0`) |
| Taint engine CPU time alone | 101.2 s before, 99.6 s after |

**Removed findings.** 24 low, 22 medium and 3 high. The [removed findings](taint-checks-lost-findings.md) page gives the reason for each one.

**Manual review.**

- All 49 removed findings were read in the plugin source, including the 3 with high confidence. All 49 were false.
- 25 of them pass through `array_map` with `intval` or `absint`. 24 come from a loop over a fixed list in Ajax Search Lite.
- There are no new findings to review. No registered callback in the samples has a trace that depends on a key from its caller.

| Rule | Use in the 41 sample archives |
|---|---|
| `array_map` with a known callback and untrusted data | 320 calls, 89 of them with a closure or arrow function |
| Loop over a fixed list | 418 loops |
| Project function that is a simple check | 16 functions. No finding changed because of them |

| Plugin | Before | After | Assumed before, after | Seconds before, after |
|---|---|---|---|---|
| `ai-content-generation.2.1.3` | 1 | 0 | 0, 0 | 3.3, 3.8 |
| `ajax-search-lite.4.14.10` | 31 | 7 | 24, 0 | 7.4, 7.0 |
| `duplicator.5.3.0` | 103 | 97 | 59, 59 | 59.2, 58.4 |
| `paid-memberships-pro.2.9.7` | 118 | 106 | 0, 0 | 23.7, 21.7 |
| `paid-memberships-pro.3.2.2` | 92 | 86 | 0, 0 | 26.1, 26.8 |

Limits.

- A project check must have one `return` with a check that the engine knows. `preg_replace` cleaners and longer validators are still not recognized.
- The engine does not know a callback in a variable, a callback on an object of unknown class, or a method such as `$loader->add_action()`.
- A loop variable that the function writes in a second place, such as a second loop, is any key.
- The samples do not show an effect of the callback rule. Only the unit tests and the corpus cover it.
- Saved revisions keep their old findings until they are scanned again.

## Project validators reviewed by Claude

2026-12-22. Milestone B of the [plan](prompts/taint-gaps.md). The engine version stays 5. No live Claude review ran. All model answers in these checks are simulated or written by hand.

| Check | Result |
|---|---|
| Full suite | 1,014 tests OK, 0 skips. 927 before the change |
| Corpus | 55 files: 91 true positives, 0 false positives, 0 false negatives. Not an independent benchmark |
| Scan of 41 sample archives without reviews | 1,117 findings. Each report is byte-identical to the one before the change. No archive is truncated |
| Scan time, sum over 41 archives, side by side with 6 workers each | 299 s before, 300 s after |
| Scan time with an empty review list (candidates recorded) | 341 s before, 358 s after |
| Candidate functions | 145 in 41 archives, at most 42 in one. 316 of 1,117 findings have a candidate |
| Browser | Findings page, suppressed group, undo, exports, function search, live progress, and mobile width 375 px on `wp-gdpr-compliance.1.4.2`. The two reviews were test fixtures |

**Hand review of the two example functions.**

| Function | Answer | Effect of a hand-written review |
|---|---|---|
| `getDupInstFolderName()` in `duplicator.5.3.0` | Validator. It returns the value only if it matches `/^dup-installer(?:-[a-z0-9]{7,}-[0-9]{8})?$/D`. If not, it returns the default | 16 of 97 findings move to "Suppressed": 13 path traversal and 3 XSS, all from `dup_folder` |
| `validateIpAddress()` in `wp-gdpr-compliance.1.4.2` | Not a validator. For text that is not an IP address, `ip2long()` returns `false`, the range checks do not run, and the function returns `true` | 0 of 27 findings move. A wrong review with high confidence and no gaps would move 14 XSS findings |

The three protected findings of `duplicator.5.3.0` do not move. The other two protected findings are present.

**Known gaps.**

- These forms keep a false finding: the check result in a variable, a comparison with `true` or `false`, `ok($v) && f($v)` as a statement, `continue`, an object property, two different validators with `||`, `@check($v)`, and a function that calls an `exits_if_unsafe` validator.
- The engine reads a bare `die;` as a constant, not as an exit. The sample archives contain 40. This gap is older than this milestone.
- A function that reads the request itself has no parameter to review.
- A write through a reference to an object property does not end the mark. This can hide a real flow.
- If the receiver class is unknown, the engine uses the reviews of all project methods with that name. A library method with the same name is not considered.
- The digest does not cover class constants, properties and global constants. The sources of a saved revision do not change.
- A wrong review with high confidence hides real findings until the owner rejects it.
- Function search does not list functions in files that PHP could not compile.
- After a manual review, the saved findings summary is out of date and must be written again.

## Exposure of assumed findings

2026-12-22. Milestone C of the [plan](prompts/taint-gaps.md). The entry-point schema is now 2. The taint engine version stays 5.

| Check | Result |
|---|---|
| Full suite | 1,029 tests OK, 0 skips. 1,014 before the change |
| New tests | 15. Five deliberate faults in `entry_points.py` each make at least one of them fail |
| Changed older tests | The entry-point schema number, and one bundle check that now also covers the new keys |
| Findings on 41 sample archives | 1,117 before and after. Each finding is identical. No archive is truncated |
| Authorization findings | 593 before and after, identical |
| Entries, guards and proven reach | 5,664 entries, identical |
| Assumed findings that leave `unknown` | 0 of 69. 19 have a proven entry with an unknown login state. 50 have no entry |
| Functions that only an assumed path reaches | 1,625 |
| Scan time, sum over 41 archives, side by side with 6 workers each | 485.8 s before, 475.2 s after |

**Hand review.** No finding moved, so 20 random assumed paths were read instead of 20 findings. The guessed target was correct in 11 of 20. An earlier sample gave 9 of 20 and showed that `WP_CLI::log()` was followed into a project class. Such calls are now excluded.

**Causes of `unknown`.** 189 findings have no entry: 50 assumed and 139 others. Callers were followed without a hop limit.

| Cause | Findings |
|---|---|
| `duplicator.5.3.0` installer. Its web entry is `installer.tpl`, which the scanner does not read | 52 |
| The path starts in a function without a known caller, such as an admin menu callback or a constructor called by `new` | 61 |
| The path starts in the top-level code of a file, usually a file that another file includes | 58 |
| A path exists, but it has more than 3 hops | 15 |
| The value is read in the top-level code of a script entry, and the sink is in a function | 3 |

48 AJAX and REST registrations in the samples have no resolved handler. 25 are in `duplicator.5.3.0`. The authorization check does not run for them.

Limits. Saved revisions keep their old exposures until they are scanned again. An assumed exposure is a lead: about half of the sampled guesses were wrong.

## Claude Opus and findings summary

Verified 2026-12-15 in the Docker image (`codevisor:summary`, Python 3.11, PHP 8.2) with simulated brokers and one live run through the rebuilt Compose stack.

```powershell
docker build -f Dockerfile.prod --target standalone -t codevisor:summary .
docker run --rm --network none -v "E:/Projects/code-visualizer:/app:ro" -w /app codevisor:summary python -m unittest discover -s tests
docker build -f Dockerfile.prod --target review-broker -t codevisor:broker-check .
docker run --rm --network none -v "E:/Projects/code-visualizer:/app:ro" -e PYTHONPATH=/app -w /app codevisor:summary python tests/smoke_queue.py
docker compose --env-file "$env:LOCALAPPDATA/CodeVisualizer/compose.env" -f compose.yaml -f compose.ai.yaml up -d --build --wait
py -3 -B connect_claude.py          # Sonnet helper
py -3 -B connect_claude.py --opus   # Opus helper
```

| Check | Result |
|---|---|
| Full suite | 408 tests OK, 0 skips (382 before). New: `test_summary.py` (15), summary and Opus cases in `test_claude_link.py`, `test_connect_claude.py` and `test_findings_integration.py` |
| Opus channel | Two links on separate private channels report two models. The broker routes triage and review to the channel of the chosen provider. A link refuses the other model's name. The picker and Findings forms list only connected models |
| Summary digest | Counts come from the report. Source text and file contents are absent from the request. At most 60 findings are listed, highest severity first |
| Summary validation | Unknown or duplicate finding ids, unexpected severities, extra keys, over-length text and a wrong model are rejected at the link, broker, worker and helper. Failures save a visible error code and no summary |
| Helper | `claude -p` runs with every tool disabled, the project's JSON schema, no user settings and no MCP servers |
| Broker image and queue smoke | `review-broker` target builds and imports. `smoke_queue.py` passed |
| Live run (Opus) | Owned five-finding PHP upload, provider `claude_code_opus`. Static revision in 8 s. Summary state `done` about 108 s after processing. Panel showed 6 potential issues (3 high, 3 medium, 0 low) matching the scanner, five named issues with linked findings and a start-with line. It was written by `claude-opus-5-5` |
| Live run (Sonnet summary) | Not run. Covered by the simulated broker and helper tests only |
| WordPress archive | Not run. The 60-finding cap was exercised only with generated reports |
| Browser checks | Not run in Chrome. The summary poller in `static/studio.js` was syntax-checked and exercised only through its server responses |

The model's wording is an assessment. The counts are the scanner's. Issues beyond the 60 highest-priority findings are counted but cannot be named.

## Claude Code provider and AI finding triage

Verified 2026-12-14 in the Docker image with a simulated broker. **The live Claude run is pending**: the host's Claude Code login expired during development, so no real `claude -p` call, tool-call count or verdict quality is recorded here. The parent run fills in the live results below.

```powershell
docker run --rm --network none -v "E:/Projects/code-visualizer:/app:ro" -w /app codevisor:findings python -m unittest tests.test_finding_triage tests.test_findings_integration -v
docker build -f Dockerfile.prod --target standalone -t codevisor:findings .
docker build -f Dockerfile.prod --target review-broker -t codevisor:broker-check .
docker run --rm --network none codevisor:findings python -m unittest discover -s tests
docker run --rm --network none -e PYTHONPATH=/app codevisor:findings python tests/smoke_queue.py
```

| Check | Result |
|---|---|
| Full suite, fresh image | 382 tests OK, 0 skips. Adding `claude_code` to `PROVIDERS` and the provider list in `automatic_review.provider_options` cleared the 38 errors |
| `test_finding_triage.py` (12) | Fake broker on a Unix socket: progressive saving between findings, top-N selection and next-batch skip of done findings, single re-run, stale report stop, model-change stop with remaining findings skipped, 502/404/400 per-finding failures, one 503 retry and persistent 503, rejected evidence path and wrong finding id, other owner, missing socket, quota refusal, deleted revision, no source or verdict text in logs, enqueue refusal while active |
| `test_findings_integration.py` (+9) | Check-first order and groups, skip section, `ai` filter and 404, evidence links to exact lines with 409 on a changed file, 404 on bad `at`, owner-only token-checked POST and status, refusal without a connected provider, progress panel, exports with `aiTriage`, picker option and disclosure, enqueue after publication only for `claude_code` |
| `test_triage_bundle.py` (+2) | `build_bundles` and `bundle_factory` output is byte-identical to `build_bundle` |
| Broker image | `review-broker` target builds and imports `review_broker` with its copy list |
| Queue smoke | `smoke_queue.py` passed |
| Live Claude run | Single finding passed 2026-12-15: `likely_true_positive`, high confidence, 6.6 s, 5 tool calls, evidence ranges accepted, via `connect_claude.py --triage-file` on the owned `test_triage_bundle.py` fixture. The top 20 findings on the WordPress archive and the Studio panel are still pending |
| Browser checks | Not run. The polling script (`static/studio.js`, `static/codex_status.js`) was not exercised in Chrome |

## Live input map

Verified 2026-12-13 on Chrome 158.0.8127.108, Python 3.11.18, PHP 8.2.36 and Tree-sitter PHP 0.25.2. Repeated the [build, image suite, queue, Compose, variable and reader browser tests and Git commands](#call-result-evidence) with the additional commands below.

```powershell
node --check static/input_map.js
& $python -X utf8 -u tests/browser_reader.py http://127.0.0.1:6969 --local
& $python -X utf8 -u tests/browser_input_map.py http://127.0.0.1:6969
```

| Check | Verdict and evidence |
|---|---|
| Prior behavior | On an owned 48-marker upload, the status endpoint returned `partial` after reviewing a sample. Three seconds later the map still displayed **Pattern review pending** on marker 41. |
| Live results and recovery | Passed `browser_reader.py --local`. A simulated 503 on the first poll left the source link visible. **Check again** resumed the status check. The same document showed a model assessment of the shared function pattern and identified marker 41 as outside the marker sample. The query category, page 2, search, scope page and keyboard focus remained intact. The focused link moved less than two CSS pixels. Page 1 showed a source check. |
| Ownership and disabled review | Passed `test_map_polls_only_pending_owner_reviews` with a simulated pending state, another session receiving 403 and no poll for a disabled review. The default reader, input map and local variable scripts passed including static-only resubmission, return position, owner-only links and the three-file graph. |
| Image and queue | Passed 146 tests in 23.899 seconds with zero skips. Queue smoke passed publication, isolation, resubmission, failure and outage checks. JavaScript syntax and Git whitespace checks passed with existing line-ending warnings. Studio returned HTTP 200. |

Only generated fixtures were used. Cloud providers were simulated. The wider Studio browser script was omitted. Without JavaScript a pending map still requires a reload. A removed marker or link cannot be restored.

## Pattern review in context

Verified 2026-12-13 using Chrome 158.0.8127.108, Python 3.11.18, PHP 8.2.36 and Tree-sitter PHP 0.25.2. Repeated the [build, image suite, queue, Compose, browser and Git commands below](#call-result-evidence) with two additional checks.

```powershell
node --check static/studio.js
& $python -X utf8 -u tests/browser_input_map.py http://127.0.0.1:6969
```

| Check | Verdict and evidence |
|---|---|
| Before and after | With a simulated model that agreed on a PHP pattern and abstained on a project wrapper, only Security previously showed the result. The new assertions failed against the previous image. In the rebuilt image, `test_pattern_review_follows_the_recorded_call` found the wrapper's uncertainty in Source, the input map, call detail, catalog and graph. The graph showed agreement on the separate PHP call. The test verified one model request and a distinct label for a call outside the reviewed sample. |
| Outage | Passed `test_model_outage_keeps_project_and_builtin_evidence`. The graph showed unavailable review and retained source evidence. |
| Live update | Passed `browser_variable.py --local`. Both graph labels initially showed pending and changed to model results while the original graph card and unsaved note remained in place. The local model agreed with both recorded patterns. The reader and input map scripts passed navigation, filters, exact source links and owner isolation. |
| Image and queue | 145 tests passed in 26.480 seconds with zero skips. The queue smoke passed publication, isolation, resubmission, failure and outage checks. JavaScript syntax and Git whitespace checks passed with existing line-ending warnings. Studio returned HTTP 200. |

Verification used generated fixtures and simulated cloud providers. The wider Studio script was omitted this cycle. A standalone input map opened during inference needs a reload to see the result. The model assesses a shared pattern and cannot determine whether any particular use is safe.

## Same-name project and PHP functions

Verified 2026-12-13 on Chrome 158.0.8127.108, Python 3.11.18, PHP 8.2.36 and Tree-sitter PHP 0.25.2. Repeated the [standalone build, image suite, queue, Compose, browser and Git commands below](#call-result-evidence). The image passed 144 tests in 23.960 seconds with zero skips. Queue smoke passed publication, simulated provider failure, isolation and resubmission. Git reported line-ending warnings. The loopback home page returned 200.

| Check | Verdict and evidence |
|---|---|
| Regression | Before editing, the worker reported six calls for five source locations. The first two new tests in `test_variable_references.py` failed against the previous image with the new test file mounted read-only. Both passed in the rebuilt image. `test_namespaced_wrapper_has_one_origin_and_stable_control_links` checked `Catalog\filter_var` and a separate fully qualified PHP call, IDs 1 and 5 opening the same location, a note submitted via 5, second-session denial, the graph label and later ID 6. |
| Bounds and uncertainty | Passed `test_namespaced_wrapper_count_beyond_link_limit` with a one-link cap. `test_unconfirmed_project_declaration_keeps_unknown_origin` kept a plain identity function unresolved. A separate generated `PrintShop\esc_html` fixture recorded one qualified wrapper count and no duplicate framework count. |
| Browser | Passed `browser_variable.py --local` and `browser_reader.py`. An independent loopback Playwright upload under namespace `Paper` gave three rows for `HtmlSpecialChars`, `\htmlspecialchars` and the wrapper's inner `\htmlentities`. The local model agreed with the project and PHP patterns. The declaration link opened the helper. Earlier ID 4 opened the mixed-case token on line 5. The generated revision was removed. |

These checks used owned fixtures. Live cloud inference and the wider Studio and input map scripts were omitted this cycle. A same-name call needs a uniquely resolved supported wrapper for this classification. Dynamic calls and more complex project functions remain uncertain.

## Variable selection and history

Verified 2026-12-13 on Chrome 158.0.8127.108, Python 3.11.18, PHP 8.2.36 and Tree-sitter PHP 0.25.2. Repeated the [image, queue, Compose and browser commands below](#call-result-evidence) and ran `node --check static/studio.js`. The suite passed 141 tests in 24.921 seconds with zero skips. The queue, Node and whitespace checks passed. Git warned about existing line endings. Studio returned HTTP 200.

| Check | Verdict and evidence |
|---|---|
| Indexed occurrences | Before the change, `test_selection_uses_indexed_utf8_and_interpolation_spans` failed in the prior image. Only two of six indexed tokens were selectable. Both `$étiquette` references and both interpolated `$label` reads were absent. After the change all six have distinct IDs and both graph links return to the correct token. The quoted literal and comment remain inert. An independent generated fixture with `$名前` also exposed all six tokens. |
| Browser history | Before the change, `browser_variable.py` returned to `$_POST` after tracing `$address`. The rebuilt reader restored `$address` and separately restored the second of two interpolated names on the same line. Partial and multi-token selections disabled the button. A name selected without the dollar sign opened the exact occurrence. |
| Integration | The same Chrome run with the local model passed the three-file graph, control links, catalog, keyboard, mobile width and ownership checks. Both patterns received model agreement. `browser_reader.py` passed positions, history, draft, search, filters, wrapping and security links. |

Only generated fixtures were used. Live cloud inference and the wider Studio and input map scripts were omitted in this reader cycle. Results cover complete indexed tokens in the visible source. The change adds no new runtime or data flow inference.

## Call result evidence

Verified 2026-12-13 with the same standalone image toolchain and Chrome 158.0.8127.108 as the [variable graph checks](#variable-reference-graph-and-control-catalog). Before the change a generated standalone `filter_var($input, FILTER_SANITIZE_EMAIL);` showed **Filter observed** even though the statement ignored the result. Repeating the probe showed **Result discarded**. A second input copied into a call to `Label::format` retained **Encoding observed** and its call recorded assignment to `$display`.

```powershell
docker build -f Dockerfile.prod --target standalone -t codevisor:workspace .
docker run --rm --network none codevisor:workspace python -m unittest discover -s tests
docker run --rm --network none -e PYTHONPATH=/app codevisor:workspace python tests/smoke_queue.py
$env:CODEVISOR_REVIEW_MODEL_FILE = "$env:LOCALAPPDATA/CodeVisualizer/models/qwen2.5-1.5b-instruct-q4_k_m.gguf"
function Invoke-VariableCompose { docker compose --env-file "$env:LOCALAPPDATA/CodeVisualizer/compose.env" -f compose.yaml -f compose.ai.yaml -f compose.providers.yaml @args }
Invoke-VariableCompose build web worker
Invoke-VariableCompose up -d --no-deps --no-build --wait web worker
$python = "$env:TEMP/codevisor-input-browser/Scripts/python.exe"
& $python -X utf8 -u tests/browser_variable.py http://127.0.0.1:6969 --local --screenshots "$env:TEMP/codevisor-reader-check"
& $python -X utf8 -u tests/browser_reader.py http://127.0.0.1:6969
git diff --check
```

| Check | Verdict and evidence |
|---|---|
| Image and queue | 140 passed in 19.793 seconds, zero skipped. Queue checks passed pending and completed review, simulated outage, owner isolation, failure and resubmission. |
| Result location | Passed `test_control_results_are_local_to_the_exact_argument` in `test_variable_references.py`. Three labels matched their respective arguments and opened the corresponding call tokens. A separate copy had no label. The input map explained the discarded result. |
| Compatibility | Passed `test_prior_result_metadata_is_optional`. A version 7 report retained its catalog, showed no invented result details and offered review refresh. |
| Browser | Passed `browser_variable.py --local`. The three-file graph showed assignment to `$caption` and the return inside the method. The local model agreed with both recorded patterns. The reader script passed scroll positions, history, drafts, search, filters, wrapping and security links. |

Only generated fixtures were used. Cloud providers were simulated. The wider Studio and input map browser scripts were last run in the previous cycle. Other expressions require source inspection. A call result describes the immediate statement and cannot establish how a value behaves at runtime.

## Variable reference graph and control catalog

Verified 2026-12-13 on the Windows loopback deployment and Linux standalone image with Chrome 158.0.8127.108, Python 3.11.18, PHP 8.2.36, the pinned VLD build and Tree-sitter PHP 0.25.2. Before the change a generated two-file example had no trace button. Its inventory recorded one `htmlspecialchars` call but missed the one-argument `Label::format` wrapper. The revised artifact linked the input through a local copy to control 2 and retained the separate inner call, method declaration, relative paths and source digests.

```powershell
docker build -f Dockerfile.prod --target standalone -t codevisor:workspace .
docker run --rm --network none codevisor:workspace python -m unittest discover -s tests
docker run --rm --network none -e PYTHONPATH=/app codevisor:workspace python tests/smoke_queue.py
node --check static/studio.js
git diff --check
$env:CODEVISOR_REVIEW_MODEL_FILE = "$env:LOCALAPPDATA/CodeVisualizer/models/qwen2.5-1.5b-instruct-q4_k_m.gguf"
function Invoke-VariableCompose { docker compose --env-file "$env:LOCALAPPDATA/CodeVisualizer/compose.env" -f compose.yaml -f compose.ai.yaml -f compose.providers.yaml @args }
Invoke-VariableCompose build web worker review-broker
Invoke-VariableCompose up -d --no-deps --no-build --wait web worker review-broker
.\Codex-Autoconnect.ps1
py -3 -m unittest tests.test_codex_autoconnect tests.test_codex_login
Invoke-RestMethod http://127.0.0.1:6969/review-models/codex
$python = "$env:TEMP/codevisor-input-browser/Scripts/python.exe"
& $python -X utf8 -u tests/browser_variable.py http://127.0.0.1:6969 --local --screenshots "$env:TEMP/codevisor-reader-check"
& $python -X utf8 -u tests/browser_reader.py http://127.0.0.1:6969
& $python -X utf8 -u tests/browser_studio.py http://127.0.0.1:6969 --local --screenshots "$env:TEMP/codevisor-reader-check"
& $python -X utf8 -u tests/browser_input_map.py http://127.0.0.1:6969
```

| Check | Verdict and evidence |
|---|---|
| Image and queue | Passed 138 tests in 22.524 seconds, zero skipped. Queue smoke passed publication, pending review, simulated outages, isolation, failed upload and resubmission. Node syntax and Git whitespace checks passed with Git line-ending warnings. |
| Exact selection | Passed `test_variable_references.py`. Repeated names on a single line led to separate branches. The first assignment excluded the later assignment and a sibling method call. Selecting a later read narrowed the graph. A second session received 403 and changed helper bytes returned 409. A variable note returned to the trace. |
| Partial evidence | Passed the constructed receiver, unresolved receiver, branch, old index refresh and forced occurrence limit tests. Control labels and the graph remain readable during a simulated model outage. Unsupported paths remain incomplete. |
| Independent browser fixture | Passed `browser_variable.py --local`. Selecting `$address` on Contact.php line 3 showed ten blocks through `$copy`, `Contact::clean($value)`, `$caption` and `showCaption($label)`. The last block opened Card.php line 3 at `$label` in its original statement. The catalog linked to the wrapper declaration. Keyboard activation, mobile width and cross-session denial passed. The script removes its generated revision. |
| Model | The first local run marked both patterns uncertain. After constraining answers to evidence-compatible categories or abstention, the final local run confirmed the project wrapper and abstained on the PHP built-in pattern. Both source observations remained visible. The five host tests passed and the updated installed connector advertised its model. Codex and Claude inference were simulated, including the updated control vocabulary. No live cloud usage or operator uploads were used for verification. |
| Compatibility | The three existing browser scripts passed scroll position, input map return, theme changes, notes during inference, mobile widths, classic resubmission and owner isolation. |

The reference graph does not assess exploitable paths. A control applied to one reference says nothing about a different use of that value. Review the operation, arguments and result in context.

## Reader navigation and security functions

Verified 2026-12-13 with Chrome 158.0.8127.108 and the Linux standalone image using Python 3.11.18, Flask 3.1.3, Tree-sitter and its PHP grammar 0.25.2, PHP 8.2.36 and the pinned VLD build. On the original loopback deployment, selecting input 18 of 40 generated query reads discarded the document and changed the input list offset from 1,015 to 0 pixels. The document was 992 pixels tall in a 720-pixel viewport. The map link displayed only `$_GET` and its return link had no category.

```powershell
docker build -f Dockerfile.prod --target standalone -t codevisor:workspace .
docker run --rm --network none codevisor:workspace python -m unittest discover -s tests
docker run --rm --network none -e PYTHONPATH=/app codevisor:workspace python tests/smoke_queue.py
node --check static/studio.js
node --check static/input_map.js
git diff --check
$env:CODEVISOR_REVIEW_MODEL_FILE = "$env:LOCALAPPDATA/CodeVisualizer/models/qwen2.5-1.5b-instruct-q4_k_m.gguf"
function Invoke-ReaderCompose { docker compose --env-file "$env:LOCALAPPDATA/CodeVisualizer/compose.env" -f compose.yaml -f compose.ai.yaml -f compose.providers.yaml @args }
Invoke-ReaderCompose build web worker review-broker
Invoke-ReaderCompose up -d --no-deps --no-build --wait web worker review-broker
.\Codex-Autoconnect.ps1
py -3 -m unittest tests.test_codex_autoconnect tests.test_codex_login
Invoke-RestMethod http://127.0.0.1:6969/review-models/codex
$python = "$env:TEMP/codevisor-input-browser/Scripts/python.exe"
& $python -X utf8 -u tests/browser_reader.py http://127.0.0.1:6969
& $python -X utf8 -u tests/browser_studio.py http://127.0.0.1:6969 --local --screenshots "$env:TEMP/codevisor-reader-check"
& $python -X utf8 -u tests/browser_input_map.py http://127.0.0.1:6969
```

| Check | Verdict and evidence |
|---|---|
| Image and queue | Passed all 130 tests in 17.275 seconds, zero skips. The queue smoke passed private pending results, completion, outages, graph and manifest publication, owner isolation, resubmission and failed upload. Node syntax and Git whitespace checks passed with Git line-ending warnings. |
| Reader | Passed `browser_reader.py` at 1280 × 720. Across 48 generated functions the document stayed mounted, input and scope offsets matched exactly, Full width hid both panels, and Back recovered the previous anchor's draft. Search, folds and wrap persisted. From page two of the query filter, line 163 opened with adjacent source. The second Security page selected line 164. Returning to the map restored the position within two pixels. |
| Compatibility | Passed `browser_studio.py --local` and `browser_input_map.py`. Chrome covered existing views, mobile width checks, themes, an unsaved draft during local inference, classic resubmission, owner denial and zero-lead input navigation. |
| Function inventory and review | Passed `test_input_map.py`. The seven-input fixture matched six calls at lines 4, 5, 6, 8, 10 and 11, preserved spelling and ignored lookalikes. Tests reject mismatched advice, stale source, unknown controls and cross-session reads. Older and truncated reports display limits. |
| Providers | Passed five Windows connector tests. Refreshed the existing installed helper to match the worker and broker protocol. The availability endpoint reported the signed-in model. Codex and Claude responses were simulated in the queue smoke. Live cloud inference was skipped. |

For an independent Chrome check, submit the following generated `Library.php` through Studio with the local model. The normal worker compiles through VLD only.

```php
<?php
$title = filter_input(INPUT_GET, 'title');
$count = filter_input(INPUT_POST, 'count', FILTER_VALIDATE_INT);
$label = htmlspecialchars($_SERVER['HTTP_X_BOOK']);
$summary = 'Library';
```

The local model flagged line 2 and suggested checking the type and allowed values. Line 3 showed possible validation with a verified syntax check. Line 4 showed possible encoding and suggested checking output context. Clicking the flag opened the surrounding file. Security counted two filter calls and one encoder. A note saved on line 3 linked to the exact second `filter_input` token. The generated revision was deleted. A different model may prioritize different markers. This check measures navigation and evidence, not validation effectiveness.

## Automatic Codex connection

Verified 2026-12-13 on Windows with Docker Compose v5.8.1 and the Python, Chrome and CLI versions below. Before installation the running broker had no link after a Docker Desktop restart. Studio showed **Setup required** despite a ChatGPT login. The original base Compose configuration omitted the broker.

```powershell
py -3 -m unittest tests.test_codex_autoconnect tests.test_codex_login -v
node --check static/codex_status.js
docker build -f Dockerfile.prod --target standalone -t codevisor:workspace .
docker run --rm --network none codevisor:workspace python -m unittest discover -s tests -v
docker run --rm --network none -e PYTHONPATH=/app codevisor:workspace python tests/smoke_queue.py
docker compose --env-file "$env:LOCALAPPDATA/CodeVisualizer/compose.env" config --services
.\Codex-Autoconnect.ps1
Get-ScheduledTask -TaskName 'Code Visualizer - Codex (*)'
Invoke-RestMethod http://127.0.0.1:6969/review-models/codex
git diff --check
```

The following lifecycle checks used an idle worker and empty queues on the reference deployment. The two live test scripts remove their own generated revisions.

```powershell
docker stop code-visualizer-review-broker-1
# Open Studio in Chrome, choose Caption.php and select static review.
docker start code-visualizer-review-broker-1
$python = "$env:TEMP/codevisor-input-browser/Scripts/python.exe"
& $python -X utf8 -u tests/browser_codex.py http://127.0.0.1:6969
docker compose --env-file "$env:LOCALAPPDATA/CodeVisualizer/compose.env" up -d --no-deps --no-build --wait --force-recreate review-broker
.\Codex-Autoconnect.ps1 -Remove
.\Codex-Autoconnect.ps1
& $python -X utf8 -u tests/browser_studio.py http://127.0.0.1:6969 --local
```

| Check | Observed result |
|---|---|
| Windows registration | Passed. One limited task, interactive user, enabled logon trigger. Removing it stopped the watcher and returned a null model. Reinstalling restored one watcher and the signed-in model. |
| Discovery and reconnection | Passed. `test_codex_autoconnect.py` covers project matching, start event replay, signed-out state and container identity. The default Compose service list includes the broker. Recreating it changed its ID and restored the Codex link. The separate local model service stayed running. |
| Open form | Passed. `test_input_map.py` verifies the uncached availability response. In Chrome the option became available 2.89 seconds after the start command returned. The form retained Caption.php and static review without reloading. This is one observation, not a time guarantee. |
| Review and regression | Passed. The live Codex upload and resubmission each verified the header at line 2, kept the selected model ID and denied a second session. Local review and draft preservation passed. All five Windows tests and 127 image tests passed, with zero image skips in 13.886 seconds. The queue smoke passed. Git reported only line ending warnings. |

The account stayed signed in. An actual Windows sign-out, reboot and other Docker engines were not tested. No historical uploads were used.

## Codex with ChatGPT sign-in

Verified 2026-12-13 using Windows Python 3.14.2, Codex CLI 0.177.1, Chrome 158.0.8127.108 and the Linux image versions below. Before the change the Codex option was disabled, the help requested an API key and submitting the generated Caption.php with Codex selected returned 422. The workstation already reported a ChatGPT login.

```powershell
codex --version
codex login status
py -3 -m unittest tests.test_codex_login -v
docker build -f Dockerfile.prod --target standalone -t codevisor:workspace .
docker run --rm --network none codevisor:workspace python -m unittest discover -s tests -v
docker run --rm --network none -e PYTHONPATH=/app codevisor:workspace python tests/smoke_queue.py
docker run --rm --network none -e PYTHONPATH=/app codevisor:workspace python tests/smoke_recovery.py
$env:CODEVISOR_REVIEW_MODEL_FILE = "$env:LOCALAPPDATA/CodeVisualizer/models/qwen2.5-1.5b-instruct-q4_k_m.gguf"
function Invoke-ReviewCompose { docker compose --env-file "$env:LOCALAPPDATA/CodeVisualizer/compose.env" -f compose.yaml -f compose.ai.yaml -f compose.providers.yaml @args }
Invoke-ReviewCompose build web worker review-broker
Invoke-ReviewCompose up -d --no-deps --no-build --wait web worker review-broker
docker inspect --format "{{.HostConfig.NetworkMode}}" code-visualizer-review-broker-1
docker exec code-visualizer-review-broker-1 python -c "import os; assert not any(k.endswith('API_KEY') for k in os.environ)"
.\Connect-Codex.cmd
```

The launcher stays open. Run the following in a second PowerShell window. The live Codex test sends two generated review summaries to the connected account. Both browser tests remove their own revisions.

```powershell
$python = "$env:TEMP/codevisor-input-browser/Scripts/python.exe"
& $python -X utf8 -u tests/browser_codex.py http://127.0.0.1:6969
& $python -X utf8 -u tests/browser_studio.py http://127.0.0.1:6969 --local
git diff --check
```

| Claim | Verdict and evidence |
|---|---|
| Direct sign-in without an OpenAI key | Passed. The running broker reported network mode `none`, only Codex enabled and no environment name ending in `API_KEY`. Stopping the foreground helper disabled the picker. Launching the Windows command file enabled `Codex (ChatGPT) · gpt-6.3-astra` again. |
| Live upload and resubmission | Passed before and after reconnecting. `browser_codex.py` selected Codex in Chrome. Both operations showed pending, then complete, with one of one markers reviewed. The anchor check verified `$_SERVER['HTTP_X_CAPTION']` at Caption.php line 2. A different session received 403 on both source and status. The final run also checked the exact displayed model after completion. |
| Authentication and data boundaries | Passed. `test_codex_login.py` rejected signed-out and key-only CLI responses, extra fields, invalid and oversized answers. It checked the command, environment, temporary schema and cleanup after timeout. `test_review_broker.py` exercised the two socket boundaries, changed model ID, disconnected helper with a test key present, unsupported response and optional Claude transport. |
| Regression | Passed. 123 tests in 15.950 seconds with zero skips. Queue and recovery smoke scripts passed, including delayed model completion and outage. The local model browser test preserved a draft and verified the header. Git reported only working-copy line ending warnings. |

The live test reused an existing login. First-time interactive login, other accounts, other operating systems, historical user uploads and live Claude access were outside this run. The helper runs in the foreground and is not registered for startup.

## Default workspace and background review

Verified 2026-12-13 using the same Linux and Chrome versions listed below. In the preceding `codevisor:studio` image the root showed the original upload form. A generated caption function with a query read on line 3 and output on line 4 had four saved steps, but both Flow and Matrix requests returned 404.

```powershell
docker build -f Dockerfile.prod --target standalone -t codevisor:workspace .
docker run --rm --network none codevisor:workspace python -m unittest discover -s tests -v
docker run --rm --network none -e PYTHONPATH=/app codevisor:workspace python tests/smoke_queue.py
docker run --rm --network none -e PYTHONPATH=/app codevisor:workspace python tests/smoke_recovery.py
node --check static/studio.js
node --check static/palette.js
git diff --check
$python = "$env:TEMP/codevisor-input-browser/Scripts/python.exe"
& $python -X utf8 -u tests/browser_studio.py http://127.0.0.1:6969 --local
& $python -X utf8 -u tests/browser_input_map.py http://127.0.0.1:6969
```

The loopback profile used the existing private environment file and model mount with `compose.yaml`, `compose.ai.yaml` and `compose.providers.yaml`. Rebuild web, worker and review-broker together. The browser check optionally saves six views with `--screenshots` and an external directory. For the compatibility checks, use a disposable instance for each renderer. Wait for HTTP 200 on `/classic` before starting Chrome. The first attempt reached the port before Flask was ready and returned an empty response.

```powershell
$renderer = "dotgraph"  # Repeat with python_viz
docker run --name cv-studio-review-1213 --rm -d -p 127.0.0.1:16969:5000 -e CODEVISOR_GRAPH_RENDERER=$renderer codevisor:workspace
curl.exe -sf -o NUL http://127.0.0.1:16969/classic
& $python -X utf8 -u tests/browser_release.py http://127.0.0.1:16969 --renderer $renderer
# The Explore check ran on a disposable default Graphviz instance.
& $python -X utf8 -u tests/browser_explorer.py http://127.0.0.1:16969
docker stop cv-studio-review-1213
```

| Claim | Verdict and evidence |
|---|---|
| Image and static checks | Passed. 120 tests in 17.348 seconds with zero skips. Both JavaScript syntax checks passed. Git reported only working-copy line ending warnings. |
| Guided steps and matrix | Passed. In `test_studio.py` a POST read in Web feeds a call on line 4 into Views. The line 5 unknown call appears under Other. Both counts open the right spelling and the last Flow step highlights the output in Views. Changing that file returns 409. |
| Default workspace and notes | Passed. `browser_studio.py` checked all five tabs at 390 px, the unmatched path notice, a line 16 note, two call sites, palette persistence, resubmission with SVG, deletion and a second session. `test_studio.py` verified an idempotent input note, escaped text and stale source rejection. |
| Background review | Passed. `smoke_queue.py` held a simulated response while the owner read the source and a stranger received 403. Completion and outage both preserved the static revision. `test_review_broker.py` checked changed model configuration. A replacement report survived delayed completion and replay in `test_studio.py`. Chrome observed a pending local review, then a verified header with the same unsaved draft. `browser_input_map.py` passed with two local checks and zero leads. |
| Compatibility and recovery | Passed. Both Graphviz and PyVis completed the offline Chrome release journey. Explore passed cross-file navigation, pagination, pins, import and mobile checks. The recovery smoke reclaimed three interrupted workspaces totaling 76,741 logical bytes. Repeated cleanup removed nothing. |

Cloud transports used simulated responses. Live cloud credentials, historical uploads, sustained concurrent load, remeasurement of earlier timing benchmarks and interrupted model-job retries were outside this run. The model can request bounded evidence checks. No submitted PHP is executed.

## Studio and compact rendering

Verified 2026-12-13 on Docker Desktop Linux amd64, Python 3.11.18, PHP 8.2.36, pinned VLD 0.18.0, Graphviz 2.43.0, Redis 7.0.15 and Chrome 158.0.8127.108. The prior `codevisor:triage` image returned 404 for `/studio`. On an owned two-function file it exposed only `$_SERVER['HTTP_X_NAME']` at the input link and saved five SVGs. Its control-flow model already distinguished true and false successors. Studio projects that evidence into the workspace.

```powershell
docker build -f Dockerfile.prod --target standalone -t codevisor:studio .
docker run --rm --network none codevisor:studio python -m unittest discover -s tests -v
docker run --rm --network none -e PYTHONPATH=/app codevisor:studio python tests/smoke_queue.py
docker run --rm --network none -e PYTHONPATH=/app codevisor:studio python tests/smoke_recovery.py
docker run --rm --network none -e PYTHONPATH=/app codevisor:studio python tests/benchmark_studio.py
$env:CODEVISOR_REVIEW_MODEL_FILE = "$env:LOCALAPPDATA/CodeVisualizer/models/qwen2.5-1.5b-instruct-q4_k_m.gguf"
docker compose --env-file "$env:LOCALAPPDATA/CodeVisualizer/compose.env" -f compose.yaml -f compose.ai.yaml -f compose.providers.yaml build web worker
docker compose --env-file "$env:LOCALAPPDATA/CodeVisualizer/compose.env" -f compose.yaml -f compose.ai.yaml -f compose.providers.yaml up -d --no-deps --no-build --wait web worker
$python = "$env:TEMP/codevisor-input-browser/Scripts/python.exe"
& $python -u tests/browser_studio.py http://127.0.0.1:6969
& $python -u tests/browser_input_map.py http://127.0.0.1:6969
node --check static/studio.js
git diff --check
```

The browser commands reuse the Playwright environment below. Pass `--screenshots` and an output directory outside the repository to `browser_studio.py` to save all four desktop views.

| Claim | Verdict and evidence |
|---|---|
| Multiline source and named calls | Passed. `test_studio.py` checks an independent CRLF fixture with a multibyte comment, exact header selection in `renderBadge`, escaped markup, incoming `showPage`, outgoing `badge` and the call on line 5. It checks a 21-line window and clipping on a 3,000-byte prefix. |
| Block navigation and view switching | Passed. `browser_studio.py` opened the sample, verified the line 3 input, followed the line 5 call, returned to entry, selected the false successor and opened the guest return in context. All three views fit a 390-pixel viewport without horizontal page overflow. Chrome exercised scope search, wrap, a second session and the optional classic SVG upload. |
| Rejected or unavailable evidence | Passed. `test_studio.py` verifies HTTP 422 before enqueue for unknown modes, 403 for a separate session, 409 after a source change and 404 for nonexistent markers, scopes, blocks and calls. Removing the block table left a visible limitation and working source. The classic graph link on a compact upload redirects with a diagnostic. |
| Compatibility and recovery | Passed. The image ran 117 tests in 22.296 seconds with zero skips. Both smoke scripts passed. Cleanup reclaimed three interrupted revisions totaling 76,773 logical bytes. `browser_input_map.py` passed with local model review and a static-only resubmission. JavaScript syntax and tracked diff whitespace checks passed with Git line-ending warnings. |

### Same-corpus comparison

`benchmark_studio.py` submitted identical ZIP bytes to one disposable Redis/RQ worker. Each fixture contains a header and branch plus generated constant-returning functions. One two-file pair warmed up the worker. Four measured pairs per size alternated which mode ran first. The clock starts at multipart submission, polls status every 20 ms and ends after receiving the first Studio source HTML with the expected header. Both modes used static analysis. All runs matched SHA-256 digests for the manifest, instructions, control flow, review and review-lead files.

| Files | Upload option | Median publication ms | Median first source ms | Median logical bytes | SVGs |
|---:|---|---:|---:|---:|---:|
| 4 | Classic | 1,684.76 | 1,689.16 | 158,171 | 10 |
| 4 | Compact | 1,431.43 | 1,435.43 | 94,344 | 0 |
| 48 | Classic | 5,362.83 | 5,368.38 | 1,206,890.5 | 98 |
| 48 | Compact | 3,217.09 | 3,222.00 | 496,763 | 0 |

Median time to the first source response fell by 15.0% and 40.0% respectively. The measurement excludes browser paint and model latency. Four pairs per size cannot establish production tail latency. The large historical archive, live cloud providers, an independent PyVis browser run and usability sessions with operators were outside this comparison. The broader [release targets](ROADMAP.md#alternatives-and-rollout) remain open.

## Input triage and compiled evidence

Verified 2026-12-13 on Docker Desktop Linux amd64, Python 3.11.18, PHP 8.2.36, pinned VLD 0.18.0, Graphviz 2.43.0 and Redis 7.0.15. Chrome 158.0.8127.108 used the loopback Compose workstation and its local Qwen model. All PHP and ZIP fixtures in this cycle were generated for these checks.

```powershell
docker build -f Dockerfile.prod --target standalone -t codevisor:triage .
docker run --rm --network none codevisor:triage python -m unittest discover -s tests -v
docker run --rm --network none -e PYTHONPATH=/app codevisor:triage python tests/smoke_queue.py
docker run --rm --network none -e PYTHONPATH=/app codevisor:triage python tests/smoke_recovery.py
docker run --rm --network none -e PYTHONPATH=/app codevisor:triage python tests/benchmark_pipeline.py
docker run --rm --network none -e PYTHONPATH=/app codevisor:triage python tests/benchmark_revisions.py
$env:CODEVISOR_REVIEW_MODEL_FILE = "$env:LOCALAPPDATA/CodeVisualizer/models/qwen2.5-1.5b-instruct-q4_k_m.gguf"
docker compose --env-file "$env:LOCALAPPDATA/CodeVisualizer/compose.env" -f compose.yaml -f compose.ai.yaml -f compose.providers.yaml build web worker review-broker
docker compose --env-file "$env:LOCALAPPDATA/CodeVisualizer/compose.env" -f compose.yaml -f compose.ai.yaml -f compose.providers.yaml up -d --no-deps --no-build --wait review-broker web worker
py -3 -m venv "$env:TEMP/codevisor-input-browser"
$python = "$env:TEMP/codevisor-input-browser/Scripts/python.exe"
& $python -m pip install playwright==1.66.0
& $python -u tests/browser_input_map.py http://127.0.0.1:6969
& $python -u tests/browser_automatic_review.py http://127.0.0.1:6969
node --check static/navbar.js
git diff --check
```

**Passed.** The image ran 112 tests in 21.604 seconds with zero skips. Both smoke scripts passed. Recovery reclaimed 72,645 logical bytes in three interrupted workspaces. JavaScript syntax and tracked diff whitespace checks passed. Git warned about line-ending conversion. An early browser request to a temporary container preceded server readiness. Both scripts passed on the health-checked deployment.

| Capability | Observed evidence |
|---|---|
| Header and process markers | Before the changes, `test_input_map.py` reproduced a server-only classification for a filtered header, missing environment reads and the loss of a late header at the link limit. The final tests distinguish these categories, skip first-class callable references, retain the late link, reject stale checks and return HTTP 409 for changed bytes. |
| Input checks and coverage | The eleven-marker fixture has zero flow leads. Its simulated model selected eight syntax checks and flagged one header. The test observed two syntax passes over the file including inventory, down from nine on the same fixture. The model saw no header name. An intentionally mismatched global, file or line failed to confirm a compiled read. |
| Operator journey | `browser_input_map.py` verified two real local model reviews, the completion notice, Explore shortcut, compiled server read, exact header expression, second-session denial and a static-only resubmission. `browser_automatic_review.py` verified an existing cross-file lead, both endpoints and owner isolation. Publication took 8.6 seconds on that run. |
| Provider choice | `smoke_queue.py` verified Codex upload, Claude resubmission, filtered model flags, compiled evidence and outage handling through Redis, RQ and the broker. `test_review_broker.py` verified request shapes. HTTPS responses were simulated. The running broker advertised neither cloud model, so live authentication and inference were skipped. Local and static choices were available. |

An independent Chrome check at 390 × 844 uploaded `team-colors.php` with one assignment per line after the PHP tag. Lines 2 through 5 read `filter_input(INPUT_SERVER, 'HTTP_X_TEAM')`, `getenv('HTTP_X_LABEL')`, `getenv('DISPLAY_THEME')` and `$_SERVER['HTTP_ACCEPT_LANGUAGE']`. The local model reviewed four inputs with zero flow leads. Its flag filter isolated line 2. The header view fit the viewport and showed verified syntax checks on lines 2, 3 and 5. The owner opened the two literal keys and the full server expression. Only the server expression carried a compiled global match. The fixture was removed afterward. Flag choices may vary by model.

The seven-run extraction median was 131.19 ms. The revision benchmark used three runs per generated ZIP after warmup, without model inference. These medians measure upload to HTTP 201 and sampled worker-tree RSS. They provide a baseline for the [revamp proposal](ROADMAP.md#application-revamp-proposal). No wall-clock speedup was measured against a prior build.

| PHP files | Elapsed ms | Sampled peak RSS KiB | Final logical bytes |
|---:|---:|---:|---:|
| 4 | 1,787.53 | 170,196 | 145,544 |
| 16 | 2,816.42 | 171,028 | 417,531 |
| 48 | 5,227.01 | 170,976 | 1,178,480 |

## Coverage

- `test_archive_intake.py` and `test_limits.py` use temporary archives to check path preservation, denial of ambiguous names and non-regular members, expanded/compressed limits, and empty or malformed input.
- `test_vld.py` exercises the exact subprocess arguments, output size, timeout, missing CLI/extension and atomic sidecar replacement. `test_pipeline.py` also uses real PHP/VLD, including a run with the extension disabled.
- The pipeline fixture checks a named function, the source line for a direct call, the resolved navigation ID, repeatable JSON, the manifest hash and absence of execution side effects. The Flask route test isolates enqueue/failure handling.
- `smoke_queue.py` runs Flask test clients, Redis, a real RQ worker and Graphviz in a disposable container with loopback access. It checks an uploaded ZIP, a rendered SVG, manifest contents, session separation and revision behavior.
- `test_revision_store.py` exercises storage accounting, simultaneous admission, upload-to-worker handoff, quota rejection at publication, cleanup progress, and recovery around owner-marker publication.
- `smoke_recovery.py` kills real RQ workhorses using test-only phase barriers during archive intake, parsing, and rendering. It compares the preceding manifest and SVG byte for byte and verifies the line-3 cross-file call and target navigation. Cleanup reclaims abandoned revisions, preserves queued and running revisions, honors `--limit 1`, and removes nothing on repeat. The surviving worker completes both healthy jobs.

Run cleanup against the same upload root and Redis configuration as the live worker. The command prints a JSON summary and preserves queued revisions if it cannot confirm their status. Each invocation examines at most the requested number of indexed candidates.

```sh
python -m revision_store cleanup --root uploads/user_upload --limit 100 --min-age-seconds 3600
```

## Baseline and benchmark

The starting tree at `d8e1cdf` yielded zero tests from `python -m unittest discover -v`. The files named `test.py` under uploads were historical snippets without assertions. In a clean Python process with dependencies installed, importing the baseline Flask app failed on the circular import of `V_LIBRARY`. Importing the baseline backend first allowed an isolated measurement on a benign three-line fixture.

That baseline extraction took 43.3 ms in one observation. The function named `twice` had ID 2 but the aggregate call record pointed to 3. The current benchmark checks the mapping as part of every timed run. It times `extract_files` on the same source in seven fresh directories, including PHP process startup, parsing and JSON writes. Graph rendering, HTTP, Redis and queue wait are outside the timed region.

Reference run on Docker Desktop, Linux amd64 under WSL2, Python 3.11.18, PHP 8.2.36, VLD 0.18.0 and Graphviz 2.43.0. Seven extraction times were 41.26, 38.29, 37.93, 44.92, 37.92, 39.11 and 38.11 ms. Median **38.29 ms**. These figures cover extraction of a three-line fixture.

## Recovery and scale results

Verified on Docker Desktop using the Linux amd64 image, UID 10001, Python 3.11.18, PHP 8.2.36, VLD 0.18.0, Graphviz 2.43.0, Redis 7.0.15, and RQ 1.15.1.

```sh
docker build -t codevisor-m0:recovery-final .
docker run --rm --network none codevisor-m0:recovery-final python -m unittest discover -s tests -v
docker run --rm --network none -e PYTHONPATH=/app codevisor-m0:recovery-final python tests/smoke_queue.py
docker run --rm --network none -e PYTHONPATH=/app codevisor-m0:recovery-final python tests/smoke_recovery.py
docker run --rm --network none -e PYTHONPATH=/app codevisor-m0:recovery-final python tests/benchmark_revisions.py
node --check static/navbar.js
git diff --check
```

The suite passed 31 tests with zero skips. Both smoke checks passed. The recovery run reclaimed 337 bytes after intake interruption, 2,146 after parsing interruption, and 9,231 after rendering interruption. The prior revision stayed readable. Each interrupted job returned HTTP 404 before cleanup and HTTP 410 once the workspace was reclaimed. A separate run killed both the RQ parent and workhorse during parsing. Cleanup reclaimed the workspace while Redis still reported the job as started. The owner received HTTP 410 and the prior artifacts remained byte-identical.

A real-queue check with an owner limit of 1,024 bytes returned HTTP 507 before allocating a workspace for a 1,510-byte upload. A smaller ZIP reached rendering and returned a quota-specific HTTP 404 without publishing `.owner`. A Node harness exercised escaped upload alerts for HTTP 507 and 503 and the existing generic failure alert. Interactive browser behavior was outside this run.

`benchmark_revisions.py` generated benign PHP ZIPs and ran each size three times after warmup. The table reports medians of per-run observations.

| PHP files | Source bytes | ZIP bytes | Upload through HTTP 201 (ms) | Sampled peak worker-tree RSS (KiB) | Sampled peak and final workspace bytes |
|---:|---:|---:|---:|---:|---:|
| 4 | 228 | 697 | 1,025.02 | 160,712 | 70,149 |
| 16 | 918 | 2,731 | 1,923.66 | 264,936 | 281,289 |
| 48 | 2,774 | 8,171 | 4,605.04 | 165,576 | 848,786 |

Timing starts before the Flask test-client upload and ends when polling observes HTTP 201. It includes queue wait, compilation and rendering. The sampler pauses 20 ms between polls. It sums Linux RSS over the RQ parent and descendants, so shared pages can contribute more than once. Workspace size counts logical regular-file bytes once per inode and excludes Redis, the root index, and filesystem allocation overhead. Sampling can miss short-lived peaks. These small, serial runs establish the checked cases and provide initial sizing observations.

## Parser compatibility baseline

The corpus contains six hand-authored PHP sources, six pinned VLD captures, and two damaged versions of the direct-call listing. The pinned PHP 8.2.36 and VLD 0.18.0 toolchain regenerates captures through `vld.generate_vld`. The comparison substitutes the temporary `filename:` value and preserves the listing columns. The manifest records scope names, exact source lines, and call spellings independently of the analyzer. See [fixture provenance](../tests/fixtures/parser_corpus/README.md).

```sh
docker build -t codevisor-m2:checkout .
docker run --rm --network none codevisor-m2:checkout python -m unittest discover -s tests -v
docker run --rm --network none codevisor-m2:checkout python -m tests.parser_corpus
docker run --rm --network none -e PYTHONPATH=/app codevisor-m2:checkout python tests/smoke_queue.py
docker run --rm --network none -e PYTHONPATH=/app codevisor-m2:checkout python tests/smoke_recovery.py
```

The rebuilt checkout passed 33 tests with zero skips and both smoke checks. Two independent corpus runs produced equal reports. The legacy parser matched 9 of 20 scopes, 13 of 26 source locations, and 2 of 12 call targets. All eight cases contribute to the reported denominators. Namespaced and closure sources compiled but the legacy parser rejected their listings. It rejected the malformed header and accepted the listing with truncated opcode rows. The report also records lowercased call names and a static call that lost its class receiver. An independent four-line namespaced fixture reproduced `parsed 1 of 3 scopes` in the baseline image.

## Instruction model and graph adapter

```sh
docker build -t codevisor-m3:checkout .
docker run --rm --network none codevisor-m3:checkout python -m unittest discover -s tests -q
docker run --rm --network none -e PYTHONPATH=/app codevisor-m3:checkout python tests/smoke_queue.py
docker run --rm --network none -e PYTHONPATH=/app codevisor-m3:checkout python tests/smoke_recovery.py
git diff --check
```

All 48 tests passed with zero skips. Both Redis/RQ smoke checks passed. `test_instruction_model.py` verifies all six valid sources, the two damaged listing rejections, exact names and byte offsets, relative compiler-folded paths, and conservative resolution. In the mixed HTML case VLD groups the final closing tag into the previous line's instruction. The source scope covers both lines and the VLD opcode keeps its original line anchor. The legacy report still reproduces its original counts.

`test_instruction_integration.py` verifies all six valid sources through publication, legacy revisions, reserved artifact names, an owner-visible malformed-listing error, and access from a separate session. `test_dotgraph_identity.py` checks distinct same-name nodes, numeric navigation, a line with two targets, and the manual overlay node identity. An independent real-RQ ZIP upload used separate files with two `Garden\\Shade` declarations, one `Garden\\OnlyHere` declaration, and a three-call namespaced caller. The owner received an ambiguous, resolved, and unresolved call with the exact source bytes, line, and reason. The resolved link opened the correct graph and a separate session received HTTP 403 for `instructions.json`.

## Control flow and source navigation

```sh
docker build -t codevisor-m4:checkout .
docker run --rm --network none codevisor-m4:checkout python -m unittest discover -s tests -q
docker run --rm --network none -e PYTHONPATH=/app codevisor-m4:checkout python tests/smoke_queue.py
docker run --rm --network none -e PYTHONPATH=/app codevisor-m4:checkout python tests/smoke_recovery.py
git diff --check
```

All 60 tests passed with zero skips and both smoke checks passed. Domain tests compile owned PHP fixtures and check each supported edge family. They also exercise missing targets, row gaps, and explicit diagnostics for exception transfers, `MATCH`, and coalescing operands without a verified target. The switch tests distinguish the default for a matching input type from fallthrough to comparisons for another type.

An independent queued `while` fixture verified unconditional `2 → 9`, short-circuit `3 → 6` on false and `3 → 4` on true, and loop `10 → 3` on true with `10 → 11` on false. The early `RETURN` at instruction 7 had no successor. The graph's source link displayed the original line with HTML escaping. A separate session could not view it, and changing the source bytes caused rejection. Integration regressions also check exact call and declaration excerpts, legacy fallback, the reserved `control_flow.php` filename, and the manual trace view.

## Revision-scoped defensive review

```sh
docker build -t codevisor-m5:checkout .
docker run --rm --network none codevisor-m5:checkout python -m unittest discover -s tests -q
docker run --rm --network none -e PYTHONPATH=/app codevisor-m5:checkout python tests/smoke_queue.py
docker run --rm --network none -e PYTHONPATH=/app codevisor-m5:checkout python tests/smoke_recovery.py
git diff --check
```

All 71 tests passed with zero skips. Both smoke checks passed. Model fixtures verify alternate reaching definitions, overwrites, loops, bounded slices, by-reference parameter and closure bindings, call and exception boundaries, and source and opcode comparison including an unchanged sibling function. The occasional missing VLD comparison result remains unknown. Framework routes remain heuristic and were outside the new flow evaluation.

The independent two-revision check uploaded an owned PHP ZIP through Flask and RQ. Definitions 1 and 3 both reached the color read at instruction 4. Its copy reached the return at instruction 5. The backward slice and revision comparison appeared on their review pages. The note form rejected an invalid token and a valid token copied to another revision. Replaying the original form preserved one escaped, revision-local record. A separate session was denied artifact and comparison access. The integration suite also checks exact source links, note concurrency, content and storage bounds, both-revision ownership, and legacy views.

## Shared-workstation release gate

The gate covers application tests, the isolated Compose profile, a real browser for each renderer, and two independently rebuilt reference images. Use a disposable Compose project name and fixture data for browser runs. `tests/verify_workstation.py` creates and tears down its own disposable project.

```sh
docker build --no-cache -f Dockerfile.prod -t codevisor-m6:repeat-a .
docker run --rm --network none codevisor-m6:repeat-a python -m unittest discover -s tests -q
docker run --rm --network none -e PYTHONPATH=/app codevisor-m6:repeat-a python tests/smoke_queue.py
docker run --rm --network none -e PYTHONPATH=/app codevisor-m6:repeat-a python tests/smoke_recovery.py
python tests/verify_workstation.py
docker build --no-cache -f Dockerfile.prod -t codevisor-m6:repeat-b .
python tests/verify_image_inventory.py codevisor-m6:repeat-a codevisor-m6:repeat-b
```

Run the browser script against each [disposable loopback profile](../README.md#quick-start), with the matching `CODEVISOR_GRAPH_RENDERER`. The host needs Playwright 1.65.3 and Chrome. The test uses fresh browser sessions and restricts page requests to the test origin.

```sh
python tests/browser_release.py http://127.0.0.1:6972 --renderer dotgraph --isolated
python tests/browser_release.py http://127.0.0.1:6973 --renderer python_viz --isolated
```

Chromium 158.0.8127.108 passed both renderer runs. Each run exercised browser upload and resubmission, route, function, aggregate, and standalone views, exact call-source navigation, note submission, comparison, and deletion. A second browser session was denied access. Both runs completed with zero off-origin page requests and zero page-script errors. The browser run also verified that an ordinary project whose name contains `regenerate` stays readable while the isolated web service declines explicit regeneration.

The clean reference build passed 77 tests with zero skips and both isolated Redis/RQ smoke checks. The HTTP tests cover same-session request tokens, foreign ownership, loopback Host validation, artifact containment, and read-only graph cache misses. The recovery smoke reclaimed three interrupted workspaces totaling 22,174 logical bytes, retained the prior saved graph, and completed the protected jobs. The source-excerpt regression checks the exact CRLF bytes in the escaped HTTP body and the equivalent browser text after HTML newline normalization.

The disposable Compose profile verified loopback-only HTTP, a network-disabled worker and Redis, a native-tool-free web image, UID 10001, dropped capabilities, `no-new-privileges`, read-only image filesystems, and the worker's 256 MiB per-file limit. The queued upload survived a Redis restart and published after the worker resumed. The signed owner session still read the same SVG after a web restart. The quota rejected an oversized upload with HTTP 507. Bounded cleanup removed one abandoned revision and kept the prior graph readable to its owner.

Two no-cache builds on Docker Engine 29.10.1 and Compose 5.8.1 matched 192 Debian packages, 45 Python packages, 42 application-file hashes, and the Python, PHP, VLD, Graphviz and Redis runtime checks. `pip check` passed. The image digests differed. The application-file hashes also matched the current checkout.

For dependency maintenance, update the Python base digest in both recipes, the signed Debian snapshot in `docker/install-runtime.sh`, and the exact Python pins in `requirements.txt`. A VLD refresh also needs a new compile-only corpus comparison. Review current package advisories, rebuild both images, compare inventories, and rerun the gate. The inventory compares installed Debian and Python versions, native-tool versions, and application-file hashes. Image layer digests and the full operating-system advisory inventory are separate checks.

## Large archive graph publication

The original Graphviz job for the user-supplied `inputs/wordpress-popup.7.8.14.7.zip` compiled 692 PHP sources and wrote 3,356 individual scope SVGs. `docker logs --tail 160 code-visualizer-worker-1` showed that the 120-second Graphviz wrapper ended the combined layout with status 124. The retained input to that layout was 39,290,418 bytes of DOT with 166,346 projected nodes. The worker failed the upload before it could publish the revision.

```powershell
docker build -f Dockerfile.prod --target standalone -t codevisor:aggregate-fix .
docker run --rm --network none codevisor:aggregate-fix python -m unittest discover -s tests -v
docker run --rm --network none -e PYTHONPATH=/app codevisor:aggregate-fix python tests/smoke_queue.py
docker run --rm --network none -e PYTHONPATH=/app codevisor:aggregate-fix python tests/smoke_recovery.py
docker compose --env-file "$env:LOCALAPPDATA/CodeVisualizer/compose.env" build web worker
docker compose --env-file "$env:LOCALAPPDATA/CodeVisualizer/compose.env" up -d --no-deps --no-build --wait web worker
```

The reference runtime used Python 3.11.18, PHP 8.2.36, VLD 0.18.0, Graphviz 2.43.0, and RQ 1.15.1. All 80 tests passed with zero skips. Both smoke checks passed.

| Behavior | Verification |
|---|---|
| Combined graph over the node budget | `test_graph_node_budget_preserves_scope_graphs_and_review` lowers the budget for an owned PHP fixture. The old image emitted the combined graph. The rebuilt image reports the limit and serves the route and scope SVGs and review |
| Graphviz times out on the combined graph | `test_aggregate_graph_timeout_preserves_scope_graphs_and_review` returns the wrapper's exit status after writing a partial SVG. The old image failed the job. The rebuilt image removes partial aggregate files and publishes the same owned fixture |
| Interactive graphs | `test_aggregate_limit_can_keep_only_the_scope_graphs` reads the saved PyVis scope graph and checks its nodes. The existing PyVis artifact check and queue smoke cover normal combined rendering for PyVis and Graphviz, respectively |
| Real archive in the workstation deployment | `POST /upload` returned HTTP 202 over loopback. The worker finished in 125.2 seconds and the owner-scoped status handler returned HTTP 201. The manifest hashes matched all 692 ZIP members staged as PHP and all 3,356 scope SVGs existed. The routes page, a scope page, their SVGs, and the review page returned HTTP 200. The **All** page reported the limit, and a separate session received HTTP 403 for the status and scope artifact |

The archive SHA-256 was `1278671804e773448e5f5aa36704c1697efd3764a457109f37be1f38a3dd2742`. The archive was submitted for compile-only analysis. The rerun used Graphviz and exercised the HTTP handlers. The archive was not rerun with PyVis or opened in Chrome in this cycle.

## Revision explorer and review leads

Build the standalone reference image for automated tests. Use a disposable loopback Compose project for the browser checks. Set a disposable session key and the host port before starting the project.

```powershell
docker build -f Dockerfile.prod --target standalone -t codevisor:explorer .
docker run --rm --network none codevisor:explorer python -m unittest discover -s tests -q
docker run --rm --network none -e PYTHONPATH=/app codevisor:explorer python tests/smoke_queue.py
docker run --rm --network none -e PYTHONPATH=/app codevisor:explorer python tests/smoke_recovery.py
docker compose -p codevisor-explorer-test up -d --build --wait
python tests/browser_explorer.py http://127.0.0.1:6977 --archive inputs/wordpress-popup.7.8.14.7.zip
python tests/browser_release.py http://127.0.0.1:6977 --renderer dotgraph --isolated
```

The browser test creates an owned archive with three PHP files, 37 scopes, and one local request-input-to-output path. It checks 24-scope pagination, file and scope search, two cross-file pins, and the exact spelling at the caller's source link. The lead shows `source/Views/Garden.php` lines 3 and 5, and the completed upload shows a link to that lead. The test posts a fixture model response and sees both source anchors and a saved-suggestion notification. It verifies a 390 px viewport and rejects access from a separate session.

| Capability | Supporting check |
|---|---|
| Bounded scope pages and evidence-based cross-file calls | `test_explorer_index.py` covers literal Unicode-aware search, indexed source identity, pagination, unresolved calls, and bounded ambiguous candidates |
| Current, owner-scoped source and model packet | `test_explorer_http.py` verifies indexed source reads without loading full models. It rejects foreign sessions, stale source bytes, bad anchors, and missing request tokens. A repeated suggestion produces one escaped note |
| Automatic local flow leads | `test_review_assistance.py` compiles a benign fixture through VLD. A direct request read flows through a copy to output. Literal output, overwrites, comparisons, and unsupported fetches do not produce a lead. The scope limit preserves evidence from admitted scopes |
| Preparing an existing revision | `smoke_queue.py` removes the explorer artifacts from its own fixture, then queues preparation and checks the saved index, manifest bytes, and owner-readable view |

The final reference image used Python 3.11.18, PHP 8.2.36, VLD 0.18.0, Graphviz 2.43.0, and RQ 1.15.1. All 91 tests passed with zero skips. Both queue smoke checks passed. The recovery smoke removed 71,974 logical bytes from three interrupted revisions. The legacy Graphviz browser smoke also passed.

The rebuilt workstation prepared the previously published WordPress test revision through RQ in 6.0 seconds. The manifest bytes matched, the owner could open the explorer, and a separate session received HTTP 403. On the same source archive, compact integer source ranges and individually compressed packets reduced the index from 92,950,528 to 23,744,512 bytes.

The final Chromium 158.0.8127.108 run uploaded the supplied WordPress archive on the disposable workstation. The revision published in 144.6 seconds with 692 PHP files and 3,356 scopes. Explorer displayed 24 scope choices without a canvas, SVG, iframe, or object in the page. The script issued five sequential loopback requests per view for the same scope. Explorer returned 19,297 HTML bytes with a median response time of 6.2 ms. The legacy scope returned 2,502,220 HTML bytes with a median of 1,818.2 ms. These figures measure the HTTP page responses and exclude asset loading, browser rendering, and upload processing. The archive had zero saved leads in the supported local patterns. Chromium recorded zero off-origin page requests and page-script errors.

The browser test imported an independently specified JSON response. A separate model review read the owned fixture packet and saved an anchored suggestion about the copy and concatenation on lines 3 through 5. The workbench sent no requests to a model provider. This cycle did not rerun the PyVis browser smoke or interrupt index preparation. Value flow across calls, framework-specific sources and outputs, and contextual sanitization remain open.

## Automatic cross-file review

Build the reference image for the unit suite and the model-independent queue checks. Set `CODEVISOR_REVIEW_MODEL_FILE` to the local GGUF before building the optional review service. The deployed overlay used `llama.cpp` build 13171 and Qwen2.5-1.5B-Instruct Q4_K_M. [Setup and model digest](../README.md#local-ai-model)

```powershell
docker build -f Dockerfile.prod --target standalone -t codevisor:auto-review .
docker run --rm --network none codevisor:auto-review python -m unittest discover -s tests -q
docker run --rm --network none -e PYTHONPATH=/app codevisor:auto-review python tests/smoke_queue.py
docker run --rm --network none -e PYTHONPATH=/app codevisor:auto-review python tests/smoke_recovery.py
docker compose --env-file "$env:LOCALAPPDATA/CodeVisualizer/compose.env" -f compose.yaml -f compose.ai.yaml up -d --build --wait
python tests/browser_automatic_review.py http://127.0.0.1:6969
python tests/browser_release.py http://127.0.0.1:6969 --renderer dotgraph --isolated
python tests/browser_explorer.py http://127.0.0.1:6969
```

All 99 tests and both queue smoke checks passed with zero skips in the reference suite. The recovery smoke reclaimed 72,400 logical bytes across three interrupted submissions. The legacy Graphviz and explorer browser checks passed. The worker and model containers both ran in network mode `none` with no published ports. The model mounted only the GGUF and its socket volume. The worker mounted that socket volume read-only.

| Changed capability | Supporting evidence |
|---|---|
| Cross-file value tracing | `test_cross_file_flow.py` compiled owned PHP fixtures through VLD. It verified positional arguments, returns, multiple calls in sequence, exact source lines, and rejection of ambiguous and named calls. A tainted result from one call did not reach a separate caller's fixed value |
| Automatic guidance | `test_automatic_review.py` checked structural model input, valid responses, fabricated lead IDs, and socket failure. It verified that an older revision can recover argument shape from digest-matched bytes and that modified bytes suppress that inference |
| Completion notification and access | `browser_automatic_review.py` uploaded an owned two-file ZIP in Chrome 158.0.8127.108. It published in 4.9 seconds with a real model response. The notification linked to `source/Request/Label.php:3` and `source/Page/Display.php:3`. Chrome displayed both excerpts. A separate session received HTTP 403 for both links and the explorer |

This cycle used owned benign fixtures for potential-flow checks. It did not rerun the WordPress archive, the PyVis browser smoke, or framework-specific dispatch. The optional model annotates existing leads and covers up to eight per job. It does not control endpoint identity or call matching.

## Static method tracing and coverage

The prior tracer resolved the two public static methods in the owned namespaced fixture but produced zero leads. The fixture's VLD listing represented each call with `INIT_STATIC_METHOD_CALL` and literal qualified class and method names. The updated tracer preserves both argument and return links and verifies both files and line numbers.

```powershell
docker build -f Dockerfile.prod --target standalone -t codevisor:method-coverage .
docker run --rm --network none codevisor:method-coverage python -m unittest discover -s tests -q
docker run --rm --network none -e PYTHONPATH=/app codevisor:method-coverage python tests/smoke_queue.py
docker run --rm --network none -e PYTHONPATH=/app codevisor:method-coverage python tests/smoke_recovery.py
docker compose --env-file "$env:LOCALAPPDATA/CodeVisualizer/compose.env" -f compose.yaml -f compose.ai.yaml build web worker
docker compose --env-file "$env:LOCALAPPDATA/CodeVisualizer/compose.env" -f compose.yaml -f compose.ai.yaml up -d --no-deps --no-build --wait web worker
python tests/browser_automatic_review.py http://127.0.0.1:6969
```

Set `CODEVISOR_REVIEW_MODEL_FILE` as described in [the local model setup](../README.md#local-ai-model) before running the Compose commands. The reference suite passed 103 tests with zero skips. Both queue smoke checks passed. The recovery check reclaimed 72,549 logical bytes from three interrupted uploads.

| Changed capability | Supporting evidence |
|---|---|
| Positional values through public static methods | `test_cross_file_flow.py` checks argument and return paths in two files, preserved source spelling, and a named argument that remains outside the verified call frame |
| Coverage and older saved revisions | `test_automatic_review.py` checks the separate request count in a zero-lead report. It recovers missing static-method argument metadata from digest-matched source and rejects it after the source changes |
| Normal upload and local model | Chrome 158.0.8127.108 uploaded an owned static-method fixture and verified the completion notice, the real local model guidance, both source links, the coverage section, and owner-only access. Publication took 5.6 seconds and 4.4 seconds on two runs |

The deployed worker also read the saved instruction and control-flow artifacts for the supplied WordPress archive. The coverage check counted 26 direct request-related PHP global references and found 624 eligible frames among 1,273 resolved cross-file calls. It measured coverage separately from lead generation. Dynamic dispatch, framework-specific entry points, and the PyVis browser path were outside this cycle.

## Input map and model selection

Verified on Docker Desktop Linux amd64 with Python 3.11.18, PHP 8.2.36, VLD 0.18.0, llama.cpp build 13171, and Qwen2.5-1.5B-Instruct Q4_K_M. The standalone image passed 107 tests with zero skips in 13.910 seconds. Both queue smoke checks passed. The recovery smoke reclaimed 72,677 logical bytes from three interrupted revisions and preserved the prior, queued, and running revisions.

```powershell
docker build -f Dockerfile.prod --target standalone -t codevisor:input-map .
docker run --rm --network none codevisor:input-map python -m unittest discover -s tests -v
docker run --rm --network none -e PYTHONPATH=/app codevisor:input-map python tests/smoke_queue.py
docker run --rm --network none -e PYTHONPATH=/app codevisor:input-map python tests/smoke_recovery.py
docker compose --env-file "$env:LOCALAPPDATA/CodeVisualizer/compose.env" -f compose.yaml -f compose.ai.yaml -f compose.providers.yaml build web worker review-broker
docker compose --env-file "$env:LOCALAPPDATA/CodeVisualizer/compose.env" -f compose.yaml -f compose.ai.yaml -f compose.providers.yaml up -d --no-deps --no-build --wait review-broker web worker
py -3 -u tests/browser_input_map.py http://127.0.0.1:6969
py -3 -u tests/browser_automatic_review.py http://127.0.0.1:6969
node --check static/navbar.js
git diff --check
```

Set `CODEVISOR_REVIEW_MODEL_FILE` as in the [local model setup](../README.md#local-ai-model) and install Python Playwright and Chrome for the browser checks.

| Changed capability | Supporting evidence |
|---|---|
| Input map and owner-scoped navigation | `test_input_map.py` covers category rules, skipping writes and literal/comment text, and stale source digests. Chrome 158.0.8127.108 uploaded an owned PHP fixture with a header on line 2 and a raw body on line 3. The notification linked to two input markers with zero flow leads. The header link displayed the expected source expression, and a second session received HTTP 403 |
| Automatic model flags and local checks | The first Chrome run exposed a local response with an incompatible flow-review focus for both input markers. The record-specific schema resolved it. The rerun returned two reviewed input markers and displayed a verified source check. `test_input_map.py` also exercises a selected syntax reparse. The existing two-file fixture published in 6.8 seconds with real local guidance and both exact endpoint links |
| Per-submission model choice | `test_input_map.py` verifies that the upload queues the selected provider and rejects unavailable choices. Chrome selected Local model on upload and Static analysis only on resubmit. Both submissions found the same two input markers and the second had zero AI reviews |
| Cloud broker and payload boundary | `test_review_broker.py` exercised OpenAI Responses and Anthropic Messages requests via the real Unix socket, simulated HTTPS responses, and rejected an extra source path before invoking the transport. Runtime inspection showed the worker on network mode `none` and the broker with only its socket volume and no published port |

The supplied WordPress archive was outside this cycle's fixtures. Live OpenAI and Claude inference was skipped because the local Compose environment lacks both credential and model ID pairs. The active picker returned Local model and Static analysis only as available and showed both API options as setup required.

An additional queue run used `docker build -f Dockerfile.prod --target standalone -t codevisor:provider-queue .` and `docker run --rm --network none -e PYTHONPATH=/app codevisor:provider-queue python tests/smoke_queue.py`. The Flask upload selected Codex and a resubmission selected Claude. Both used real Redis and RQ, the Unix-socket broker, and a compile-only PHP fixture with one header marker and zero flow leads. HTTPS transport was simulated. The saved reports showed the selected provider and a verified anchor check for Codex or a verified syntax check for Claude. Each report linked to line 2, and a separate session received HTTP 403 for the source. The simulated Claude outage preserved the marker and showed the provider as unavailable. The broker observed exactly the selected endpoints in sequence, with no fallback request.

## Manual verification steps and screenshots

2026-12-19. The spec now carries `manual` (setup, steps, vulnerable_if, safe_if) for the human operator and up to four `screenshots` pages. The runner image renders pages in headless Chromium.

```powershell
docker build -q -t codevisor:manual-steps .
docker run --rm --network none --mount "type=bind,source=$PWD\docker\confirm\mu-plugins,target=/app/docker/confirm/mu-plugins,readonly" codevisor:manual-steps python -B -W error::ResourceWarning -m unittest discover -s tests
docker build -q -f Dockerfile.prod --target sandbox -t codevisor:sandbox-manual .
```

- **Full suite.** 731 tests passed with zero skips. One earlier run had a single error in `test_claude_link.BrokerRouteTests.test_never_falls_back_to_an_api_key`. That test passed when run alone, and the full suite then passed.
- **Chromium under the runner's limits.** The rebuilt runner image is 1.18 GB, up from 195 MB. It rendered a page as uid 10001 with a read-only root, `--cap-drop ALL`, no network and a 768 MB memory limit. The marker text and the inert marker element were highlighted.
- **Live run.** The `sandbox` image ran `--run-file` for `cvm-xss` (vulnerable) with two administrator pages, `/wp-admin/` before and `/wp-admin/plugins.php` after. The result was **Confirmed**. Three PNGs were saved under `screenshots/`: the logged-in Dashboard, the marker response with the marker highlighted, and the Plugins screen, all with WordPress styles.

Not covered: a real Claude-written `manual` and screenshot list (the live run used a hand-written spec), and a Studio click through a rebuilt stack.

