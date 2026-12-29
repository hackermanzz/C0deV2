# Plan: dynamic tests for standalone PHP applications

Written on 2026-12-22. Milestone A was built on 2026-12-23, and its known gaps were closed on the same day. Milestones B and C were built on 2026-12-23. Milestone D was built on 2026-12-24. Part E0 of milestone E (the taint engine) was built on 2026-12-24. Part E1 (the dynamic test) is not built.
[Results of milestones A to D and part E0](../TESTING.md#standalone-applications-in-the-sandbox)

Do one milestone at a time. After each milestone, report the results and wait for the user.

## 1. Goal

- Start a standalone PHP application and its database in the disposable offline sandbox.
- Test findings in plain PHP pages, as the sandbox does now for WordPress plugins.
- Show clearly if a result applies to the product as shipped, or only after a schema repair.
- Use no model for the setup, the schema or the test requests.

| Milestone | Work | Needs |
|---|---|---|
| A | Type detection, override, start of the application, SQL import, **Open site** and **End** | – |
| B | Schema check, repair and labels | A |
| C | Automatic tests without login: SQL injection and direct XSS | A, B |
| D | Tests with login | C |
| E | Stored XSS: send on one page, check on another | D, and stored XSS detection in the taint engine |

Milestone A is useful alone. The user can test by hand in the kept sandbox.

## 2. Read first

- `CLAUDE.md`
- `codevisor/sandbox/confirm_sandbox.py`: `Sandbox`, `_setup`, `_start`, `_hardening`, `open_for_owner`, `close_kept`
- `codevisor/sandbox/connect_confirm.py`: `Helper._run`, `_compact_environment`
- `codevisor/sandbox/confirm_plugin.py`: `read_members`, `inspect_upload`
- `codevisor/sandbox/confirm_environment.py`: `candidates`, `build_wp_image`, `prepare`
- `codevisor/sandbox/confirm_protocol.py`: `ENTRY_TEMPLATES`, `testable_entries`, `REASONS`, `validate_spec`, `validate_run_request`, `validate_result`
- `codevisor/sandbox/confirm_harness.py` and `confirm_oracles.py`: `run_test`, `query_log`, `html_marker`
- `codevisor/sandbox/finding_confirm.py`: `_local_reason`, `_one`
- `codevisor/analysis/entry_points.py`: `_script_entry` and the request guards

## 3. Facts

### The code now

- No type detection runs at upload. `inspect_upload` looks for a `Plugin Name:` header only when a test runs.
- Findings in plain PHP pages have entries of kind `script`. `ENTRY_TEMPLATES` has no template for this kind, so the test stops with `no_template`.
- `Sandbox` contains WordPress steps in its setup: core install, mu-plugins, dependencies, plugin install and permalinks.

### Measured on 2026-12-22

The example is the PHPGurukul Online Shopping Portal. The vendor offers it as V2.1. The file name says V2.0.
SHA-256: `60bd69856d99a8bad286e93629b632be4fcbb7feea1e9602898b656674bb249c`.

| Check | Result |
|---|---|
| Unmodified connection settings | `localhost` and `127.0.0.1` both work if the web container shares the network of the database container and its socket folder |
| `EXPLAIN` with a missing table | Error 1146 names the table |
| `EXPLAIN INSERT` with a missing column | Error 1054 names the first missing column. No row is stored |
| General log of MariaDB | It records statements that fail. The log alone does not prove that a statement ran |
| `sql_mode` of `mariadb:11.4` | `STRICT_TRANS_TABLES,ERROR_FOR_DIVISION_BY_ZERO,NO_AUTO_CREATE_USER,NO_ENGINE_SUBSTITUTION` |
| Header of `shopping.sql` | MariaDB 10.4.32 and PHP 8.2.12 |
| Text search for table names | It gives false tables such as `one`, `trending` and `date` |

Schema differences of the portal:

- Missing tables: `addresses`, `cart` and `ordersdetails`. `tbladmin` is probably missing also. Only a text search found it.
- Tables with missing columns: `orders`, `products`, `category`, `subcategory` and `ordertrackhistory`.

Findings of the portal:

- 244 findings: 173 SQL injection, 29 XSS and 42 others. 36 are in bundled `plugins` folders.
- The scanner marks `bill-ship-addresses.php` as open without login. The live test showed that it needs a login.

Live results that the finished feature must repeat:

| Page | Login | Database | Result |
|---|---|---|---|
| `my-cart.php`, `bilingstate` and `billingcity` | No | As shipped | SQL injection works |
| `bill-ship-addresses.php`, same fields | Yes | As shipped | SQL injection works. Without login it does not |
| `checkout.php` and `manage-addresses.php`, `bcity` | Yes | As shipped | Does not work: the table is missing |
| `checkout.php` and `manage-addresses.php`, `bcity` | Yes | After repair | SQL injection works |
| Billing address, state and city, printed by `bill-ship-addresses.php` | Yes | As shipped | Stored XSS works |

These live tests used an empty `sql_mode` and PHP 7.4.

## 4. Rules for all milestones

1. **Do not edit the application's files.** Supply the host, user, password and database name that its configuration expects.
2. **Test the supplied database first.** Repair the schema only after that.
3. **Never hide a repair.** Record each added table and column in the result and in the evidence.
4. **Do not claim a guessed type as a fact.** A real `INT` column can block an XSS that a guessed `TEXT` column stores.
5. **Keep the isolation.** Use the internal network, dropped capabilities, memory limits, read-only root, `tmpfs` and time limits that the WordPress sandbox has.
6. **Treat the archive and its SQL files as untrusted.** Import SQL only inside the offline database container.
7. **Do not weaken the WordPress path.** Its tests, results and evidence stay the same.
8. **Keep one sandbox lifecycle.** Share the network, limits, runner, relay and cleanup. Separate only the WordPress setup from the standalone setup. Do not build a general framework system.

## 5. Milestone A: detect and start

### A1. Type detection

| Type | Evidence |
|---|---|
| `wordpress_plugin` | `inspect_upload` finds exactly one plugin header |
| `standalone` | No plugin header, PHP pages with a direct request entry, and a supported database API or no database |
| `unsupported` | A full WordPress site, a WordPress theme, a framework project such as Laravel, several plugins, or an unsupported database |

- Save the detected type and its evidence for the revision.
- In Studio, show the type and the reason. Offer **Automatic**, **WordPress plugin** and **Standalone app**.
- The choice applies to the whole revision, not to one finding.
- Refuse **WordPress plugin** if the upload has no plugin header.
- Old revisions have no saved type. Detect it when it is first needed.

### A2. Environment

- **Database:** find the API in the parsed code. Support `mysqli_*`, `mysql_*` and PDO `mysql:` through MariaDB. Report PostgreSQL, SQLite and SQL Server as `unsupported_environment`.
- **PHP version:** use the operator's choice, then the header of the SQL file, then the default. Take the nearest version in `PHP_CHOICES`. `mysql_*` needs PHP 5.6, so report it as unsupported in this plan.
- **Image:** build one Apache image for each PHP version, with `mysqli`, `pdo_mysql`, `gd`, `mbstring` and `mod_rewrite`. Build it before the sandbox starts, because the sandbox has no network.
- **Connection settings:** read constants and literal arguments of the connection call. If they cannot be resolved, ask the user for them in Studio.
- **Network:** the web container shares the network of the database container and its socket folder. Check that the runner, the listener and the relay still work.
- **`sql_mode`:** choose it from the server version in the SQL file. Record it. Do not try modes until a test passes.

### A3. SQL file and web root

- Prefer the SQL file that creates the tables that the code uses. Ignore SQL files in library folders.
- If two files are equally good, ask the user.
- Import with size, time and output limits. Record the errors and continue only if the import succeeded.
- Find the web root from the folder of the main `index.php`. Keep the folder name in the URL if the code or the guide uses it.

### A4. Result

- **Start sandbox** opens the application without a finding. **Open site**, **Query log** and **End** work as they do now.
- `MAX_OPEN_SANDBOXES` includes these sandboxes.
- Hide WordPress links and accounts for standalone applications.

### A5. Tests

| ID | Test | Expected result |
|---|---|---|
| A-1 | Detection: one plugin, two plugins, plain PHP application, full WordPress site, theme, Laravel project, PHP library without pages | The type in the table above, with its evidence |
| A-2 | Detection on the 41 sample plugins | None is `standalone`. List and explain each `unsupported` result |
| A-3 | Override: valid choice, unknown value, plugin choice without a header, different owner, missing request token | Only the valid choice by the owner is saved |
| A-4 | Revision without a saved type | The page opens and the type is detected |
| A-5 | Database API: each supported and unsupported API, and an API name inside a comment or string | The correct image or `unsupported_environment`. Comments and strings have no effect |
| A-6 | Connection settings: constants, literals, three equal files, two different files, values from `getenv` | Resolved, or a clear request to the user. No password in the logs |
| A-7 | SQL file choice: one file, a library file, two candidates, none | The correct file, or a clear reason |
| A-8 | SQL import: syntax error, file that is too large, slow statement, `SOURCE`, `\!`, `LOAD DATA`, `CREATE USER` | The import is limited to the database container. No command can reach the host or the network |
| A-9 | Unsafe archive: `../` name, absolute name, symbolic link, too many files | Rejected before a container starts |
| A-10 | Docker arguments, with `FakeDocker` | Internal network, limits, dropped capabilities, no host mount, no published port on the application container |
| A-11 | Cleanup after a failure in each setup step | No container, network or volume with the run label stays |
| A-12 | Live: owned fixture that connects to `localhost`, and one that connects to `127.0.0.1` | Both connect, and their files are unchanged |
| A-13 | Live: request from the application to the internet | It fails |
| A-14 | Live: the portal | It opens through the relay and a user can register |

### A6. Acceptance

- All tests in A5 pass. The portal opens as in A-14.
- Every existing confirmation test passes without a change to its expected result.
- A live test of one vulnerable and one safe WordPress fixture gives the same result as before.

## 6. Milestone B: schema check and repair

### B1. Find the differences

1. Collect the SQL text of each database call from the parsed code. Reuse the constant evaluation that exists.
2. Replace each variable with a test value. If a variable is a table or column name, do not guess. Mark the statement as **not checked**.
3. Send one statement at a time to the sandbox database with `EXPLAIN`.
4. Read errors 1146 and 1054. Ignore other errors, but record them.
5. Repeat after each repair, with a fixed limit, because the database names one problem at a time.

`EXPLAIN` can evaluate parts of some queries. Run it only on a separate copy of the database, not on the database of the test.

### B2. Repair

- Add a missing table with an `id` key and the columns that the code uses.
- Add a missing column as nullable text. Do not add foreign keys or unique keys.
- Never change or delete an existing table, column or row.
- Record the file and line of the statement that needs each addition.

### B3. Labels

| Label | Meaning |
|---|---|
| **Confirmed as shipped** | The flaw works on the supplied database |
| **Confirmed after schema repair** | The flaw works only with the listed additions |
| **Not reproduced** | The flaw did not work on either database |

- Run on the supplied database first. Use the repaired database only if a table or column that the finding needs is missing.
- Show the label and the additions in Studio, in the transcript and in the evidence.
- For XSS that is stored in a guessed column, also show that the column type is a guess.

### B4. Tests

| ID | Test | Expected result |
|---|---|---|
| B-1 | Statement collection: concatenation, interpolation, constant, several lines, `JOIN`, subquery, `INSERT ... SELECT` | Correct SQL text with file and line |
| B-2 | Words such as "from one" in HTML text, comments and messages | No table is reported |
| B-3 | Table name in a variable | **Not checked**. No table is invented |
| B-4 | Missing table, one missing column, three missing columns, missing table in a `JOIN` | All are found within the limit |
| B-5 | Complete schema | No difference and no repair |
| B-6 | Repair | The existing tables and rows are identical before and after |
| B-7 | Statement that never becomes valid | The loop stops at the limit and gives a reason |
| B-8 | Backticks, quotes, a semicolon or a very long name in an identifier | Safely quoted or refused. No second statement runs |
| B-9 | `EXPLAIN` for `INSERT`, `UPDATE` and `DELETE` | The test database does not change |
| B-10 | Labels: flaw on the supplied schema, flaw only after repair, safe code after repair | The three labels in B3 |
| B-11 | Result and transcript validation with the new fields, and old saved results without them | Both are valid and Studio shows both |
| B-12 | Live: the portal | It finds the missing tables and columns in section 3. A hand review explains each other result |

### B5. Acceptance

- All tests in B4 pass.
- The portal check gives no invented table or column.
- `bcity` in `checkout.php` never shows **Confirmed as shipped**.

## 7. Milestone C: tests without login

### C1. Requests

- Add the template `script_page` for entries of kind `script`. Its path comes from the entry, never from free text.
- Build the request from the finding: method, parameter and page.
- Read the conditions before the sink, such as `isset($_POST['update'])`. Add those fields with neutral values.
- Fill the other fields that the statement uses with neutral values.
- If a condition cannot be met, return `not_testable` with the condition and its line.
- Do not run automatic tests for files in bundled library folders. The user can still start one by hand.

### C2. Checks

- **SQL injection:** the marker must leave its string in the query log, and the database must accept the statement. Record both facts.
- Prove the second fact with evidence from the database, not from the page text. Compare a neutral request with the marker request.
- **Direct XSS:** use `html_marker` with its control request.
- Use harmless markers only. Do not use statements that delete or change other data.

### C3. Tests

| ID | Test | Expected result |
|---|---|---|
| C-1 | Request builder: `GET`, `POST`, `REQUEST`, array field, page in a subfolder, name with spaces | Correct request |
| C-2 | Conditions: `isset`, `!empty`, comparison with a literal, nested conditions, `else` branch, condition that cannot be met | Correct extra fields, or `not_testable` with the line |
| C-3 | Unsafe path, unknown template, spec for a different entry | Rejected by the validation |
| C-4 | SQL check: raw value, escaped value, prepared statement, `intval` | Only the raw value is confirmed |
| C-5 | SQL check: the marker leaves its string, but the table is missing | **Not** confirmed as shipped |
| C-6 | XSS check: raw output, `htmlentities`, JSON response, marker already in the control page | Only the raw HTML output is confirmed |
| C-7 | Library folder finding | No automatic test. A manual start works |
| C-8 | PHP fatal error during the request | A clear reason. Not **Not reproduced** |
| C-9 | WordPress oracles and specs with the changed SQL check | The results of the existing WordPress fixtures do not change |
| C-10 | Live: owned vulnerable and safe fixtures for both classes | Each vulnerable one is confirmed. Each safe one is not |
| C-11 | Live: the portal, `my-cart.php`, `billingcity` without login | **Confirmed as shipped** |

### C4. Acceptance

- All tests in C3 pass.
- No safe fixture is confirmed in three repeated runs.
- Each confirmed result has the request, the control, the database evidence and the label.

## 8. Milestone D: login

### D1. Work

- Teach `entry_points.py` checks of `$_SESSION` that stop the page, such as `if (strlen($_SESSION['login'])==0) { header(...); exit; }`.
- Register and log in through the application's own forms. Find them by their password field and the session values that the code sets.
- If the script cannot log in, ask the user for the steps in Studio. Save them for the revision, without a real password.
- Do not write a session file by hand to skip the login. That can confirm a state that the application never allows.
- Run each test first without login and then with login. Show which one worked.

### D2. Tests

| ID | Test | Expected result |
|---|---|---|
| D-1 | Session guards: `strlen(...)==0`, `!isset`, `empty`, the check in an included file, check after the sink, check without `exit` | Only a check that stops the page before the sink counts as a guard |
| D-2 | Entry points on the 41 sample plugins, before and after | Identical, or each change is reviewed by hand |
| D-3 | Form search: login only, registration and login on one page, separate admin login, search form without a password | The correct form and account type |
| D-4 | Failed login, CAPTCHA, email confirmation | A clear reason and a request for the user's steps. No loop |
| D-5 | User steps: valid, too long, external URL, different owner | Only valid local steps by the owner are saved |
| D-6 | Logs, transcripts and evidence | They contain only generated sandbox passwords. Session cookies are hidden |
| D-7 | Live: owned fixture with a login guard | Not confirmed without login, confirmed with login |
| D-8 | Live: the portal, `bill-ship-addresses.php` | Confirmed only with login |
| D-9 | Live: the portal, `bcity` in `checkout.php` | **Confirmed after schema repair**, with login |

### D3. Acceptance

- All tests in D2 pass.
- The live results in section 3 are repeated for both SQL injection pages with login.

## 9. Milestone E: stored XSS

Part E0 is the taint engine: it connects a database write to a database read. It is built. [Results and known gaps](../TESTING.md#standalone-applications-in-the-sandbox)

Decided for part E1:

- E-8 uses the administrator account that the guide in the portal's archive documents. A test script logs in through `admin/index.php`. It reads the password from the archive and does not print or save it. Studio still refuses real passwords.
- The fixture is `tests/fixtures/standalone/stored-tests/`.

### E1. Work

- Send the marker to the page that writes. Then open the page that prints.
- Use a second user when the finding says that another user sees the value.
- Show both pages and both users in the transcript.

### E2. Tests

| ID | Test | Expected result |
|---|---|---|
| E-1 | Raw write and raw output | Confirmed |
| E-2 | Escaped before the write, or at the output | Not confirmed |
| E-3 | Column that is too short, or an `INT` column | Not confirmed, with the stored value as evidence |
| E-4 | Marker in the page before the request | Not confirmed: the control matches |
| E-5 | Value visible only to the same user, and value visible to a second user | The transcript states who sees it |
| E-6 | Guessed column | **Confirmed after schema repair**, with the type warning |
| E-7 | Live: the portal, billing address, state and city | **Confirmed as shipped** on `bill-ship-addresses.php` |
| E-8 | Live: the portal, `admin/manage-users.php` | Not confirmed, because it uses `htmlentities` |

## 10. Test requirements for every milestone

**Before the first edit**

- Run the full suite and save the number of tests, failures and skips.
- Save the findings of the 41 sample plugins and of the portal.
- Save the results of the live WordPress fixtures.

**Fixtures**

- Write owned fixtures under `tests/fixtures/standalone/`. Each flaw has a vulnerable copy and a safe copy.
- Make small fixtures for a missing table, a missing column, a login guard and both host names.
- Do not add the portal's source to the repository. Its licence is not checked. The live test uses the user's upload and compares its SHA-256.

**Unit tests**

- They use `FakeDocker`. They need no Docker daemon and no network.
- Each rule has a case that must match and a case that must not match.
- Put a deliberate fault in each new check. At least one test must fail for each fault. Then remove the fault.

**Live tests**

- Run them separately from the unit suite, because they need Docker.
- After each run, check that no labelled container, network or volume stays.
- Run a vulnerable case and its safe case in the same session.

**Regression**

- The full suite passes with 0 skips in `codevisor:local`.
- If a milestone changes the analysis code, scan the 41 sample plugins before and after. Read each changed finding by hand.
- The existing WordPress fixtures give the same results.
- Do not change a valid test to make it pass. Correct the cause.

**Browser**

- Check the type choice, the labels, the sandbox links and the reasons at desktop and mobile width.
- Check the pages with a standalone revision, a plugin revision and an old revision.

## 11. Not in this plan

- PostgreSQL, SQLite, SQL Server, Node.js and Python applications.
- Laravel, Symfony and other projects that need Composer or a build step.
- PHP 5.6 and the old `mysql_*` functions.
- Model-written specs for standalone applications. Consider them only if milestones C and D leave many findings without a test.
- Automatic tests of CSRF, file upload and path traversal in standalone pages.

## 12. Environment and commands

Use section 8 of [the taint plan](taint-gaps.md#8-environment-and-commands) for the full suite, the plugin scan and the container builds.

Differences for this plan:

- The live tests need the `sandbox` service and its image. Ask the user before you start or replace it.
- The `sandbox` service has no network. The Docker daemon pulls the base images.
- `confirm_protocol.py` and `entry_points.py` had uncommitted changes when this plan was written. Check `git status` first and keep those changes.

## 13. Finish each milestone

1. Run the test requirements in section 10 and compare them with the baseline.
2. Update `docs/ROADMAP.md`, `docs/TESTING.md`, `docs/CAPABILITIES.md` and `docs/ARCHITECTURE.md` with measured results only.
3. Add each new file to the table in `CLAUDE.md`.
4. Rebuild the changed containers and check their health.
5. Report the counts, live results, hand reviews and known gaps. Then wait for the user.

Stop and ask the user at once if:

- a safe fixture is confirmed;
- a WordPress result changes;
- a sandbox can reach the internet or the host;
- a container, network or volume stays after cleanup.
