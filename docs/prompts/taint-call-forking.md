# Plan: follow ambiguous calls in the taint engine

This document is a task brief for a new session. Read all of it before you edit.

Line numbers are correct on 2026-12-22. Search for the symbol if a line moved.

## 1. Goal

- The taint engine misses a flow when it cannot tell which code a call runs.
- Make the engine follow each candidate ("fork"), and mark the result as an assumption.
- A fork happens at one call site only. Do not copy the whole analysis.
- The result of the call is the union of the candidate results.
- The user approved this direction. The user did not yet see the cap, the confidence value or the rules in section 4.

## 2. Read first

- `CLAUDE.md`: coding and writing rules. Follow them.
- `codevisor/analysis/taint_engine.py`
  - Tuples `Origin`, `Fact`, `SinkInfo`, `Hit`, `RetVariant` (line 32).
  - `fact_key`, `t_join` (line 123).
  - `Summary` (line 192): `add_hit`, `add_return`, `add_prop_write`, `sig`.
  - `Engine.collect` (line 365), `resolve_function` (537), `find_method` (564).
  - `Engine.emit` (658), `Engine.result` (733).
  - `Scope.report` (914), `call_named` (1773), `callable_decl` (1974).
  - `call_project` (1947), `apply_summary` (2004).
  - `ev_member_call` (2045), `ev_scoped_call` (2116), `ev_new` (2143).
- `codevisor/analysis/vuln_rules.py`: `LIMITATIONS` (line 291).
- `tests/test_taint_engine.py`, `tests/test_vuln_corpus.py`.

## 3. Current behaviour

| Call | Today |
|---|---|
| `$this->m()`, `self::m()`, `static::m()`, `parent::m()`, `Known::m()` | Followed through `find_method` |
| `$obj->m()` with any other receiver | Not followed. Arguments do not enter. The return value is clean |
| `$var::m()` | Not followed |
| `name()` with two or more declarations under one key | `resolve_function` returns `None`. Diagnostic `ambiguous_calls` |
| Database methods, sanitizer methods, WordPress request methods | Handled by name before project resolution. Keep this order |

## 4. Required behaviour

### 4.1 Ambiguous function

- Candidates: all declarations under the first matching key.
- Keep the current key order of `resolve_function`.
- Two or more candidates: follow each one and mark the results as assumed.
- One candidate: no change. Do not mark it.

### 4.2 Receiver class from `new`

- Track `$var = new Name(...)` inside one scope.
- Follow only the methods of those classes. Do not mark the results as assumed.
- The class is unknown if any of these is true:
  - `$var` is a parameter.
  - Any other write to `$var` exists (assignment, reference, `foreach`, destructuring, `global`, `static`).
- Several `new` classes for one variable: follow each class.
- The class is not in the project, or has no such method: do not follow the call and do not fork.
- A simple implementation records types in `Scope` during the walk. Do not add a separate analysis pass unless a test needs it.

### 4.3 Unknown receiver

- Applies to `$obj->m()` and `$var::m()` when section 4.2 gives no class.
- Candidates: all project methods named `m`.
- One or more candidates: follow each one and mark the results as assumed.
- One candidate is also an assumption, because the receiver class is unknown.

### 4.4 Cap

- `MAX_CANDIDATES = 3`.
- Count all declarations of the name, not only those with a non-empty summary. This keeps the result stable.
- More than 3 candidates: follow none. Add diagnostic `fork_cap_exceeded`.

### 4.5 Do not change

- `$this->m()`, `self::`, `static::` or `parent::` when the method is not found: no fork.
- `ExternalClass::m()` when the class is not in the project: no fork.
- `callable_decl` (`array_map` callables): keep single-declaration resolution.
- `$this->prop->m()` gets no special rule. It falls under section 4.3.

### 4.6 Assumed findings

- Confidence is always `low`.
- Add one text to `limitations` that names the assumed target, for example: `The engine assumed that this call runs Repo::find(). The receiver class is unknown.`
- Do not add a key to the finding. `test_finding_shape_and_ordering` checks the exact key set.
- A proven flow must win over an assumed flow with the same finding ID.

## 5. Design

The mark must travel through summaries. A wrapper that forks inside must still give an assumed finding to its callers.

1. Add an `assumed` field to `Fact`, `Hit` and `RetVariant`.
   - Type: `frozenset` of target names. Default: empty.
2. Keep the mark in every copy:
   - `Scope.report` → `Hit`.
   - `Summary.add_return` → `RetVariant`.
   - `store_prop` and `apply_summary` property writes.
   - `apply_summary`: union of the argument fact, the hit or variant, and the call site.
3. Make the mark part of identity:
   - `fact_key`: add `bool(assumed)`.
   - `t_join`: an assumed fact must not replace or hide a proven fact.
   - `Summary.add_hit` identity, `add_return` variant check and `sig`: include `bool(assumed)`.
4. Protect proven results from the size caps (`MAX_HITS_PER_PARAM`, `MAX_FACTS`, `ret_params`, `ret_sources`).
   - When a list is full, drop an assumed entry before a proven entry.
5. `emit`:
   - Set confidence `low` when `f.assumed` is not empty.
   - Keep the set of assumed finding IDs in `Engine`.
   - Replace an existing finding when the new one is proven and the old one is assumed, at any confidence.
   - The result must not depend on analysis order.
6. Resolution:
   - In `collect`, add `methods_by_name[name] -> [decl]`. Keep `methods` as it is.
   - Add `function_candidates`. `resolve_function` can use it and still return one declaration or `None`.
   - Add one helper that calls `call_project` for each candidate and joins the results with `t_join`.
   - Order candidates by `decl.id`. IDs are already deterministic.
   - `call_project` already registers the caller in `eng.deps`. Keep that for each candidate.
7. Reporting:
   - Add `coverage.forked_calls` (count of call sites, not of evaluations).
   - `ambiguous_calls` must count only calls that the engine did not follow, or be removed. Keep one clear meaning.
   - `ENGINE_VERSION = 3`.
   - Update the `LIMITATIONS` text about method calls.

## 6. Tests

### 6.1 Existing tests that must change

These tests state the old behaviour. Change them because the requirement changed.

| Test | New expectation |
|---|---|
| `test_unresolved_receiver_does_not_propagate` | Rename it. `$k->show` (line 3): confidence `medium`, not assumed. `$other->show` (line 4): confidence `low`, with the limitation text |
| `test_ambiguous_function_is_not_resolved` | Rename it. Two findings, one for each declaration, both `low` |
| `test_engine_version_and_limitations` | Version 3 |
| `tests/test_vuln_scan.py` lines 55 and 168 | `"taint": 3` |
| `tests/test_findings_integration.py` line 86 | `"taint": 3` |

Do not change another test to make it pass. Fix the cause in the engine.

### 6.2 New tests in `test_taint_engine.py`

- Unknown receiver, one candidate: one `low` finding with the limitation text.
- Three candidates, one unsafe: one finding.
- Four candidates: no finding, diagnostic `fork_cap_exceeded`.
- `new` gives the class: only that class is followed, confidence `medium`.
- Variable reassigned from an unknown value: fork.
- One candidate sanitizes, one does not: the unsafe one reports.
- Return value: a tainted candidate return reaches a later sink as `low`.
- Wrapper around a forked call: the caller's finding is still `low`.
- Proven and assumed flow to the same sink and source: one finding, not assumed. Test both file orders.
- External class static call: no fork.
- `$this->missing()`: no fork.
- Recursion through a forked call terminates.
- Scan in reversed file order gives identical output.

### 6.3 Corpus

- `test_vuln_corpus` must keep 0 false positives and 0 false negatives.
- If a safe fixture now reports, check the fixture by hand first. Do not edit `// expect` lines without a reason that you can state.
- Add one fixture for each new case if the corpus has none.

## 7. Steps

Edit `taint_engine.py` in one place at a time. If you use agents, only one agent may edit that file.

1. Build the image and run the full suite before any edit. Record the result.
2. Record the baseline counts on the sample plugins (command below).
3. Add the `assumed` field and its propagation. Run the taint tests. Output must not change.
4. Add ambiguous function forking with its tests.
5. Add `new` type tracking with its tests.
6. Add unknown receiver forking and the cap with their tests.
7. Update version, limitations, diagnostics and coverage.
8. Run the full suite and the baseline command again. Compare.
9. Update `docs/ROADMAP.md`, `docs/TESTING.md` and `docs/CAPABILITIES.md` with measured results only.
10. Rebuild the containers, as `CLAUDE.md` requires.

## 8. Commands

Windows does not have `tree_sitter`, so run the code in a container. Start Docker Desktop first. `git` was not on the PowerShell `PATH` on 2026-12-22.

Build:

```powershell
docker build -t codevisor:local .
```

Full suite against the working tree:

```powershell
docker run --rm --network none -v "${PWD}:/app:ro" -w /app codevisor:local python -B -m unittest discover -s tests
```

Taint tests only:

```powershell
docker run --rm --network none -v "${PWD}:/app:ro" -w /app codevisor:local python -B -m unittest tests.test_taint_engine tests.test_vuln_corpus tests.test_vuln_scan tests.test_findings_integration -v
```

Sample plugin counts. Run it before and after, and save both outputs:

```powershell
docker run --rm --network none -v "${PWD}:/app:ro" -w /app codevisor:local sh -c 'for f in samples/wordpress-plugins/*.zip; do echo $f; python -B -m codevisor.analysis.scan $f --fail-on none | tail -n 3; done'
```

## 9. Acceptance

- The full suite passes.
- The corpus has 0 false positives and 0 false negatives.
- Each forked finding is `low` and names its assumption.
- Proven findings do not disappear and do not lose confidence on any sample plugin.
- Report for each sample plugin: new findings, `truncated` state and scan time.
- Read at least 10 new findings by hand. Report how many are real flows. Do not estimate.
- If a plugin becomes `truncated` and was not before, stop and report it to the user.

## 10. Known gaps (report them, do not fix them in this task)

- `entry_points.py` has its own resolver.
  - `lookup_function` follows only the first declaration.
  - `method_by_name` follows only a unique method name.
  - Therefore a forked finding can show exposure `unknown`. Then it gets no dynamic test and a lower priority.
- `find_method` takes the first declaration when two files declare the same class and method.
- `cross_file_flow.py` (VLD leads) does not change.
- Saved revisions keep old findings. The user must run the review again. Check whether `REVIEW_VERSION` in `explorer_artifacts.py` must change to show that prompt.
