# Plan: exact traces in the taint engine

This document is a task brief. Read all of it before you edit.

Line numbers are correct on 2026-12-22 with engine version 3. Search for the symbol if a line moved.

## 1. Goal

- A **trace** is one untrusted value on one exact path from its source to one sink.
- A trace follows the exact array key, call and sanitizer that the value passes through.
- If a value reaches a sink and is not sanitized for that sink, only that trace is a finding.
- Another value with the same variable, parameter or array name is not a finding because of it.

```php
$args['login'] = $_COOKIE['c'];
$args['mode']  = 'profile';
echo $args['login'];             // finding
echo $args['mode'];              // no finding

show('title', $_GET['a']);       // finding, if show() prints its second argument
show('title', esc_html($_GET['b'])); // no finding
```

## 2. Read first

- `CLAUDE.md`: coding and writing rules.
- `docs/TESTING.md`, section "Ambiguous calls and receiver types": baseline numbers and the manual review.
- `codevisor/analysis/taint_engine.py`:
  - `Origin`, `Fact`, `Hit`, `RetVariant` (line 33), `fact_key` (125), `covers` (130), `t_join` (142).
  - `put` (219), `Summary` (237), `emit` (698), `report` (980).
  - `guard_sets` (1301), `assign` (1366), `prop_ident` (1415), `store_prop` (1449), `read_prop` (1460).
  - `subscript_dims` (1533), `globals_key` (1544), `ev_subscript` (1560), `ev_union` (1690).
  - `catalog` (1876), `call_project` (2047), `apply_summary` (2108), `fact_sigs` (2316).
- `codevisor/analysis/vuln_rules.py`: `PASSTHROUGH`, `LIMITATIONS`.

## 3. Cause and evidence

- The engine keeps taint per variable. A tainted key taints the full array.
- In the review of 20 new findings, 18 were false. This cause explains 11 of the 18.

| Already exact today | Not exact today |
|---|---|
| Variables with the same name in different scopes | Array keys, in locals, arguments, returns and properties |
| Two calls of one function with different arguments | Keys given as an argument: `getVal($key)` |
| Different sanitizers on two branches | A check or cleaned write on one array key |
| `$GLOBALS['name']` | Two objects of the same class (see section 9) |

## 4. Required behaviour

### 4.1 Keys

- Track keys that are literal strings, literal integers, or class constants with a literal value.
- Resolve `self::X`, `static::X` and `Name::X` constants. Duplicator uses `BootstrapRunner::CSRF_KEY_ARCHIVE_PASSWORD`.
- Normalize keys as PHP does: `'5'` and `5` are the same key.
- A key that the engine cannot resolve is **any key**. `$a[] = ...` also writes any key.

| Operation | Rule |
|---|---|
| Write `$a['k'] = v` | Replaces the traces of `k` only |
| Write with any key | Adds the trace. It removes nothing |
| Read `$a['k']` | Returns traces of `k`, of any key, and of the full value |
| Read with any key | Returns every trace |
| `unset($a['k'])` | Removes the traces of `k` only |
| `foreach ($a as $k => $v)` | `$v` gets every element. `$k` is tainted only if the full array is untrusted, such as `$_POST` |
| `['k' => v]`, `list('k' => $x)` | Keep the key |

### 4.2 A fully untrusted array

- `$d = $_POST` taints every key of `$d`.
- After `$d['id'] = intval($d['id'])`, the key `id` is clean and the other keys stay tainted.
- The trace must therefore record the keys that a later write replaced.

### 4.3 Checks on one key

- `guard_sets` accepts only variables today. Accept `$a['k']` with a literal key too.
- The check cleans only that key, and only on the checked branch.

### 4.4 Calls

- A summary records which part of a parameter it uses, for example `$data['file_name']`.
- At the call, follow only the argument traces that match that part.
- A returned array keeps its keys.

### 4.5 Keys given as an argument

- `setKeyVal($key, $val)` stores under a key that each caller chooses. Take the key from the call.
- `getVal($key)` returns only the values stored under the key of that call.
- This must also work through a wrapper that passes its own parameter on.
- If the call does not give a literal key, use any key.

### 4.6 Sinks

- A sink that prints or uses text needs a trace of the value itself. `echo $array` is not a flow from one element.
- Functions that join elements (`implode`, `sprintf`, `vsprintf`) turn element traces into a trace of the result.
- Sinks that accept arrays must keep element traces. List them in `vuln_rules.py`.

### 4.7 If the engine is not sure

- Lose precision, not findings. Change an unresolved or too deep key to any key.
- Never drop a trace silently because of a limit.

## 5. Design

1. Add three fields to `Fact`.

   | Field | Meaning |
   |---|---|
   | `at` | Key path inside the current value. `()` is the value itself |
   | `minus` | Literal keys that a later write replaced (section 4.2) |
   | `when` | Conditions of the form "parameter i has the key 'k'" (section 4.5) |

2. Add `read` to parameter facts, `Hit` and `RetVariant`: the key path of the parameter that is used.
3. Write two pure functions and test them directly. Every read, write and call must use them.
   - `select(fact, key)`: the fact after a read of `key`, or `None`.
   - `place(fact, key)`: the fact after a write under `key`.
4. In `apply_summary`, compare the argument path `at` with the summary path `read`.
   - Neither path is a prefix of the other: no flow.
   - `read` is a prefix of `at`: add the rest of `at` to the result path.
   - `at` is a prefix of `read`: the value covers the part. Check `minus`. Extend `read` if the fact is a parameter fact.
5. In a write under a parameter key, put a parameter placeholder in the path. Replace it at the call.
6. In a read under a parameter key, return each stored fact with a `when` condition. Resolve it at the call:
   - Same literal: remove the condition. Different literal: discard the fact.
   - Parameter of the caller: rename the condition. Any key: remove the condition.
7. A conditional fact can reach a sink inside the called function.
   - Store it in the summary and report it from each call that meets the condition.
   - If no call was followed, report it without the condition. An unknown caller can choose any key.
8. Put `at`, `minus`, `when` and `read` in `fact_key`, `covers`, the `put` keys, `mark_sig` and `fact_sigs`.
   - `covers`: a fact covers another one only if its path is a prefix and its `minus` and `when` are not stricter.
   - Keep the `assumed` rules: a proven trace is never hidden or crowded out by an assumed trace.
9. Limits:
   - `MAX_KEY_DEPTH = 3`. Cut a deeper path at that depth, so that the trace covers all that is below it.
   - `MAX_FACTS`, `ret_params` (4) and `ret_sources` (8) are too small when each key is a separate fact. Measure and raise them.
   - When a list is still full, merge its keys to any key first. Drop an entry only after that.
10. Split `PASSTHROUGH` into three groups:

    | Group | Examples | Effect on keys |
    |---|---|---|
    | Keep | `array_merge`, `wp_parse_args`, `array_filter`, `wp_unslash`, `stripslashes_deep` | Same keys. A later literal key in `array_merge` does not remove an earlier trace |
    | Any key | `array_values`, `array_slice`, `array_map`, `array_reverse` | Elements move to any key |
    | Join or take one element | `implode`, `sprintf`, `current`, `reset`, `end`, `array_pop` | Remove one key level |

11. Remove the special `GLOBALS['...']` state keys if the new key paths replace them. Do not keep two implementations.
12. Reporting:
    - `ENGINE_VERSION = 4`. Update `LIMITATIONS`.
    - Name the key in the step text: `stored into $args['login']`, `read from $args['login']`.
    - Do not change the finding ID or the finding keys. Saved owner decisions depend on the ID.

## 6. Tests

### 6.1 New tests in `test_taint_engine.py`

Write each case as a pair: the tainted trace reports, and the other value with the same name does not.

- Literal key, integer key, class constant key, nested key.
- Sanitized write to one key of `$_POST`. Check of one key with `in_array`.
- `unset` of one key. `foreach` value and key. `list` with keys.
- Unresolved key on write, and on read: the finding stays.
- Array argument: the function uses another key.
- Array return value: the caller reads another key.
- Array in a property and in a static property.
- `setKeyVal('a', $_GET['x'])` with `getVal('a')` and `getVal('b')`. The same through a wrapper.
- `getVal($unknown)`: the finding stays.
- Conditional fact that reaches a sink inside the called function: with a matching call, another call, and no call.
- The same function called twice, sanitized once: one finding, with the unsanitized source.
- `implode` over an array with one tainted key: finding. `echo $array`: no finding.
- Path deeper than `MAX_KEY_DEPTH`, and more keys than the limits: the finding stays.
- Assumed call with array keys: finding is `low` and names the target.
- Loop that builds a nested array terminates.
- Reversed file order gives identical output.

### 6.2 Existing tests

- `test_foreach_array_interpolation_heredoc_compound` must stay unchanged. Its keys agree with the new rules.
- `test_literal_key_strong_update_and_element_join` expects `$GLOBALS['a']['b']` to taint `$GLOBALS['a']['c']`.
  That is the old rule. Change it to no finding, and add the case with the same key.
- Update the engine version in the tests that state it.
- Do not change another test to make it pass. Fix the engine.

### 6.3 Corpus

- Keep 0 false positives and 0 false negatives.
- Add one unsafe and one `// expect-none` fixture for each of: local keys, keys through a call, key as an argument.

### 6.4 Findings that must disappear

All 11 were read by hand on 2026-12-22.

| Plugin | Finding ID |
|---|---|
| `duplicator.5.3.0` | `F8762b60b4a54cc2b`, `F2ebe2590c5c74b47` |
| `easy-code-manager.10.58` | `F8845bef0df06e71a`, `F921e04d424b53d48` |
| `kiwi-social-share.2.0.10` | `F0fae6af8b390ed6b`, `Fa74ba75b9a7cfc20` |
| `quizably.1.2.9` | `F5471e854e232f5f6`, `Ff4724e9bd756f859` |
| `ultimate-member.2.14.3` | `F1e6ac70d3031aafc` |
| `ultimate-member.2.8.2` | `Fc9c936600c3932eb` |
| `wordpress-popup.7.8.14.7` | `F1fae62b8e0cf93a0` |

### 6.5 Findings that must stay

| Plugin | Flow |
|---|---|
| `duplicator.1.3.26` | `F7dc42953f4710423`: `$_POST['scan-path']` reaches `scandir` |
| `wp-fastest-cache.1.2.1` | `F07f7f16a67cf67c7`: `$_GET["url"]` reaches `wp_remote_get` |
| `duplicator.5.3.0` | `F9da444298d7313e7`: `$_REQUEST['inst_main_url']`, stored and read under `originalDupInstallerUrl`, reaches `echo` in `head/css-scripts.php:26` |

The last row and `F8762b60b4a54cc2b` in section 6.4 have the same sink line. Only the trace with the matching key must stay.

## 7. Steps

Only one agent may edit `taint_engine.py`. Run the taint tests after each step.

1. Run the full suite and save the findings of all sample plugins as the baseline.
2. Add `select`, `place` and their unit tests. No engine change.
3. Add the fields and use them for local arrays (4.1, 4.2, 4.3).
4. Add function groups and sinks (4.6).
5. Add arguments, returns and properties (4.4).
6. Add keys given as an argument (4.5). Do this step last: it is the largest risk.
7. Tune the limits on the sample plugins.
8. Run the full suite and compare with the baseline.
9. Update `docs/ROADMAP.md`, `docs/TESTING.md`, `docs/CAPABILITIES.md` and `docs/ARCHITECTURE.md` with measured results.
10. Rebuild the containers.

Commands are in section 8 of [the call forking plan](taint-call-forking.md#8-commands). Run test modules and plugin scans in parallel.
If Docker cannot read `.pytest_cache`, build from a clean copy of `codevisor/`, `docker/`, `tests/` and `requirements.txt`.

## 8. Acceptance

- The full suite passes. The corpus has 0 false positives and 0 false negatives.
- Sections 6.4 and 6.5 are both met.
- Some of the 1,576 current findings will disappear. For each lost finding, record the key mismatch, check or write that removed it.
- Read by hand every lost finding with confidence `high`, and 20 random others. A lost real flow blocks delivery.
- Read 20 random remaining assumed findings. Report how many are real. Do not estimate.
- No plugin becomes `truncated`. Report the scan time for each plugin. If the sum is more than 1.5 times 270 s, stop and tell the user.

## 9. Not in this task

- **Two objects of one class.** Properties stay per class. If `$a->name` is tainted, `$b->name` of the same class is too.
  This is the one remaining case where the same name is not exact. It needs tracking per object, which is a separate design.
- Custom validators, such as `validateIpAddress()`.
- `array_map('intval', ...)`. It has its own task proposal.
- Keys computed at run time. They stay any key.
- `entry_points.py` and `cross_file_flow.py`.
