# Plan: commercial off-the-shelf (COTS) targets

Status: research, 2027-01-02. Nothing in this plan is built.

COTS here means a product that a vendor ships without source: Java, .NET, native, encoded PHP, or a mix.

## Recommendation

1. Report honestly what an upload contains and what was not analysed (milestone A).
2. Support Java and .NET first. They decompile to readable code, and the current workflow fits them (milestone B).
3. Compare two versions of one product, and review only the changed methods (milestone C).
4. Find flows in the decompiled code with an external engine. Do not extend the PHP taint engine (milestone D).
5. Add native binaries as review assistance, not as proven flows (milestone E).
6. Add dynamic tests of products that run in a Linux container (milestone F).

The order assumes that the first targets are server products with a web interface. If the first targets are native (appliances, Windows services), do E directly after A.

## What the current code does with a COTS upload

Measured with `extract_php_archive` and `run_scan` on small generated ZIPs:

| Upload | Result | Problem |
|---|---|---|
| Java WAR, .NET folder, native EXE | Rejected: "Archive contains no PHP source files" | Clear, but no support |
| PHP page and `bin/App.dll` | PHP is scanned. The DLL is dropped | **The report does not mention the DLL** |
| PHP file with an ionCube-style loader and an encoded body | 0 findings, 0 diagnostics, `files_parsed: 1` | **The result looks clean, but the code was not read** |

- The last two rows are defects today. They do not depend on the other milestones.
- The encoded file was an imitation of the ionCube layout, not a file from the real encoder.

Limits that block real products:

| Limit | Value | Place |
|---|---|---|
| Upload request | 100 MiB | `codevisor/web/app.py:56` |
| ZIP size, one member, total | 64 MiB, 16 MiB, 256 MiB | `codevisor/pipeline/archive_intake.py` |
| ZIP members | 10,000 | `codevisor/pipeline/archive_intake.py` |
| Nested archives (a WAR holds JARs) | Not opened | `codevisor/pipeline/archive_intake.py` |
| Storage for each owner | 1 GiB | `compose.yaml` |

## What can be reused

| Part | Reuse | Necessary change |
|---|---|---|
| Finding record, SARIF, Studio list, owner decisions | High | Add a binary location to the record |
| `triage_protocol.py`, `triage_tools.py`, broker, accounts | High | `TRIAGE_SYSTEM` says "the user's own source code". This is false for COTS |
| `triage_bundle.py` | Medium | It finds functions and guards with PHP grammar nodes |
| Sandbox network, runner, listener, screenshots, PoC editor | High | `BaseSandbox` is ready. The start of a product is new |
| Oracles for content, listener, file read and write, redirect, state | High | None for HTTP products |
| Query-log oracles | Low | They read MariaDB logs only |
| VLD, opcode model, `taint_engine.py`, `entry_points.py` | None | They are PHP only. Keep them unchanged |

- `taint_engine.py` has 4,223 lines that are built on PHP nodes and PHP rules.
- Thus a second language in that engine is a rewrite, not an extension.

## Experiments

### Java: decompiled code is good enough

Input: `activemq-client` 5.18.2 and 5.18.3 from Maven Central. Version 5.18.3 fixes CVE-2023-46604. Maven Central also has the real source, which is the control.

| Measurement | Result |
|---|---|
| Vineflower 1.12.0, 1.4 MB JAR | 15.5 s for each version (2 threads, both versions at the same time) |
| Java files | 717 decompiled, 717 in the source |
| Files that `tree-sitter-java` cannot parse | 0 of 717 |
| Source methods that are also in the decompiled code | 7,602 of 7,611 |
| Changed, added or removed methods between the versions | **16 of about 7,900** |
| Same comparison on the real source | The **same 16 methods** |

- The 16 methods include the fix: five `createThrowable` methods and the new `OpenWireUtil.validateIsThrowable`.
- Thus a comparison needs no source, and it cuts the review to about 0.2 % of the methods.
- This is one JAR that is not obfuscated and was built by similar toolchains. An obfuscated product will give worse results.

### Java: a simple rule engine misses calls between methods

An owned fixture has two command injections. One is in one method. The other passes the value to a method of a second class.

| Engine | Same method | Across methods |
|---|---|---|
| Semgrep 1.190.0, one taint rule, real source | Found | **Missed** |
| Same rule, decompiled code, with and without debug data | Found | **Missed** |

- Decompilation did not change the result. The engine is the limit.
- Without debug data, local names become `var1`, `var2`. Class, method and field names stay.

### Native: decompiled text can lose the flow

An owned CGI program passes `QUERY_STRING` through `sprintf` to `system`. It was built with `-O2` and stripped. angr 10.0.10 gave this code:

```c
void sub_401230(unsigned long a0)
{
    char v0[72];
    __sprintf_chk(v0, 0x2);   /* the format and a0 are missing */
    system(v0);
}
```

- The functions, `getenv`, `strstr`, `system` and the call chain are correct.
- The untrusted argument `a0` is missing from the call. A taint scan of this text misses a real command injection.
- Thus use the decompiled text as a view for people and models. Take facts from the instructions or the intermediate code, and mark variable-argument calls as uncertain.
- Speed: 207 of 482 functions of `objdump` (390 KB) in 50 s on one thread. A large product needs function selection or a longer job.
- Ghidra was not tested. A Joern issue reports that Ghidra also has a problem with variable arguments.

## Tools

| Need | Choice | Licence | Reason or open point |
|---|---|---|---|
| Java decompiler | Vineflower 1.12.0 | Apache-2.0 | Tested. Needs Java 17 |
| .NET decompiler | `ilspycmd` | MIT | Not tested. Writes one file for each type with `-p` |
| Native analysis | Ghidra 12.2, headless | Apache-2.0 | Not tested. Needs JDK 25. Has published security advisories, so isolate it |
| Native alternative | angr 10.0.10 | BSD-2-Clause | Tested. Python only, no JVM |
| Flows, candidate 1 | Opengrep | LGPL-2.1 | States cross-file taint and support for Java and C#. Not tested |
| Flows, candidate 2 | Joern (`jimple2cpg`, `csharpsrc2cpg`, `ghidra2cpg`) | Check before use | Reads Java bytecode directly. Large JVM tool. Not tested |
| Native comparison | Ghidriff 1.1.0 | GPL-3.0 | Run it as a separate program. Check the licence before you distribute an image |
| Firmware and installer extraction | unblob | MIT | Needed only for appliance images |
| Parsers | `tree-sitter-java`, `tree-sitter-c-sharp` | MIT | Same library as the PHP grammar |

Not recommended:

- **CodeQL.** Its terms allow code that is not open source only with a paid GitHub Advanced Security licence.
- **IDA Pro and Binary Ninja** as a requirement. They need paid licences for unattended use. Binary Ninja states that its headless licence is not for containerized cloud infrastructure.
- **A neural decompiler.** Recent papers question if its output keeps the behaviour.

## What published results show

These figures come from search summaries. The papers could not be opened from this environment. Read them before you use a figure in a decision.

- Akamai PatchDiff-AI, Windows updates: correct function 83.9 %, correct root cause 71.4 %.
- Patch2Vuln, 20 Linux package pairs: correct function in 10, correct root-cause class in 11. It rejected all 5 control pairs. In 6 pairs the comparison lost the function before the model saw it.
- SLYP, Windows COM binaries: debugger-verified PoCs for 67.5 % of the cases. General coding agents had none.

Conclusions for this project:

- A version comparison with a model is the best-supported use on native code.
- The model needs tools and a real check of each claim. A model answer on decompiled text alone is not evidence.
- The comparison step limits the result, so show what it could not match.

Memory-safety errors were 16.8 % of the entries with a CWE that CISA added to its exploited list in 2025 (29.4 % in 2022). Command injection is near the top of the list. This supports web and logic flaws before memory corruption.

## Design rules

1. **Evidence location.** The README promises a link to the exact source bytes. Decompiled lines are not source bytes.
   - Save the SHA-256 of the binary and its path in the upload, with outer archives.
   - Save the class, method and descriptor (Java, .NET), or the address (native).
   - Save the decompiler name and version. Show the decompiled line as a view only.
2. **Isolation.** Decompilers read hostile files. The worker can write the revisions of all owners.
   - Run decompilers in a new `decompile` service: no network, read-only root, memory and time limits, one upload for each job.
   - Connect it with a Unix socket, as for `sandbox`.
   - Never run the uploaded program there.
3. **Scope.** Separate vendor code from third-party libraries before analysis.
   - List known libraries by package name and hash. Analyse vendor code first.
   - `without_packages` does this for Composer today.
4. **Honest results.** Show each binary as analysed, partly analysed, or not analysed, with the reason.
   - Detect encoded and obfuscated code. Report it. Do not build a decoder or a licence bypass.
5. **Data to models.** A Claude review sends decompiled vendor code to Anthropic.
   - Set cloud review to off by default for COTS projects. The owner turns it on for each project.
   - Give the local model and the static results as the alternative.
6. **Authority.** Ask the owner to confirm the right to analyse the product. Save the answer with the project.
   - Licence terms can restrict decompilation. In the EU, the error-correction right can also be limited by contract.
   - The US has an exemption for good-faith security research. Its current conditions were not checked. Get legal advice.

## Milestones

### A. Inventory and honest coverage (small)

- List every member of an upload: type, size, SHA-256, analysed or not.
- Detect types by content, not by file extension.
- Report binaries that the scan drops, and encoded PHP files.
- Done when: the two defect rows above show a visible limitation in Studio, JSON and SARIF. The findings of the sample archives do not change.

### B. Java and .NET in the reader (large)

- Accept JAR, WAR, EAR and .NET folders. Open nested archives with limits on depth and total size.
- Add the `decompile` service with Vineflower and `ilspycmd`.
- Show decompiled code with the evidence location in Source. Mark it as decompiled.
- List entry points from `web.xml`, servlet, JAX-RS, Spring and ASP.NET routes, with the authentication that the code declares.
- Done when: a public WAR and a public .NET application open in Studio, and each location leads back to the binary.

### C. Version comparison (medium, after B)

- Match methods by class, name and descriptor. Compare syntax tokens, not lines.
- List changed, added, removed and unmatched methods. Link each one to the entry points that reach it.
- Send only these methods to triage, with the old and new code.
- Done when: a test set of at least 10 public CVE fixes and 5 control updates has measured results. Include the ActiveMQ pair.

### D. Flows in decompiled code (medium, after B)

- First compare Opengrep and Joern on one labelled set: the fixture above, and vulnerable and fixed versions of public products.
- Measure found flows, false findings, time and memory. Choose one engine.
- Run it in the `decompile` service. Convert its output to the finding record.
- Done when: the cross-method fixture is found, and precision is measured on products that were not used to write the rules.

### E. Native binaries (large)

- Collect for each ELF and PE file: architecture, imports, exports, strings, protections and known library versions.
- Use Ghidra headless for functions, call graph and decompiled view.
- Rank functions that are near untrusted input and call a dangerous function. Name them "review leads", not findings.
- Give the model read-only tools: function, callers, callees, strings, instructions.
- Add a native version comparison after the Java comparison is measured.
- Done when: owned fixtures with and without symbols give the expected leads, and a lost argument is marked as uncertain.

### F. Dynamic tests (large, after B)

- Accept a container image or a start description from the owner. Use the offline network of `BaseSandbox`.
- Start with HTTP tests and the present oracles. Add a crash oracle for native programs later.
- Windows products, licence servers and hardware need a virtual machine. They stay out of scope.
- Done when: one public CVE in a Java product is confirmed offline, and the fixed version is not.

## Decisions for the owner

1. Which products are first: Java/.NET server products (assumed here), Windows native programs, or appliance firmware?
2. Can decompiled vendor code go to a cloud model?
3. Are two versions of each product usually available? If not, do D before C.

## Not verified

- Ghidra, `ilspycmd`, Opengrep, Joern, Ghidriff and unblob were not run.
- No obfuscated product, no .NET product and no PE file was tested.
- No model reviewed decompiled code.

## Sources

Pages that were read: [Ghidra](https://github.com/NationalSecurityAgency/ghidra), [Vineflower](https://github.com/Vineflower/vineflower), [CodeQL terms](https://github.com/github/codeql-cli-binaries/blob/main/LICENSE.md), [Opengrep](https://github.com/opengrep/opengrep), [unblob](https://github.com/onekey-sec/unblob). Versions and licences of Python packages come from PyPI.

Search summaries only: [PatchDiff-AI](https://www.akamai.com/blog/security-research/patch-wednesday-root-cause-analysis-with-llms), [Patch2Vuln](https://arxiv.org/abs/2605.06601), [SLYP](https://arxiv.org/abs/2605.05000), [neural decompilers](https://arxiv.org/abs/2609.05370), [exploited-vulnerability statistics](https://www.stingrai.io/blog/cisa-kev-catalog-statistics-2026), [ILSpy](https://github.com/icsharpcode/ILSpy), [Joern frontends](https://docs.joern.io/frontends/), [Joern issues](https://github.com/joernio/joern/issues), [Binary Ninja FAQ](https://binary.ninja/faq/), [Hex-Rays pricing](https://hex-rays.com/pricing), [EU Top System decision](https://cms.law/en/gbr/legal-updates/decompilation-defences-and-copyright-cjeu-top-system-decision), [US 2024 exemption rule](https://www.copyright.gov/1201/2024/index.html).
