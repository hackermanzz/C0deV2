# Parser compatibility fixtures

These small PHP files were written for this repository. Each file covers a source construct that the compatibility test can inspect without executing PHP. The manifest records case-sensitive scope names and exact selected source lines. For calls, the target field records the spelling at the call site. The file scope uses `<file>`. The closure uses VLD's `{closure}` label. The call through `$draw` records the expression at the call site.

The valid listings come from the repository image with PHP 8.2.36 and VLD 0.18.0. Copy each PHP file from `tests/fixtures/parser_corpus` to a fresh directory inside the image. Pass the copy to `vld.generate_vld`. Replace the resulting absolute source path with its fixture basename. Keep the remaining bytes, including column spacing and trailing spaces, unchanged. The compatibility runner repeats these steps when it checks the corpus.

Both malformed listings use `direct.php` and its source oracle. `malformed-header.vld` capitalizes `line` in the first opcode table heading. `truncated-rows.vld` ends after instruction 1 in the `displayHue` scope. That scope header still declares four instructions. The fixtures retain the source expectations so that rejection can be measured against the same denominator as the valid listing.

The `legacy_findings` lists record measured behavior from the current parser. The `scopes` lists describe the PHP independently of that behavior.
