# Findings removed by exact traces

2026-12-22. Taint engine version 3 compared with version 4 on the 41 sample archives. The [test record](TESTING.md#exact-traces) has the summary.

- This table lists all 439 findings that version 4 does not report.
- The reason shows where the old trace mixed two keys, or which check or write removed the value.
- A diagnostic copy of the engine wrote the reasons. That copy kept each old trace and recorded the step that version 4 stops at.
- Two reasons were read by hand. The table marks them.
- `any key` is a key that the engine cannot resolve. `minus` lists keys that a check or a write removed.

| First reason | Findings | Meaning |
|---|---|---|
| return key | 202 | The function returns the value for one key, and the caller gives another key |
| stored key | 113 | The value was stored under one key and read under another key |
| argument key | 110 | The caller gives one key, and the called code uses another key |
| replaced or checked | 13 | A check or a later write covers that key |
| element as text | 1 | Only an array element holds the value, but the sink uses the array itself as text |

## `ai-content-generation.2.1.3` (1)

| Finding ID | Rule | Confidence | Source | Sink | Reason |
|---|---|---|---|---|---|
| `F70fb32e50593fe00` | `php.ssrf.wp_remote_get` | low | Controllers/SettingsController.php:427 `$request->get_param('key')` | Generation/ModelCatalog.php:104 | read of key '0', stored under '1'; element ('x-api-key',) used as text |

## `ajax-search-lite.4.14.10` (4)

| Finding ID | Rule | Confidence | Source | Sink | Reason |
|---|---|---|---|---|---|
| `F036306670033cb62` | `php.ssrf.wp_remote_get` | medium | ajax/class-asl-search.php:45 `$_POST['options']` | Suggest/SuggestGoogle.php:54 | argument has ('taxonomy',), callee uses ('overrideUrl',) |
| `F256b9bbb1c8c62d2` | `php.ssrf.wp_remote_get` | medium | filters/class-asl-searchoverride.php:430 `$_COOKIE['asl_data']` | Suggest/SuggestGoogle.php:54 | argument has ('taxonomy',), callee uses ('overrideUrl',) |
| `Fcb9b6e67c5818554` | `php.ssrf.wp_remote_get` | medium | filters/class-asl-searchoverride.php:414 `$_GET` | Suggest/SuggestGoogle.php:54 | argument has ('taxonomy',), callee uses ('overrideUrl',) |
| `Ffd56aefe2f0fedd8` | `php.ssrf.wp_remote_get` | medium | ajax/class-asl-search.php:47 `$_POST['options']` | Suggest/SuggestGoogle.php:54 | argument has ('taxonomy',), callee uses ('overrideUrl',) |

## `duplicator.1.3.26` (63)

| Finding ID | Rule | Confidence | Source | Sink | Reason |
|---|---|---|---|---|---|
| `F39c2e8fbbe1bdb3d` | `php.cmdi.exec` | medium | settings/packages.php:33 `$_POST['package_ui_created']` | classes/class.db.php:161 | result needs [(key from argument 1, 'package_ui_created')], call gives ['package_mysqldump_path'] |
| `Fbb0aee026b1009bb` | `php.cmdi.exec` | medium | settings/packages.php:29 `$_POST['archive_build_mode']` | classes/class.db.php:161 | result needs [(key from argument 1, 'archive_build_mode')], call gives ['package_mysqldump_path'] |
| `Fdca7770b2dc6c913` | `php.cmdi.exec` | medium | settings/packages.php:31 `$_POST['package_phpdump_qrylimit']` | classes/class.db.php:161 | result needs [(key from argument 1, 'package_phpdump_qrylimit')], call gives ['package_mysqldump_path'] |
| `F135a721ab7df458d` | `php.sqli.mysqli_query` | medium | classes/class.s3.func.php:170 `$_POST` | classes/class.db.php:378 | read of key 'dbcharset', stored under 'siteurl' |
| `F14df46120b15b83a` | `php.sqli.mysqli_query` | medium | classes/class.s3.func.php:185 `$_POST['tables']` | classes/class.db.php:378 | read of key 'dbcharset', stored under 'tables' |
| `F182a3a92efb0dc65` | `php.sqli.mysqli_query` | medium | classes/class.s3.func.php:168 `$_POST` | classes/class.db.php:378 | read of key 'siteurl', stored under 'path_new'; read of key 'dbcharset', stored under 'siteurl' |
| `F1e9a94245126e5b6` | `php.sqli.mysqli_query` | medium | classes/class.s3.func.php:167 `$_POST` | classes/class.db.php:378 | read of key 'siteurl', stored under 'path_old'; read of key 'dbcharset', stored under 'siteurl' |
| `F3187eb2f1ad9cd6a` | `php.sqli.mysqli_query` | medium | classes/class.s3.func.php:175 `$_POST` | classes/class.db.php:378 | read of key 'dbcharset', stored under 'siteurl' |
| `F407f7318c36595dc` | `php.sqli.mysqli_query` | medium | classes/class.s3.func.php:192 `filter_input(INPUT_POST, 'dbuser', FILTER_DEFAULT, array('options' => array('default' => '')))` | classes/class.db.php:378 | read of key 'dbcharset', stored under 'dbuser' |
| `F604787d62dcc0ced` | `php.sqli.mysqli_query` | medium | classes/class.s3.func.php:194 `filter_input(INPUT_POST, 'dbpass', FILTER_DEFAULT, array('options' => array('default' => '')))` | classes/class.db.php:378 | read of key 'dbcharset', stored under 'dbpass' |
| `F6d3cae6b5bdfa548` | `php.sqli.mysqli_query` | medium | classes/class.s3.func.php:222 `filter_input(INPUT_POST, 'json', FILTER_DEFAULT, array('options' => array('default' => '{}')))` | classes/class.db.php:378 | read of key 'dbcharset', stored under 'json' |
| `F7368b597bda00e98` | `php.sqli.mysqli_query` | medium | classes/class.s3.func.php:191 `filter_input(INPUT_POST, 'dbhost', FILTER_DEFAULT, array('options' => array('default' => '')))` | classes/class.db.php:378 | read of key 'dbcharset', stored under 'dbhost' |
| `F8519eaa479461ddf` | `php.sqli.mysqli_query` | medium | classes/class.s3.func.php:163 `$_POST['blogname']` | classes/class.db.php:378 | read of key 'dbcharset', stored under 'blogname' |
| `Fec8a0046dd202d37` | `php.sqli.mysqli_query` | medium | classes/class.s3.func.php:193 `filter_input(INPUT_POST, 'dbname', FILTER_DEFAULT, array('options' => array('default' => '')))` | classes/class.db.php:378 | read of key 'dbcharset', stored under 'dbname' |
| `Ff371d617bf83c01f` | `php.sqli.mysqli_query` | medium | classes/class.s3.func.php:180 `$_POST` | classes/class.db.php:378 | read of key 'dbcharset', stored under 'siteurl' |
| `F4db7260ad5a4b0d3` | `php.sqli.mysqli_query` | medium | classes/class.s3.func.php:180 `$_POST` | classes/class.db.php:416 | read of key 'tables', stored under 'siteurl' |
| `F6d32812b8cf7ab28` | `php.sqli.mysqli_query` | medium | classes/class.s3.func.php:192 `filter_input(INPUT_POST, 'dbuser', FILTER_DEFAULT, array('options' => array('default' => '')))` | classes/class.db.php:416 | read of key 'tables', stored under 'dbuser' |
| `F733f10089999d788` | `php.sqli.mysqli_query` | medium | classes/class.s3.func.php:168 `$_POST` | classes/class.db.php:416 | read of key 'siteurl', stored under 'path_new'; read of key 'tables', stored under 'siteurl' |
| `F7e8f438a8c011a02` | `php.sqli.mysqli_query` | medium | classes/class.s3.func.php:193 `filter_input(INPUT_POST, 'dbname', FILTER_DEFAULT, array('options' => array('default' => '')))` | classes/class.db.php:416 | read of key 'tables', stored under 'dbname' |
| `F802fe240a20b2cda` | `php.sqli.mysqli_query` | medium | classes/class.s3.func.php:194 `filter_input(INPUT_POST, 'dbpass', FILTER_DEFAULT, array('options' => array('default' => '')))` | classes/class.db.php:416 | read of key 'tables', stored under 'dbpass' |
| `Fb381d9564257d80b` | `php.sqli.mysqli_query` | medium | classes/class.s3.func.php:163 `$_POST['blogname']` | classes/class.db.php:416 | read of key 'tables', stored under 'blogname' |
| `Fb8a1354fc6311e52` | `php.sqli.mysqli_query` | medium | classes/class.s3.func.php:222 `filter_input(INPUT_POST, 'json', FILTER_DEFAULT, array('options' => array('default' => '{}')))` | classes/class.db.php:416 | read of key 'tables', stored under 'json' |
| `Fb8f1615c79d26bb5` | `php.sqli.mysqli_query` | medium | classes/class.s3.func.php:175 `$_POST` | classes/class.db.php:416 | read of key 'tables', stored under 'siteurl' |
| `Fd0dae476c8702b31` | `php.sqli.mysqli_query` | medium | classes/class.s3.func.php:191 `filter_input(INPUT_POST, 'dbhost', FILTER_DEFAULT, array('options' => array('default' => '')))` | classes/class.db.php:416 | read of key 'tables', stored under 'dbhost' |
| `Fde586acb5587b1d0` | `php.sqli.mysqli_query` | medium | classes/class.s3.func.php:170 `$_POST` | classes/class.db.php:416 | read of key 'tables', stored under 'siteurl' |
| `Ff2529431449ad40e` | `php.sqli.mysqli_query` | medium | classes/class.s3.func.php:167 `$_POST` | classes/class.db.php:416 | read of key 'siteurl', stored under 'path_old'; read of key 'tables', stored under 'siteurl' |
| `F0c97c7cb678fa669` | `php.sqli.mysqli_query` | medium | classes/class.s3.func.php:167 `$_POST` | classes/class.engine.php:104 | read of key 'siteurl', stored under 'path_old'; read of key 'tables', stored under 'siteurl' |
| `F13a9083906cfa8c2` | `php.sqli.mysqli_query` | medium | classes/class.s3.func.php:192 `filter_input(INPUT_POST, 'dbuser', FILTER_DEFAULT, array('options' => array('default' => '')))` | classes/class.engine.php:104 | read of key 'tables', stored under 'dbuser' |
| `F74713762a13617e2` | `php.sqli.mysqli_query` | medium | classes/class.s3.func.php:222 `filter_input(INPUT_POST, 'json', FILTER_DEFAULT, array('options' => array('default' => '{}')))` | classes/class.engine.php:104 | read of key 'tables', stored under 'json' |
| `F8744fba1de122440` | `php.sqli.mysqli_query` | medium | classes/class.s3.func.php:180 `$_POST` | classes/class.engine.php:104 | read of key 'tables', stored under 'siteurl' |
| `F8cabe729316489a1` | `php.sqli.mysqli_query` | medium | classes/class.s3.func.php:191 `filter_input(INPUT_POST, 'dbhost', FILTER_DEFAULT, array('options' => array('default' => '')))` | classes/class.engine.php:104 | read of key 'tables', stored under 'dbhost' |
| `Fa5e4eb0b21fab1e3` | `php.sqli.mysqli_query` | medium | classes/class.s3.func.php:163 `$_POST['blogname']` | classes/class.engine.php:104 | read of key 'tables', stored under 'blogname' |
| `Fb613d20869622678` | `php.sqli.mysqli_query` | medium | classes/class.s3.func.php:168 `$_POST` | classes/class.engine.php:104 | read of key 'siteurl', stored under 'path_new'; read of key 'tables', stored under 'siteurl' |
| `Fc414500a966a5bcb` | `php.sqli.mysqli_query` | medium | classes/class.s3.func.php:194 `filter_input(INPUT_POST, 'dbpass', FILTER_DEFAULT, array('options' => array('default' => '')))` | classes/class.engine.php:104 | read of key 'tables', stored under 'dbpass' |
| `Fd966eb5e0e64f215` | `php.sqli.mysqli_query` | medium | classes/class.s3.func.php:193 `filter_input(INPUT_POST, 'dbname', FILTER_DEFAULT, array('options' => array('default' => '')))` | classes/class.engine.php:104 | read of key 'tables', stored under 'dbname' |
| `Fdbe8b3c00edf7413` | `php.sqli.mysqli_query` | medium | classes/class.s3.func.php:175 `$_POST` | classes/class.engine.php:104 | read of key 'tables', stored under 'siteurl' |
| `Ff4e3af474f410fc2` | `php.sqli.mysqli_query` | medium | classes/class.s3.func.php:170 `$_POST` | classes/class.engine.php:104 | read of key 'tables', stored under 'siteurl' |
| `F09ff57fc91a08b8f` | `php.sqli.mysqli_query` | medium | classes/class.s3.func.php:180 `$_POST` | classes/class.engine.php:202 | read of key 'tables', stored under 'siteurl' |
| `F0fc5230d661abf83` | `php.sqli.mysqli_query` | medium | classes/class.s3.func.php:170 `$_POST` | classes/class.engine.php:202 | read of key 'tables', stored under 'siteurl' |
| `F1f32e67a7db7da8d` | `php.sqli.mysqli_query` | medium | classes/class.s3.func.php:163 `$_POST['blogname']` | classes/class.engine.php:202 | read of key 'tables', stored under 'blogname' |
| `F1f5d63198ca097d7` | `php.sqli.mysqli_query` | medium | classes/class.s3.func.php:193 `filter_input(INPUT_POST, 'dbname', FILTER_DEFAULT, array('options' => array('default' => '')))` | classes/class.engine.php:202 | read of key 'tables', stored under 'dbname' |
| `F326a6a67c1cea2bc` | `php.sqli.mysqli_query` | medium | classes/class.s3.func.php:194 `filter_input(INPUT_POST, 'dbpass', FILTER_DEFAULT, array('options' => array('default' => '')))` | classes/class.engine.php:202 | read of key 'tables', stored under 'dbpass' |
| `F457f8530365b0def` | `php.sqli.mysqli_query` | medium | classes/class.s3.func.php:191 `filter_input(INPUT_POST, 'dbhost', FILTER_DEFAULT, array('options' => array('default' => '')))` | classes/class.engine.php:202 | read of key 'tables', stored under 'dbhost' |
| `F57a9c5f165ac0e7b` | `php.sqli.mysqli_query` | medium | classes/class.s3.func.php:168 `$_POST` | classes/class.engine.php:202 | read of key 'siteurl', stored under 'path_new'; read of key 'tables', stored under 'siteurl' |
| `F59e3c7d341b0cc16` | `php.sqli.mysqli_query` | medium | classes/class.s3.func.php:175 `$_POST` | classes/class.engine.php:202 | read of key 'tables', stored under 'siteurl' |
| `F7720dfb582fdf737` | `php.sqli.mysqli_query` | medium | classes/class.s3.func.php:192 `filter_input(INPUT_POST, 'dbuser', FILTER_DEFAULT, array('options' => array('default' => '')))` | classes/class.engine.php:202 | read of key 'tables', stored under 'dbuser' |
| `Faaa2eea906fa4382` | `php.sqli.mysqli_query` | medium | classes/class.s3.func.php:167 `$_POST` | classes/class.engine.php:202 | read of key 'siteurl', stored under 'path_old'; read of key 'tables', stored under 'siteurl' |
| `Fb9e8d70576cd41a3` | `php.sqli.mysqli_query` | medium | classes/class.s3.func.php:222 `filter_input(INPUT_POST, 'json', FILTER_DEFAULT, array('options' => array('default' => '{}')))` | classes/class.engine.php:202 | read of key 'tables', stored under 'json' |
| `F00cbfe230ab452de` | `php.sqli.mysqli_query` | medium | classes/class.s3.func.php:194 `filter_input(INPUT_POST, 'dbpass', FILTER_DEFAULT, array('options' => array('default' => '')))` | classes/class.engine.php:217 | read of key 'tables', stored under 'dbpass' |
| `F4732f9aae2ab387c` | `php.sqli.mysqli_query` | medium | classes/class.s3.func.php:193 `filter_input(INPUT_POST, 'dbname', FILTER_DEFAULT, array('options' => array('default' => '')))` | classes/class.engine.php:217 | read of key 'tables', stored under 'dbname' |
| `F504afa2c8586f5a4` | `php.sqli.mysqli_query` | medium | classes/class.s3.func.php:168 `$_POST` | classes/class.engine.php:217 | read of key 'siteurl', stored under 'path_new'; read of key 'tables', stored under 'siteurl' |
| `F52a0734ade8a2b34` | `php.sqli.mysqli_query` | medium | classes/class.s3.func.php:175 `$_POST` | classes/class.engine.php:217 | read of key 'tables', stored under 'siteurl' |
| `F71655c919a4f48c3` | `php.sqli.mysqli_query` | medium | classes/class.s3.func.php:192 `filter_input(INPUT_POST, 'dbuser', FILTER_DEFAULT, array('options' => array('default' => '')))` | classes/class.engine.php:217 | read of key 'tables', stored under 'dbuser' |
| `F79c7c31a70b0db0d` | `php.sqli.mysqli_query` | medium | classes/class.s3.func.php:180 `$_POST` | classes/class.engine.php:217 | read of key 'tables', stored under 'siteurl' |
| `Fcc0d55869de7fb00` | `php.sqli.mysqli_query` | medium | classes/class.s3.func.php:167 `$_POST` | classes/class.engine.php:217 | read of key 'siteurl', stored under 'path_old'; read of key 'tables', stored under 'siteurl' |
| `Fcc8e2e3cdfcbc2a9` | `php.sqli.mysqli_query` | medium | classes/class.s3.func.php:170 `$_POST` | classes/class.engine.php:217 | read of key 'tables', stored under 'siteurl' |
| `Fceaba298415ceaa7` | `php.sqli.mysqli_query` | medium | classes/class.s3.func.php:191 `filter_input(INPUT_POST, 'dbhost', FILTER_DEFAULT, array('options' => array('default' => '')))` | classes/class.engine.php:217 | read of key 'tables', stored under 'dbhost' |
| `Fcf8dfc495053c597` | `php.sqli.mysqli_query` | medium | classes/class.s3.func.php:222 `filter_input(INPUT_POST, 'json', FILTER_DEFAULT, array('options' => array('default' => '{}')))` | classes/class.engine.php:217 | read of key 'tables', stored under 'json' |
| `Ff23b079754c562fa` | `php.sqli.mysqli_query` | medium | classes/class.s3.func.php:163 `$_POST['blogname']` | classes/class.engine.php:217 | read of key 'tables', stored under 'blogname' |
| `F261095eeae4586e3` | `php.sqli.wpdb_get_results` | medium | settings/packages.php:23 `$_POST['package_mysqldump_path']` | package/class.pack.database.php:652 | result needs [(key from argument 1, 'package_mysqldump_path')], call gives ['package_phpdump_qrylimit'] |
| `F809a498c0001e84e` | `php.sqli.wpdb_get_results` | medium | settings/packages.php:29 `$_POST['archive_build_mode']` | package/class.pack.database.php:652 | result needs [(key from argument 1, 'archive_build_mode')], call gives ['package_phpdump_qrylimit'] |
| `F8fa5673edd1bfa6a` | `php.sqli.wpdb_get_results` | medium | settings/packages.php:33 `$_POST['package_ui_created']` | package/class.pack.database.php:652 | result needs [(key from argument 1, 'package_ui_created')], call gives ['package_phpdump_qrylimit'] |
| `Fc82bee5edd4363b1` | `php.xss.die` | medium | settings/packages.php:31 `$_POST['package_phpdump_qrylimit']` | ctrls/ctrl.package.php:164 | result needs [(key from argument 1, 'package_phpdump_qrylimit')], call gives ['active_package_id'] |

## `duplicator.5.3.0` (198)

| Finding ID | Rule | Confidence | Source | Sink | Reason |
|---|---|---|---|---|---|
| `F03813b52bc110c83` | `php.cmdi.popen` | low | Snap/SnapUtil.php:528 `filter_input($type, $var_name, $filter, $options)` | Shell/Shell.php:25 | argument has ('email_summary_frequency',), callee uses ('email_summary_recipients',) |
| `Fcd17aa157425f64b` | `php.cmdi.popen` | low | Snap/SnapServer.php:321 `getallheaders()` | Shell/Shell.php:25 | result needs [(key from argument 1, 'basic_auth_user')], call gives ['package_mysqldump_path'] |
| `Fd705466adf151972` | `php.cmdi.popen` | low | Controllers/PackagesPageController.php:279 `filter_input_array(INPUT_POST, [ '_storage_ids' => [ 'filter' => FILTER_VALIDATE_INT, 'flags' => FIL` | Shell/Shell.php:25 | result needs [(key from argument 1, 'manual_mode_storage_ids')], call gives ['package_mysqldump_path'] |
| `F25450e3b066bbeff` | `php.path_traversal.file_put_contents` | low | Bootstrap/BootstrapUtils.php:301 `$_SERVER['HTTP_X_ORIGINAL_HOST']` | WP/TestsExecuter.php:33 | result needs [(key from argument 1, 'installerOrigCall')], call gives ['secondaryHash'] |
| `F4287ae719e57d919` | `php.path_traversal.file_put_contents` | low | Bootstrap/BootstrapUtils.php:322 `$_SERVER['REQUEST_URI']` | WP/TestsExecuter.php:33 | result needs [(key from argument 1, 'installerOrigCall')], call gives ['secondaryHash'] |
| `F8546469cc2711ae9` | `php.path_traversal.file_put_contents` | low | Bootstrap/BootstrapRunner.php:1019 `$_REQUEST['inst_main_url']` | WP/TestsExecuter.php:33 | result needs [(key from argument 1, 'originalDupInstallerUrl')], call gives ['secondaryHash'] |
| `Fb01d3e4e7ec1ba3c` | `php.path_traversal.file_put_contents` | low | Bootstrap/BootstrapUtils.php:332 `$_SERVER['QUERY_STRING']` | WP/TestsExecuter.php:33 | result needs [(key from argument 1, 'installerOrigCall')], call gives ['secondaryHash'] |
| `Ffdc12ba99df9268d` | `php.path_traversal.file_put_contents` | low | Bootstrap/BootstrapRunner.php:1010 `$_SERVER['REQUEST_URI']` | WP/TestsExecuter.php:33 | result needs [(key from argument 1, 'booturl')], call gives ['secondaryHash'] |
| `F58ab83113597260f` | `php.path_traversal.fopen` | low | Bootstrap/BootstrapRunner.php:1019 `$_REQUEST['inst_main_url']` | Database/DbUserMode.php:414 | result needs [(key from argument 1, 'originalDupInstallerUrl')], call gives ['secondaryHash'] |
| `F6ffffff7241fe644` | `php.path_traversal.fopen` | low | Bootstrap/BootstrapRunner.php:1010 `$_SERVER['REQUEST_URI']` | Database/DbUserMode.php:414 | result needs [(key from argument 1, 'booturl')], call gives ['secondaryHash'] |
| `Fc0909e40892c2070` | `php.path_traversal.fopen` | low | Bootstrap/BootstrapUtils.php:322 `$_SERVER['REQUEST_URI']` | Database/DbUserMode.php:414 | result needs [(key from argument 1, 'installerOrigCall')], call gives ['secondaryHash'] |
| `Fd6828b2da4366e39` | `php.path_traversal.fopen` | low | Bootstrap/BootstrapUtils.php:332 `$_SERVER['QUERY_STRING']` | Database/DbUserMode.php:414 | result needs [(key from argument 1, 'installerOrigCall')], call gives ['secondaryHash'] |
| `Fd7280e6daad925d3` | `php.path_traversal.fopen` | low | Bootstrap/BootstrapUtils.php:301 `$_SERVER['HTTP_X_ORIGINAL_HOST']` | Database/DbUserMode.php:414 | result needs [(key from argument 1, 'installerOrigCall')], call gives ['secondaryHash'] |
| `F80a6d26f81734f65` | `php.path_traversal.fopen` | low | Bootstrap/BootstrapRunner.php:1010 `$_SERVER['REQUEST_URI']` | Log/Log.php:372 | result needs [(key from argument 1, 'booturl')], call gives ['secondaryHash'] |
| `Fa6015b4e7d4b8a89` | `php.path_traversal.fopen` | low | Bootstrap/BootstrapRunner.php:1019 `$_REQUEST['inst_main_url']` | Log/Log.php:372 | result needs [(key from argument 1, 'originalDupInstallerUrl')], call gives ['secondaryHash'] |
| `Fb986fac584c264a6` | `php.path_traversal.fopen` | low | Bootstrap/BootstrapUtils.php:301 `$_SERVER['HTTP_X_ORIGINAL_HOST']` | Log/Log.php:372 | result needs [(key from argument 1, 'installerOrigCall')], call gives ['secondaryHash'] |
| `Fc211bae717d3010b` | `php.path_traversal.fopen` | low | Bootstrap/BootstrapUtils.php:322 `$_SERVER['REQUEST_URI']` | Log/Log.php:372 | result needs [(key from argument 1, 'installerOrigCall')], call gives ['secondaryHash'] |
| `Fd0101782ebeadc5f` | `php.path_traversal.fopen` | low | Bootstrap/BootstrapUtils.php:332 `$_SERVER['QUERY_STRING']` | Log/Log.php:372 | result needs [(key from argument 1, 'installerOrigCall')], call gives ['secondaryHash'] |
| `F64251174abaca4f1` | `php.path_traversal.fopen` | low | Bootstrap/BootstrapRunner.php:1019 `$_REQUEST['inst_main_url']` | DupArchive/DupArchive.php:129 | result needs [(key from argument 1, 'originalDupInstallerUrl')], call gives ['archive'] |
| `F8d09db820a469407` | `php.path_traversal.fopen` | low | Bootstrap/BootstrapRunner.php:1010 `$_SERVER['REQUEST_URI']` | DupArchive/DupArchive.php:129 | result needs [(key from argument 1, 'booturl')], call gives ['archive'] |
| `F95096e9ddfbea174` | `php.path_traversal.fopen` | low | Bootstrap/BootstrapUtils.php:322 `$_SERVER['REQUEST_URI']` | DupArchive/DupArchive.php:129 | result needs [(key from argument 1, 'installerOrigCall')], call gives ['archive'] |
| `F9f68d47d278e9227` | `php.path_traversal.fopen` | low | Bootstrap/BootstrapUtils.php:301 `$_SERVER['HTTP_X_ORIGINAL_HOST']` | DupArchive/DupArchive.php:129 | result needs [(key from argument 1, 'installerOrigCall')], call gives ['archive'] |
| `Ff314ff19b52fe3a8` | `php.path_traversal.fopen` | low | Bootstrap/BootstrapUtils.php:332 `$_SERVER['QUERY_STRING']` | DupArchive/DupArchive.php:129 | result needs [(key from argument 1, 'installerOrigCall')], call gives ['archive'] |
| `F24489ac4d93da884` | `php.path_traversal.fopen` | low | Bootstrap/BootstrapUtils.php:322 `$_SERVER['REQUEST_URI']` | Snap/SnapGzip.php:83 | result needs [(key from argument 1, 'installerOrigCall')], call gives ['archive'] |
| `F45840d32315a4ec3` | `php.path_traversal.fopen` | low | Bootstrap/BootstrapRunner.php:1010 `$_SERVER['REQUEST_URI']` | Snap/SnapGzip.php:83 | result needs [(key from argument 1, 'booturl')], call gives ['archive'] |
| `F8622f9668feaa567` | `php.path_traversal.fopen` | low | Bootstrap/BootstrapRunner.php:1019 `$_REQUEST['inst_main_url']` | Snap/SnapGzip.php:83 | result needs [(key from argument 1, 'originalDupInstallerUrl')], call gives ['archive'] |
| `F91e35c97ed458a3f` | `php.path_traversal.fopen` | low | Bootstrap/BootstrapUtils.php:332 `$_SERVER['QUERY_STRING']` | Snap/SnapGzip.php:83 | result needs [(key from argument 1, 'installerOrigCall')], call gives ['archive'] |
| `Fcf90626ce8c98894` | `php.path_traversal.fopen` | low | Bootstrap/BootstrapUtils.php:301 `$_SERVER['HTTP_X_ORIGINAL_HOST']` | Snap/SnapGzip.php:83 | result needs [(key from argument 1, 'installerOrigCall')], call gives ['archive'] |
| `F0dd4c96d54aa06ee` | `php.path_traversal.fopen` | low | Bootstrap/BootstrapRunner.php:1010 `$_SERVER['REQUEST_URI']` | Snap/SnapLog.php:105 | result needs [(key from argument 1, 'booturl')], call gives ['secondaryHash'] |
| `F5496d49eebf7b3aa` | `php.path_traversal.fopen` | low | Bootstrap/BootstrapUtils.php:322 `$_SERVER['REQUEST_URI']` | Snap/SnapLog.php:105 | result needs [(key from argument 1, 'installerOrigCall')], call gives ['secondaryHash'] |
| `F550f61015993efc9` | `php.path_traversal.fopen` | low | Bootstrap/BootstrapUtils.php:332 `$_SERVER['QUERY_STRING']` | Snap/SnapLog.php:105 | result needs [(key from argument 1, 'installerOrigCall')], call gives ['secondaryHash'] |
| `F92a7e3a316a54f5a` | `php.path_traversal.fopen` | low | Bootstrap/BootstrapRunner.php:1019 `$_REQUEST['inst_main_url']` | Snap/SnapLog.php:105 | result needs [(key from argument 1, 'originalDupInstallerUrl')], call gives ['secondaryHash'] |
| `Fba4edb42b1f33ba7` | `php.path_traversal.fopen` | low | Bootstrap/BootstrapUtils.php:301 `$_SERVER['HTTP_X_ORIGINAL_HOST']` | Snap/SnapLog.php:105 | result needs [(key from argument 1, 'installerOrigCall')], call gives ['secondaryHash'] |
| `F1dc2c66f92a26b63` | `php.path_traversal.fopen` | low | Bootstrap/BootstrapUtils.php:332 `$_SERVER['QUERY_STRING']` | Snap/SnapLog.php:115 | result needs [(key from argument 1, 'installerOrigCall')], call gives ['secondaryHash'] |
| `F81f03a9e4d800316` | `php.path_traversal.fopen` | low | Bootstrap/BootstrapRunner.php:1019 `$_REQUEST['inst_main_url']` | Snap/SnapLog.php:115 | result needs [(key from argument 1, 'originalDupInstallerUrl')], call gives ['secondaryHash'] |
| `F922da7f7c5a207c5` | `php.path_traversal.fopen` | low | Bootstrap/BootstrapUtils.php:301 `$_SERVER['HTTP_X_ORIGINAL_HOST']` | Snap/SnapLog.php:115 | result needs [(key from argument 1, 'installerOrigCall')], call gives ['secondaryHash'] |
| `Fb7c87464289dbcae` | `php.path_traversal.fopen` | low | Bootstrap/BootstrapUtils.php:322 `$_SERVER['REQUEST_URI']` | Snap/SnapLog.php:115 | result needs [(key from argument 1, 'installerOrigCall')], call gives ['secondaryHash'] |
| `Fc81b023bde35326f` | `php.path_traversal.fopen` | low | Bootstrap/BootstrapRunner.php:1010 `$_SERVER['REQUEST_URI']` | Snap/SnapLog.php:115 | result needs [(key from argument 1, 'booturl')], call gives ['secondaryHash'] |
| `F4dedfd2495319cb7` | `php.path_traversal.unlink` | low | Bootstrap/BootstrapRunner.php:1010 `$_SERVER['REQUEST_URI']` | Log/Log.php:131 | result needs [(key from argument 1, 'booturl')], call gives ['secondaryHash'] |
| `F51038ab5be100c97` | `php.path_traversal.unlink` | low | Bootstrap/BootstrapRunner.php:1019 `$_REQUEST['inst_main_url']` | Log/Log.php:131 | result needs [(key from argument 1, 'originalDupInstallerUrl')], call gives ['secondaryHash'] |
| `F7e5cf5507b280707` | `php.path_traversal.unlink` | low | Bootstrap/BootstrapUtils.php:332 `$_SERVER['QUERY_STRING']` | Log/Log.php:131 | result needs [(key from argument 1, 'installerOrigCall')], call gives ['secondaryHash'] |
| `Fc66fb1ff4b5d57b9` | `php.path_traversal.unlink` | low | Bootstrap/BootstrapUtils.php:301 `$_SERVER['HTTP_X_ORIGINAL_HOST']` | Log/Log.php:131 | result needs [(key from argument 1, 'installerOrigCall')], call gives ['secondaryHash'] |
| `Ff1e0272c15f831a9` | `php.path_traversal.unlink` | low | Bootstrap/BootstrapUtils.php:322 `$_SERVER['REQUEST_URI']` | Log/Log.php:131 | result needs [(key from argument 1, 'installerOrigCall')], call gives ['secondaryHash'] |
| `F0afc41df81d8ef3d` | `php.path_traversal.unlink` | low | Bootstrap/BootstrapUtils.php:332 `$_SERVER['QUERY_STRING']` | WP/TestsExecuter.php:58 | result needs [(key from argument 1, 'installerOrigCall')], call gives ['secondaryHash'] |
| `F61b23cacda5d0ac8` | `php.path_traversal.unlink` | low | Bootstrap/BootstrapRunner.php:1010 `$_SERVER['REQUEST_URI']` | WP/TestsExecuter.php:58 | result needs [(key from argument 1, 'booturl')], call gives ['secondaryHash'] |
| `Fb6af4a49c332e107` | `php.path_traversal.unlink` | low | Bootstrap/BootstrapRunner.php:1019 `$_REQUEST['inst_main_url']` | WP/TestsExecuter.php:58 | result needs [(key from argument 1, 'originalDupInstallerUrl')], call gives ['secondaryHash'] |
| `Feb533ddb83a9b837` | `php.path_traversal.unlink` | low | Bootstrap/BootstrapUtils.php:301 `$_SERVER['HTTP_X_ORIGINAL_HOST']` | WP/TestsExecuter.php:58 | result needs [(key from argument 1, 'installerOrigCall')], call gives ['secondaryHash'] |
| `Ff430d7ec97ecb439` | `php.path_traversal.unlink` | low | Bootstrap/BootstrapUtils.php:322 `$_SERVER['REQUEST_URI']` | WP/TestsExecuter.php:58 | result needs [(key from argument 1, 'installerOrigCall')], call gives ['secondaryHash'] |
| `F07e0c46475b6702c` | `php.path_traversal.unlink` | low | Bootstrap/BootstrapUtils.php:332 `$_SERVER['QUERY_STRING']` | Snap/SnapLog.php:55 | result needs [(key from argument 1, 'installerOrigCall')], call gives ['secondaryHash'] |
| `F14c07d5f5adf8d4b` | `php.path_traversal.unlink` | low | Bootstrap/BootstrapUtils.php:322 `$_SERVER['REQUEST_URI']` | Snap/SnapLog.php:55 | result needs [(key from argument 1, 'installerOrigCall')], call gives ['secondaryHash'] |
| `F59eb10fa9e5bbc0d` | `php.path_traversal.unlink` | low | Bootstrap/BootstrapRunner.php:1010 `$_SERVER['REQUEST_URI']` | Snap/SnapLog.php:55 | result needs [(key from argument 1, 'booturl')], call gives ['secondaryHash'] |
| `F5f0d8e613215470d` | `php.path_traversal.unlink` | low | Bootstrap/BootstrapRunner.php:1019 `$_REQUEST['inst_main_url']` | Snap/SnapLog.php:55 | result needs [(key from argument 1, 'originalDupInstallerUrl')], call gives ['secondaryHash'] |
| `Fd56cfd772c475291` | `php.path_traversal.unlink` | low | Bootstrap/BootstrapUtils.php:301 `$_SERVER['HTTP_X_ORIGINAL_HOST']` | Snap/SnapLog.php:55 | result needs [(key from argument 1, 'installerOrigCall')], call gives ['secondaryHash'] |
| `F0fe646b3b6e494b7` | `php.path_traversal.unlink` | low | Bootstrap/BootstrapUtils.php:332 `$_SERVER['QUERY_STRING']` | Database/DatabasePkg.php:1873 | result needs [(key from argument 1, 'installerOrigCall')], call gives ['archive'] |
| `F617bf2082f2a92ec` | `php.path_traversal.unlink` | low | Bootstrap/BootstrapUtils.php:322 `$_SERVER['REQUEST_URI']` | Database/DatabasePkg.php:1873 | result needs [(key from argument 1, 'installerOrigCall')], call gives ['archive'] |
| `Fa91634e3460be042` | `php.path_traversal.unlink` | low | Bootstrap/BootstrapRunner.php:1019 `$_REQUEST['inst_main_url']` | Database/DatabasePkg.php:1873 | result needs [(key from argument 1, 'originalDupInstallerUrl')], call gives ['archive'] |
| `Fbdefd136eda222f3` | `php.path_traversal.unlink` | low | Bootstrap/BootstrapRunner.php:1010 `$_SERVER['REQUEST_URI']` | Database/DatabasePkg.php:1873 | result needs [(key from argument 1, 'booturl')], call gives ['archive'] |
| `Fca34d85da7e9a685` | `php.path_traversal.unlink` | low | Bootstrap/BootstrapUtils.php:301 `$_SERVER['HTTP_X_ORIGINAL_HOST']` | Database/DatabasePkg.php:1873 | result needs [(key from argument 1, 'installerOrigCall')], call gives ['archive'] |
| `F0ad5f0b107438304` | `php.sqli.wpdb_prepare` | medium | Snap/SnapUtil.php:528 `filter_input($type, $var_name, $filter, $options)` | ActivityLog/AbstractLogEvent.php:525 | read of key 'search', stored under 'type'; key 'orderby' was replaced or checked; argument has ('search',), callee uses ('orderby',) |
| `F46099b06a9f5d2a6` | `php.sqli.wpdb_prepare` | medium | Snap/SnapUtil.php:442 `filter_input(INPUT_GET, $variable_name, $filter, $options)` | ActivityLog/AbstractLogEvent.php:525 | read of key 'search', stored under 'type'; key 'orderby' was replaced or checked; argument has ('search',), callee uses ('orderby',) |
| `F47597fd7bf7e8de3` | `php.sqli.wpdb_prepare` | medium | Snap/SnapUtil.php:445 `filter_input(INPUT_POST, $variable_name, $filter, $options)` | ActivityLog/AbstractLogEvent.php:525 | read of key 'search', stored under 'type'; key 'orderby' was replaced or checked; argument has ('search',), callee uses ('orderby',) |
| `F22592391dbe77dfc` | `php.ssrf.wp_remote_get` | low | Controllers/PackagesPageController.php:279 `filter_input_array(INPUT_POST, [ '_storage_ids' => [ 'filter' => FILTER_VALIDATE_INT, 'flags' => FIL` | Package/ClientSideKick.php:452 | result needs [(key from argument 1, 'manual_mode_storage_ids')], call gives ['override_ajax_url'] |
| `F5535053da6da6148` | `php.ssrf.wp_remote_get` | low | Snap/SnapServer.php:321 `getallheaders()` | Package/ClientSideKick.php:452 | result needs [(key from argument 1, 'basic_auth_user')], call gives ['override_ajax_url'] |
| `F9977d5b42f9f4b7f` | `php.ssrf.wp_remote_get` | low | Snap/SnapUtil.php:498 `filter_input($type, $var_name, $filter, $options)` | Package/ClientSideKick.php:452 | result needs [(key from argument 1, 'package_mysqldump_path')], call gives ['override_ajax_url'] |
| `F21707573675f6493` | `php.ssrf.wp_remote_get` | low | Snap/SnapUtil.php:498 `filter_input($type, $var_name, $filter, $options)` | Package/Runner.php:527 | result needs [(key from argument 1, 'package_mysqldump_path')], call gives ['override_ajax_url'] |
| `F81a01663de6c8121` | `php.ssrf.wp_remote_get` | low | Controllers/PackagesPageController.php:279 `filter_input_array(INPUT_POST, [ '_storage_ids' => [ 'filter' => FILTER_VALIDATE_INT, 'flags' => FIL` | Package/Runner.php:527 | result needs [(key from argument 1, 'manual_mode_storage_ids')], call gives ['override_ajax_url'] |
| `F96261034dce78b8f` | `php.ssrf.wp_remote_get` | low | Snap/SnapServer.php:321 `getallheaders()` | Package/Runner.php:527 | result needs [(key from argument 1, 'basic_auth_user')], call gives ['override_ajax_url'] |
| `F01c8c984046f2722` | `php.xss.echo` | low | Bootstrap/BootstrapRunner.php:1010 `$_SERVER['HTTP_HOST']` | view-helpers/class.u.html.php:113 | result needs [(key from argument 1, 'booturl')], call gives ['originalDupInstallerUrl'] |
| `F115290d377dc05da` | `php.xss.echo` | low | Bootstrap/BootstrapRunner.php:1010 `$_SERVER['REQUEST_URI']` | view-helpers/class.u.html.php:113 | result needs [(key from argument 1, 'booturl')], call gives ['originalDupInstallerUrl'] |
| `F20a7f640fcbce0e4` | `php.xss.echo` | low | Bootstrap/BootstrapUtils.php:301 `$_SERVER['HTTP_X_ORIGINAL_HOST']` | view-helpers/class.u.html.php:113 | result needs [(key from argument 1, 'installerOrigCall')], call gives ['originalDupInstallerUrl'] |
| `F338de40802b44286` | `php.xss.echo` | low | Bootstrap/BootstrapUtils.php:332 `$_SERVER['QUERY_STRING']` | view-helpers/class.u.html.php:113 | result needs [(key from argument 1, 'installerOrigCall')], call gives ['originalDupInstallerUrl'] |
| `F4581ae728d0b21e3` | `php.xss.echo` | low | Bootstrap/BootstrapUtils.php:301 `$_SERVER['HTTP_X_ORIGINAL_HOST']` | view-helpers/class.u.html.php:113 | result needs [(key from argument 1, 'installerOrigCall')], call gives ['originalDupInstallerUrl'] |
| `F5e9310b0c36039e1` | `php.xss.echo` | low | Bootstrap/BootstrapRunner.php:1010 `$_SERVER['REQUEST_URI']` | view-helpers/class.u.html.php:113 | result needs [(key from argument 1, 'booturl')], call gives ['originalDupInstallerUrl'] |
| `Fa12ae30c02e99044` | `php.xss.echo` | low | Bootstrap/BootstrapUtils.php:322 `$_SERVER['REQUEST_URI']` | view-helpers/class.u.html.php:113 | result needs [(key from argument 1, 'installerOrigCall')], call gives ['originalDupInstallerUrl'] |
| `Fa19236d1bf98072d` | `php.xss.echo` | low | Bootstrap/BootstrapUtils.php:322 `$_SERVER['REQUEST_URI']` | view-helpers/class.u.html.php:113 | result needs [(key from argument 1, 'installerOrigCall')], call gives ['originalDupInstallerUrl'] |
| `Fa72e4e0cf6a86360` | `php.xss.echo` | low | Bootstrap/BootstrapUtils.php:332 `$_SERVER['QUERY_STRING']` | view-helpers/class.u.html.php:113 | result needs [(key from argument 1, 'installerOrigCall')], call gives ['originalDupInstallerUrl'] |
| `Fbc3cdc1549491822` | `php.xss.echo` | low | Bootstrap/BootstrapUtils.php:303 `$_SERVER['HTTP_HOST']` | view-helpers/class.u.html.php:113 | result needs [(key from argument 1, 'installerOrigCall')], call gives ['originalDupInstallerUrl'] |
| `Fc0ff9e2860682399` | `php.xss.echo` | low | Bootstrap/BootstrapUtils.php:303 `$_SERVER['HTTP_HOST']` | view-helpers/class.u.html.php:113 | result needs [(key from argument 1, 'installerOrigCall')], call gives ['originalDupInstallerUrl'] |
| `Fc7a6e16a198f5ed7` | `php.xss.echo` | low | Bootstrap/BootstrapRunner.php:1010 `$_SERVER['HTTP_HOST']` | view-helpers/class.u.html.php:113 | result needs [(key from argument 1, 'booturl')], call gives ['originalDupInstallerUrl'] |
| `F51f0abc7cf98d5a5` | `php.xss.echo` | low | Bootstrap/BootstrapRunner.php:1010 `$_SERVER['REQUEST_URI']` | boot-error/header.php:14 | result needs [(key from argument 1, 'booturl')], call gives ['originalDupInstallerUrl'] |
| `F716cee4f93bd16fd` | `php.xss.echo` | low | Bootstrap/BootstrapUtils.php:301 `$_SERVER['HTTP_X_ORIGINAL_HOST']` | boot-error/header.php:14 | result needs [(key from argument 1, 'installerOrigCall')], call gives ['originalDupInstallerUrl'] |
| `F99010379d0c4f0fb` | `php.xss.echo` | low | Bootstrap/BootstrapUtils.php:332 `$_SERVER['QUERY_STRING']` | boot-error/header.php:14 | result needs [(key from argument 1, 'installerOrigCall')], call gives ['originalDupInstallerUrl'] |
| `Fcbef3bd259a24ff9` | `php.xss.echo` | low | Bootstrap/BootstrapRunner.php:1010 `$_SERVER['HTTP_HOST']` | boot-error/header.php:14 | result needs [(key from argument 1, 'booturl')], call gives ['originalDupInstallerUrl'] |
| `Fd41c727fba322253` | `php.xss.echo` | low | Bootstrap/BootstrapUtils.php:303 `$_SERVER['HTTP_HOST']` | boot-error/header.php:14 | result needs [(key from argument 1, 'installerOrigCall')], call gives ['originalDupInstallerUrl'] |
| `Ffefb4f608802ac9c` | `php.xss.echo` | low | Bootstrap/BootstrapUtils.php:322 `$_SERVER['REQUEST_URI']` | boot-error/header.php:14 | result needs [(key from argument 1, 'installerOrigCall')], call gives ['originalDupInstallerUrl'] |
| `F2924fe08ef0d56af` | `php.xss.echo` | low | Bootstrap/BootstrapUtils.php:322 `$_SERVER['REQUEST_URI']` | boot-error/header.php:15 | result needs [(key from argument 1, 'installerOrigCall')], call gives ['originalDupInstallerUrl'] |
| `F46088d3ea69178d2` | `php.xss.echo` | low | Bootstrap/BootstrapRunner.php:1010 `$_SERVER['HTTP_HOST']` | boot-error/header.php:15 | result needs [(key from argument 1, 'booturl')], call gives ['originalDupInstallerUrl'] |
| `F6f77e7be633cf354` | `php.xss.echo` | low | Bootstrap/BootstrapUtils.php:332 `$_SERVER['QUERY_STRING']` | boot-error/header.php:15 | result needs [(key from argument 1, 'installerOrigCall')], call gives ['originalDupInstallerUrl'] |
| `F7e620c54ba0aa332` | `php.xss.echo` | low | Bootstrap/BootstrapUtils.php:301 `$_SERVER['HTTP_X_ORIGINAL_HOST']` | boot-error/header.php:15 | result needs [(key from argument 1, 'installerOrigCall')], call gives ['originalDupInstallerUrl'] |
| `Fcded3fc4fd364a3a` | `php.xss.echo` | low | Bootstrap/BootstrapUtils.php:303 `$_SERVER['HTTP_HOST']` | boot-error/header.php:15 | result needs [(key from argument 1, 'installerOrigCall')], call gives ['originalDupInstallerUrl'] |
| `Fe19afcd189911229` | `php.xss.echo` | low | Bootstrap/BootstrapRunner.php:1010 `$_SERVER['REQUEST_URI']` | boot-error/header.php:15 | result needs [(key from argument 1, 'booturl')], call gives ['originalDupInstallerUrl'] |
| `F028b1904cb19a7cb` | `php.xss.echo` | low | Bootstrap/BootstrapUtils.php:301 `$_SERVER['HTTP_X_ORIGINAL_HOST']` | boot-error/header.php:16 | result needs [(key from argument 1, 'installerOrigCall')], call gives ['originalDupInstallerUrl'] |
| `F8b70ebdd7dfe3ace` | `php.xss.echo` | low | Bootstrap/BootstrapUtils.php:332 `$_SERVER['QUERY_STRING']` | boot-error/header.php:16 | result needs [(key from argument 1, 'installerOrigCall')], call gives ['originalDupInstallerUrl'] |
| `Fcceca4d67bf26045` | `php.xss.echo` | low | Bootstrap/BootstrapRunner.php:1010 `$_SERVER['REQUEST_URI']` | boot-error/header.php:16 | result needs [(key from argument 1, 'booturl')], call gives ['originalDupInstallerUrl'] |
| `Fd86a4367bf57fbf7` | `php.xss.echo` | low | Bootstrap/BootstrapUtils.php:322 `$_SERVER['REQUEST_URI']` | boot-error/header.php:16 | result needs [(key from argument 1, 'installerOrigCall')], call gives ['originalDupInstallerUrl'] |
| `Ffc9edc73d24804c9` | `php.xss.echo` | low | Bootstrap/BootstrapUtils.php:303 `$_SERVER['HTTP_HOST']` | boot-error/header.php:16 | result needs [(key from argument 1, 'installerOrigCall')], call gives ['originalDupInstallerUrl'] |
| `Ffd5ce8a0580968cc` | `php.xss.echo` | low | Bootstrap/BootstrapRunner.php:1010 `$_SERVER['HTTP_HOST']` | boot-error/header.php:16 | result needs [(key from argument 1, 'booturl')], call gives ['originalDupInstallerUrl'] |
| `F08a6fa8e611dac6c` | `php.xss.echo` | low | Bootstrap/BootstrapUtils.php:301 `$_SERVER['HTTP_X_ORIGINAL_HOST']` | boot-error/header.php:17 | result needs [(key from argument 1, 'installerOrigCall')], call gives ['originalDupInstallerUrl'] |
| `F6a0a776b7ec52537` | `php.xss.echo` | low | Bootstrap/BootstrapUtils.php:332 `$_SERVER['QUERY_STRING']` | boot-error/header.php:17 | result needs [(key from argument 1, 'installerOrigCall')], call gives ['originalDupInstallerUrl'] |
| `F7942e2977cdec502` | `php.xss.echo` | low | Bootstrap/BootstrapRunner.php:1010 `$_SERVER['REQUEST_URI']` | boot-error/header.php:17 | result needs [(key from argument 1, 'booturl')], call gives ['originalDupInstallerUrl'] |
| `Fd21b4f5ceb77f9fa` | `php.xss.echo` | low | Bootstrap/BootstrapRunner.php:1010 `$_SERVER['HTTP_HOST']` | boot-error/header.php:17 | result needs [(key from argument 1, 'booturl')], call gives ['originalDupInstallerUrl'] |
| `Ff316762500661083` | `php.xss.echo` | low | Bootstrap/BootstrapUtils.php:303 `$_SERVER['HTTP_HOST']` | boot-error/header.php:17 | result needs [(key from argument 1, 'installerOrigCall')], call gives ['originalDupInstallerUrl'] |
| `Ff5f81058a2ab9c11` | `php.xss.echo` | low | Bootstrap/BootstrapUtils.php:322 `$_SERVER['REQUEST_URI']` | boot-error/header.php:17 | result needs [(key from argument 1, 'installerOrigCall')], call gives ['originalDupInstallerUrl'] |
| `F4d1f05747cabcb0c` | `php.xss.echo` | low | Bootstrap/BootstrapUtils.php:332 `$_SERVER['QUERY_STRING']` | boot-error/header.php:18 | result needs [(key from argument 1, 'installerOrigCall')], call gives ['originalDupInstallerUrl'] |
| `F5ed5ed104df2caf3` | `php.xss.echo` | low | Bootstrap/BootstrapUtils.php:322 `$_SERVER['REQUEST_URI']` | boot-error/header.php:18 | result needs [(key from argument 1, 'installerOrigCall')], call gives ['originalDupInstallerUrl'] |
| `F8e036d648fc2f676` | `php.xss.echo` | low | Bootstrap/BootstrapRunner.php:1010 `$_SERVER['REQUEST_URI']` | boot-error/header.php:18 | result needs [(key from argument 1, 'booturl')], call gives ['originalDupInstallerUrl'] |
| `F911b3f9ce1a401c5` | `php.xss.echo` | low | Bootstrap/BootstrapUtils.php:303 `$_SERVER['HTTP_HOST']` | boot-error/header.php:18 | result needs [(key from argument 1, 'installerOrigCall')], call gives ['originalDupInstallerUrl'] |
| `F9e41e75d2919ac2c` | `php.xss.echo` | low | Bootstrap/BootstrapUtils.php:301 `$_SERVER['HTTP_X_ORIGINAL_HOST']` | boot-error/header.php:18 | result needs [(key from argument 1, 'installerOrigCall')], call gives ['originalDupInstallerUrl'] |
| `Fd1d48e4fb5d8006b` | `php.xss.echo` | low | Bootstrap/BootstrapRunner.php:1010 `$_SERVER['HTTP_HOST']` | boot-error/header.php:18 | result needs [(key from argument 1, 'booturl')], call gives ['originalDupInstallerUrl'] |
| `F1528124b3a0941af` | `php.xss.echo` | low | Bootstrap/BootstrapUtils.php:332 `$_SERVER['QUERY_STRING']` | boot-error/header.php:19 | result needs [(key from argument 1, 'installerOrigCall')], call gives ['originalDupInstallerUrl'] |
| `F1639d79ed225f597` | `php.xss.echo` | low | Bootstrap/BootstrapRunner.php:1010 `$_SERVER['HTTP_HOST']` | boot-error/header.php:19 | result needs [(key from argument 1, 'booturl')], call gives ['originalDupInstallerUrl'] |
| `F237d8ed4098ccb2d` | `php.xss.echo` | low | Bootstrap/BootstrapUtils.php:303 `$_SERVER['HTTP_HOST']` | boot-error/header.php:19 | result needs [(key from argument 1, 'installerOrigCall')], call gives ['originalDupInstallerUrl'] |
| `F727c2a18e5817719` | `php.xss.echo` | low | Bootstrap/BootstrapUtils.php:322 `$_SERVER['REQUEST_URI']` | boot-error/header.php:19 | result needs [(key from argument 1, 'installerOrigCall')], call gives ['originalDupInstallerUrl'] |
| `Fe9402a83c5226cc9` | `php.xss.echo` | low | Bootstrap/BootstrapRunner.php:1010 `$_SERVER['REQUEST_URI']` | boot-error/header.php:19 | result needs [(key from argument 1, 'booturl')], call gives ['originalDupInstallerUrl'] |
| `Ff6118a4da89f9119` | `php.xss.echo` | low | Bootstrap/BootstrapUtils.php:301 `$_SERVER['HTTP_X_ORIGINAL_HOST']` | boot-error/header.php:19 | result needs [(key from argument 1, 'installerOrigCall')], call gives ['originalDupInstallerUrl'] |
| `F23734b8d2dea660c` | `php.xss.echo` | low | Bootstrap/BootstrapUtils.php:322 `$_SERVER['REQUEST_URI']` | head/css-scripts.php:26 | result needs [(key from argument 1, 'installerOrigCall')], call gives ['originalDupInstallerUrl'] |
| `F8762b60b4a54cc2b` | `php.xss.echo` | low | Bootstrap/BootstrapUtils.php:301 `$_SERVER['HTTP_X_ORIGINAL_HOST']` | head/css-scripts.php:26 | result needs [(key from argument 1, 'installerOrigCall')], call gives ['originalDupInstallerUrl'] |
| `Fd334706c328e663a` | `php.xss.echo` | low | Bootstrap/BootstrapUtils.php:332 `$_SERVER['QUERY_STRING']` | head/css-scripts.php:26 | result needs [(key from argument 1, 'installerOrigCall')], call gives ['originalDupInstallerUrl'] |
| `Fde7523895d6acf5d` | `php.xss.echo` | low | Bootstrap/BootstrapRunner.php:1010 `$_SERVER['REQUEST_URI']` | head/css-scripts.php:26 | result needs [(key from argument 1, 'booturl')], call gives ['originalDupInstallerUrl'] |
| `Ff196961a5aeff2ad` | `php.xss.echo` | low | Bootstrap/BootstrapUtils.php:303 `$_SERVER['HTTP_HOST']` | head/css-scripts.php:26 | result needs [(key from argument 1, 'installerOrigCall')], call gives ['originalDupInstallerUrl'] |
| `Ffee3f04e8dfed7ec` | `php.xss.echo` | low | Bootstrap/BootstrapRunner.php:1010 `$_SERVER['HTTP_HOST']` | head/css-scripts.php:26 | result needs [(key from argument 1, 'booturl')], call gives ['originalDupInstallerUrl'] |
| `F02e939fc96110feb` | `php.xss.echo` | low | Bootstrap/BootstrapUtils.php:332 `$_SERVER['QUERY_STRING']` | head/css-scripts.php:34 | result needs [(key from argument 1, 'installerOrigCall')], call gives ['originalDupInstallerUrl'] |
| `F1b59a33da430b23d` | `php.xss.echo` | low | Bootstrap/BootstrapRunner.php:1010 `$_SERVER['HTTP_HOST']` | head/css-scripts.php:34 | result needs [(key from argument 1, 'booturl')], call gives ['originalDupInstallerUrl'] |
| `F33ae4bdee0f8efcc` | `php.xss.echo` | low | Bootstrap/BootstrapRunner.php:1010 `$_SERVER['REQUEST_URI']` | head/css-scripts.php:34 | result needs [(key from argument 1, 'booturl')], call gives ['originalDupInstallerUrl'] |
| `F36e0c86a567acd6d` | `php.xss.echo` | low | Bootstrap/BootstrapUtils.php:322 `$_SERVER['REQUEST_URI']` | head/css-scripts.php:34 | result needs [(key from argument 1, 'installerOrigCall')], call gives ['originalDupInstallerUrl'] |
| `Fb4d9de277b833d2c` | `php.xss.echo` | low | Bootstrap/BootstrapUtils.php:303 `$_SERVER['HTTP_HOST']` | head/css-scripts.php:34 | result needs [(key from argument 1, 'installerOrigCall')], call gives ['originalDupInstallerUrl'] |
| `Fc18f39c87912f0cd` | `php.xss.echo` | low | Bootstrap/BootstrapUtils.php:301 `$_SERVER['HTTP_X_ORIGINAL_HOST']` | head/css-scripts.php:34 | result needs [(key from argument 1, 'installerOrigCall')], call gives ['originalDupInstallerUrl'] |
| `F09130c1b5c5b522f` | `php.xss.echo` | low | Bootstrap/BootstrapRunner.php:1010 `$_SERVER['HTTP_HOST']` | head/meta.php:14 | result needs [(key from argument 1, 'booturl')], call gives ['originalDupInstallerUrl'] |
| `F0ee5a60d8806e373` | `php.xss.echo` | low | Bootstrap/BootstrapUtils.php:303 `$_SERVER['HTTP_HOST']` | head/meta.php:14 | result needs [(key from argument 1, 'installerOrigCall')], call gives ['originalDupInstallerUrl'] |
| `F6a345ddae2d525c3` | `php.xss.echo` | low | Bootstrap/BootstrapRunner.php:1010 `$_SERVER['REQUEST_URI']` | head/meta.php:14 | result needs [(key from argument 1, 'booturl')], call gives ['originalDupInstallerUrl'] |
| `F9d7ad57898f20617` | `php.xss.echo` | low | Bootstrap/BootstrapUtils.php:332 `$_SERVER['QUERY_STRING']` | head/meta.php:14 | result needs [(key from argument 1, 'installerOrigCall')], call gives ['originalDupInstallerUrl'] |
| `Fa145e92f8dd7350d` | `php.xss.echo` | low | Bootstrap/BootstrapUtils.php:322 `$_SERVER['REQUEST_URI']` | head/meta.php:14 | result needs [(key from argument 1, 'installerOrigCall')], call gives ['originalDupInstallerUrl'] |
| `Fdbbdfd6976b3be07` | `php.xss.echo` | low | Bootstrap/BootstrapUtils.php:301 `$_SERVER['HTTP_X_ORIGINAL_HOST']` | head/meta.php:14 | result needs [(key from argument 1, 'installerOrigCall')], call gives ['originalDupInstallerUrl'] |
| `F2ebe2590c5c74b47` | `php.xss.echo` | low | Bootstrap/BootstrapRunner.php:1010 `$_SERVER['HTTP_HOST']` | head/meta.php:15 | result needs [(key from argument 1, 'booturl')], call gives ['originalDupInstallerUrl'] |
| `F3fbe6150b1c50201` | `php.xss.echo` | low | Bootstrap/BootstrapUtils.php:322 `$_SERVER['REQUEST_URI']` | head/meta.php:15 | result needs [(key from argument 1, 'installerOrigCall')], call gives ['originalDupInstallerUrl'] |
| `F4899de261a306d1d` | `php.xss.echo` | low | Bootstrap/BootstrapUtils.php:332 `$_SERVER['QUERY_STRING']` | head/meta.php:15 | result needs [(key from argument 1, 'installerOrigCall')], call gives ['originalDupInstallerUrl'] |
| `Fb460bb9d1d265b65` | `php.xss.echo` | low | Bootstrap/BootstrapUtils.php:301 `$_SERVER['HTTP_X_ORIGINAL_HOST']` | head/meta.php:15 | result needs [(key from argument 1, 'installerOrigCall')], call gives ['originalDupInstallerUrl'] |
| `Fbcab19013c5514a7` | `php.xss.echo` | low | Bootstrap/BootstrapUtils.php:303 `$_SERVER['HTTP_HOST']` | head/meta.php:15 | result needs [(key from argument 1, 'installerOrigCall')], call gives ['originalDupInstallerUrl'] |
| `Fbe4a200f09efdee0` | `php.xss.echo` | low | Bootstrap/BootstrapRunner.php:1010 `$_SERVER['REQUEST_URI']` | head/meta.php:15 | result needs [(key from argument 1, 'booturl')], call gives ['originalDupInstallerUrl'] |
| `F1ba21317426c5f8f` | `php.xss.echo` | low | Bootstrap/BootstrapRunner.php:1010 `$_SERVER['HTTP_HOST']` | head/meta.php:16 | result needs [(key from argument 1, 'booturl')], call gives ['originalDupInstallerUrl'] |
| `F4d0730e8858c345a` | `php.xss.echo` | low | Bootstrap/BootstrapUtils.php:322 `$_SERVER['REQUEST_URI']` | head/meta.php:16 | result needs [(key from argument 1, 'installerOrigCall')], call gives ['originalDupInstallerUrl'] |
| `F514506b00a67379b` | `php.xss.echo` | low | Bootstrap/BootstrapUtils.php:303 `$_SERVER['HTTP_HOST']` | head/meta.php:16 | result needs [(key from argument 1, 'installerOrigCall')], call gives ['originalDupInstallerUrl'] |
| `F59a99e2ac254538f` | `php.xss.echo` | low | Bootstrap/BootstrapUtils.php:332 `$_SERVER['QUERY_STRING']` | head/meta.php:16 | result needs [(key from argument 1, 'installerOrigCall')], call gives ['originalDupInstallerUrl'] |
| `F5f53458eda150e2a` | `php.xss.echo` | low | Bootstrap/BootstrapRunner.php:1010 `$_SERVER['REQUEST_URI']` | head/meta.php:16 | result needs [(key from argument 1, 'booturl')], call gives ['originalDupInstallerUrl'] |
| `Ff9ada295e071e7a1` | `php.xss.echo` | low | Bootstrap/BootstrapUtils.php:301 `$_SERVER['HTTP_X_ORIGINAL_HOST']` | head/meta.php:16 | result needs [(key from argument 1, 'installerOrigCall')], call gives ['originalDupInstallerUrl'] |
| `F1e5fde39e09417ab` | `php.xss.echo` | low | Bootstrap/BootstrapRunner.php:1010 `$_SERVER['REQUEST_URI']` | head/meta.php:17 | result needs [(key from argument 1, 'booturl')], call gives ['originalDupInstallerUrl'] |
| `F653440d98a468408` | `php.xss.echo` | low | Bootstrap/BootstrapUtils.php:332 `$_SERVER['QUERY_STRING']` | head/meta.php:17 | result needs [(key from argument 1, 'installerOrigCall')], call gives ['originalDupInstallerUrl'] |
| `F970e68f7655ef662` | `php.xss.echo` | low | Bootstrap/BootstrapUtils.php:322 `$_SERVER['REQUEST_URI']` | head/meta.php:17 | result needs [(key from argument 1, 'installerOrigCall')], call gives ['originalDupInstallerUrl'] |
| `Fa2e85efb90bf5b5a` | `php.xss.echo` | low | Bootstrap/BootstrapUtils.php:301 `$_SERVER['HTTP_X_ORIGINAL_HOST']` | head/meta.php:17 | result needs [(key from argument 1, 'installerOrigCall')], call gives ['originalDupInstallerUrl'] |
| `Fef62c588b6e1779c` | `php.xss.echo` | low | Bootstrap/BootstrapUtils.php:303 `$_SERVER['HTTP_HOST']` | head/meta.php:17 | result needs [(key from argument 1, 'installerOrigCall')], call gives ['originalDupInstallerUrl'] |
| `Ff013aebd59fd48cf` | `php.xss.echo` | low | Bootstrap/BootstrapRunner.php:1010 `$_SERVER['HTTP_HOST']` | head/meta.php:17 | result needs [(key from argument 1, 'booturl')], call gives ['originalDupInstallerUrl'] |
| `F30a46e49efbd377c` | `php.xss.echo` | low | Bootstrap/BootstrapUtils.php:332 `$_SERVER['QUERY_STRING']` | head/meta.php:18 | result needs [(key from argument 1, 'installerOrigCall')], call gives ['originalDupInstallerUrl'] |
| `F85ebc604fdc68f09` | `php.xss.echo` | low | Bootstrap/BootstrapUtils.php:301 `$_SERVER['HTTP_X_ORIGINAL_HOST']` | head/meta.php:18 | result needs [(key from argument 1, 'installerOrigCall')], call gives ['originalDupInstallerUrl'] |
| `Fbee9303b8ed27388` | `php.xss.echo` | low | Bootstrap/BootstrapRunner.php:1010 `$_SERVER['REQUEST_URI']` | head/meta.php:18 | result needs [(key from argument 1, 'booturl')], call gives ['originalDupInstallerUrl'] |
| `Fcb165c4f3efa4454` | `php.xss.echo` | low | Bootstrap/BootstrapUtils.php:322 `$_SERVER['REQUEST_URI']` | head/meta.php:18 | result needs [(key from argument 1, 'installerOrigCall')], call gives ['originalDupInstallerUrl'] |
| `Ff15cdb3c4c8b37cb` | `php.xss.echo` | low | Bootstrap/BootstrapUtils.php:303 `$_SERVER['HTTP_HOST']` | head/meta.php:18 | result needs [(key from argument 1, 'installerOrigCall')], call gives ['originalDupInstallerUrl'] |
| `Ff99fb976bbcaeca6` | `php.xss.echo` | low | Bootstrap/BootstrapRunner.php:1010 `$_SERVER['HTTP_HOST']` | head/meta.php:18 | result needs [(key from argument 1, 'booturl')], call gives ['originalDupInstallerUrl'] |
| `F18162880b6ef3505` | `php.xss.echo` | low | Bootstrap/BootstrapUtils.php:332 `$_SERVER['QUERY_STRING']` | head/meta.php:19 | result needs [(key from argument 1, 'installerOrigCall')], call gives ['originalDupInstallerUrl'] |
| `F31e30336f1565725` | `php.xss.echo` | low | Bootstrap/BootstrapRunner.php:1010 `$_SERVER['HTTP_HOST']` | head/meta.php:19 | result needs [(key from argument 1, 'booturl')], call gives ['originalDupInstallerUrl'] |
| `F5a85d9c02dc0c69c` | `php.xss.echo` | low | Bootstrap/BootstrapUtils.php:303 `$_SERVER['HTTP_HOST']` | head/meta.php:19 | result needs [(key from argument 1, 'installerOrigCall')], call gives ['originalDupInstallerUrl'] |
| `F6b49c2c1a3f3c3e6` | `php.xss.echo` | low | Bootstrap/BootstrapRunner.php:1010 `$_SERVER['REQUEST_URI']` | head/meta.php:19 | result needs [(key from argument 1, 'booturl')], call gives ['originalDupInstallerUrl'] |
| `F84b9b1f68b16eedf` | `php.xss.echo` | low | Bootstrap/BootstrapUtils.php:301 `$_SERVER['HTTP_X_ORIGINAL_HOST']` | head/meta.php:19 | result needs [(key from argument 1, 'installerOrigCall')], call gives ['originalDupInstallerUrl'] |
| `Fe5d411098789b647` | `php.xss.echo` | low | Bootstrap/BootstrapUtils.php:322 `$_SERVER['REQUEST_URI']` | head/meta.php:19 | result needs [(key from argument 1, 'installerOrigCall')], call gives ['originalDupInstallerUrl'] |
| `F064366d32e37458d` | `php.xss.echo` | low | Bootstrap/BootstrapUtils.php:322 `$_SERVER['REQUEST_URI']` | steps/security.php:84 | result needs [(key from argument 1, 'installerOrigCall')], call gives ['archive']; read of key 'packageHash', stored under 'name' |
| `F392bbcf974ebe781` | `php.xss.echo` | low | Bootstrap/BootstrapUtils.php:332 `$_SERVER['QUERY_STRING']` | steps/security.php:84 | result needs [(key from argument 1, 'installerOrigCall')], call gives ['archive']; read of key 'packageHash', stored under 'name' |
| `F7a98d4f53b874fc1` | `php.xss.echo` | low | Bootstrap/BootstrapRunner.php:1010 `$_SERVER['HTTP_HOST']` | steps/security.php:84 | result needs [(key from argument 1, 'booturl')], call gives ['archive']; read of key 'packageHash', stored under 'name' |
| `F92a188027ec2613e` | `php.xss.echo` | low | Bootstrap/BootstrapUtils.php:303 `$_SERVER['HTTP_HOST']` | steps/security.php:84 | result needs [(key from argument 1, 'installerOrigCall')], call gives ['archive']; read of key 'packageHash', stored under 'name' |
| `Fa17f8b7629c19528` | `php.xss.echo` | low | Bootstrap/BootstrapRunner.php:1010 `$_SERVER['REQUEST_URI']` | steps/security.php:84 | result needs [(key from argument 1, 'booturl')], call gives ['archive']; read of key 'packageHash', stored under 'name' |
| `Fb02adcfbeaf9fafd` | `php.xss.echo` | low | Bootstrap/BootstrapUtils.php:301 `$_SERVER['HTTP_X_ORIGINAL_HOST']` | steps/security.php:84 | result needs [(key from argument 1, 'installerOrigCall')], call gives ['archive']; read of key 'packageHash', stored under 'name' |
| `Fd0fa3c7705384e1a` | `php.xss.echo` | low | Bootstrap/BootstrapRunner.php:1019 `$_REQUEST['inst_main_url']` | steps/security.php:84 | result needs [(key from argument 1, 'originalDupInstallerUrl')], call gives ['archive']; read of key 'packageHash', stored under 'name' |
| `F1b0da2b0a206a892` | `php.xss.echo` | low | Bootstrap/BootstrapUtils.php:332 `$_SERVER['QUERY_STRING']` | step1-parts/basic-step1-setup.php:214 | result needs [(key from argument 1, 'installerOrigCall')], call gives ['archive']; read of key 'packageHash', stored under 'name' |
| `F29998b750cd98b1f` | `php.xss.echo` | low | Bootstrap/BootstrapUtils.php:301 `$_SERVER['HTTP_X_ORIGINAL_HOST']` | step1-parts/basic-step1-setup.php:214 | result needs [(key from argument 1, 'installerOrigCall')], call gives ['archive']; read of key 'packageHash', stored under 'name' |
| `F66861c289fc4a249` | `php.xss.echo` | low | Bootstrap/BootstrapRunner.php:1010 `$_SERVER['HTTP_HOST']` | step1-parts/basic-step1-setup.php:214 | result needs [(key from argument 1, 'booturl')], call gives ['archive']; read of key 'packageHash', stored under 'name' |
| `F668aab3600827fbd` | `php.xss.echo` | low | Bootstrap/BootstrapUtils.php:303 `$_SERVER['HTTP_HOST']` | step1-parts/basic-step1-setup.php:214 | result needs [(key from argument 1, 'installerOrigCall')], call gives ['archive']; read of key 'packageHash', stored under 'name' |
| `F89436dce64645fb5` | `php.xss.echo` | low | Bootstrap/BootstrapUtils.php:322 `$_SERVER['REQUEST_URI']` | step1-parts/basic-step1-setup.php:214 | result needs [(key from argument 1, 'installerOrigCall')], call gives ['archive']; read of key 'packageHash', stored under 'name' |
| `Fd1fb6749ba4850ec` | `php.xss.echo` | low | Bootstrap/BootstrapRunner.php:1010 `$_SERVER['REQUEST_URI']` | step1-parts/basic-step1-setup.php:214 | result needs [(key from argument 1, 'booturl')], call gives ['archive']; read of key 'packageHash', stored under 'name' |
| `Fefe4ea158cbe4064` | `php.xss.echo` | low | Bootstrap/BootstrapRunner.php:1019 `$_REQUEST['inst_main_url']` | step1-parts/basic-step1-setup.php:214 | result needs [(key from argument 1, 'originalDupInstallerUrl')], call gives ['archive']; read of key 'packageHash', stored under 'name' |
| `F6ff74360983bba40` | `php.xss.echo` | low | Bootstrap/BootstrapUtils.php:322 `$_SERVER['REQUEST_URI']` | tests/manual-extraction.php:21 | result needs [(key from argument 1, 'installerOrigCall')], call gives ['archive']; read of key 'packageHash', stored under 'name' |
| `F84128b0770b28640` | `php.xss.echo` | low | Bootstrap/BootstrapUtils.php:303 `$_SERVER['HTTP_HOST']` | tests/manual-extraction.php:21 | result needs [(key from argument 1, 'installerOrigCall')], call gives ['archive']; read of key 'packageHash', stored under 'name' |
| `F853efb1b76c53450` | `php.xss.echo` | low | Bootstrap/BootstrapRunner.php:1010 `$_SERVER['REQUEST_URI']` | tests/manual-extraction.php:21 | result needs [(key from argument 1, 'booturl')], call gives ['archive']; read of key 'packageHash', stored under 'name' |
| `F8711435ec713f333` | `php.xss.echo` | low | Bootstrap/BootstrapRunner.php:1010 `$_SERVER['HTTP_HOST']` | tests/manual-extraction.php:21 | result needs [(key from argument 1, 'booturl')], call gives ['archive']; read of key 'packageHash', stored under 'name' |
| `F9bab2245c66f0f9c` | `php.xss.echo` | low | Bootstrap/BootstrapRunner.php:1019 `$_REQUEST['inst_main_url']` | tests/manual-extraction.php:21 | result needs [(key from argument 1, 'originalDupInstallerUrl')], call gives ['archive']; read of key 'packageHash', stored under 'name' |
| `Fc9a6b77f532c1601` | `php.xss.echo` | low | Bootstrap/BootstrapUtils.php:332 `$_SERVER['QUERY_STRING']` | tests/manual-extraction.php:21 | result needs [(key from argument 1, 'installerOrigCall')], call gives ['archive']; read of key 'packageHash', stored under 'name' |
| `Fdb496f7249a74372` | `php.xss.echo` | low | Bootstrap/BootstrapUtils.php:301 `$_SERVER['HTTP_X_ORIGINAL_HOST']` | tests/manual-extraction.php:21 | result needs [(key from argument 1, 'installerOrigCall')], call gives ['archive']; read of key 'packageHash', stored under 'name' |
| `F1c809d07a98508cd` | `php.xss.echo` | low | Bootstrap/BootstrapRunner.php:1010 `$_SERVER['HTTP_HOST']` | tests/manual-extraction.php:23 | result needs [(key from argument 1, 'booturl')], call gives ['archive']; read of key 'packageHash', stored under 'name' |
| `F2512a7bf7010f86c` | `php.xss.echo` | low | Bootstrap/BootstrapUtils.php:303 `$_SERVER['HTTP_HOST']` | tests/manual-extraction.php:23 | result needs [(key from argument 1, 'installerOrigCall')], call gives ['archive']; read of key 'packageHash', stored under 'name' |
| `F31e80bd62dde022e` | `php.xss.echo` | low | Bootstrap/BootstrapRunner.php:1010 `$_SERVER['REQUEST_URI']` | tests/manual-extraction.php:23 | result needs [(key from argument 1, 'booturl')], call gives ['archive']; read of key 'packageHash', stored under 'name' |
| `F8ca8f29a4e8e22c0` | `php.xss.echo` | low | Bootstrap/BootstrapUtils.php:301 `$_SERVER['HTTP_X_ORIGINAL_HOST']` | tests/manual-extraction.php:23 | result needs [(key from argument 1, 'installerOrigCall')], call gives ['archive']; read of key 'packageHash', stored under 'name' |
| `Fbd23bd3d6ccea575` | `php.xss.echo` | low | Bootstrap/BootstrapUtils.php:322 `$_SERVER['REQUEST_URI']` | tests/manual-extraction.php:23 | result needs [(key from argument 1, 'installerOrigCall')], call gives ['archive']; read of key 'packageHash', stored under 'name' |
| `Fe57ab7a3c1410a94` | `php.xss.echo` | low | Bootstrap/BootstrapRunner.php:1019 `$_REQUEST['inst_main_url']` | tests/manual-extraction.php:23 | result needs [(key from argument 1, 'originalDupInstallerUrl')], call gives ['archive']; read of key 'packageHash', stored under 'name' |
| `Ff06aa4fb93b00156` | `php.xss.echo` | low | Bootstrap/BootstrapUtils.php:332 `$_SERVER['QUERY_STRING']` | tests/manual-extraction.php:23 | result needs [(key from argument 1, 'installerOrigCall')], call gives ['archive']; read of key 'packageHash', stored under 'name' |
| `F82793f1594f1eba3` | `php.xss.echo` | low | Snap/SnapUtil.php:739 `filter_input_array($type, $definition, $add_empty)` | Views/AdminNotices.php:671 | result needs [(key from argument 1, 'currentLevelSlugs')], call gives ['error_message']; element (any key,) used as text |
| `Fe90672011fc13543` | `php.xss.echo` | low | Snap/SnapUtil.php:739 `filter_input_array($type, $definition, $add_empty)` | Notifications/single-message.php:32 | result needs [(key from argument 1, 'currentLevelSlugs')], call gives ['content']; element (any key,) used as text |
| `F64f5ad8802a279c0` | `php.xss.echo` | low | Snap/SnapUtil.php:739 `filter_input_array($type, $definition, $add_empty)` | migration/almost-complete.php:65 | result needs [(key from argument 1, 'currentLevelSlugs')], call gives ['bottomMessageHtml']; element (any key,) used as text |
| `F5a1cf9f9505ed252` | `php.xss.echo` | low | Snap/SnapUtil.php:739 `filter_input_array($type, $definition, $add_empty)` | migration/migration-message.php:67 | result needs [(key from argument 1, 'currentLevelSlugs')], call gives ['cleanupReport'] |
| `Fb225a81305d3d834` | `php.xss.echo` | low | Snap/SnapUtil.php:739 `filter_input_array($type, $definition, $add_empty)` | migration/migration-message.php:106 | result needs [(key from argument 1, 'currentLevelSlugs')], call gives ['bottomMessageHtml']; element (any key,) used as text |
| `F0f35c90bdf750570` | `php.xss.echo` | low | Snap/SnapUtil.php:739 `filter_input_array($type, $definition, $add_empty)` | parts/tabs_menu_l2.php:49 | result needs [(key from argument 1, 'currentLevelSlugs')], call gives ['menuItemsL2'] |
| `Faaf6683b47b6b277` | `php.xss.echo` | low | Snap/SnapUtil.php:739 `filter_input_array($type, $definition, $add_empty)` | parts/tabs_menu_l2.php:61 | result needs [(key from argument 1, 'currentLevelSlugs')], call gives ['menuItemsL2'] |

## `easy-code-manager.10.58` (29)

| Finding ID | Rule | Confidence | Source | Sink | Reason |
|---|---|---|---|---|---|
| `F1e27e252bbc0ea25` | `php.code_injection.eval` | medium | Handlers/AdminMenuHandler.php:921 `$_REQUEST` | Services/PhpValidator.php:298 | argument has ('reactivate',), callee uses ('code',) |
| `F47545028fbab3566` | `php.code_injection.eval` | low | Controllers/SnippetsController.php:185 `$request->get_param($param)` | Services/PhpValidator.php:298 | argument has ('file_name',), callee uses ('code',) |
| `F520646a260822cf8` | `php.code_injection.eval` | medium | Handlers/AdminMenuHandler.php:912 `$_REQUEST` | Services/PhpValidator.php:298 | argument has ('file_name',), callee uses ('code',) |
| `F5db1cc8f7dd49aab` | `php.code_injection.eval` | low | Controllers/SnippetsController.php:247 `$request->get_param('reactivate')` | Services/PhpValidator.php:298 | argument has ('reactivate',), callee uses ('code',) |
| `F1838def14c9b7b9e` | `php.path_traversal.file_put_contents` | low | Controllers/SnippetsController.php:394 `$request->get_param('meta')` | Helpers/Helper.php:179 | argument has ('code',), callee uses ('file_name',) |
| `F18e54cd07341433c` | `php.path_traversal.file_put_contents` | low | Controllers/SnippetsController.php:418 `$request->get_param('code')` | Helpers/Helper.php:179 | argument has ('code',), callee uses ('file_name',) |
| `F224dc76c110f6bf6` | `php.path_traversal.file_put_contents` | medium | Handlers/AdminMenuHandler.php:895 `$_REQUEST` | Helpers/Helper.php:179 | argument has ('meta',) minus [('code',)], callee uses ('file_name',) |
| `F293643e73f56f4cf` | `php.path_traversal.file_put_contents` | low | Controllers/SnippetsController.php:247 `$request->get_param('reactivate')` | Helpers/Helper.php:179 | argument has ('reactivate',), callee uses ('file_name',) |
| `F7ad181b40d498cd2` | `php.path_traversal.file_put_contents` | medium | Handlers/AdminMenuHandler.php:921 `$_REQUEST` | Helpers/Helper.php:179 | argument has ('reactivate',), callee uses ('file_name',) |
| `F008f6297e116ede4` | `php.path_traversal.file_put_contents` | low | Controllers/SnippetsController.php:247 `$request->get_param('reactivate')` | Helpers/Helper.php:201 | argument has ('reactivate',), callee uses ('file_name',) |
| `F8eaedc841ecff66d` | `php.path_traversal.file_put_contents` | medium | Handlers/AdminMenuHandler.php:895 `$_REQUEST` | Helpers/Helper.php:201 | argument has ('meta',) minus [('code',)], callee uses ('file_name',) |
| `F9719cab616d92cc7` | `php.path_traversal.file_put_contents` | low | Controllers/SnippetsController.php:418 `$request->get_param('code')` | Helpers/Helper.php:201 | argument has ('code',), callee uses ('file_name',) |
| `Fa382aef384405672` | `php.path_traversal.file_put_contents` | low | Controllers/SnippetsController.php:394 `$request->get_param('meta')` | Helpers/Helper.php:201 | argument has ('code',), callee uses ('file_name',) |
| `Fb4f217dab5e53931` | `php.path_traversal.file_put_contents` | medium | Handlers/AdminMenuHandler.php:921 `$_REQUEST` | Helpers/Helper.php:201 | argument has ('reactivate',), callee uses ('file_name',) |
| `F50b04c4268b7a24a` | `php.path_traversal.rename` | low | Controllers/SnippetsController.php:394 `$request->get_param('meta')` | Helpers/Helper.php:199 | argument has ('code',), callee uses ('file_name',) |
| `F74d98d51552b4326` | `php.path_traversal.rename` | medium | Handlers/AdminMenuHandler.php:895 `$_REQUEST` | Helpers/Helper.php:199 | argument has ('meta',) minus [('code',)], callee uses ('file_name',) |
| `F921e04d424b53d48` | `php.path_traversal.rename` | low | Controllers/SnippetsController.php:247 `$request->get_param('reactivate')` | Helpers/Helper.php:199 | argument has ('reactivate',), callee uses ('file_name',) |
| `F9bce67fb02a4fbe2` | `php.path_traversal.rename` | medium | Handlers/AdminMenuHandler.php:921 `$_REQUEST` | Helpers/Helper.php:199 | argument has ('reactivate',), callee uses ('file_name',) |
| `Fb305854becbee14e` | `php.path_traversal.rename` | low | Controllers/SnippetsController.php:418 `$request->get_param('code')` | Helpers/Helper.php:199 | argument has ('code',), callee uses ('file_name',) |
| `F5ec38c63fb5aa22f` | `php.path_traversal.unlink` | low | Controllers/SnippetsController.php:247 `$request->get_param('reactivate')` | Helpers/Helper.php:196 | argument has ('reactivate',), callee uses ('file_name',) |
| `F7a886af2e1300a72` | `php.path_traversal.unlink` | low | Controllers/SnippetsController.php:418 `$request->get_param('code')` | Helpers/Helper.php:196 | argument has ('code',), callee uses ('file_name',) |
| `F8845bef0df06e71a` | `php.path_traversal.unlink` | low | Controllers/SnippetsController.php:394 `$request->get_param('meta')` | Helpers/Helper.php:196 | argument has ('code',), callee uses ('file_name',) |
| `Fcca49f3c08ca56b4` | `php.path_traversal.unlink` | medium | Handlers/AdminMenuHandler.php:895 `$_REQUEST` | Helpers/Helper.php:196 | argument has ('meta',) minus [('code',)], callee uses ('file_name',) |
| `Ff8fbf6d2af072fad` | `php.path_traversal.unlink` | medium | Handlers/AdminMenuHandler.php:921 `$_REQUEST` | Helpers/Helper.php:196 | argument has ('reactivate',), callee uses ('file_name',) |
| `F1525fb39105b83dc` | `php.path_traversal.unlink` | low | Controllers/SnippetsController.php:247 `$request->get_param('reactivate')` | Model/Snippet.php:564 | argument has ('reactivate',), callee uses ('file_name',) |
| `F9228b5da985201f2` | `php.path_traversal.unlink` | medium | Handlers/AdminMenuHandler.php:895 `$_REQUEST` | Model/Snippet.php:564 | argument has ('meta',) minus [('code',)], callee uses ('file_name',) |
| `Fc7345ca7ea6979aa` | `php.path_traversal.unlink` | low | Controllers/SnippetsController.php:418 `$request->get_param('code')` | Model/Snippet.php:564 | argument has ('code',), callee uses ('file_name',) |
| `Fe9010f439be1956d` | `php.path_traversal.unlink` | medium | Handlers/AdminMenuHandler.php:921 `$_REQUEST` | Model/Snippet.php:564 | argument has ('reactivate',), callee uses ('file_name',) |
| `Ff81b46d07d64f7ea` | `php.path_traversal.unlink` | low | Controllers/SnippetsController.php:394 `$request->get_param('meta')` | Model/Snippet.php:564 | argument has ('code',), callee uses ('file_name',) |

## `hash-form.1.5.2` (5)

| Finding ID | Rule | Confidence | Source | Sink | Reason |
|---|---|---|---|---|---|
| `F5b3be135227cfd10` | `php.sqli.wpdb_get_var` | medium | includes/HashFormHelper.php:63 `$_GET[$param]` | includes/HashFormEntryListing.php:343 | read of key 'join', stored under 'params'; element (any key,) used as text |
| `Fcf06b560919bf71c` | `php.sqli.wpdb_prepare` | medium | includes/HashFormHelper.php:63 `$_GET[$param]` | includes/HashFormEntryListing.php:342 | read of key 'join', stored under 'params'; element (any key,) used as text |
| `Ffbb0fbdf893e2ec7` | `php.sqli.wpdb_prepare` | medium | includes/HashFormHelper.php:63 `$_GET[$param]` | includes/HashFormEntryListing.php:370 | read of key 'join', stored under 'params'; element (any key,) used as text |
| `F695db6102f44d0cb` | `php.sqli.wpdb_prepare` | medium | includes/HashFormHelper.php:63 `$_GET[$param]` | includes/HashFormListing.php:231 | read of key 'where', stored under 'params'; element ('0',) used as text |
| `F6192244a6283f38e` | `php.sqli.wpdb_prepare` | medium | includes/HashFormHelper.php:63 `$_GET[$param]` | includes/HashFormListing.php:252 | read of key 'where', stored under 'params'; element ('0',) used as text |

## `kiwi-social-share.2.0.10` (64)

| Finding ID | Rule | Confidence | Source | Sink | Reason |
|---|---|---|---|---|---|
| `F249036b64a02d8e7` | `php.code_injection.call_user_func` | medium | includes/CMB2.php:983 `$_REQUEST['user_id']` | includes/CMB2_Field.php:1082 | argument has ('object_id',), callee uses ('field_args',) minus [('_id',), ('_name',), ('has_supporting_data',), ('inline',), ('repeatable',)] |
| `F38d1abfe3c48b21c` | `php.code_injection.call_user_func` | medium | includes/CMB2.php:988 `$_REQUEST['c']` | includes/CMB2_Field.php:1082 | argument has ('object_id',), callee uses ('field_args',) minus [('_id',), ('_name',), ('has_supporting_data',), ('inline',), ('repeatable',)] |
| `F4a765559f2aa899c` | `php.code_injection.call_user_func` | medium | includes/CMB2.php:1174 `$_POST['action']` | includes/CMB2_Field.php:1082 | argument has ('object_id',), callee uses ('field_args',) minus [('_id',), ('_name',), ('has_supporting_data',), ('inline',), ('repeatable',)] |
| `Fc00eac86fbf7686a` | `php.code_injection.call_user_func` | low | includes/CMB2_hookup.php:601 `$_REQUEST['user_id']` | includes/CMB2_Field.php:1082 | argument has ('object_id',), callee uses ('field_args',) minus [('_id',), ('_name',), ('has_supporting_data',), ('inline',), ('repeatable',)] |
| `Fc92c4683c6444b9f` | `php.code_injection.call_user_func` | medium | includes/CMB2.php:1170 `$_GET['page']` | includes/CMB2_Field.php:1082 | argument has ('object_id',), callee uses ('field_args',) minus [('_id',), ('_name',), ('has_supporting_data',), ('inline',), ('repeatable',)] |
| `Fd071be2d545726af` | `php.code_injection.call_user_func` | medium | includes/CMB2.php:1005 `$_REQUEST['post']` | includes/CMB2_Field.php:1082 | argument has ('object_id',), callee uses ('field_args',) minus [('_id',), ('_name',), ('has_supporting_data',), ('inline',), ('repeatable',)] |
| `Fd22e81e90b412e4e` | `php.code_injection.call_user_func` | medium | includes/CMB2.php:993 `$_REQUEST['tag_ID']` | includes/CMB2_Field.php:1082 | argument has ('object_id',), callee uses ('field_args',) minus [('_id',), ('_name',), ('has_supporting_data',), ('inline',), ('repeatable',)] |
| `F0fae6af8b390ed6b` | `php.code_injection.call_user_func` | low | includes/CMB2_hookup.php:601 `$_REQUEST['user_id']` | includes/CMB2_Field.php:1131 | argument has ('object_id',), callee uses ('field_args',) minus [('_id',), ('_name',), ('has_supporting_data',), ('inline',), ('repeatable',)] |
| `F2b28968d367ae6bb` | `php.code_injection.call_user_func` | medium | includes/CMB2.php:1174 `$_POST['action']` | includes/CMB2_Field.php:1131 | argument has ('object_id',), callee uses ('field_args',) minus [('_id',), ('_name',), ('has_supporting_data',), ('inline',), ('repeatable',)] |
| `F54883c8fab493480` | `php.code_injection.call_user_func` | medium | includes/CMB2.php:1170 `$_GET['page']` | includes/CMB2_Field.php:1131 | argument has ('object_id',), callee uses ('field_args',) minus [('_id',), ('_name',), ('has_supporting_data',), ('inline',), ('repeatable',)] |
| `F5ad54321bcda3daa` | `php.code_injection.call_user_func` | medium | includes/CMB2.php:993 `$_REQUEST['tag_ID']` | includes/CMB2_Field.php:1131 | argument has ('object_id',), callee uses ('field_args',) minus [('_id',), ('_name',), ('has_supporting_data',), ('inline',), ('repeatable',)] |
| `F6790c6b2a661fb78` | `php.code_injection.call_user_func` | medium | includes/CMB2.php:1005 `$_REQUEST['post']` | includes/CMB2_Field.php:1131 | argument has ('object_id',), callee uses ('field_args',) minus [('_id',), ('_name',), ('has_supporting_data',), ('inline',), ('repeatable',)] |
| `Fa895fb3eec951dbc` | `php.code_injection.call_user_func` | medium | includes/CMB2.php:988 `$_REQUEST['c']` | includes/CMB2_Field.php:1131 | argument has ('object_id',), callee uses ('field_args',) minus [('_id',), ('_name',), ('has_supporting_data',), ('inline',), ('repeatable',)] |
| `Fb9f3bc9abaea126d` | `php.code_injection.call_user_func` | medium | includes/CMB2.php:983 `$_REQUEST['user_id']` | includes/CMB2_Field.php:1131 | argument has ('object_id',), callee uses ('field_args',) minus [('_id',), ('_name',), ('has_supporting_data',), ('inline',), ('repeatable',)] |
| `F6a46cf04169ecd08` | `php.code_injection.dynamic_call` | low | includes/CMB2_hookup.php:601 `$_REQUEST['user_id']` | includes/CMB2_Options_Hookup.php:186 | argument has ('object_id',), callee uses ('group_field', 'cmb_id') |
| `Fbc79ffe1eaa5c8eb` | `php.code_injection.dynamic_call` | low | includes/CMB2.php:1170 `$_GET['page']` | includes/CMB2_Options_Hookup.php:186 | argument has ('object_id',), callee uses ('group_field', 'cmb_id') |
| `Fbd457aa802b15503` | `php.code_injection.dynamic_call` | low | includes/CMB2.php:1174 `$_POST['action']` | includes/CMB2_Options_Hookup.php:186 | argument has ('object_id',), callee uses ('group_field', 'cmb_id') |
| `Fe23559ae4f434e7f` | `php.code_injection.dynamic_call` | low | includes/CMB2.php:993 `$_REQUEST['tag_ID']` | includes/CMB2_Options_Hookup.php:186 | argument has ('object_id',), callee uses ('group_field', 'cmb_id') |
| `Fe489a17ccfb612b8` | `php.code_injection.dynamic_call` | low | includes/CMB2.php:983 `$_REQUEST['user_id']` | includes/CMB2_Options_Hookup.php:186 | argument has ('object_id',), callee uses ('group_field', 'cmb_id') |
| `Fe93373d295cdb907` | `php.code_injection.dynamic_call` | low | includes/CMB2.php:988 `$_REQUEST['c']` | includes/CMB2_Options_Hookup.php:186 | argument has ('object_id',), callee uses ('group_field', 'cmb_id') |
| `Feaf9fb520505e46b` | `php.code_injection.dynamic_call` | low | includes/CMB2.php:1005 `$_REQUEST['post']` | includes/CMB2_Options_Hookup.php:186 | argument has ('object_id',), callee uses ('group_field', 'cmb_id') |
| `F13eb98e75e526d1f` | `php.xss.echo` | low | includes/CMB2_hookup.php:601 `$_REQUEST['user_id']` | includes/CMB2_Field_Display.php:214 | argument has ('object_id',), callee uses ('field_args',) minus [('_id',), ('_name',), ('has_supporting_data',), ('inline',), ('repeatable',)] |
| `F14d6b507f529ec19` | `php.xss.echo` | low | includes/CMB2.php:1005 `$_REQUEST['post']` | includes/CMB2_Field_Display.php:214 | argument has ('object_id',), callee uses ('field_args',) minus [('_id',), ('_name',), ('has_supporting_data',), ('inline',), ('repeatable',)] |
| `F33ed7c72c45aa3de` | `php.xss.echo` | low | includes/CMB2.php:1174 `$_POST['action']` | includes/CMB2_Field_Display.php:214 | argument has ('object_id',), callee uses ('field_args',) minus [('_id',), ('_name',), ('has_supporting_data',), ('inline',), ('repeatable',)] |
| `F89572c321c5c283e` | `php.xss.echo` | low | includes/CMB2.php:993 `$_REQUEST['tag_ID']` | includes/CMB2_Field_Display.php:214 | argument has ('object_id',), callee uses ('field_args',) minus [('_id',), ('_name',), ('has_supporting_data',), ('inline',), ('repeatable',)] |
| `Fa74ba75b9a7cfc20` | `php.xss.echo` | low | includes/CMB2.php:1170 `$_GET['page']` | includes/CMB2_Field_Display.php:214 | argument has ('object_id',), callee uses ('field_args',) minus [('_id',), ('_name',), ('has_supporting_data',), ('inline',), ('repeatable',)] |
| `Fc5dde25410f9baff` | `php.xss.echo` | low | includes/CMB2.php:988 `$_REQUEST['c']` | includes/CMB2_Field_Display.php:214 | argument has ('object_id',), callee uses ('field_args',) minus [('_id',), ('_name',), ('has_supporting_data',), ('inline',), ('repeatable',)] |
| `Fcebda6f9e5b611db` | `php.xss.echo` | low | includes/CMB2.php:983 `$_REQUEST['user_id']` | includes/CMB2_Field_Display.php:214 | argument has ('object_id',), callee uses ('field_args',) minus [('_id',), ('_name',), ('has_supporting_data',), ('inline',), ('repeatable',)] |
| `F0cc6e068bd19106d` | `php.xss.echo` | low | includes/CMB2.php:1005 `$_REQUEST['post']` | includes/CMB2_Field_Display.php:216 | argument has ('object_id',), callee uses ('field_args',) minus [('_id',), ('_name',), ('has_supporting_data',), ('inline',), ('repeatable',)] |
| `F44ed456bea64a829` | `php.xss.echo` | low | includes/CMB2.php:1170 `$_GET['page']` | includes/CMB2_Field_Display.php:216 | argument has ('object_id',), callee uses ('field_args',) minus [('_id',), ('_name',), ('has_supporting_data',), ('inline',), ('repeatable',)] |
| `F4f3bd94ca4345f62` | `php.xss.echo` | low | includes/CMB2.php:983 `$_REQUEST['user_id']` | includes/CMB2_Field_Display.php:216 | argument has ('object_id',), callee uses ('field_args',) minus [('_id',), ('_name',), ('has_supporting_data',), ('inline',), ('repeatable',)] |
| `F5390e2560798f936` | `php.xss.echo` | low | includes/CMB2_hookup.php:601 `$_REQUEST['user_id']` | includes/CMB2_Field_Display.php:216 | argument has ('object_id',), callee uses ('field_args',) minus [('_id',), ('_name',), ('has_supporting_data',), ('inline',), ('repeatable',)] |
| `Fd34d046540783fb6` | `php.xss.echo` | low | includes/CMB2.php:993 `$_REQUEST['tag_ID']` | includes/CMB2_Field_Display.php:216 | argument has ('object_id',), callee uses ('field_args',) minus [('_id',), ('_name',), ('has_supporting_data',), ('inline',), ('repeatable',)] |
| `Fd6eeaafe0a996732` | `php.xss.echo` | low | includes/CMB2.php:1174 `$_POST['action']` | includes/CMB2_Field_Display.php:216 | argument has ('object_id',), callee uses ('field_args',) minus [('_id',), ('_name',), ('has_supporting_data',), ('inline',), ('repeatable',)] |
| `Ff834d8b389c1b269` | `php.xss.echo` | low | includes/CMB2.php:988 `$_REQUEST['c']` | includes/CMB2_Field_Display.php:216 | argument has ('object_id',), callee uses ('field_args',) minus [('_id',), ('_name',), ('has_supporting_data',), ('inline',), ('repeatable',)] |
| `F07a8ed64bcedb1ed` | `php.xss.echo` | low | includes/CMB2.php:993 `$_REQUEST['tag_ID']` | includes/CMB2_Field_Display.php:245 | argument has ('object_id',), callee uses ('field_args',) minus [('_id',), ('_name',), ('has_supporting_data',), ('inline',), ('repeatable',)] |
| `F1998d757a24e7152` | `php.xss.echo` | low | includes/CMB2_hookup.php:601 `$_REQUEST['user_id']` | includes/CMB2_Field_Display.php:245 | argument has ('object_id',), callee uses ('field_args',) minus [('_id',), ('_name',), ('has_supporting_data',), ('inline',), ('repeatable',)] |
| `F47d91327fe5a3ad3` | `php.xss.echo` | low | includes/CMB2.php:1174 `$_POST['action']` | includes/CMB2_Field_Display.php:245 | argument has ('object_id',), callee uses ('field_args',) minus [('_id',), ('_name',), ('has_supporting_data',), ('inline',), ('repeatable',)] |
| `F51bb1f875d64857a` | `php.xss.echo` | low | includes/CMB2.php:988 `$_REQUEST['c']` | includes/CMB2_Field_Display.php:245 | argument has ('object_id',), callee uses ('field_args',) minus [('_id',), ('_name',), ('has_supporting_data',), ('inline',), ('repeatable',)] |
| `F5c2616a01ccfb3b0` | `php.xss.echo` | low | includes/CMB2.php:983 `$_REQUEST['user_id']` | includes/CMB2_Field_Display.php:245 | argument has ('object_id',), callee uses ('field_args',) minus [('_id',), ('_name',), ('has_supporting_data',), ('inline',), ('repeatable',)] |
| `F5d32c1a95dad61a0` | `php.xss.echo` | low | includes/CMB2.php:1005 `$_REQUEST['post']` | includes/CMB2_Field_Display.php:245 | argument has ('object_id',), callee uses ('field_args',) minus [('_id',), ('_name',), ('has_supporting_data',), ('inline',), ('repeatable',)] |
| `F8d039dd238bac928` | `php.xss.echo` | low | includes/CMB2.php:1170 `$_GET['page']` | includes/CMB2_Field_Display.php:245 | argument has ('object_id',), callee uses ('field_args',) minus [('_id',), ('_name',), ('has_supporting_data',), ('inline',), ('repeatable',)] |
| `F1b4199117a93b8f4` | `php.xss.echo` | low | includes/CMB2.php:988 `$_REQUEST['c']` | includes/CMB2_Options_Hookup.php:191 | argument has ('object_id',), callee uses ('group_field', 'cmb_id') |
| `F33c01d427a9327f2` | `php.xss.echo` | low | includes/CMB2.php:1170 `$_GET['page']` | includes/CMB2_Options_Hookup.php:191 | argument has ('object_id',), callee uses ('group_field', 'cmb_id') |
| `F6bd39e14bd38ba98` | `php.xss.echo` | low | includes/CMB2.php:1005 `$_REQUEST['post']` | includes/CMB2_Options_Hookup.php:191 | argument has ('object_id',), callee uses ('group_field', 'cmb_id') |
| `F801f0d810b3542ae` | `php.xss.echo` | low | includes/CMB2.php:993 `$_REQUEST['tag_ID']` | includes/CMB2_Options_Hookup.php:191 | argument has ('object_id',), callee uses ('group_field', 'cmb_id') |
| `Fcbfa428778027eaf` | `php.xss.echo` | low | includes/CMB2.php:1174 `$_POST['action']` | includes/CMB2_Options_Hookup.php:191 | argument has ('object_id',), callee uses ('group_field', 'cmb_id') |
| `Fe390c6690717113b` | `php.xss.echo` | low | includes/CMB2.php:983 `$_REQUEST['user_id']` | includes/CMB2_Options_Hookup.php:191 | argument has ('object_id',), callee uses ('group_field', 'cmb_id') |
| `Ff3044eccfeee94d0` | `php.xss.echo` | low | includes/CMB2_hookup.php:601 `$_REQUEST['user_id']` | includes/CMB2_Options_Hookup.php:191 | argument has ('object_id',), callee uses ('group_field', 'cmb_id') |
| `F54a84086affd840c` | `php.xss.echo` | low | includes/CMB2.php:1170 `$_GET['page']` | includes/CMB2_hookup.php:458 | argument has ('object_id',), callee uses ('group_field', 'cmb_id') |
| `F562fd50fda34cb2f` | `php.xss.echo` | low | includes/CMB2.php:1005 `$_REQUEST['post']` | includes/CMB2_hookup.php:458 | argument has ('object_id',), callee uses ('group_field', 'cmb_id') |
| `F9f997b2e8cd37a41` | `php.xss.echo` | low | includes/CMB2.php:993 `$_REQUEST['tag_ID']` | includes/CMB2_hookup.php:458 | argument has ('object_id',), callee uses ('group_field', 'cmb_id') |
| `Fa14b4dc1f355ff65` | `php.xss.echo` | low | includes/CMB2.php:983 `$_REQUEST['user_id']` | includes/CMB2_hookup.php:458 | argument has ('object_id',), callee uses ('group_field', 'cmb_id') |
| `Fbd94648116073cec` | `php.xss.echo` | low | includes/CMB2.php:988 `$_REQUEST['c']` | includes/CMB2_hookup.php:458 | argument has ('object_id',), callee uses ('group_field', 'cmb_id') |
| `Fdd0bcfec54040fa7` | `php.xss.echo` | low | includes/CMB2_hookup.php:601 `$_REQUEST['user_id']` | includes/CMB2_hookup.php:458 | argument has ('object_id',), callee uses ('group_field', 'cmb_id') |
| `Ff1834039714b7cec` | `php.xss.echo` | low | includes/CMB2.php:1174 `$_POST['action']` | includes/CMB2_hookup.php:458 | argument has ('object_id',), callee uses ('group_field', 'cmb_id') |
| `F4228e018715eb940` | `php.xss.printf` | low | includes/CMB2.php:1170 `$_GET['page']` | includes/helper-functions.php:343 | argument has ('object_id',), callee uses ('group_field', 'cmb_id'); read of key 'save_button', stored under 'cmb_styles' |
| `F57928cfdc4ceec9a` | `php.xss.printf` | low | includes/CMB2.php:988 `$_REQUEST['c']` | includes/helper-functions.php:343 | argument has ('object_id',), callee uses ('group_field', 'cmb_id'); read of key 'save_button', stored under 'cmb_styles' |
| `F6443a9a58d6b5338` | `php.xss.printf` | low | includes/CMB2.php:993 `$_REQUEST['tag_ID']` | includes/helper-functions.php:343 | argument has ('object_id',), callee uses ('group_field', 'cmb_id'); read of key 'save_button', stored under 'cmb_styles' |
| `F871f01f1fb7ee4dd` | `php.xss.printf` | low | rest-api/CMB2_REST_Controller_Fields.php:151 `$this->request->get_param( 'field_id' )` | includes/helper-functions.php:343 | result needs [(key from argument 1, 'fields')], call gives ['cmb_styles']; read of key 'save_button', stored under 'cmb_styles'; element (any key,) used as text |
| `Fb8dd01cef9d7b49c` | `php.xss.printf` | low | includes/CMB2.php:983 `$_REQUEST['user_id']` | includes/helper-functions.php:343 | argument has ('object_id',), callee uses ('group_field', 'cmb_id'); read of key 'save_button', stored under 'cmb_styles' |
| `Fc78c60ab8fddadd0` | `php.xss.printf` | low | includes/CMB2.php:1174 `$_POST['action']` | includes/helper-functions.php:343 | argument has ('object_id',), callee uses ('group_field', 'cmb_id'); read of key 'save_button', stored under 'cmb_styles' |
| `Fe4df79279e46f63b` | `php.xss.printf` | low | includes/CMB2_hookup.php:601 `$_REQUEST['user_id']` | includes/helper-functions.php:343 | argument has ('object_id',), callee uses ('group_field', 'cmb_id'); read of key 'save_button', stored under 'cmb_styles' |
| `Feeefb6ad3404ebc6` | `php.xss.printf` | low | includes/CMB2.php:1005 `$_REQUEST['post']` | includes/helper-functions.php:343 | argument has ('object_id',), callee uses ('group_field', 'cmb_id'); read of key 'save_button', stored under 'cmb_styles' |

## `paid-memberships-pro.2.9.7` (1)

| Finding ID | Rule | Confidence | Source | Sink | Reason |
|---|---|---|---|---|---|
| `F384938999d8ca7f1` | `php.xss.echo` | high | includes/addons.php:324 `$_GET['plugins']` | includes/addons.php:354 | element (any key, any key) used as text |

## `paid-memberships-pro.3.2.2` (6)

| Finding ID | Rule | Confidence | Source | Sink | Reason |
|---|---|---|---|---|---|
| `F1a3b101837b86362` | `php.sqli.wpdb_get_col` | medium | preheaders/cancel.php:18 `$_REQUEST['levelstocancel']` | classes/class-pmpro-subscription.php:504 | argument has ('membership_level_id',), callee uses ('orderby',) |
| `F889e641f615bfe61` | `php.sqli.wpdb_get_col` | medium | pages/cancel.php:45 `$_REQUEST['levelstocancel']` | classes/class-pmpro-subscription.php:504 | argument has ('membership_level_id',), callee uses ('orderby',); element (any key,) used as text |
| `Ff7bf23a0532b16c5` | `php.sqli.wpdb_get_col` | medium | services/stripe-webhook.php:30 `php://input` | classes/class-pmpro-subscription.php:504 | argument has ('subscription_transaction_id',), callee uses ('orderby',) |
| `F4bdc164afd65f24c` | `php.sqli.wpdb_prepare` | medium | services/stripe-webhook.php:30 `php://input` | classes/class-pmpro-subscription.php:501 | argument has ('subscription_transaction_id',), callee uses ('orderby',) |
| `F858fc1b143bf6460` | `php.sqli.wpdb_prepare` | medium | pages/cancel.php:45 `$_REQUEST['levelstocancel']` | classes/class-pmpro-subscription.php:501 | argument has ('membership_level_id',), callee uses ('orderby',); element (any key,) used as text |
| `F8729b82108f8ae6f` | `php.sqli.wpdb_prepare` | medium | preheaders/cancel.php:18 `$_REQUEST['levelstocancel']` | classes/class-pmpro-subscription.php:501 | argument has ('membership_level_id',), callee uses ('orderby',) |

## `quizably.1.2.9` (29)

| Finding ID | Rule | Confidence | Source | Sink | Reason |
|---|---|---|---|---|---|
| `F0ba3a4070ab2b442` | `php.sqli.db_get_var` | low | REST/LeadController.php:60 `$req->get_param('search')` | Repository/LeadRepository.php:175 | read of key 'where', stored under 'values'; argument has ('email',), callee uses ('date_to',) |
| `F1965277a43c4f2b3` | `php.sqli.db_get_var` | low | REST/QuizController.php:85 `$req->get_param('order')` | Repository/LeadRepository.php:175 | read of key 'where', stored under 'values'; argument has ('order',), callee uses ('date_to',) |
| `F5471e854e232f5f6` | `php.sqli.db_get_var` | low | REST/QuizController.php:83 `$req->get_param('search')` | Repository/LeadRepository.php:175 | read of key 'where', stored under 'values'; argument has ('search',), callee uses ('date_to',) |
| `F81113eb45b66cc0b` | `php.sqli.db_get_var` | low | REST/LeadController.php:420 `$req->get_param('date_from')` | Repository/LeadRepository.php:175 | read of key 'where', stored under 'values'; argument has ('date_from',), callee uses ('date_to',) |
| `F86acbc521206615e` | `php.sqli.db_get_var` | low | REST/LeadController.php:424 `$req->get_param('date_to')` | Repository/LeadRepository.php:175 | read of key 'where', stored under 'values' |
| `F9265c568e650e9f7` | `php.sqli.db_get_var` | low | REST/QuizController.php:81 `$req->get_param('status')` | Repository/LeadRepository.php:175 | read of key 'where', stored under 'values'; argument has ('status',), callee uses ('date_to',) |
| `F95b4d763fdad2c38` | `php.sqli.db_get_var` | low | REST/LeadController.php:64 `$req->get_param('date_from')` | Repository/LeadRepository.php:175 | read of key 'where', stored under 'values'; argument has ('date_from',), callee uses ('date_to',) |
| `F9894a3307e070448` | `php.sqli.db_get_var` | low | REST/QuizController.php:82 `$req->get_param('type')` | Repository/LeadRepository.php:175 | read of key 'where', stored under 'values'; argument has ('type',), callee uses ('date_to',) |
| `Fdc416f7169a4ddca` | `php.sqli.db_get_var` | low | REST/LeadController.php:68 `$req->get_param('date_to')` | Repository/LeadRepository.php:175 | read of key 'where', stored under 'values' |
| `Ff4724e9bd756f859` | `php.sqli.db_get_var` | low | REST/LeadController.php:96 `$req->get_param('search')` | Repository/LeadRepository.php:175 | read of key 'where', stored under 'values'; argument has ('email',), callee uses ('date_to',) |
| `Ffd29b9ab094f1f6e` | `php.sqli.db_get_var` | low | REST/QuizController.php:84 `$req->get_param('orderby')` | Repository/LeadRepository.php:175 | read of key 'where', stored under 'values'; argument has ('orderby',), callee uses ('date_to',) |
| `F0577c4c12ee00225` | `php.sqli.db_prepare` | low | REST/LeadController.php:64 `$req->get_param('date_from')` | Repository/LeadRepository.php:173 | read of key 'where', stored under 'values'; argument has ('date_from',), callee uses ('date_to',) |
| `F2e9066f24c096934` | `php.sqli.db_prepare` | low | REST/QuizController.php:81 `$req->get_param('status')` | Repository/LeadRepository.php:173 | read of key 'where', stored under 'values'; argument has ('status',), callee uses ('date_to',) |
| `F4b6c876ec53aff8a` | `php.sqli.db_prepare` | low | REST/LeadController.php:424 `$req->get_param('date_to')` | Repository/LeadRepository.php:173 | read of key 'where', stored under 'values' |
| `F73cdddb8595dae77` | `php.sqli.db_prepare` | low | REST/LeadController.php:420 `$req->get_param('date_from')` | Repository/LeadRepository.php:173 | read of key 'where', stored under 'values'; argument has ('date_from',), callee uses ('date_to',) |
| `F841b20a363b10e8c` | `php.sqli.db_prepare` | low | REST/QuizController.php:85 `$req->get_param('order')` | Repository/LeadRepository.php:173 | read of key 'where', stored under 'values'; argument has ('order',), callee uses ('date_to',) |
| `F8bf5facc364cd476` | `php.sqli.db_prepare` | low | REST/QuizController.php:84 `$req->get_param('orderby')` | Repository/LeadRepository.php:173 | read of key 'where', stored under 'values'; argument has ('orderby',), callee uses ('date_to',) |
| `F8c51dc595a31392c` | `php.sqli.db_prepare` | low | REST/LeadController.php:96 `$req->get_param('search')` | Repository/LeadRepository.php:173 | read of key 'where', stored under 'values'; argument has ('email',), callee uses ('date_to',) |
| `Fa90853fca23baee2` | `php.sqli.db_prepare` | low | REST/QuizController.php:82 `$req->get_param('type')` | Repository/LeadRepository.php:173 | read of key 'where', stored under 'values'; argument has ('type',), callee uses ('date_to',) |
| `Fc4c2b96df0cb4b18` | `php.sqli.db_prepare` | low | REST/QuizController.php:83 `$req->get_param('search')` | Repository/LeadRepository.php:173 | read of key 'where', stored under 'values'; argument has ('search',), callee uses ('date_to',) |
| `Ff8562bbe2ac9d8af` | `php.sqli.db_prepare` | low | REST/LeadController.php:60 `$req->get_param('search')` | Repository/LeadRepository.php:173 | read of key 'where', stored under 'values'; argument has ('email',), callee uses ('date_to',) |
| `Fff5605a35b702f69` | `php.sqli.db_prepare` | low | REST/LeadController.php:68 `$req->get_param('date_to')` | Repository/LeadRepository.php:173 | read of key 'where', stored under 'values' |
| `F1474517828de0f22` | `php.sqli.db_prepare` | low | REST/QuestionBankController.php:85 `$req->get_param('tags')` | Repository/QuestionBankRepository.php:132 | argument has ('tags',), callee uses ('orderby',) |
| `F2004769c82a2c5ca` | `php.sqli.db_prepare` | low | REST/QuestionBankController.php:84 `$req->get_param('type')` | Repository/QuestionBankRepository.php:132 | argument has ('type',), callee uses ('orderby',) |
| `F29bbef176af4b35f` | `php.sqli.db_prepare` | low | REST/QuestionBankController.php:87 `$req->get_param('order')` | Repository/QuestionBankRepository.php:132 | argument has ('order',), callee uses ('orderby',) |
| `F47e35f00cd65c841` | `php.sqli.db_prepare` | low | REST/QuestionBankController.php:83 `$req->get_param('search')` | Repository/QuestionBankRepository.php:132 | argument has ('search',), callee uses ('orderby',) |
| `F70a13124cdec223d` | `php.sqli.db_prepare` | low | REST/SubmissionController.php:33 `$req->get_param('date_to')` | Repository/SubmissionRepository.php:160 | argument has ('date_to',), callee uses ('orderby',) |
| `F773f92913465cf5c` | `php.sqli.db_prepare` | low | REST/SubmissionController.php:32 `$req->get_param('date_from')` | Repository/SubmissionRepository.php:160 | argument has ('date_from',), callee uses ('orderby',) |
| `Fbb1a4ed96f431f38` | `php.sqli.db_prepare` | low | REST/SubmissionController.php:31 `$req->get_param('status')` | Repository/SubmissionRepository.php:160 | argument has ('status',), callee uses ('orderby',) |

## `ultimate-member.2.14.3` (3)

| Finding ID | Rule | Confidence | Source | Sink | Reason |
|---|---|---|---|---|---|
| `F986b2001dc4150a5` | `php.file_inclusion.include` | low | core/class-password.php:179 `$_COOKIE[ $rp_cookie ]` | core/class-shortcodes.php:362 | read of key 'template', stored under 'rp_key' |
| `F1e6ac70d3031aafc` | `php.file_inclusion.include_once` | low | core/class-password.php:179 `$_COOKIE[ $rp_cookie ]` | core/class-shortcodes.php:1060 | key 'mode' was replaced or checked; argument has ('rp_key',), callee uses ('mode',) |
| `F38e28ba47bbebc9a` | `php.sqli.wpdb_get_results` | medium | abstracts/ActionScheduler_Abstract_ListTable.php:344 `$_GET['orderby']` | abstracts/ActionScheduler_Abstract_ListTable.php:498 | `in_array` checks this key (read by hand) |

## `ultimate-member.2.8.2` (2)

| Finding ID | Rule | Confidence | Source | Sink | Reason |
|---|---|---|---|---|---|
| `Fc9c936600c3932eb` | `php.file_inclusion.include` | low | core/class-password.php:162 `$_COOKIE[ $rp_cookie ]` | core/class-shortcodes.php:332 | read of key 'template', stored under 'rp_key' |
| `F9541d64088b29ec0` | `php.file_inclusion.include_once` | low | core/class-password.php:162 `$_COOKIE[ $rp_cookie ]` | core/class-shortcodes.php:1031 | key 'mode' was replaced or checked; argument has ('rp_key',), callee uses ('mode',) |

## `wedding-party-rsvp.8.5.20` (2)

| Finding ID | Rule | Confidence | Source | Sink | Reason |
|---|---|---|---|---|---|
| `F91df400be2e60d74` | `php.sqli.wpdb_prepare` | medium | wedding-party-rsvp/wedding-party-rsvp.php:4459 `$_GET['filter_status']` | wedding-party-rsvp/wedding-party-rsvp.php:2215 | read of key '0', stored under '1'; element (any key,) used as text |
| `F9a2c481e1f4ccd3a` | `php.sqli.wpdb_prepare` | medium | wedding-party-rsvp/wedding-party-rsvp.php:4460 `$_GET['filter_menu']` | wedding-party-rsvp/wedding-party-rsvp.php:2215 | read of key '0', stored under '1'; element (any key,) used as text |

## `wordpress-popup.7.8.14.7` (8)

| Finding ID | Rule | Confidence | Source | Sink | Reason |
|---|---|---|---|---|---|
| `F1f26e940dd1f8870` | `php.sqli.wpdb_get_col` | low | inc/hustle-entries-admin.php:285 `$_REQUEST` | inc/class-hustle-module-collection.php:212 | key 'sort' was replaced or checked; argument has ('module_type',), callee uses ('filter', 'sort') |
| `F1fae62b8e0cf93a0` | `php.sqli.wpdb_get_col` | low | inc/class-hustle-module-page-abstract.php:1161 `filter_input( INPUT_GET, 'q' )` | inc/class-hustle-module-collection.php:212 | key 'sort' was replaced or checked; argument has ('filter', 'q'), callee uses ('filter', 'sort') |
| `Fa4bc757de239a646` | `php.sqli.wpdb_get_col` | medium | inc/class-hustle-module-collection.php:399 `$_REQUEST['filter']` | inc/class-hustle-module-collection.php:212 | key 'sort' was replaced or checked |
| `Fe246e0cd530a27de` | `php.sqli.wpdb_get_col` | low | inc/class-hustle-module-page-abstract.php:453 `filter_input( INPUT_GET, 'q' )` | inc/class-hustle-module-collection.php:212 | key 'sort' was replaced or checked; argument has ('filter', 'q'), callee uses ('filter', 'sort') |
| `F4552a6367af8ec97` | `php.sqli.wpdb_get_var` | low | inc/class-hustle-module-page-abstract.php:1161 `filter_input( INPUT_GET, 'q' )` | inc/class-hustle-module-collection.php:209 | key 'sort' was replaced or checked; argument has ('filter', 'q'), callee uses ('filter', 'sort') |
| `F969e5762392a78a9` | `php.sqli.wpdb_get_var` | medium | inc/class-hustle-module-collection.php:399 `$_REQUEST['filter']` | inc/class-hustle-module-collection.php:209 | key 'sort' was replaced or checked |
| `F98d000792de4292c` | `php.sqli.wpdb_get_var` | low | inc/class-hustle-module-page-abstract.php:453 `filter_input( INPUT_GET, 'q' )` | inc/class-hustle-module-collection.php:209 | key 'sort' was replaced or checked; argument has ('filter', 'q'), callee uses ('filter', 'sort') |
| `Fc4a03216168548f6` | `php.sqli.wpdb_get_var` | low | inc/hustle-entries-admin.php:285 `$_REQUEST` | inc/class-hustle-module-collection.php:209 | key 'sort' was replaced or checked; argument has ('module_type',), callee uses ('filter', 'sort') |

## `wp-fastest-cache.1.2.1` (8)

| Finding ID | Rule | Confidence | Source | Sink | Reason |
|---|---|---|---|---|---|
| `F97b9a3d0f36eeadd` | `php.ssrf.wp_remote_request` | medium | inc/cdn.php:168 `$_SERVER["HTTP_HOST"]` | inc/cdn.php:53 | read of key 'zoneid', stored under 'error_message' |
| `Ff0da2a31d17ac332` | `php.ssrf.wp_remote_request` | medium | inc/cdn.php:166 `$_SERVER["HTTP_HOST"]` | inc/cdn.php:53 | read of key 'zoneid', stored under 'error_message' |
| `F939035a7aa20f1bd` | `php.ssrf.wp_remote_request` | medium | inc/cdn.php:166 `$_SERVER["HTTP_HOST"]` | inc/cdn.php:77 | read of key 'zoneid', stored under 'error_message' |
| `F995d5e13ea161b20` | `php.ssrf.wp_remote_request` | medium | inc/cdn.php:168 `$_SERVER["HTTP_HOST"]` | inc/cdn.php:77 | read of key 'zoneid', stored under 'error_message' |
| `F5ea4c886b7efa1e7` | `php.ssrf.wp_remote_request` | medium | inc/cdn.php:168 `$_SERVER["HTTP_HOST"]` | inc/cdn.php:106 | read of key 'zoneid', stored under 'error_message' |
| `Fac00c56a6d391153` | `php.ssrf.wp_remote_request` | medium | inc/cdn.php:166 `$_SERVER["HTTP_HOST"]` | inc/cdn.php:106 | read of key 'zoneid', stored under 'error_message' |
| `F59915855e53938ec` | `php.ssrf.wp_remote_request` | medium | inc/cdn.php:166 `$_SERVER["HTTP_HOST"]` | inc/cdn.php:134 | read of key 'zoneid', stored under 'error_message' |
| `Fdd860ee542ece3bc` | `php.ssrf.wp_remote_request` | medium | inc/cdn.php:168 `$_SERVER["HTTP_HOST"]` | inc/cdn.php:134 | read of key 'zoneid', stored under 'error_message' |

## `wp-gdpr-compliance.1.4.2` (1)

| Finding ID | Rule | Confidence | Source | Sink | Reason |
|---|---|---|---|---|---|
| `Fede8db5239c0c3d5` | `php.xss.echo` | low | Includes/Ajax.php:20 `$_POST['data']` | Includes/Page.php:694 | key 'type' was replaced or checked |

## `wp-statistics.13.0.7` (14)

| Finding ID | Rule | Confidence | Source | Sink | Reason |
|---|---|---|---|---|---|
| `F084cde99a74dbbba` | `php.sqli.wpdb_get_results` | medium | pages/class-wp-statistics-admin-page-visitors.php:130 `$_GET['referrer']` | includes/class-wp-statistics-visitor.php:253 | read of key 'count', stored under 'title'; read of key 'paged', stored under 'total'; argument has ('paged',), callee uses ('sql',) |
| `F26f23decf100af62` | `php.sqli.wpdb_get_results` | medium | pages/class-wp-statistics-admin-page-visitors.php:75 `$_GET['user_id']` | includes/class-wp-statistics-visitor.php:253 | read of key 'count', stored under 'title'; read of key 'paged', stored under 'total'; argument has ('paged',), callee uses ('sql',) |
| `F473f750bc9329e3f` | `php.sqli.wpdb_get_results` | medium | pages/class-wp-statistics-admin-page-visitors.php:116 `$_GET['platform']` | includes/class-wp-statistics-visitor.php:253 | read of key 'count', stored under 'title'; read of key 'paged', stored under 'total'; argument has ('paged',), callee uses ('sql',) |
| `F5991b2388727d4ae` | `php.sqli.wpdb_get_results` | medium | pages/class-wp-statistics-admin-page-visitors.php:43 `$_GET['order']` | includes/class-wp-statistics-visitor.php:253 | comparison with fixed strings checks this key (read by hand) |
| `Fa7a0d00161b892ae` | `php.sqli.wpdb_get_results` | medium | pages/class-wp-statistics-admin-page-visitors.php:88 `$_GET['ip']` | includes/class-wp-statistics-visitor.php:253 | read of key 'count', stored under 'title'; read of key 'paged', stored under 'total'; argument has ('paged',), callee uses ('sql',) |
| `Fdf25def4f2861298` | `php.sqli.wpdb_get_results` | medium | pages/class-wp-statistics-admin-page-top-visitors-today.php:39 `$_GET['day']` | includes/class-wp-statistics-visitor.php:253 | read of key 'paged', stored under 'day'; argument has ('paged',), callee uses ('sql',) |
| `F7455d4bc17bcde4a` | `php.sqli.wpdb_prepare` | medium | pages/class-wp-statistics-admin-page-refer.php:77 `$_GET['referr']` | includes/class-wp-statistics-referred.php:168 | read of key 'DateRang', stored under 'domain' |
| `Fa1332b90278d11c9` | `php.sqli.wpdb_prepare` | medium | pages/class-wp-statistics-admin-page-refer.php:78 `$_GET['referr']` | includes/class-wp-statistics-referred.php:168 | read of key 'DateRang', stored under 'custom_get'; read of key 'from', stored under 'referr' |
| `F788cc473ae3ea77c` | `php.xss.echo` | medium | pages/class-wp-statistics-admin-page-refer.php:78 `$_GET['referr']` | admin/class-wp-statistics-admin-template.php:177 | read of key 'total', stored under 'custom_get'; argument has ('total', 'referr'), callee uses ('container',); element (any key,) used as text |
| `Fbca4718cf3fcc8a3` | `php.xss.echo` | medium | pages/class-wp-statistics-admin-page-visitors.php:116 `$_GET['platform']` | admin/class-wp-statistics-admin-template.php:177 | read of key 'count', stored under 'title'; argument has ('total',), callee uses ('container',) |
| `Fbf4668d0caf77171` | `php.xss.echo` | medium | pages/class-wp-statistics-admin-page-visitors.php:75 `$_GET['user_id']` | admin/class-wp-statistics-admin-template.php:177 | read of key 'count', stored under 'title'; argument has ('total',), callee uses ('container',) |
| `Fdb2f4d6113ec7935` | `php.xss.echo` | medium | pages/class-wp-statistics-admin-page-visitors.php:130 `$_GET['referrer']` | admin/class-wp-statistics-admin-template.php:177 | read of key 'count', stored under 'title'; argument has ('total',), callee uses ('container',) |
| `Fe7adc32fd7383c93` | `php.xss.echo` | medium | pages/class-wp-statistics-admin-page-refer.php:77 `$_GET['referr']` | admin/class-wp-statistics-admin-template.php:177 | read of key 'total', stored under 'domain'; argument has ('total',), callee uses ('container',) |
| `Fee8312db0c865926` | `php.xss.echo` | medium | pages/class-wp-statistics-admin-page-visitors.php:88 `$_GET['ip']` | admin/class-wp-statistics-admin-template.php:177 | read of key 'count', stored under 'title'; argument has ('total',), callee uses ('container',) |

## `wp-statistics.14.17.3` (1)

| Finding ID | Rule | Confidence | Source | Sink | Reason |
|---|---|---|---|---|---|
| `Fce5876738984fe82` | `php.xss.echo` | medium | Utils/Request.php:21 `$_REQUEST[$param]` | admin/class-wp-statistics-admin-template.php:194 | read of key 'data', stored under 'title'; argument has ('total',), callee uses ('container',) |
