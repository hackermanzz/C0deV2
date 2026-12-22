# Findings removed by check and key rules

2026-12-22. Taint engine version 4 compared with version 5 on the 41 sample archives. The [test record](TESTING.md#checks-fixed-keys-and-callbacks) has the summary.

- This table lists all 49 findings that version 5 does not report.
- All 49 traces were read by hand in the plugin source. All 49 were false.

| Rule | Findings | Meaning |
|---|---|---|
| `array_map` sanitizer | 25 | `intval` or `absint` cleans every element before the SQL text uses it |
| Fixed list | 24 | A loop over a literal list wrote an unknown key before. Now it writes only the keys of the list |

## `ai-content-generation.2.1.3` (1)

| Finding ID | Rule | Confidence | Source | Sink | Reason |
|---|---|---|---|---|---|
| `F4d7e4c4de5d26c4c` | `php.sqli.wpdb_get_results` | medium | Controllers/BulkController.php:394 `$request->get_param('ids')` | Controllers/BulkController.php:401 | `array_map('absint', …)` in `BulkController.php:394` |

## `ajax-search-lite.4.14.10` (24)

| Finding ID | Rule | Confidence | Source | Sink | Reason |
|---|---|---|---|---|---|
| `F12395b2ba9c37ed5` | `php.sqli.wpdb_get_var` | low | Statistics/StatisticsRoute.php:400 `$request->get_params()` | Queries/SearchQuery.php:595 | Fixed list: the loop writes only `user_id`, `asp_id`, `device_type`, `lang` and `referer`; the query uses `popular_field`, which `in_array` checks |
| `F3f23b5a1b5af7229` | `php.sqli.wpdb_get_var` | low | Statistics/StatisticsRoute.php:442 `$request->get_params()` | Queries/SearchQuery.php:595 | Fixed list: the loop writes only `user_id`, `asp_id`, `device_type`, `lang` and `referer`; the query uses `popular_field`, which `in_array` checks |
| `Fb15e1ac9e81d7419` | `php.sqli.wpdb_get_var` | low | Statistics/StatisticsRoute.php:422 `$request->get_params()` | Queries/SearchQuery.php:595 | Fixed list: the loop writes only `user_id`, `asp_id`, `device_type`, `lang` and `referer`; the query uses `popular_field`, which `in_array` checks |
| `Fca0bff914ea95d07` | `php.sqli.wpdb_get_var` | low | Statistics/StatisticsRoute.php:432 `$request->get_params()` | Queries/SearchQuery.php:595 | Fixed list: the loop writes only `user_id`, `asp_id`, `device_type`, `lang` and `referer`; the query uses `popular_field`, which `in_array` checks |
| `F03e0d3f1fb8d0ff6` | `php.sqli.wpdb_prepare` | low | Statistics/StatisticsRoute.php:422 `$request->get_params()` | Queries/SearchQuery.php:587 | Fixed list: the loop writes only `user_id`, `asp_id`, `device_type`, `lang` and `referer`; the query uses `popular_field`, which `in_array` checks |
| `F1933d354f88009a8` | `php.sqli.wpdb_prepare` | low | Statistics/StatisticsRoute.php:400 `$request->get_params()` | Queries/SearchQuery.php:578 | Fixed list: the loop writes only `user_id`, `asp_id`, `device_type`, `lang` and `referer`; the query uses `popular_field`, which `in_array` checks |
| `F27440506c37c5a2b` | `php.sqli.wpdb_prepare` | low | Statistics/StatisticsRoute.php:400 `$request->get_params()` | Queries/SearchQuery.php:603 | Fixed list: the loop writes only `user_id`, `asp_id`, `device_type`, `lang` and `referer`; the query uses `popular_field`, which `in_array` checks |
| `F28de719a8250c814` | `php.sqli.wpdb_prepare` | low | Statistics/StatisticsRoute.php:442 `$request->get_params()` | Queries/SearchQuery.php:700 | Fixed list: the loop writes only `user_id`, `asp_id`, `device_type`, `lang` and `referer`; the query uses `popular_field`, which `in_array` checks |
| `F42e220f9c8dbda55` | `php.sqli.wpdb_prepare` | low | Statistics/StatisticsRoute.php:442 `$request->get_params()` | Queries/SearchQuery.php:643 | Fixed list: the loop writes only `user_id`, `asp_id`, `device_type`, `lang` and `referer`; the query uses `popular_field`, which `in_array` checks |
| `F4ab482a2c74157c4` | `php.sqli.wpdb_prepare` | low | Statistics/StatisticsRoute.php:432 `$request->get_params()` | Queries/SearchQuery.php:643 | Fixed list: the loop writes only `user_id`, `asp_id`, `device_type`, `lang` and `referer`; the query uses `popular_field`, which `in_array` checks |
| `F63fd80d0f3189fb7` | `php.sqli.wpdb_prepare` | low | Statistics/StatisticsRoute.php:422 `$request->get_params()` | Queries/SearchQuery.php:643 | Fixed list: the loop writes only `user_id`, `asp_id`, `device_type`, `lang` and `referer`; the query uses `popular_field`, which `in_array` checks |
| `F75885326d79f41f1` | `php.sqli.wpdb_prepare` | low | Statistics/StatisticsRoute.php:442 `$request->get_params()` | Queries/SearchQuery.php:587 | Fixed list: the loop writes only `user_id`, `asp_id`, `device_type`, `lang` and `referer`; the query uses `popular_field`, which `in_array` checks |
| `F776c422456c6972c` | `php.sqli.wpdb_prepare` | low | Statistics/StatisticsRoute.php:432 `$request->get_params()` | Queries/SearchQuery.php:700 | Fixed list: the loop writes only `user_id`, `asp_id`, `device_type`, `lang` and `referer`; the query uses `popular_field`, which `in_array` checks |
| `F7fc4493f6012a626` | `php.sqli.wpdb_prepare` | low | Statistics/StatisticsRoute.php:432 `$request->get_params()` | Queries/SearchQuery.php:603 | Fixed list: the loop writes only `user_id`, `asp_id`, `device_type`, `lang` and `referer`; the query uses `popular_field`, which `in_array` checks |
| `F949fc7585cd07359` | `php.sqli.wpdb_prepare` | low | Statistics/StatisticsRoute.php:442 `$request->get_params()` | Queries/SearchQuery.php:603 | Fixed list: the loop writes only `user_id`, `asp_id`, `device_type`, `lang` and `referer`; the query uses `popular_field`, which `in_array` checks |
| `F977671aa473e76e4` | `php.sqli.wpdb_prepare` | low | Statistics/StatisticsRoute.php:422 `$request->get_params()` | Queries/SearchQuery.php:700 | Fixed list: the loop writes only `user_id`, `asp_id`, `device_type`, `lang` and `referer`; the query uses `popular_field`, which `in_array` checks |
| `Fa51f201808b9ac8a` | `php.sqli.wpdb_prepare` | low | Statistics/StatisticsRoute.php:400 `$request->get_params()` | Queries/SearchQuery.php:643 | Fixed list: the loop writes only `user_id`, `asp_id`, `device_type`, `lang` and `referer`; the query uses `popular_field`, which `in_array` checks |
| `Fa7d39954d1b8ec9c` | `php.sqli.wpdb_prepare` | low | Statistics/StatisticsRoute.php:422 `$request->get_params()` | Queries/SearchQuery.php:603 | Fixed list: the loop writes only `user_id`, `asp_id`, `device_type`, `lang` and `referer`; the query uses `popular_field`, which `in_array` checks |
| `Fac6cbeea865703c9` | `php.sqli.wpdb_prepare` | low | Statistics/StatisticsRoute.php:400 `$request->get_params()` | Queries/SearchQuery.php:587 | Fixed list: the loop writes only `user_id`, `asp_id`, `device_type`, `lang` and `referer`; the query uses `popular_field`, which `in_array` checks |
| `Faef484dd716f8f9b` | `php.sqli.wpdb_prepare` | low | Statistics/StatisticsRoute.php:432 `$request->get_params()` | Queries/SearchQuery.php:587 | Fixed list: the loop writes only `user_id`, `asp_id`, `device_type`, `lang` and `referer`; the query uses `popular_field`, which `in_array` checks |
| `Fc65acec34df27a72` | `php.sqli.wpdb_prepare` | low | Statistics/StatisticsRoute.php:422 `$request->get_params()` | Queries/SearchQuery.php:578 | Fixed list: the loop writes only `user_id`, `asp_id`, `device_type`, `lang` and `referer`; the query uses `popular_field`, which `in_array` checks |
| `Fc7168f311331be78` | `php.sqli.wpdb_prepare` | low | Statistics/StatisticsRoute.php:442 `$request->get_params()` | Queries/SearchQuery.php:578 | Fixed list: the loop writes only `user_id`, `asp_id`, `device_type`, `lang` and `referer`; the query uses `popular_field`, which `in_array` checks |
| `Fe9eaacd8ad655fe1` | `php.sqli.wpdb_prepare` | low | Statistics/StatisticsRoute.php:432 `$request->get_params()` | Queries/SearchQuery.php:578 | Fixed list: the loop writes only `user_id`, `asp_id`, `device_type`, `lang` and `referer`; the query uses `popular_field`, which `in_array` checks |
| `Ffecfd03d529b13d7` | `php.sqli.wpdb_prepare` | low | Statistics/StatisticsRoute.php:400 `$request->get_params()` | Queries/SearchQuery.php:700 | Fixed list: the loop writes only `user_id`, `asp_id`, `device_type`, `lang` and `referer`; the query uses `popular_field`, which `in_array` checks |

## `duplicator.5.3.0` (6)

| Finding ID | Rule | Confidence | Source | Sink | Reason |
|---|---|---|---|---|---|
| `F8715ec29eca65b3d` | `php.sqli.wpdb_get_results` | medium | Snap/SnapUtil.php:442 `filter_input(INPUT_GET, $variable_name, $filter, $options)` | Package/TraitPackageQuery.php:180 | `array_map('intval', …)` in `BackupRequestService.php:825` |
| `Fac7c70a0bd11b511` | `php.sqli.wpdb_get_results` | medium | Snap/SnapUtil.php:528 `filter_input($type, $var_name, $filter, $options)` | Package/TraitPackageQuery.php:180 | `array_map('intval', …)` in `BackupRequestService.php:825` |
| `Fef4ead85d88f0170` | `php.sqli.wpdb_get_results` | medium | Snap/SnapUtil.php:445 `filter_input(INPUT_POST, $variable_name, $filter, $options)` | Package/TraitPackageQuery.php:180 | `array_map('intval', …)` in `BackupRequestService.php:825` |
| `F88f8504af960ed83` | `php.sqli.wpdb_prepare` | medium | Snap/SnapUtil.php:442 `filter_input(INPUT_GET, $variable_name, $filter, $options)` | Package/BackupRequestService.php:828 | `array_map('intval', …)` in `BackupRequestService.php:825` |
| `F8c4922895b6db627` | `php.sqli.wpdb_prepare` | medium | Snap/SnapUtil.php:445 `filter_input(INPUT_POST, $variable_name, $filter, $options)` | Package/BackupRequestService.php:828 | `array_map('intval', …)` in `BackupRequestService.php:825` |
| `Fc40dbceabdcca6a2` | `php.sqli.wpdb_prepare` | medium | Snap/SnapUtil.php:528 `filter_input($type, $var_name, $filter, $options)` | Package/BackupRequestService.php:828 | `array_map('intval', …)` in `BackupRequestService.php:825` |

## `paid-memberships-pro.2.9.7` (12)

| Finding ID | Rule | Confidence | Source | Sink | Reason |
|---|---|---|---|---|---|
| `F35b0800840948159` | `php.sqli.wpdb_get_col` | high | pages/cancel.php:19 `$_REQUEST['levelstocancel']` | pages/cancel.php:49 | `array_map('intval', …)` in `pages/cancel.php:19` |
| `F4a30743d9ac90e30` | `php.sqli.wpdb_get_col` | medium | preheaders/cancel.php:14 `$_REQUEST['levelstocancel']` | classes/class.pmproemail.php:216 | `array_map('intval', …)` in `preheaders/cancel.php:44` |
| `F8aebd5240dbba35d` | `php.sqli.wpdb_get_col` | medium | preheaders/cancel.php:14 `$_REQUEST['levelstocancel']` | classes/class.pmproemail.php:259 | `array_map('intval', …)` in `preheaders/cancel.php:44` |
| `F8f28759d9fc35c91` | `php.sqli.wpdb_get_col` | medium | preheaders/cancel.php:14 `$_REQUEST['levelstocancel']` | includes/functions.php:1104 | `array_map('intval', …)` in `preheaders/cancel.php:44` |
| `Fb3fb5ebe740f485f` | `php.sqli.wpdb_get_col` | medium | preheaders/cancel.php:9 `$_REQUEST['level']` | includes/functions.php:1104 | `array_map('intval', …)` in `preheaders/cancel.php:44` |
| `Fefbed92aadb27400` | `php.sqli.wpdb_get_col` | medium | preheaders/cancel.php:9 `$_REQUEST['level']` | classes/class.pmproemail.php:216 | `array_map('intval', …)` in `preheaders/cancel.php:44` |
| `Ffaf292afd2828020` | `php.sqli.wpdb_get_col` | medium | preheaders/cancel.php:9 `$_REQUEST['level']` | classes/class.pmproemail.php:259 | `array_map('intval', …)` in `preheaders/cancel.php:44` |
| `F92703584384ab0bb` | `php.sqli.wpdb_get_results` | high | services/applydiscountcode.php:26 `$_REQUEST['level']` | services/applydiscountcode.php:72 | `array_map('intval', …)` in `services/applydiscountcode.php:28` |
| `F1d1e80d59ebba5b8` | `php.sqli.wpdb_get_var` | medium | preheaders/cancel.php:9 `$_REQUEST['level']` | classes/class.pmproemail.php:267 | `array_map('intval', …)` in `preheaders/cancel.php:44` |
| `F2fccd2546a15ad95` | `php.sqli.wpdb_get_var` | medium | preheaders/cancel.php:14 `$_REQUEST['levelstocancel']` | classes/class.pmproemail.php:267 | `array_map('intval', …)` in `preheaders/cancel.php:44` |
| `F973544aa8974a6a3` | `php.sqli.wpdb_get_var` | medium | preheaders/cancel.php:9 `$_REQUEST['level']` | classes/class.pmproemail.php:262 | `array_map('intval', …)` in `preheaders/cancel.php:44` |
| `Fc1ffb59030cb3afe` | `php.sqli.wpdb_get_var` | medium | preheaders/cancel.php:14 `$_REQUEST['levelstocancel']` | classes/class.pmproemail.php:262 | `array_map('intval', …)` in `preheaders/cancel.php:44` |

## `paid-memberships-pro.3.2.2` (6)

| Finding ID | Rule | Confidence | Source | Sink | Reason |
|---|---|---|---|---|---|
| `F957318e9d536a27d` | `php.sqli.wpdb_get_col` | medium | preheaders/cancel.php:18 `$_REQUEST['levelstocancel']` | classes/class.pmproemail.php:371 | `array_map('intval', …)` in `preheaders/cancel.php:43` |
| `Ff138600f0f309585` | `php.sqli.wpdb_get_col` | medium | preheaders/cancel.php:18 `$_REQUEST['levelstocancel']` | classes/class.pmproemail.php:322 | `array_map('intval', …)` in `preheaders/cancel.php:43` |
| `Fc31ef0bb34f31a06` | `php.sqli.wpdb_get_results` | high | services/applydiscountcode.php:21 `$_REQUEST['pmpro_level']` | services/applydiscountcode.php:67 | `array_map('intval', …)` in `services/applydiscountcode.php:23` |
| `Facfeb6fde3868620` | `php.sqli.wpdb_get_row` | medium | services/applydiscountcode.php:21 `$_REQUEST['pmpro_level']` | includes/functions.php:1956 | `array_map('intval', …)` in `services/applydiscountcode.php:23` |
| `F1fbe763a5ac3e474` | `php.sqli.wpdb_get_var` | medium | preheaders/cancel.php:18 `$_REQUEST['levelstocancel']` | classes/class.pmproemail.php:379 | `array_map('intval', …)` in `preheaders/cancel.php:43` |
| `F4e818c00a792177d` | `php.sqli.wpdb_get_var` | medium | preheaders/cancel.php:18 `$_REQUEST['levelstocancel']` | classes/class.pmproemail.php:374 | `array_map('intval', …)` in `preheaders/cancel.php:43` |
