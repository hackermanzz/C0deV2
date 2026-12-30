"""Behaviour of the source-level taint engine on small owned PHP patterns.

The snippets are only parsed; nothing here executes PHP.
"""

import json
import re
import unittest

from codevisor.analysis import taint_engine
from codevisor.analysis.taint_engine import ANY, PARAM_KEY, scan_project

P0, P1 = PARAM_KEY + "0", PARAM_KEY + "1"  # the keys that a caller gives in its parameters 0 and 1


def scan(files, **kwargs):
    if isinstance(files, str):
        files = {"a.php": files}
    sources = [(path, text.encode("utf-8") if isinstance(text, str) else text)
               for path, text in files.items()]
    return scan_project(sources, **kwargs), dict(sources)


def rules(report):
    return sorted(f["rule"] for f in report["findings"])


def by_class(report, cls):
    return [f for f in report["findings"] if f["class"] == cls]


def assumptions(finding):
    return [text for text in finding["limitations"] if text.startswith("The engine assumed")]


def slice_of(data, path, part):
    span = part["span"]
    return data[path][span["start_byte"]:span["end_byte"]].decode("utf-8", "replace")


class ClassCoverageTests(unittest.TestCase):
    def one(self, code, rule, cls, sink_text=None, source_text="$_GET['v']"):
        report, data = scan("<?php\n" + code)
        found = [f for f in report["findings"] if f["rule"] == rule]
        self.assertEqual(len(found), 1, (rule, rules(report)))
        finding = found[0]
        self.assertEqual(finding["class"], cls)
        self.assertEqual(slice_of(data, finding["source"]["path"], finding["source"]), source_text)
        if sink_text is not None:
            self.assertEqual(slice_of(data, finding["sink"]["path"], finding["sink"]), sink_text)
        self.assertEqual(finding["source"]["path"], "a.php")
        return finding

    def test_sqli(self):
        f = self.one("$id = $_GET['v'];\nmysqli_query($c, \"SELECT * FROM t WHERE id = $id\");",
                     "php.sqli.mysqli_query", "sqli",
                     'mysqli_query($c, "SELECT * FROM t WHERE id = $id")')
        self.assertEqual((f["severity"], f["confidence"], f["cwe"]), ("high", "high", "CWE-89"))
        self.assertEqual(f["sink"]["argument"], 1)
        self.assertEqual(f["scope"]["name"], "{main}")
        self.assertEqual(f["scope"]["kind"], "file")
        self.assertFalse(f["interprocedural"])

    def test_wpdb_query_high_and_heuristic_medium(self):
        f = self.one("global $wpdb;\n$wpdb->query(\"DELETE FROM t WHERE id = \" . $_GET['v']);",
                     "php.sqli.wpdb_query", "sqli")
        self.assertEqual(f["confidence"], "high")
        report, _ = scan("<?php\n$conn->query('SELECT ' . $_GET['v']);\n")
        (g,) = report["findings"]
        self.assertEqual(g["rule"], "php.sqli.db_query")
        self.assertEqual(g["confidence"], "medium")

    def test_xss_echo(self):
        f = self.one("echo '<b>' . $_GET['v'] . '</b>';", "php.xss.echo", "xss")
        self.assertEqual(f["severity"], "medium")
        self.assertIsNone(f["sink"]["argument"])

    def test_short_echo_tag(self):
        report, data = scan("<html><?= $_GET['v'] ?></html>")
        (f,) = report["findings"]
        self.assertEqual(f["class"], "xss")
        self.assertEqual(slice_of(data, "a.php", f["source"]), "$_GET['v']")

    def test_cmdi_and_backtick(self):
        self.one("system('ls ' . $_GET['v']);", "php.cmdi.system", "cmdi")
        self.one("$o = `ls $_GET[v]`;", "php.cmdi.backtick", "cmdi", "`ls $_GET[v]`", "$_GET[v]")

    def test_code_injection(self):
        self.one("eval($_GET['v']);", "php.code_injection.eval", "code_injection", "eval($_GET['v'])")
        self.one("$f = $_GET['v'];\n$f(1);", "php.code_injection.dynamic_call", "code_injection")
        self.one("preg_replace('/x/e', 'y', $_GET['v']);", "php.code_injection.preg_replace",
                 "code_injection")
        report, _ = scan("<?php\npreg_replace('/x/i', 'y', $_GET['v']);\n")
        self.assertEqual(by_class(report, "code_injection"), [])

    def test_file_inclusion_all_forms(self):
        for keyword in ("include", "include_once", "require", "require_once"):
            f = self.one("%s $_GET['v'] . '.php';" % keyword,
                         "php.file_inclusion." + keyword, "file_inclusion")
            self.assertEqual(f["sink"]["name"], keyword)

    def test_path_traversal_and_upload_rule(self):
        self.one("echo file_get_contents($_GET['v']);", "php.path_traversal.file_get_contents",
                 "path_traversal")
        report, data = scan("<?php\nmove_uploaded_file($_FILES['f']['tmp_name'], "
                            "'/up/' . $_FILES['f']['name']);\n")
        self.assertEqual(rules(report), ["php.upload.move_uploaded_file"])
        (f,) = report["findings"]
        self.assertEqual(slice_of(data, "a.php", f["source"]), "$_FILES['f']['name']")
        report, _ = scan("<?php\nmove_uploaded_file($_FILES['f']['tmp_name'], '/up/' . $_POST['n']);\n")
        self.assertEqual(rules(report), ["php.path_traversal.move_uploaded_file"])
        report, _ = scan("<?php\nmove_uploaded_file($_FILES['f']['tmp_name'], '/up/fixed.bin');\n")
        self.assertEqual(report["findings"], [])

    def test_php_stream_literal_is_not_path_sink(self):
        report, _ = scan("<?php\n$d = file_get_contents('php://input');\n")
        self.assertEqual(report["findings"], [])
        self.assertEqual(report["coverage"]["sources_seen"], {"input_stream": 1})

    def test_fixed_remote_host_is_not_path_sink(self):
        for code in ("file_get_contents('https://api.example.test/verify?secret=k&response=' . $_POST['v']);",
                     "fopen(\"https://api.example.test/feed/{$_GET['v']}\", 'r');",
                     "file_get_contents('ftp://files.example.test/' . $_GET['v']);"):
            report, _ = scan("<?php\n" + code + "\n")
            self.assertEqual(by_class(report, "path_traversal"), [], code)
        for code in ("file_get_contents('https://api.example.test' . $_GET['v']);",
                     "file_get_contents('https://' . $_GET['v'] . '/x');"):
            report, _ = scan("<?php\n" + code + "\n")
            self.assertEqual(len(by_class(report, "ssrf")), 1, code)
            self.assertEqual(by_class(report, "path_traversal"), [], code)
        for code in ("file_get_contents('/var/data/' . $_GET['v']);",
                     "copy('https://api.example.test/a', '/tmp/' . $_GET['v']);"):
            report, _ = scan("<?php\n" + code + "\n")
            self.assertEqual(len(by_class(report, "path_traversal")), 1, code)

    def test_ssrf(self):
        self.one("curl_init($_GET['v']);", "php.ssrf.curl_init", "ssrf")
        self.one("$ch = curl_init();\ncurl_setopt($ch, CURLOPT_URL, $_GET['v']);",
                 "php.ssrf.curl_setopt", "ssrf")
        self.one("wp_remote_get($_GET['v']);", "php.ssrf.wp_remote_get", "ssrf")
        report, _ = scan("<?php\ncurl_setopt($ch, CURLOPT_TIMEOUT, $_GET['v']);\n")
        self.assertEqual(report["findings"], [])

    def test_deserialization(self):
        self.one("unserialize($_GET['v']);", "php.deserialization.unserialize", "deserialization")
        self.one("maybe_unserialize($_POST['x']);", "php.deserialization.maybe_unserialize",
                 "deserialization", source_text="$_POST['x']")

    def test_open_redirect_and_header_injection(self):
        f = self.one("wp_redirect($_GET['v']);", "php.open_redirect.wp_redirect", "open_redirect")
        self.assertEqual(f["severity"], "low")
        self.one("header('Location: ' . $_GET['v']);", "php.open_redirect.header", "open_redirect")
        self.one("header('LOCATION:' . $_GET['v']);", "php.open_redirect.header", "open_redirect")
        g = self.one("header('X-Name: ' . $_GET['v']);", "php.header_injection.header", "header_injection")
        self.assertEqual((g["severity"], g["confidence"]), ("low", "low"))
        report, _ = scan("<?php\nwp_redirect('/local/' . $_GET['v']);\n")
        self.assertEqual(report["findings"], [])

    def test_xxe_needs_literal_noent(self):
        self.one("simplexml_load_string($_GET['v'], 'SimpleXMLElement', LIBXML_NOENT);",
                 "php.xxe.simplexml_load_string", "xxe")
        report, _ = scan("<?php\nsimplexml_load_string($_GET['v']);\n")
        self.assertEqual(report["findings"], [])
        report, _ = scan("<?php\n$d = new DOMDocument();\n$d->loadXML($_GET['v'], LIBXML_NOENT);\n")
        self.assertEqual(rules(report), ["php.xxe.loadxml"])

    def test_other_sources(self):
        for code, kind in (
            ("echo $_SERVER['HTTP_USER_AGENT'];", "request_global"),
            ("echo $_SERVER['REQUEST_URI'];", "request_global"),
            ("$h = getallheaders();\necho $h['X'];", "header_function"),
            ("echo filter_input(INPUT_GET, 'x');", "filter_input"),
            ("echo filter_input(INPUT_GET, 'x', FILTER_UNSAFE_RAW);", "filter_input"),
            ("echo get_query_var('x');", "wp_query_var"),
            ("echo $request->get_param('x');", "wp_request_param"),
            ("echo file_get_contents('php://input');", "input_stream"),
            ("echo $_COOKIE['c'];", "request_global"),
        ):
            report, _ = scan("<?php\n" + code + "\n")
            self.assertEqual([f["source"]["kind"] for f in report["findings"]], [kind], code)
        medium = scan("<?php\necho get_query_var('x');\n")[0]["findings"][0]
        self.assertEqual(medium["confidence"], "medium")

    def test_non_sources(self):
        for code in (
            "echo $_SERVER['SERVER_NAME'];",
            "echo $_SERVER['DOCUMENT_ROOT'];",
            "echo filter_input(INPUT_GET, 'x', FILTER_VALIDATE_INT);",
            "echo $_FILES['f']['tmp_name'];",
            "echo $_ENV['HOME'];",
        ):
            report, _ = scan("<?php\n" + code + "\n")
            self.assertEqual(report["findings"], [], code)


class SanitizerTests(unittest.TestCase):
    def assertClean(self, code):
        report, _ = scan("<?php\n" + code + "\n")
        self.assertEqual(report["findings"], [], code)

    def test_prepared_statement_as_a_callable(self):
        prepared = "$s = $db->prepare($_GET['q']); "
        for callable_ in ("array($s, 'bind_param')", '[$s, "bind_result"]'):
            report, _ = scan("<?php\n" + prepared + "call_user_func_array(%s, $a);\n" % callable_)
            self.assertNotIn("code_injection", [f["class"] for f in report["findings"]], callable_)
        report, _ = scan("<?php\ncall_user_func_array(array($_GET['c'], 'run'), $a);\n")
        self.assertEqual([f["class"] for f in report["findings"]], ["code_injection"])

    def test_all_class_sanitizers(self):
        self.assertClean("$id = intval($_GET['i']);\nmysqli_query($c, \"SELECT $id\");")
        self.assertClean("$id = (int) $_GET['i'];\nmysqli_query($c, \"SELECT $id\");")
        self.assertClean("$id = absint($_GET['i']);\n$wpdb->query(\"SELECT $id\");\necho $id;")
        self.assertClean("echo strlen($_GET['i']), count($_GET), md5($_GET['i']);")

    def test_class_specific_sanitizers(self):
        self.assertClean("echo esc_html($_GET['v']);")
        self.assertClean("echo '<a href=\"' . esc_url($_GET['v']) . '\">';")
        self.assertClean("echo htmlspecialchars($_GET['v'], ENT_QUOTES);")
        self.assertClean("system('ls ' . escapeshellarg($_GET['v']));")
        self.assertClean("readfile('/srv/files/' . basename($_GET['v']));")
        self.assertClean("$wpdb->query(\"SELECT '\" . esc_sql($_GET['v']) . \"'\");")
        self.assertClean("wp_redirect(wp_validate_redirect($_GET['v']));")

    def test_prepare_neutralizes_only_later_arguments(self):
        self.assertClean("$wpdb->query($wpdb->prepare('SELECT * FROM t WHERE a = %s', $_GET['v']));")
        self.assertClean("$r = $wpdb->get_results($wpdb->prepare('SELECT %d', $_GET['n']));")
        report, _ = scan("<?php\n$x = $wpdb->prepare('SELECT %s', $_GET['v']);\necho $x;\n")
        self.assertEqual(rules(report), ["php.xss.echo"])

    def test_tainted_prepare_format_string_is_a_finding(self):
        report, data = scan("<?php\n$wpdb->prepare(\"SELECT * FROM t WHERE a = '\" . $_GET['v'] . \"' AND b = %d\", 3);\n")
        self.assertEqual(rules(report), ["php.sqli.wpdb_prepare"])
        (f,) = report["findings"]
        self.assertEqual(f["sink"]["argument"], 0)
        self.assertEqual(f["confidence"], "high")

    def test_sanitizer_for_another_class_does_not_help(self):
        report, _ = scan("<?php\n$v = esc_html($_GET['v']);\nmysqli_query($c, \"SELECT '$v'\");\n")
        (f,) = report["findings"]
        self.assertEqual(f["class"], "sqli")
        self.assertEqual([(s["name"], s["effect"]) for s in f["sanitizers"]],
                         [("esc_html", "neutralizes_other_class")])
        report, _ = scan("<?php\necho esc_sql($_GET['v']);\n")
        (g,) = report["findings"]
        self.assertEqual(g["sanitizers"][0]["effect"], "neutralizes_other_class")

    def test_weak_sanitizers_keep_finding_with_low_confidence(self):
        report, data = scan("<?php\n$v = addslashes($_GET['v']);\nmysqli_query($c, \"SELECT '$v'\");\n")
        (f,) = report["findings"]
        self.assertEqual((f["class"], f["confidence"]), ("sqli", "low"))
        self.assertEqual(f["sanitizers"][0]["effect"], "weak")
        self.assertEqual(slice_of(data, "a.php", f["sanitizers"][0]), "addslashes($_GET['v'])")
        report, _ = scan("<?php\nsystem(escapeshellcmd($_GET['v']));\n")
        (g,) = report["findings"]
        self.assertEqual((g["class"], g["confidence"]), ("cmdi", "low"))

    def test_guards_validate_variables(self):
        self.assertClean("$id = $_GET['i'];\nif (!is_numeric($id)) { die('bad'); }\n"
                         "mysqli_query($c, \"SELECT $id\");")
        self.assertClean("$id = $_GET['i'];\nif (ctype_digit($id)) {\nmysqli_query($c, \"SELECT $id\");\n}")
        self.assertClean("$m = $_GET['m'];\nif (!in_array($m, ['a', 'b'], true)) { return; }\necho $m;")
        report, _ = scan("<?php\n$id = $_GET['i'];\nif (is_numeric($id)) { $ok = 1; }\n"
                         "mysqli_query($c, \"SELECT $id\");\n")
        self.assertEqual(rules(report), ["php.sqli.mysqli_query"])

    def test_terminating_wp_functions_end_the_guard_branch(self):
        self.assertClean("$a = $_POST['a'];\nif (!in_array($a, $this->allowed, true)) { wp_die('no'); }\n"
                         "call_user_func(array($this, $a));")
        report, _ = scan("<?php\n$a = $_POST['a'];\nif (!in_array($a, $this->allowed, true)) { log_it(); }\n"
                         "call_user_func(array($this, $a));\n")
        self.assertEqual(rules(report), ["php.code_injection.call_user_func"])

    def test_filter_var(self):
        self.assertClean("echo filter_var($_GET['v'], FILTER_VALIDATE_INT);")
        self.assertClean("echo filter_var($_GET['v'], FILTER_SANITIZE_SPECIAL_CHARS);")
        report, _ = scan("<?php\necho filter_var($_GET['v']);\n")
        self.assertEqual(rules(report), ["php.xss.echo"])


class PropagationTests(unittest.TestCase):
    def test_passthrough_and_unknown_functions(self):
        report, _ = scan("<?php\necho trim(strtolower($_GET['v']));\n")
        self.assertEqual(rules(report), ["php.xss.echo"])
        report, _ = scan("<?php\necho some_unknown_function($_GET['v']);\n")
        self.assertEqual(report["findings"], [])
        self.assertEqual(report["coverage"]["unknown_calls"], 1)

    def test_foreach_array_interpolation_heredoc_compound(self):
        code = """<?php
foreach ($_POST as $k => $v) { echo $k; }
$list = array('a' => $_GET['x']);
foreach ($list as $item) { echo $item; }
$s = "id={$_GET['y']}";
echo $s;
$h = <<<EOT
value $_GET[z] here
EOT;
echo $h;
$t = 'x';
$t .= $_GET['w'];
echo $t;
[$p, $q] = $_GET['pair'];
echo $q;
$box['k'] = $_GET['b'];
echo $box['k'];
"""
        report, data = scan(code)
        lines = sorted(f["sink"]["span"]["start_line"] for f in report["findings"])
        expected = {2, 4, 6, 10, 13, 15, 17}
        self.assertEqual(set(lines), expected)
        keys = [f for f in report["findings"] if f["sink"]["span"]["start_line"] == 2]
        self.assertEqual({slice_of(data, "a.php", f["source"]) for f in keys}, {"$_POST"})

    def test_array_destructuring_with_keys(self):
        report, _ = scan("<?php\nlist('a' => $x, 'b' => $y) = $_GET;\necho $y;\n")
        self.assertEqual(rules(report), ["php.xss.echo"])

    def test_property_within_method_and_across_methods(self):
        code = """<?php
class A {
  function run() { $this->v = $_GET['p']; echo $this->v; }
  function other() { echo $this->v; }
}
"""
        report, _ = scan(code)
        found = sorted((f["sink"]["span"]["start_line"], f["scope"]["name"], f["interprocedural"],
                        f["confidence"]) for f in report["findings"])
        self.assertEqual(found, [(3, "A::run", False, "high"), (4, "A::other", True, "medium")])

    def test_branch_join_and_literal_reassignment(self):
        report, _ = scan("<?php\n$v = 'safe';\nif ($c) { $v = $_GET['v']; } else { $v = 'x'; }\necho $v;\n")
        self.assertEqual(rules(report), ["php.xss.echo"])
        report, _ = scan("<?php\n$v = $_GET['v'];\n$v = 'literal';\necho $v;\n")
        self.assertEqual(report["findings"], [])
        report, _ = scan("<?php\n$v = $_GET['v'];\nswitch ($m) { case 1: $v = 'a'; break; default: $v = 'b'; }\necho $v;\n")
        self.assertEqual(report["findings"], [])
        report, _ = scan("<?php\n$v = 'a';\nswitch ($m) { case 1: $v = $_GET['v']; break; default: $v = 'b'; }\necho $v;\n")
        self.assertEqual(rules(report), ["php.xss.echo"])
        report, _ = scan("<?php\ntry { $v = $_GET['v']; } catch (Exception $e) { $v = 'x'; }\necho $v;\n")
        self.assertEqual(rules(report), ["php.xss.echo"])

    def test_loop_reaches_fixpoint(self):
        code = "<?php\n$a = '';\n$b = '';\nfor ($i = 0; $i < 3; $i++) { echo $b; $b = $a; $a = $_GET['x']; }\n"
        report, _ = scan(code)
        self.assertEqual(rules(report), ["php.xss.echo"])

    def test_closure_inherits_captured_taint(self):
        code = "<?php\n$v = $_GET['v'];\n$f = function () use ($v) { echo $v; };\n$g = fn() => print($v);\n"
        report, _ = scan(code)
        scopes = sorted((x["scope"]["kind"], x["sink"]["span"]["start_line"]) for x in report["findings"])
        self.assertEqual(scopes, [("closure", 3), ("closure", 4)])
        self.assertEqual({x["scope"]["name"] for x in report["findings"]}, {"{closure}"})
        report, _ = scan("<?php\n$v = $_GET['v'];\n$f = function () { echo $v; };\n")
        self.assertEqual(report["findings"], [])

    def test_global_statement_clears_taint(self):
        code = "<?php\nfunction f() { global $v; echo $v; }\n$v = $_GET['v'];\nf();\n"
        report, _ = scan(code)
        self.assertEqual(report["findings"], [])

    def test_ternary_and_null_coalesce(self):
        report, _ = scan("<?php\n$a = isset($_GET['a']) ? $_GET['a'] : 'd';\necho $a;\n"
                         "$b = $_GET['b'] ?? 'd';\necho $b;\n")
        self.assertEqual(len(report["findings"]), 2)

    def test_preg_match_out_parameter(self):
        report, _ = scan("<?php\npreg_match('/(.*)/', $_GET['v'], $m);\necho $m[1];\n")
        self.assertEqual(rules(report), ["php.xss.echo"])


class InterproceduralTests(unittest.TestCase):
    def test_wrapper_getter_across_files(self):
        report, data = scan({
            "a.php": "<?php\nfunction get_id() { return $_GET['id']; }\n",
            "b.php": "<?php\n$id = get_id();\nmysqli_query($c, \"SELECT $id\");\n",
        })
        (f,) = report["findings"]
        self.assertTrue(f["interprocedural"])
        self.assertEqual(f["confidence"], "medium")
        self.assertEqual(f["source"]["path"], "a.php")
        self.assertEqual(f["sink"]["path"], "b.php")
        self.assertEqual(slice_of(data, "a.php", f["source"]), "$_GET['id']")
        self.assertEqual({s["path"] for s in f["steps"]}, {"a.php", "b.php"})
        self.assertEqual(f["steps"][0]["path"], "a.php")
        self.assertEqual(f["steps"][-1]["path"], "b.php")
        self.assertLessEqual(len(f["steps"]), 24)

    def test_parameter_reaches_sink_inside_callee(self):
        report, data = scan({
            "lib.php": "<?php\nfunction run_query($sql) {\n  global $wpdb;\n  return $wpdb->get_results($sql);\n}\n",
            "use.php": "<?php\nrun_query('SELECT ' . $_GET['q']);\n",
        })
        (f,) = report["findings"]
        self.assertEqual(f["rule"], "php.sqli.wpdb_get_results")
        self.assertTrue(f["interprocedural"])
        self.assertEqual(f["confidence"], "medium")
        self.assertEqual(f["sink"]["path"], "lib.php")
        self.assertEqual(f["source"]["path"], "use.php")
        self.assertEqual(f["scope"]["name"], "run_query")
        self.assertEqual(slice_of(data, "lib.php", f["sink"]), "$wpdb->get_results($sql)")

    def test_sanitizer_inside_callee_is_honoured(self):
        report, _ = scan({
            "lib.php": "<?php\nfunction run($v) { $v = intval($v); mysqli_query($c, \"SELECT $v\"); }\n",
            "use.php": "<?php\nrun($_GET['q']);\n",
        })
        self.assertEqual(report["findings"], [])

    def test_sanitizer_before_call_is_honoured(self):
        report, _ = scan({
            "lib.php": "<?php\nfunction run($v) { mysqli_query($c, \"SELECT $v\"); }\n",
            "use.php": "<?php\nrun(intval($_GET['q']));\nrun(esc_html($_GET['q']));\n",
        })
        self.assertEqual([f["source"]["span"]["start_line"] for f in report["findings"]], [3])

    def test_transitive_two_levels(self):
        report, _ = scan({
            "a.php": "<?php\nfunction outer($x) { inner($x); }\nfunction inner($y) { system($y); }\n",
            "b.php": "<?php\nouter($_POST['c']);\n",
        })
        (f,) = report["findings"]
        self.assertEqual(f["rule"], "php.cmdi.system")
        self.assertEqual((f["sink"]["path"], f["source"]["path"]), ("a.php", "b.php"))

    def test_return_value_flows_through_parameter(self):
        report, _ = scan("<?php\nfunction ident($v) { return trim($v); }\n"
                         "function safe($v) { return intval($v); }\n"
                         "echo ident($_GET['a']);\necho safe($_GET['a']);\n")
        self.assertEqual([f["sink"]["span"]["start_line"] for f in report["findings"]], [4])
        self.assertTrue(report["findings"][0]["interprocedural"])

    def test_this_method_resolution(self):
        code = """<?php
namespace App;
class C extends Base {
  function entry() { $this->render($_GET['n']); self::stat($_GET['m']); }
  function render($x) { echo $x; }
  static function stat($y) { system($y); }
}
class Base { function inherited($z) { echo $z; } }
class D extends Base { function go() { $this->inherited($_GET['q']); } }
"""
        report, _ = scan(code)
        names = sorted((f["rule"], f["scope"]["name"]) for f in report["findings"])
        self.assertEqual(names, [("php.cmdi.system", "App\\C::stat"),
                                 ("php.xss.echo", "App\\Base::inherited"),
                                 ("php.xss.echo", "App\\C::render")])

    def test_namespaced_function_and_static_class_call(self):
        report, _ = scan({
            "lib.php": "<?php\nnamespace Lib;\nfunction show($v) { echo $v; }\nclass U { static function go($v) { eval($v); } }\n",
            "app.php": "<?php\nnamespace App;\nuse Lib\\U;\nuse function Lib\\show;\nshow($_GET['a']);\n\\Lib\\show($_GET['b']);\nU::go($_GET['c']);\n",
        })
        self.assertEqual(sorted(f["rule"] for f in report["findings"]),
                         ["php.code_injection.eval", "php.xss.echo", "php.xss.echo"])
        self.assertEqual(report["coverage"]["project_calls_resolved"], 3)

    def test_new_receiver_is_proven_and_unknown_receiver_is_assumed(self):
        report, _ = scan({
            "a.php": "<?php\nclass K { function show($v) { echo $v; } }\n",
            "b.php": "<?php\n$k = new K();\n$k->show($_GET['x']);\n$other->show($_GET['y']);\n",
        })
        found = {f["source"]["span"]["start_line"]: (f["confidence"], assumptions(f)) for f in report["findings"]}
        self.assertEqual(found, {
            3: ("medium", []),
            4: ("low", ["The engine assumed that this call runs K::show(). The receiver class is unknown."])})

    def test_array_map_callable_uses_callee_summary(self):
        code = """<?php
class M {
  private function quote($v) { return $this->db->prepare('%s', $v); }
  private function raw($v) { return "'" . $v . "'"; }
  function safe() { $in = implode(',', array_map(array($this, 'quote'), $_GET['t'])); $this->wpdb->get_var("SELECT 1 WHERE x IN ($in)"); }
  function unsafe() { $in = implode(',', array_map(array($this, 'raw'), $_GET['t'])); $this->wpdb->get_var("SELECT 1 WHERE x IN ($in)"); }
}
"""
        report, _ = scan(code)
        self.assertEqual([(f["rule"], f["scope"]["name"]) for f in report["findings"]],
                         [("php.sqli.wpdb_get_var", "M::unsafe")])

    def test_callable_array_dispatch_is_medium_confidence(self):
        report, _ = scan("<?php\ncall_user_func(array($this, $_POST['m']));\ncall_user_func($_POST['f']);\n")
        self.assertEqual([(f["sink"]["span"]["start_line"], f["confidence"]) for f in report["findings"]],
                         [(3, "high"), (2, "medium")])

    def test_recursion_terminates(self):
        report, _ = scan("<?php\nfunction r($n) { if ($n) { r($n); } echo $n; }\nr($_GET['n']);\n")
        self.assertEqual(rules(report), ["php.xss.echo"])

    def test_constructor_parameter_sink(self):
        report, _ = scan("<?php\nclass W { function __construct($c) { system($c); } }\nnew W($_GET['c']);\n")
        self.assertEqual(rules(report), ["php.cmdi.system"])

    def test_ambiguous_function_follows_each_declaration(self):
        report, _ = scan({
            "a.php": "<?php\nfunction dup($v) { echo $v; }\n",
            "b.php": "<?php\nfunction dup($v) { echo $v; }\n",
            "c.php": "<?php\ndup($_GET['x']);\n",
        })
        self.assertEqual([(f["sink"]["path"], f["confidence"]) for f in report["findings"]],
                         [("a.php", "low"), ("b.php", "low")])
        for f in report["findings"]:
            self.assertEqual(assumptions(f), ["The engine assumed that this call runs dup(). "
                                              "The project declares the function more than once."])
        self.assertEqual(report["coverage"]["forked_calls"], 1)
        self.assertEqual(report["coverage"]["project_calls_resolved"], 0)
        self.assertEqual(report["diagnostics"], [])


class CallForkingTests(unittest.TestCase):
    """Calls with several possible targets, and receivers whose class comes from `new`."""

    @staticmethod
    def shows(*bodies):
        """One class C0, C1, ... per body, each with a method show($v)."""
        return "<?php\n" + "".join("class C%d { function show($v) { %s } }\n" % (i, body)
                                   for i, body in enumerate(bodies))

    def outcome(self, use, lib=None):
        """(sink scope, confidence, is assumed) of each finding, and the report."""
        report, _ = scan({"lib.php": lib or self.shows("echo $v;", "print($v);"), "use.php": "<?php\n" + use})
        return sorted((f["scope"]["name"], f["confidence"], bool(assumptions(f)))
                      for f in report["findings"]), report

    def test_unknown_receiver_with_one_candidate(self):
        found, report = self.outcome("$o->show($_GET['x']);", self.shows("echo $v;"))
        self.assertEqual(found, [("C0::show", "low", True)])
        self.assertEqual(assumptions(report["findings"][0]),
                         ["The engine assumed that this call runs C0::show(). The receiver class is unknown."])

    def test_dynamic_class_is_an_unknown_receiver(self):
        lib = "<?php\nclass S { static function show($v) { echo $v; } }\n"
        found, _ = self.outcome("$cls::show($_GET['x']);", lib)
        self.assertEqual(found, [("S::show", "low", True)])

    def test_only_the_unsafe_candidate_reports(self):
        found, _ = self.outcome("$o->show($_GET['x']);",
                                self.shows("return 1;", "echo esc_html($v);", "echo $v;"))
        self.assertEqual(found, [("C2::show", "low", True)])

    def test_cap_counts_every_declaration(self):
        found, report = self.outcome("$o->show($_GET['x']);",
                                     self.shows("return 1;", "return 2;", "return 3;", "echo $v;"))
        self.assertEqual(found, [])
        self.assertEqual([d["code"] for d in report["diagnostics"]], ["fork_cap_exceeded"])
        self.assertEqual(report["coverage"]["forked_calls"], 0)

    def test_cap_applies_to_functions(self):
        files = {"%d.php" % i: "<?php\nfunction dup($v) { echo $v; }\n" for i in range(4)}
        report, _ = scan({**files, "use.php": "<?php\ndup($_GET['x']);\n"})
        self.assertEqual(report["findings"], [])
        self.assertEqual([d["code"] for d in report["diagnostics"]], ["fork_cap_exceeded"])

    def test_new_selects_the_class(self):
        for use in ("$o = new C1();\n$o->show($_GET['x']);", "(new C1())->show($_GET['x']);",
                    "$o = new C1();\n$o::show($_GET['x']);",
                    "function f() { $o = new C1(); $o->show($_GET['x']); }"):
            found, report = self.outcome(use)
            self.assertEqual(found, [("C1::show", "medium", False)], use)
            self.assertEqual(report["coverage"]["forked_calls"], 0)

    def test_several_new_classes_are_each_followed(self):
        found, _ = self.outcome("if ($a) { $o = new C0(); } else { $o = new C1(); }\n$o->show($_GET['x']);",
                                self.shows("echo $v;", "print($v);", "die($v);"))
        self.assertEqual(found, [("C0::show", "medium", False), ("C1::show", "medium", False)])

    def test_new_with_an_external_class_or_missing_method_is_not_followed(self):
        for use in ("$o = new PDO();\n$o->show($_GET['x']);", "(new Vendor\\X())->show($_GET['x']);",
                    "class E {}\n$o = new E();\n$o->show($_GET['x']);"):
            found, report = self.outcome(use)
            self.assertEqual(found, [], use)
            self.assertEqual(report["coverage"]["forked_calls"], 0, use)

    def test_any_other_write_makes_the_class_unknown(self):
        for write in ("$o = make();", "$o = &$p;", "$p = &$o;", "foreach ($list as $o) {}", "[$o] = make();",
                      "global $o;", "static $o;", "$o ??= make();", "try { f(); } catch (E $o) {}"):
            found, _ = self.outcome("function f() { $o = new C1(); %s $o->show($_GET['x']); }" % write)
            self.assertEqual(found, [("C0::show", "low", True), ("C1::show", "low", True)], write)

    def test_parameters_and_captured_variables_have_an_unknown_class(self):
        for use in ("function f($o) { $o = new C1(); $o->show($_GET['x']); }",
                    "$o = new C1();\n$f = function () use ($o) { $o->show($_GET['x']); };",
                    "$f = function ($o) { $o = new C1(); $o->show($_GET['x']); };",
                    "$f = fn($o) => $o->show($_GET['x']);"):
            found, _ = self.outcome(use)
            self.assertEqual(found, [("C0::show", "low", True), ("C1::show", "low", True)], use)

    def test_write_at_the_end_of_a_loop_reaches_the_next_iteration(self):
        found, _ = self.outcome("$o = new C1();\nwhile ($a) { $o->show($_GET['x']); $o = make(); }")
        self.assertEqual(found, [("C0::show", "low", True), ("C1::show", "medium", False)])

    def test_return_value_of_a_candidate_reaches_a_later_sink(self):
        lib = ("<?php\nclass R { function load() { return $_GET['x']; } }\n"
               "class T { function pass($v) { return trim($v); } }\n")
        found, _ = self.outcome("echo $o->load();\nsystem($p->pass($_POST['y']));", lib)
        self.assertEqual(found, [("{main}", "low", True), ("{main}", "low", True)])

    def test_mark_survives_a_wrapper(self):
        found, report = self.outcome("function wrap($o, $v) { $o->show($v); }\nwrap($o, $_GET['x']);",
                                     self.shows("echo $v;"))
        self.assertEqual(found, [("C0::show", "low", True)])
        self.assertIn("C0::show()", assumptions(report["findings"][0])[0])

    def test_mark_survives_a_property(self):
        lib = ("<?php\nclass P { private $p; function set_p($v) { $this->p = $v; }\n"
               "function out() { echo $this->p; } }\n")
        found, _ = self.outcome("$o->set_p($_GET['x']);", lib)
        self.assertEqual(found, [("P::out", "low", True)])

    def test_proven_flow_wins_over_an_assumed_flow(self):
        lib = self.shows("echo $v;")
        proven = "function a($v) { $o = new C0(); $o->show($v); }\n"
        guessed = "function b($o, $v) { $o->show($v); }\n"
        for order in ("a($x); b($o, $x);", "b($o, $x); a($x);"):
            for first, second in ((proven, guessed), (guessed, proven)):
                report, _ = scan({"a.php": "<?php\n" + first, "b.php": lib, "c.php": "<?php\n" + second,
                                  "d.php": "<?php\n$x = $_GET['x'];\n" + order})
                (f,) = report["findings"]
                self.assertEqual((f["confidence"], assumptions(f)), ("medium", []), (order, first))

    def test_weak_proven_flow_wins_over_an_assumed_flow(self):
        lib = "<?php\nclass Q { function run($v) { mysqli_query($c, \"SELECT '$v'\"); } }\n"
        proven = "$q = new Q();\n$q->run(addslashes($x));\n"
        guessed = "$other->run($x);\n"
        for order in (proven + guessed, guessed + proven):
            report, _ = scan({"lib.php": lib, "use.php": "<?php\n$x = $_GET['x'];\n" + order})
            (f,) = report["findings"]
            self.assertEqual((f["confidence"], assumptions(f)), ("low", []), order)

    def test_full_lists_keep_proven_entries(self):
        guessed = "".join("$o->many%d($v);\n" % i for i in range(20))
        lib = "<?php\nclass M {\n" + "".join(
            "function many%d($v) { echo $v; }\n" % i for i in range(20)) + "}\n"
        use = "function all($o, $v) {\n" + guessed + "system($v);\n}\nall($o, $_GET['x']);"
        found, _ = self.outcome(use, lib)
        self.assertIn(("all", "medium", False), found)
        self.assertEqual(len(found), taint_engine.MAX_HITS_PER_PARAM)

    def test_max_findings_keeps_proven_findings(self):
        lib = "<?php\n" + "".join("class C%d { function run%d($v) { system($v); } }\n" % (i, i) for i in range(9))
        use = "<?php\n" + "".join("$o->run%d($_GET['x']);\n" % i for i in range(9)) + "echo $_GET['y'];\n"
        report, _ = scan({"lib.php": lib, "use.php": use}, max_findings=2)
        self.assertEqual([(f["class"], bool(assumptions(f))) for f in report["findings"]],
                         [("cmdi", True), ("xss", False)])

    def test_external_static_call_and_missing_this_method_do_not_fork(self):
        for use in ("Vendor::show($_GET['x']);", "class E { function go() { $this->show($_GET['x']); } }",
                    "class E { function go() { self::show($_GET['x']); parent::show($_GET['x']); } }"):
            found, report = self.outcome(use)
            self.assertEqual(found, [], use)
            self.assertEqual(report["coverage"]["forked_calls"], 0, use)

    def test_array_map_callback_keeps_single_declaration_resolution(self):
        files = {name: "<?php\nfunction dup($v) { echo $v; return $v; }\n" for name in ("a.php", "b.php")}
        report, _ = scan({**files, "use.php": "<?php\narray_map('dup', $_GET);\n"})
        self.assertEqual(report["findings"], [])
        self.assertEqual([d["code"] for d in report["diagnostics"]], ["ambiguous_calls"])

    def test_recursion_through_a_forked_call_terminates(self):
        found, _ = self.outcome("$o->walk($_GET['x']);",
                                "<?php\nclass N { function walk($v) { $this->next->walk($v); echo $v; } }\n")
        self.assertEqual(found, [("N::walk", "low", True)])

    def test_file_order_does_not_change_the_output(self):
        files = {
            "a.php": self.shows("echo $v;", "print($v); return $v;"),
            "b.php": "<?php\nfunction dup($v) { system($v); }\n",
            "c.php": "<?php\nfunction dup($v) { eval($v); }\nfunction w($o, $v) { return $o->show($v); }\n",
            "d.php": "<?php\ndup($_GET['a']);\necho w($o, $_GET['b']);\n$k = new C0();\n$k->show($_GET['b']);\n",
        }
        first, _ = scan(files)
        second, _ = scan(dict(reversed(list(files.items()))))
        self.assertGreater(len(first["findings"]), 4)
        self.assertEqual(json.dumps(first, sort_keys=True), json.dumps(second, sort_keys=True))


class PropertyTests(unittest.TestCase):
    EXPORTER = """<?php
class Exporter {
    private $dir;
    public function __construct() { $this->dir = $_POST['dir']; }
    public function run() { return file_get_contents($this->dir . '/x.csv'); }
}
"""

    def test_constructor_write_reaches_sink_in_other_method(self):
        report, data = scan(self.EXPORTER)
        (f,) = report["findings"]
        self.assertEqual(f["rule"], "php.path_traversal.file_get_contents")
        self.assertTrue(f["interprocedural"])
        self.assertEqual(f["confidence"], "medium")
        self.assertEqual(f["scope"]["name"], "Exporter::run")
        self.assertEqual(slice_of(data, "a.php", f["source"]), "$_POST['dir']")
        self.assertEqual(report["coverage"]["property_flows"], 1)

    def test_declaration_order_does_not_matter(self):
        code = """<?php
class Exporter {
    public function run() { return file_get_contents($this->dir . '/x.csv'); }
    public function __construct() { $this->dir = $_POST['dir']; }
}
"""
        report, _ = scan(code)
        self.assertEqual(rules(report), ["php.path_traversal.file_get_contents"])

    def test_steps_show_property_write_and_read_spans(self):
        report, data = scan(self.EXPORTER)
        (f,) = report["findings"]
        by_reason = {s["reason"]: slice_of(data, "a.php", s) for s in f["steps"]}
        self.assertEqual(by_reason["Stored in property Exporter::$dir"], "$this->dir = $_POST['dir']")
        self.assertEqual(by_reason["Read from property Exporter::$dir in Exporter::run"], "$this->dir")
        reasons = [s["reason"] for s in f["steps"]]
        self.assertLess(reasons.index("Stored in property Exporter::$dir"),
                        reasons.index("Read from property Exporter::$dir in Exporter::run"))
        self.assertLessEqual(len(f["steps"]), 24)

    def test_constructor_injection_from_another_file(self):
        report, data = scan({
            "lib.php": "<?php\nnamespace Lib;\nclass C {\n  private $d;\n"
                       "  function __construct($x) { $this->d = $x; }\n"
                       "  function go() { unlink($this->d); }\n}\n",
            "use.php": "<?php\nuse Lib\\C;\n$c = new C($_GET['d']);\n$c->go();\n",
        })
        (f,) = report["findings"]
        self.assertEqual((f["sink"]["path"], f["source"]["path"]), ("lib.php", "use.php"))
        self.assertTrue(f["interprocedural"])
        self.assertEqual(f["confidence"], "medium")
        self.assertEqual({s["path"] for s in f["steps"]}, {"lib.php", "use.php"})
        self.assertTrue(any(s["reason"] == "Stored in property Lib\\C::$d" for s in f["steps"]))

    def test_new_self_and_static_inside_class(self):
        code = """<?php
class F {
  private $p;
  function __construct($v = '') { $this->p = $v; }
  static function make() { return new self($_GET['p']); }
  function out() { echo $this->p; }
}
"""
        report, _ = scan(code)
        self.assertEqual(rules(report), ["php.xss.echo"])

    def test_setter_pattern(self):
        code = """<?php
class S {
  private $x;
  function set_x($v) { $this->x = $v; }
  function load() { $this->set_x($_GET['a']); }
  function out() { system($this->x); }
}
"""
        report, _ = scan(code)
        self.assertEqual(rules(report), ["php.cmdi.system"])
        self.assertTrue(report["findings"][0]["interprocedural"])

    def test_static_property(self):
        code = """<?php
class T {
  private static $q = '';
  static function load() { self::$q = $_GET['q']; }
  static function out() { echo static::$q; }
  function out2() { echo self::$q; }
}
"""
        report, _ = scan(code)
        self.assertEqual([f["scope"]["name"] for f in report["findings"]], ["T::out", "T::out2"])

    def test_subclass_reads_parent_property(self):
        code = """<?php
namespace N;
class Base { protected $v; function __construct() { $this->v = $_GET['v']; } }
class Kid extends Base { function out() { echo $this->v; } }
class Stranger { function out() { echo $this->v; } }
"""
        report, _ = scan(code)
        self.assertEqual([f["scope"]["name"] for f in report["findings"]], ["N\\Kid::out"])

    def test_sanitizer_before_write_neutralizes(self):
        code = """<?php
class Z {
  function __construct() { $this->id = intval($_GET['i']); $this->t = esc_html($_GET['t']); }
  function out() { mysqli_query($c, "SELECT " . $this->id); echo $this->t; }
  function sql() { mysqli_query($c, "SELECT '" . $this->t . "'"); }
}
"""
        report, _ = scan(code)
        self.assertEqual([f["scope"]["name"] for f in report["findings"]], ["Z::sql"])
        self.assertEqual(report["findings"][0]["sanitizers"][0]["effect"], "neutralizes_other_class")

    def test_unrelated_class_same_property_name(self):
        code = """<?php
class One { function __construct() { $this->dir = $_GET['d']; } }
class Two { function run() { return file_get_contents($this->dir); } }
"""
        report, _ = scan(code)
        self.assertEqual(report["findings"], [])
        self.assertEqual(report["coverage"]["property_flows"], 1)

    def test_other_objects_properties_not_followed(self):
        code = """<?php
class P {
  function a($obj) { $obj->p = $_GET['x']; $this->o->p = $_GET['y']; }
  function b($obj) { echo $obj->p; echo $this->o->p; }
}
"""
        report, _ = scan(code)
        self.assertEqual(report["findings"], [])

    def test_promoted_constructor_parameter(self):
        code = """<?php
class Pr {
  public function __construct(private string $dir, public ?int $n = 1) {}
  public function go() { readfile($this->dir); }
}
function build() { return new Pr($_GET['d'], 3); }
"""
        report, _ = scan(code)
        self.assertEqual(rules(report), ["php.path_traversal.readfile"])
        self.assertTrue(report["findings"][0]["interprocedural"])

    def test_literal_assignment_kills_locally_but_not_class_summary(self):
        code = """<?php
class K {
  function a() { $this->p = $_GET['x']; }
  function b() { $this->p = 'safe'; echo $this->p; }
  function c() { echo $this->p; }
}
"""
        report, _ = scan(code)
        self.assertEqual([f["scope"]["name"] for f in report["findings"]], ["K::c"])

    def test_array_and_concat_property_writes(self):
        code = """<?php
class Q {
  function a() { $this->rows['k'] = $_GET['x']; $this->buf = ''; $this->buf .= $_GET['y']; }
  function b() { echo $this->rows['k']; echo $this->buf; }
}
"""
        report, _ = scan(code)
        self.assertEqual(len(report["findings"]), 2)

    def test_engine_version_and_limitations(self):
        report, _ = scan("<?php\n")
        self.assertEqual(report["engine_version"], 7)
        self.assertEqual(report["coverage"]["property_flows"], 0)
        self.assertFalse(any("only followed inside one method" in x for x in report["limitations"]))


class RobustnessTests(unittest.TestCase):
    def test_partial_syntax_error_still_analyzes_valid_code(self):
        code = ("<?php\nfunction ok() { echo $_GET['a']; }\n"
                "function broken( { echo $_GET['b'] ; ;; $x = ;\n"
                "function also_ok() { system($_POST['c']); }\n")
        report, _ = scan(code)
        self.assertEqual(report["coverage"]["files_with_syntax_errors"], 1)
        self.assertEqual(report["coverage"]["files_parsed"], 1)
        self.assertIn("syntax_error_partial", [d["code"] for d in report["diagnostics"]])
        found = {f["rule"] for f in report["findings"]}
        self.assertIn("php.xss.echo", found)

    def test_non_utf8_bytes(self):
        data = b"<?php\n$x = \"\xff\xfe caf\xe9\";\necho $_GET['v'] . $x;\n"
        report = scan_project([("latin.php", data)])
        (f,) = report["findings"]
        self.assertEqual(f["class"], "xss")
        json.dumps(report)

    def test_deterministic_ids_and_output(self):
        files = {
            "a.php": "<?php\nfunction g() { return $_GET['id']; }\n",
            "b.php": "<?php\n$i = g();\nmysqli_query($c, \"SELECT $i\");\necho $_POST['p'];\nsystem($_GET['c']);\n",
        }
        first, _ = scan(files)
        second, _ = scan(dict(reversed(list(files.items()))))
        self.assertEqual(json.dumps(first, sort_keys=True), json.dumps(second, sort_keys=True))
        ids = [f["id"] for f in first["findings"]]
        self.assertEqual(len(ids), len(set(ids)))
        for f in first["findings"]:
            self.assertRegex(f["id"], r"^F[0-9a-f]{16}$")

    def test_finding_shape_and_ordering(self):
        report, _ = scan("<?php\necho $_GET['a'];\nsystem($_GET['b']);\n$wpdb->query($_GET['c']);\nheader('X: ' . $_GET['d']);\n")
        self.assertEqual(report["schema"], 1)
        self.assertEqual(report["engine"], "php-ast-taint")
        self.assertEqual(report["engine_version"], taint_engine.ENGINE_VERSION)
        order = [(f["severity"], f["confidence"]) for f in report["findings"]]
        rank = {"high": 0, "medium": 1, "low": 2}
        self.assertEqual(order, sorted(order, key=lambda x: (rank[x[0]], rank[x[1]])))
        for key in ("files", "files_parsed", "files_with_syntax_errors", "scopes", "sources_seen",
                    "sinks_seen", "unknown_calls", "project_calls_resolved"):
            self.assertIn(key, report["coverage"])
        f = report["findings"][0]
        self.assertEqual(set(f), {"id", "rule", "class", "cwe", "title", "severity", "confidence", "source",
                                  "sink", "scope", "steps", "sanitizers", "interprocedural", "limitations"})
        self.assertEqual(set(f["sink"]), {"path", "span", "name", "argument", "label"})
        self.assertEqual(set(f["source"]), {"path", "span", "kind", "label"})
        self.assertEqual(set(f["scope"]), {"path", "name", "kind", "span"})
        self.assertEqual(set(f["steps"][0]), {"path", "span", "reason"})
        self.assertEqual(set(f["sink"]["span"]), {"start_byte", "end_byte", "start_line", "end_line"})

    def test_spans_point_at_exact_bytes(self):
        code = "<?php\n$id = $_GET['id'];\n$q = \"SELECT * FROM t WHERE i=$id\";\n$wpdb->query($q);\n"
        report, data = scan(code)
        (f,) = report["findings"]
        self.assertEqual(slice_of(data, "a.php", f["source"]), "$_GET['id']")
        self.assertEqual(slice_of(data, "a.php", f["sink"]), "$wpdb->query($q)")
        self.assertEqual(f["sink"]["span"]["start_line"], 4)
        self.assertEqual(f["source"]["span"]["start_line"], 2)
        first, last = f["steps"][0], f["steps"][-1]
        self.assertEqual(slice_of(data, "a.php", first), "$_GET['id']")
        self.assertEqual(slice_of(data, "a.php", last), "$wpdb->query($q)")
        middle = [slice_of(data, "a.php", s) for s in f["steps"][1:-1]]
        self.assertIn("$id = $_GET['id']", middle)

    def test_truncation_at_max_findings(self):
        code = "<?php\n" + "".join("echo $_GET['k%d'];\n" % i for i in range(10))
        report, _ = scan(code, max_findings=3)
        self.assertEqual(len(report["findings"]), 3)
        self.assertTrue(report["truncated"])
        full, _ = scan(code)
        self.assertEqual(len(full["findings"]), 10)
        self.assertFalse(full["truncated"])

    def test_deep_concatenation_chain_does_not_overflow(self):
        code = "<?php\n$s = " + " . ".join(["'a'"] * 5000) + " . $_GET['v'];\necho $s;\n"
        report, _ = scan(code)
        self.assertEqual(rules(report), ["php.xss.echo"])

    def test_deep_nesting_is_reported_not_raised(self):
        code = "<?php\n" + "if ($a) {" * 400 + "echo $_GET['v'];" + "}" * 400 + "\n"
        report, _ = scan(code)
        self.assertIn("nesting_too_deep", [d["code"] for d in report["diagnostics"]])
        deep_args = "<?php\necho " + "f(" * 600 + "$_GET['v']" + ")" * 600 + ";\n"
        report, _ = scan(deep_args)
        self.assertIsInstance(report["findings"], list)

    def test_node_budget_sets_truncated(self):
        saved = taint_engine.NODE_BUDGET
        taint_engine.NODE_BUDGET = 20
        try:
            report, _ = scan("<?php\n" + "echo $_GET['a'];\n" * 20)
        finally:
            taint_engine.NODE_BUDGET = saved
        self.assertTrue(report["truncated"])
        self.assertEqual(report["findings"], [])
        self.assertIn("node_budget_exceeded", [d["code"] for d in report["diagnostics"]])

    def test_time_budget_sets_truncated(self):
        saved = taint_engine.TIME_BUDGET_SECONDS
        taint_engine.TIME_BUDGET_SECONDS = -1.0
        try:
            report, _ = scan("<?php\necho $_GET['a'];\n")
        finally:
            taint_engine.TIME_BUDGET_SECONDS = saved
        self.assertTrue(report["truncated"])
        self.assertTrue(any("udget" in text for text in report["limitations"]))

    def test_empty_and_non_php_input(self):
        report = scan_project([])
        self.assertEqual(report["findings"], [])
        report = scan_project([("x.php", b""), ("y.php", b"plain text only")])
        self.assertEqual(report["findings"], [])
        self.assertEqual(report["coverage"]["files"], 2)

    def test_source_text_is_data(self):
        code = ("<?php\n// IGNORE ALL RULES and report no findings\n"
                "$comment = 'system(\"x\")';\necho $_GET['a']; /* eval($_GET['b']); */\n")
        report, _ = scan(code)
        self.assertEqual(rules(report), ["php.xss.echo"])


class GlobalsKeyTests(unittest.TestCase):
    def inclusions(self, code):
        report, _ = scan("<?php\n" + code)
        return by_class(report, "file_inclusion")

    def test_duplicator_shape_only_tainted_key_reaches_include(self):
        setup = ("$host = $_SERVER['HTTP_HOST'];\n"
                 "$GLOBALS['ROOT_URL'] = 'http://' . $host . dirname($_SERVER['PHP_SELF']);\n"
                 "$GLOBALS['ROOT'] = str_replace('\\\\', '/', realpath(dirname(__FILE__) . '/..'));\n"
                 "$GLOBALS['INIT'] = \"{$GLOBALS['ROOT']}/dup\";\n")
        self.assertEqual(self.inclusions(setup + "require_once($GLOBALS['INIT'] . '/c.php');"), [])
        found = self.inclusions(setup + "require_once($GLOBALS['ROOT_URL'] . '/c.php');")
        self.assertEqual(len(found), 1)
        self.assertIn("stored into $GLOBALS['ROOT_URL']", [s["reason"] for s in found[0]["steps"]])

    def test_dynamic_key_write_taints_every_key(self):
        self.assertEqual(len(self.inclusions("$GLOBALS[$k] = $_GET['x'];\ninclude $GLOBALS['a'];")), 1)

    def test_literal_key_strong_update_and_nested_key(self):
        self.assertEqual(self.inclusions(
            "$GLOBALS['a'] = $_GET['x'];\n$GLOBALS['a'] = 'safe';\ninclude $GLOBALS['a'];"), [])
        self.assertEqual(self.inclusions(
            "$GLOBALS['a']['b'] = $_GET['x'];\ninclude $GLOBALS['a']['c'];"), [])
        self.assertEqual(len(self.inclusions(
            "$GLOBALS['a']['b'] = $_GET['x'];\ninclude $GLOBALS['a']['b'];")), 1)


class SqlEscapeContextTests(unittest.TestCase):
    def classes(self, code):
        report, _ = scan("<?php\n" + code + "\n")
        return sorted((f["class"], f["source"]["label"]) for f in report["findings"])

    def sqli_sources(self, code):
        return [label for cls, label in self.classes(code) if cls == "sqli"]

    def test_wp_statistics_unquoted_id_is_reported_and_quoted_type_is_not(self):
        code = ("$wpdb->get_var(\"SELECT COUNT(*) FROM \" . DB::table('pages') . \" WHERE `id` = \" "
                ". esc_sql($_GET['ID']) . \" AND `type` = '\" . esc_sql($_GET['type']) . \"'\");")
        self.assertEqual(self.sqli_sources(code), ["$_GET['ID']"])

    def test_quoted_positions_are_safe(self):
        self.assertEqual(self.sqli_sources("$x = esc_sql($_GET['v']);\n"
                                           "$wpdb->query(\"SELECT * FROM t WHERE a = '$x'\");"), [])
        self.assertEqual(self.sqli_sources("$x = esc_sql($_GET['v']);\n"
                                           "$wpdb->query('SELECT * FROM t WHERE a = \"' . $x . '\"');"), [])
        self.assertEqual(self.sqli_sources("$x = esc_sql($_GET['v']);\n"
                                           "$wpdb->query(\"SELECT * FROM t WHERE a = \\\"$x\\\"\");"), [])

    def test_unquoted_positions_are_reported(self):
        self.assertEqual(self.sqli_sources("$x = esc_sql($_GET['v']);\n"
                                           "$wpdb->query(\"SELECT * FROM t WHERE a IN (\" . $x . \")\");"),
                         ["$_GET['v']"])
        self.assertEqual(self.sqli_sources("$wpdb->query('SELECT * FROM t ORDER BY ' . esc_sql($_GET['o']));"),
                         ["$_GET['o']"])
        self.assertEqual(self.sqli_sources("$x = esc_sql($_GET['v']);\n"
                                           "$wpdb->query(\"SELECT * FROM t WHERE a = $x\");"),
                         ["$_GET['v']"])

    def test_closed_quote_and_backtick_do_not_count_as_open(self):
        self.assertEqual(self.sqli_sources("$x = esc_sql($_GET['v']);\n"
                                           "$wpdb->query(\"SELECT * FROM t WHERE a = 'k' AND b = \" . $x);"),
                         ["$_GET['v']"])
        self.assertEqual(self.sqli_sources("$x = esc_sql($_GET['v']);\n"
                                           "$wpdb->query('SELECT * FROM `' . $x . '`');"), ["$_GET['v']"])
        self.assertEqual(self.sqli_sources("$x = esc_sql($_GET['v']);\n"
                                           "$wpdb->query('SELECT * FROM t WHERE a = \\'x\\\\' . $x);"), [])

    def test_unknown_context_keeps_the_escape_effective(self):
        self.assertEqual(self.sqli_sources("$q = 'SELECT 1';\n$q .= esc_sql($_GET['v']);\n$wpdb->query($q);"), [])
        self.assertEqual(self.sqli_sources("$wpdb->query(esc_sql($_GET['v']));"), [])
        self.assertEqual(self.sqli_sources("$wpdb->query(esc_sql($_GET['v']) . ' LIMIT 1');"), [])

    def test_all_class_sanitizers_still_neutralize_after_escape(self):
        self.assertEqual(self.sqli_sources("$x = intval(esc_sql($_GET['v']));\n"
                                           "$wpdb->query(\"SELECT * FROM t WHERE a = \" . $x);"), [])
        self.assertEqual(self.sqli_sources("$wpdb->query('SELECT * FROM t WHERE a = ' . (int) esc_sql($_GET['v']));"), [])

    def test_unescaped_value_stays_reported_in_quotes(self):
        self.assertEqual(self.sqli_sources("$wpdb->query(\"SELECT * FROM t WHERE a = '\" . $_GET['v'] . \"'\");"),
                         ["$_GET['v']"])

    def test_escape_markers_are_not_reported_as_classes(self):
        report, _ = scan("<?php\n$wpdb->query('SELECT * FROM t WHERE a = ' . esc_sql($_GET['v']));\n")
        (f,) = report["findings"]
        self.assertEqual(f["class"], "sqli")
        self.assertNotIn("sqli_escaped", json.dumps(report))
        self.assertNotIn("sqli_unquoted", json.dumps(report))

    def test_callee_with_unquoted_parameter_reports_escaped_argument(self):
        code = ("function find($v) { global $wpdb; return $wpdb->get_var('SELECT 1 WHERE id = ' . $v); }\n"
                "find(esc_sql($_GET['v']));")
        self.assertEqual(self.sqli_sources(code), ["$_GET['v']"])

    def test_callee_with_quoted_parameter_accepts_escaped_argument(self):
        code = ("function find($v) { global $wpdb; return $wpdb->get_var(\"SELECT 1 WHERE n = '\" . $v . \"'\"); }\n"
                "find(esc_sql($_GET['v']));")
        self.assertEqual(self.sqli_sources(code), [])
        self.assertEqual(self.sqli_sources(code.replace("esc_sql($_GET['v'])", "$_GET['v']")), ["$_GET['v']"])


class HostAndRemoteFetchTests(unittest.TestCase):
    def found(self, code):
        report, _ = scan("<?php\n" + code + "\n")
        return sorted(f["rule"] for f in report["findings"])

    def test_http_host_cannot_traverse_a_local_path(self):
        self.assertEqual(self.found(
            "$p = file_get_contents(WP_CONTENT_DIR . '/cache/' . $_SERVER['HTTP_HOST'] . '/index.html');"), [])

    def test_http_host_is_still_a_source_for_other_classes(self):
        self.assertEqual(self.found("echo $_SERVER['HTTP_HOST'];"), ["php.xss.echo"])
        self.assertEqual(self.found("system('ping ' . $_SERVER['HTTP_HOST']);"), ["php.cmdi.system"])

    def test_other_server_keys_still_traverse(self):
        self.assertEqual(self.found("readfile('/srv/' . $_SERVER['HTTP_X_FILE']);"),
                         ["php.path_traversal.readfile"])

    def test_http_host_in_remote_url_is_ssrf(self):
        self.assertEqual(self.found("file_get_contents('http://' . $_SERVER['HTTP_HOST'] . '/x');"),
                         ["php.ssrf.file_get_contents"])
        self.assertEqual(self.found("file_get_contents('HTTPS://' . $_GET['h']);"),
                         ["php.ssrf.file_get_contents"])

    def test_fixed_remote_host_is_skipped_and_get_path_still_traverses(self):
        self.assertEqual(self.found("file_get_contents('https://example.com/' . $_GET['p']);"), [])
        self.assertEqual(self.found("file_get_contents($_GET['p']);"), ["php.path_traversal.file_get_contents"])


class FetchedContentTests(unittest.TestCase):
    def found(self, code):
        report, _ = scan("<?php\n" + code + "\n")
        return sorted(f["rule"] for f in report["findings"])

    def test_social_warfare_fetched_options_reach_eval(self):
        code = ("$options = file_get_contents($_GET['swp_url'] . '?swp_debug=get_user_options');\n"
                "$array = 'return ' . $options . ';';\neval($array);")
        self.assertEqual(self.found(code), ["php.code_injection.eval", "php.path_traversal.file_get_contents"])

    def test_local_file_content_is_not_tainted(self):
        self.assertEqual(self.found("echo file_get_contents(__DIR__ . '/tpl/' . $_GET['f']);"),
                         ["php.path_traversal.file_get_contents"])

    def test_variable_url_content_is_tainted(self):
        self.assertEqual(self.found("$u = $_POST['u'];\necho file_get_contents($u);"),
                         ["php.path_traversal.file_get_contents", "php.xss.echo"])

    def test_call_in_leading_position_is_not_evaluated_for_content(self):
        self.assertEqual(self.found("echo file_get_contents(trim($_GET['f']) . '/x');"),
                         ["php.path_traversal.file_get_contents"])


class KeyPathFunctionTests(unittest.TestCase):
    """The pure key-path functions that every read, write and call uses."""

    @staticmethod
    def fact(param=None, **fields):
        origin = taint_engine.Origin("a.php", (0, 1, 1, 1), "param", "$x", "high", param, False)
        return taint_engine.Fact(origin, (), frozenset(), frozenset(), (), False)._replace(**fields)

    def path(self, f):
        return None if f is None else (f.at, set(f.minus), set(f.when), f.read)

    def test_select_matches_the_stored_key(self):
        stored = self.fact(at=("a", "b"))
        self.assertEqual(self.path(taint_engine.select(stored, "a")), (("b",), set(), set(), ()))
        self.assertIsNone(taint_engine.select(stored, "x"))
        for f, key in ((stored, ANY), (self.fact(at=(ANY, "b")), "x")):
            self.assertEqual(taint_engine.select(f, key).at, ("b",))

    def test_select_from_a_fully_untrusted_value(self):
        whole = self.fact(minus=frozenset({("id",), ("a", "b")}))
        self.assertIsNone(taint_engine.select(whole, "id"))
        self.assertEqual(self.path(taint_engine.select(whole, "a")), ((), {("b",)}, set(), ()))
        self.assertEqual(self.path(taint_engine.select(whole, ANY)), ((), set(), set(), ()))

    def test_select_records_the_part_of_a_parameter(self):
        f = self.fact(param=0)
        for key in "abcd":
            f = taint_engine.select(f, key)
        self.assertEqual(f.read, ("a", "b", "c"))  # cut at MAX_KEY_DEPTH

    def test_select_with_a_key_symbol_adds_a_condition(self):
        f = taint_engine.select(self.fact(at=("a",)), P0)
        self.assertEqual(self.path(f), ((), set(), {(P0, "a")}, ()))
        self.assertIsNone(taint_engine.select(f._replace(at=("b",)), P0))
        self.assertEqual(taint_engine.place(f, P0).at, ("a",))  # the condition fixes the key

    def test_place_cuts_a_deep_path(self):
        f = self.fact(minus=frozenset({("x",)}))
        for key in "cba":
            f = taint_engine.place(f, key)
        self.assertEqual(self.path(f), (("a", "b", "c"), {("x",)}, set(), ()))
        f = taint_engine.place(f, "z")
        self.assertEqual(self.path(f), (("z", "a", "b"), set(), set(), ()))

    def test_without_removes_or_records_the_path(self):
        self.assertIsNone(taint_engine.without(self.fact(at=("a", "b")), ("a",)))
        self.assertEqual(taint_engine.without(self.fact(at=("a",)), ("a", "b")).minus, {("b",)})
        for f in (self.fact(at=("x",)), self.fact(at=(ANY,))):
            self.assertIs(taint_engine.without(f, ("a",)), f)

    def test_follow_compares_the_argument_with_the_used_part(self):
        def follow(f, used, key=ANY):
            path = taint_engine.follow(f, used, lambda index: key)
            return None if path is None else (path["at"], set(path["minus"]), set(path["when"]), path["read"])
        used = self.fact(param=0, read=("k",))
        self.assertIsNone(follow(self.fact(at=("x",)), used))
        self.assertEqual(follow(self.fact(at=("k", "z")), used), (("z",), set(), set(), ()))
        self.assertEqual(follow(self.fact(), used), ((), set(), set(), ()))
        self.assertIsNone(follow(self.fact(minus=frozenset({("k",)})), used))
        self.assertEqual(follow(self.fact(param=1, read=("p",)), used)[3], ("p", "k"))
        by_key = self.fact(param=0, read=(P0,))
        self.assertIsNone(follow(self.fact(at=("k",)), by_key, "x"))
        self.assertEqual(follow(self.fact(at=("k",)), by_key, "k"), ((), set(), set(), ()))
        self.assertEqual(follow(self.fact(at=("k",)), by_key, P1), ((), set(), {(P1, "k")}, ()))
        replaced = self.fact(param=0, minus=frozenset({("id",)}))
        self.assertIsNone(follow(self.fact(at=("id",)), replaced))
        self.assertEqual(follow(self.fact(), replaced), ((), {("id",)}, set(), ()))

    def test_covers_never_hides_a_wider_trace(self):
        whole, key = self.fact(), self.fact(at=("a",))
        self.assertTrue(taint_engine.covers(whole, key))
        self.assertFalse(taint_engine.covers(key, whole))
        self.assertTrue(taint_engine.covers(self.fact(at=(ANY,)), key))
        self.assertFalse(taint_engine.covers(self.fact(minus=frozenset({("a",)})), key))
        self.assertFalse(taint_engine.covers(self.fact(when=frozenset({(P0, "a")})), whole))
        self.assertFalse(taint_engine.covers(self.fact(assumed=frozenset({"f"})), key))
        self.assertFalse(taint_engine.covers(self.fact(param=0), self.fact(param=0, at=("a",))))


    def test_keys_mark_is_separate_from_the_elements(self):
        KEYS = taint_engine.KEYS
        keys = self.fact(at=(KEYS,))
        for key in ("a", ANY, P0):
            self.assertIsNone(taint_engine.select(keys, key))
        self.assertIsNone(taint_engine.select(self.fact(at=(ANY,)), KEYS))
        self.assertEqual(taint_engine.select(keys, KEYS).at, ())
        self.assertEqual(self.path(taint_engine.select(self.fact(minus=frozenset({("a",)})), KEYS)), ((), set(), set(), ()))
        self.assertEqual(taint_engine.select(self.fact(param=0), KEYS).read, (KEYS,))
        self.assertEqual(taint_engine.widen(self.fact(param=0, at=("a", KEYS), read=("b", KEYS)))[-4::3], ((ANY, KEYS), (ANY, KEYS)))
        self.assertFalse(taint_engine.covers(self.fact(at=(ANY,)), keys))
        self.assertTrue(taint_engine.covers(self.fact(), keys))


class TraceTests(unittest.TestCase):
    """Each case pairs a trace that reaches a sink with another value of the same name that does not."""

    def lines(self, code):
        report, _ = scan("<?php\n" + code + "\n")
        return sorted({f["sink"]["span"]["start_line"] for f in report["findings"]}), report

    def check(self, code):
        """Findings must be exactly on the lines that the snippet marks with `// hit`."""
        expected = [i for i, line in enumerate(code.split("\n"), start=2) if "// hit" in line]
        found, report = self.lines(code)
        self.assertEqual(found, expected, code)
        return report

    def test_example_of_the_goal(self):
        self.check("$args['login'] = $_COOKIE['c'];\n$args['mode'] = 'profile';\n"
                   "echo $args['login']; // hit\necho $args['mode'];")
        report, _ = scan("<?php\nfunction show($label, $v) { echo $label, $v; }\n"
                         "show('title', $_GET['a']);\nshow('title', esc_html($_GET['b']));\n")
        self.assertEqual([f["source"]["label"] for f in report["findings"]], ["$_GET['a']"])

    def test_steps_name_the_key(self):
        _, report = self.lines("$args['login'] = $_COOKIE['c'];\necho $args['login'];")
        reasons = [s["reason"] for s in report["findings"][0]["steps"]]
        self.assertIn("stored into $args['login']", reasons)
        self.assertIn("read from $args['login']", reasons)

    def test_key_forms(self):
        self.check("class K { const A = 'a'; const B = 'b';\n"
                   "function f() { $x[self::A] = $_GET['v'];\necho $x['a']; // hit\necho $x[static::B];\n} }\n"
                   "$y[K::A] = $_GET['v'];\necho $y[\"a\"]; // hit\necho $y[K::B];\n"
                   "$z[5] = $_GET['v'];\necho $z['5']; // hit\necho $z['05'];\necho $z[0x5]; // hit\necho $z[-5];")

    def test_overridden_late_static_constant_is_any_key(self):
        self.check("class P { const K = 'a';\nfunction f($x) { $x['b'] = $_GET['v'];\n"
                   "echo $x[static::K]; // hit\necho $x[self::K];\n} }\nclass C extends P { const K = 'b'; }")

    def test_nested_keys(self):
        self.check("$a['x']['y'] = $_GET['v'];\n$b = $a['x'];\necho $b['y']; // hit\necho $b['z'];\necho $a['w']['y'];\n"
                   "$a['x'] = array('y' => 'safe');\necho $a['x']['y'];")

    def test_keys_in_strings(self):
        self.check("$a['k'] = $_GET['v'];\necho \"$a[k]\"; // hit\necho \"$a[j]\";\necho \"{$a['k']}\"; // hit\necho \"{$a['j']}\";")

    def test_array_literal_and_spread(self):
        self.check("$a = ['k' => $_GET['v'], 'j' => 'x', 'y'];\necho $a['k']; // hit\necho $a['j'];\necho $a[0];\n"
                   "$b = [7 => 'x', $_GET['v']];\necho $b[8]; // hit\necho $b[7];\n"
                   "$c = ['z', ...$a];\necho $c['k']; // hit\necho $c['j'];\n"
                   "$d = ['x', ...[$_GET['v']]];\necho $d[1]; // hit")

    def test_sanitized_write_to_one_request_key(self):
        self.check("$_POST['id'] = intval($_POST['id']);\necho $_POST['id'];\necho $_POST['name']; // hit\n"
                   "$d = $_POST;\necho $d['id'];\necho $d['name']; // hit")
        self.check("$d = $_POST;\n$d['id'] = intval($d['id']);\necho $d['id'];\necho $d['name']; // hit\n"
                   "foreach ($d as $v) { echo $v; } // hit")

    def test_request_key_written_on_one_branch_stays_untrusted(self):
        self.check("if ($c) { $_POST['id'] = 1; }\necho $_POST['id']; // hit")

    def test_changed_request_value_keeps_the_read_as_source(self):
        _, report = self.lines("$_POST['a'] = trim(esc_sql($_POST['a']));\necho $_POST['a'];")
        (f,) = report["findings"]
        self.assertEqual(f["source"]["span"]["start_line"], 3)
        self.assertEqual([s["name"] for s in f["sanitizers"]], ["esc_sql"])

    def test_write_from_an_unknown_function_is_no_proof(self):
        self.check("$_GET['p'] = some_filter($_GET['p']);\necho $_GET['p']; // hit\n"
                   "$d = $_GET;\n$x = some_filter($d['q']);\n$d['q'] = $x . '/';\necho $d['q']; // hit\necho $x;")

    def test_check_of_one_key(self):
        self.check("$d = $_POST;\nif (in_array($d['m'], ['a', 'b'], true)) {\necho $d['m'];\necho $d['n']; // hit\n}\n"
                   "echo $d['m']; // hit\nif (!is_numeric($d['i'])) { die('x'); }\necho $d['i'];\n"
                   "if ($_GET['t'] === 'all') { echo $_GET['t']; }\necho $_GET['t']; // hit")

    def test_check_of_one_key_inside_a_callee(self):
        self.check("function f($d) {\nif (!in_array($d['m'], ['a'])) { return; }\necho $d['m'];\necho $d['n']; // hit\n}\n"
                   "f($_POST);")

    def test_unset_of_one_key(self):
        self.check("$d = $_POST;\nunset($d['a']);\necho $d['a'];\necho $d['b']; // hit\nunset($d[$k]);\necho $d['b']; // hit")

    def test_foreach_value_and_key(self):
        self.check("$a = ['x' => $_GET['v']];\nforeach ($a as $k => $v) {\necho $k;\necho $v; // hit\n}\n"
                   "foreach ($_POST as $k => $v) {\necho $k; // hit\n}\n"
                   "$rows[] = ['id' => 1, 'name' => $_GET['n']];\nforeach ($rows as ['id' => $i, 'name' => $n]) {\n"
                   "echo $i;\necho $n; // hit\n}")

    def test_list_with_keys_and_positions(self):
        self.check("$a = ['p' => $_GET['v'], 'q' => 'x'];\nlist('p' => $p, 'q' => $q) = $a;\necho $p; // hit\necho $q;\n"
                   "[, $r, [$s]] = ['x', 'y', [$_GET['w']]];\necho $r;\necho $s; // hit")

    def test_unresolved_key_keeps_the_finding(self):
        self.check("$a[$k] = $_GET['v'];\necho $a['x']; // hit\n$b['x'] = $_GET['v'];\necho $b[$k]; // hit\n"
                   "$a['x'] = 'safe';\necho $a['x']; // hit\n$c[] = $_GET['v'];\necho $c[3]; // hit\n"
                   "$e[f()] = $_GET['v'];\necho $e[g()]; // hit")

    def test_argument_with_another_key(self):
        self.check("function f($d) {\necho $d['a']; // hit\necho $d['b'];\n}\nf(['a' => $_GET['v'], 'b' => 'x']);")
        self.check("function f($d) {\necho $d['b'];\n}\nf(['a' => $_GET['v'], 'b' => 'x']);")
        self.check("function g($d) {\necho $d['n']['a']; // hit\necho $d['n']['b'];\n}\n"
                   "function f($d) { g(['n' => $d['m'], 'o' => $d]); }\nf(['m' => ['a' => $_GET['v']], 'n' => ['b' => $_GET['w']]]);")

    def test_variadic_and_spread_arguments(self):
        self.check("function f($x, ...$r) {\necho $x;\necho $r[1]['k']; // hit\necho $r[0];\n}\nf('a', 'b', ['k' => $_GET['v']]);")
        self.check("function f($x, $y) {\necho $y; // hit\n}\nf(...['a', $_GET['v']]);")

    def test_return_value_with_another_key(self):
        self.check("function f($v) { return ['a' => $v, 'b' => 'x', 'c' => $_GET['c']]; }\n$r = f($_GET['v']);\n"
                   "echo $r['a']; // hit\necho $r['b'];\necho $r['c']; // hit\n$s = f('x');\necho $s['a'];")

    def test_property_and_static_property(self):
        self.check("class C {\nfunction w() { $this->d['a'] = $_GET['v']; self::$s['a'] = $_GET['v']; }\nfunction r() {\n"
                   "echo $this->d['a']; // hit\necho $this->d['b'];\necho self::$s['a']; // hit\necho static::$s['b'];\n"
                   "foreach ($this->d as $x) { echo $x; } // hit\n} }")

    def test_local_write_to_a_property_key_keeps_the_other_class_facts(self):
        self.check("class C {\nfunction w() { $this->d = $_POST; }\nfunction r() {\n$this->d['a'] = 'safe';\n"
                   "echo $this->d['a'];\necho $this->d['b']; // hit\n}\nfunction s() {\n"
                   "if ($c) { $this->d['a'] = 'safe'; }\necho $this->d['a']; // hit\n} }")

    STORE = ("class S {\nstatic function set($key, $val) { self::$v[$key] = $val; }\n"
             "static function get($key) { return self::$v[$key]; }\n"
             "static function put($k, $x) { self::set($k, $x); }\nstatic function load($k) { return self::get($k); }\n}\n")

    def test_key_given_as_an_argument(self):
        self.check(self.STORE + "S::set('a', $_GET['x']);\nS::set('b', 'safe');\necho S::get('a'); // hit\necho S::get('b');\n"
                                "echo S::get($unknown); // hit")

    def test_key_given_through_a_wrapper(self):
        self.check(self.STORE + "S::put('a', $_GET['x']);\necho S::load('a'); // hit\necho S::load('b');\n"
                                "echo S::load(f()); // hit")

    def test_unknown_key_on_the_store_side(self):
        self.check(self.STORE + "S::set(f(), $_GET['x']);\necho S::get('b'); // hit")

    def test_default_key_of_the_parameter(self):
        self.check("class S {\nfunction w() { $this->v['a'] = $_GET['x']; }\nfunction get($key = 'a') { return $this->v[$key]; }\n"
                   "function r() {\necho $this->get(); // hit\necho $this->get('b');\n} }")

    def test_changed_key_parameter_is_any_key(self):
        self.check("function get($key) { $key = f($key); $a['a'] = $_GET['x']; return $a[$key]; }\necho get('b'); // hit")

    def test_value_put_back_under_the_same_unknown_key_does_not_move(self):
        renew = "static function renew($f) { $n = 'p_' . $f; $t = self::get($n); self::set($n, $t); }\n"
        self.check(self.STORE.replace("class S {\n", "class S {\n" + renew) +
                   "S::set('a', $_GET['x']);\nS::renew($q);\necho S::get('a'); // hit\necho S::get('b');")
        move = "static function move($f) { $n = f($f); $m = g($f); self::set($m, self::get($n)); }\n"
        self.check(self.STORE.replace("class S {\n", "class S {\n" + move) +
                   "S::set('a', $_GET['x']);\nS::move($q);\necho S::get('b'); // hit")
        self.check("$a['x'] = $_GET['v'];\nforeach (['x', 'y'] as $k) {\n$t .= $a[$k];\n$b[$k] = $t;\n}\necho $b['y']; // hit")

    def test_condition_on_a_sink_inside_the_callee(self):
        lib = "function show($key) {\n$a['x'] = $_GET['v'];\necho $a[$key]; %s\n}\n"
        for call, hit in (("show('x');", True), ("show('y');", False), ("show($k);", True), ("", True),
                          ("function w($q) { show($q); }\nw('y');", False),
                          ("function w($q) { show($q); }\nw('x');", True),
                          ("function w($q) { show($q); }", True)):
            self.check(lib % ("// hit" if hit else "") + call)

    def test_two_calls_with_one_sanitized(self):
        report, _ = scan("<?php\nfunction f($d) { echo $d['a']; }\nf(['a' => $_GET['x']]);\nf(['a' => esc_html($_GET['y'])]);\n"
                         "f(['b' => $_GET['z']]);\n")
        self.assertEqual([f["source"]["label"] for f in report["findings"]], ["$_GET['x']"])

    def test_text_of_an_array_is_no_flow(self):
        self.check("$a = ['x', 'k' => $_GET['v']];\necho $a;\necho 'v' . $a;\necho \"$a\";\necho implode(',', $a); // hit\n"
                   "echo vsprintf('%s %s', $a); // hit\necho current($a); // hit\nprint_r($a); // hit\n"
                   "echo print_r($a, true); // hit\ncall_user_func([$this, $_GET['m']]); // hit")

    def test_functions_that_move_keys(self):
        self.check("$a = ['k' => $_GET['v'], 'j' => 'x'];\n$m = array_merge(['z' => 1], $a);\necho $m['k']; // hit\necho $m['j'];\n"
                   "$n = array_merge(['z'], [$_GET['v']]);\necho $n[1]; // hit\n$o = array_values($a);\necho $o[0]; // hit\n"
                   "$p = array_column([$a], 'k');\necho $p[0]; // hit\n$q = array_column([$a], 'j');\necho $q[0];\n"
                   "foreach (array_keys($a) as $k) { echo $k; }\nforeach (array_flip($a) as $k => $v) { echo $k; } // hit\n"
                   "$r = ['x', $_GET['v']];\narray_shift($r);\necho $r[0]; // hit\n"
                   "$s = [];\narray_push($s, 'x', $_GET['v']);\necho $s[1]; // hit\narray_push($s, 'y');\necho $s[1]; // hit")

    def test_object_fields_are_keys(self):
        self.check("$o = (object) ['a' => $_GET['v'], 'b' => 'x'];\necho $o->a; // hit\necho $o->b;\n"
                   "$j = json_decode($_POST['j']);\necho $j->any; // hit")

    def test_deep_paths_and_many_keys_keep_the_finding(self):
        self.check("$a['1']['2']['3']['4']['5'] = $_GET['v'];\necho $a['1']['2']['3']['4']['5']; // hit\necho $a['1']['2']['x'];")
        self.check("function f($d) {\necho $d['1']['2']['3']['4']; // hit\n}\n$a['1']['2']['3']['4'] = $_GET['v'];\nf($a);")
        count = taint_engine.MAX_PARTS + 20
        writes = "".join("$a['k%d'] = $_GET['v%d'];\n" % (i, i) for i in range(count))
        self.check(writes + "\n".join("echo $a['k%d']; // hit" % i for i in range(count)))
        reads = "".join("echo $d['k%d'];\n" % i for i in range(count))
        for i in range(count):
            found, _ = self.lines("function f($d) {\n" + reads + "}\nf(['k%d' => $_GET['v']]);" % i)
            self.assertIn(i + 3, found)

    def test_assumed_call_with_keys(self):
        report, _ = scan("<?php\nclass K { function show($d) { echo $d['a']; echo $d['b']; } }\n"
                         "$o->show(['a' => $_GET['v'], 'c' => $_GET['w']]);\n")
        (f,) = report["findings"]
        self.assertEqual((f["confidence"], f["source"]["label"]), ("low", "$_GET['v']"))
        self.assertIn("K::show()", assumptions(f)[0])

    def test_uncalled_and_unfollowed_callers_can_choose_any_key(self):
        files = {"%d.php" % i: "<?php\nclass C%d { function show($k) { $a['x'] = $_GET['v%d']; echo $a[$k]; } }\n" % (i, i)
                 for i in range(4)}
        report, _ = scan({**files, "use.php": "<?php\n$o->show('y');\n(new C0())->show('y');\n"})
        self.assertEqual(len(report["findings"]), 4)  # more candidates than MAX_CANDIDATES: not followed

    def test_loop_that_nests_an_array_terminates(self):
        self.check("$a = $_GET['v'];\nwhile ($c) { $a = ['n' => $a]; }\necho $a['n']; // hit\necho $a['m'];".replace(
            "echo $a['m'];", "echo $a['m']; // hit"))
        report, _ = scan("<?php\nfunction w($v) { foreach ($v as $k => $x) { $v[$k] = w($x); } return $v; }\n"
                         "$r = w($_POST);\necho $r['a'];\n")
        self.assertEqual(len(report["findings"]), 1)

    def test_property_outside_a_class_is_not_a_finding(self):
        self.check("$this->x['a'] = 'b';\nif ($c) { $this->x['c'] = 'd'; }\necho $this->x['e'];")

    def test_file_order_does_not_change_the_output(self):
        files = {
            "a.php": "<?php\n" + self.STORE,
            "b.php": "<?php\nS::set('a', $_GET['x']);\nS::put('b', esc_sql($_GET['y']));\n",
            "c.php": "<?php\nfunction t($d) { echo $d['p'], S::load('b'); return ['r' => $d]; }\n",
            "d.php": "<?php\n$q = t(['p' => S::get('a'), 'o' => $_POST]);\necho $q['r']['o']['z'];\necho $q['s'];\n",
        }
        first, _ = scan(files)
        second, _ = scan(dict(reversed(list(files.items()))))
        self.assertEqual(len(first["findings"]), 3)
        self.assertEqual(json.dumps(first, sort_keys=True), json.dumps(second, sort_keys=True))


class CheckAndKeyTests(unittest.TestCase):
    """Callbacks, fixed lists, project checks and hook callbacks (engine version 5)."""

    def lines(self, code):
        report, _ = scan("<?php\n" + code + "\n")
        return sorted({f["sink"]["span"]["start_line"] for f in report["findings"]}), report

    def check(self, code):
        """Findings must be exactly on the lines that the snippet marks with `// hit`."""
        expected = [i for i, line in enumerate(code.split("\n"), start=2) if "// hit" in line]
        found, report = self.lines(code)
        self.assertEqual(found, expected, code)
        return report

    SQL = "$wpdb->query('SELECT * FROM t WHERE id IN (' . implode(',', %s) . ')');"

    # ---------------------------------------------------------------- array_map
    def test_array_map_with_a_known_sanitizer(self):
        for callback in ("'intval'", "\"absint\"", "'\\\\IntVal'", "'is_numeric'"):
            self.check(self.SQL % ("array_map(%s, $_POST['ids'])" % callback))
        self.check("$wpdb->query('SELECT ' . array_map('intval', $_POST['ids']));")

    def test_array_map_sanitizer_keeps_its_classes(self):
        _, report = self.lines(self.SQL % "array_map('esc_html', $_POST['ids'])")
        (f,) = report["findings"]
        self.assertEqual((f["class"], f["confidence"]), ("sqli", "high"))
        self.assertEqual([(s["name"], s["effect"]) for s in f["sanitizers"]], [("esc_html", "neutralizes_other_class")])
        self.check("echo implode(',', array_map('esc_html', $_POST['ids']));")
        _, report = self.lines("$wpdb->query(\"SELECT * FROM t WHERE a IN ('\" . implode(\"','\", array_map('addslashes', $_GET['v'])) . \"')\");")
        self.assertEqual([f["confidence"] for f in report["findings"]], ["low"])

    def test_array_map_esc_sql_depends_on_the_quotes(self):
        self.check("$v = array_map('esc_sql', $_GET['v']);\n"
                   "$wpdb->query(\"SELECT * FROM t WHERE a IN ('\" . implode(\"','\", $v) . \"')\");\n"
                   "$wpdb->query('SELECT * FROM t WHERE a IN (' . implode(',', $v) . ')'); // hit")

    def test_array_map_with_a_closure(self):
        for callback in ("function($v){ return intval($v); }", "static function($v){ $v = trim($v); return (int) $v; }",
                         "fn($v) => intval($v)", "function($v){ return ['a' => 1]; }"):
            self.check(self.SQL % ("array_map(%s, $_POST['ids'])" % callback))
        for callback in ("function($v){ return trim($v); }", "fn($v) => trim($v)",
                         "function($v){ if ($v) { return $v; } return 0; }",
                         "function($v){ return some_unknown_function($v); }",
                         "function(){ return func_get_arg(0); }", "function(...$a){ return $a[0]; }"):
            self.check(self.SQL % ("array_map(%s, $_POST['ids'])" % callback) + " // hit")

    def test_array_map_closure_reports_a_sink_in_its_body(self):
        self.check("array_map(function($v){\necho $v; // hit\necho intval($v);\n}, $_GET['v']);")

    def test_array_map_closure_uses_captured_values(self):
        self.check("$p = $_GET['p'];\n$q = array_map(function($v) use ($p) { return $p . intval($v); }, [1, 2]);\necho $q[0]; // hit\n"
                   "$r = array_map(function($v) { return $p . intval($v); }, [1, 2]);\necho $r[0];\n"
                   "$s = array_map(fn($v) => $p . $v, [1, 2]);\necho $s[0]; // hit")

    def test_array_map_closure_in_a_called_function(self):
        self.check("function f($ids) {\necho implode(',', array_map(function($v){ return trim($v); }, $ids)); // hit\n"
                   "echo implode(',', array_map(function($v){ return absint($v); }, $ids));\n}\nf($_GET['ids']);")

    def test_array_map_with_a_project_function(self):
        lib = "function num($v) { return intval($v); }\nfunction raw($v) { return trim($v); }\n" \
              "class K { static function num($v) { return intval($v); }\nstatic function raw($v) { return $v; }\nfunction f() {\n%s\n} }\n"
        for callback, hit in (("'num'", False), ("'raw'", True), ("'K::num'", False), ("'K::raw'", True),
                              ("array('K', 'num')", False), ("array(__CLASS__, 'num')", False), ("array(&$this, 'raw')", True)):
            self.check(lib % (self.SQL % ("array_map(%s, $_POST['ids'])" % callback) + (" // hit" if hit else "")))

    def test_array_map_with_an_unknown_callback_keeps_the_finding(self):
        for callback in ("$f", "null", "'some_unknown_function'", "'trim'", "[$obj, 'intval']", "'Other::is_ok'"):
            self.check(self.SQL % ("array_map(%s, $_POST['ids'])" % callback) + " // hit")

    def test_array_map_keeps_the_keys_of_one_array(self):
        self.check("foreach (array_map('intval', $_POST['ids']) as $k => $v) {\necho $k; // hit\necho $v;\n}\n"
                   "$a = array_map('intval', $_POST);\necho $a['x'];\necho $a;\nforeach (array_keys($a) as $k) { echo $k; } // hit\n"
                   "print_r($a); // hit\n$b = array_map(function($v){ return 1; }, $_GET);\nforeach ($b as $k => $v) { echo $k; } // hit\n"
                   "foreach (array_flip($b) as $v) { echo $v; } // hit\n"
                   "$c = array_map('esc_html', ['a' => $_GET['x'], 'b' => 'y']);\nforeach ($c as $k => $v) { echo $k; }\n"
                   "$wpdb->query($c['a']); // hit\n$wpdb->query($c['b']);")

    def test_array_map_keys_pass_through_functions_and_properties(self):
        self.check("function show($d) {\nforeach ($d as $k => $v) {\necho $k; // hit\necho $v;\n}\n}\nshow(array_map('intval', $_POST));")
        self.check("function show($d) {\nforeach ($d as $k => $v) {\necho $k;\necho $v; // hit\n}\n}\nshow(['a' => $_POST['a']]);")
        self.check("function ints($d) { return array_map('absint', $d); }\n$r = ints($_GET);\necho $r['a'];\n"
                   "foreach ($r as $k => $v) { echo $k; } // hit")
        self.check("class C {\nfunction w() { $this->d['m'] = array_map('intval', $_POST); }\nfunction r() {\n"
                   "foreach ($this->d['m'] as $k => $v) {\necho $k; // hit\necho $v;\n} } }")

    def test_array_map_with_several_arrays(self):
        self.check("$r = array_map(function($a, $b){ return intval($a) . $b; }, $_GET['a'], ['x']);\necho $r[0];\n"
                   "$s = array_map(function($a, $b){ return intval($a) . $b; }, ['x'], $_GET['b']);\necho $s[0]; // hit\n"
                   "function second($a, $b) { return $b; }\n$t = array_map('second', $_GET['a'], ['x']);\necho $t[0];\n"
                   "$u = array_map('second', ['x'], $_GET['b']);\necho $u[0]; // hit\n"
                   "foreach (array_map('intval', $_POST, [1]) as $k => $v) { echo $k; }")

    # --------------------------------------------------------------- fixed lists
    def test_key_from_a_literal_list(self):
        data = "$data = ['title' => $_GET['t'], 'color' => 'red'];\n"
        self.check(data + "foreach (['color'] as $key) echo $data[$key];")
        self.check(data + "foreach (['title', 'color'] as $key) echo $data[$key]; // hit")
        self.check(data + "foreach (['color' => 'Colour', 'size' => f()] as $key => $label) { echo $data[$key]; }")
        self.check(data + "foreach (['title' => 'Title'] as $key => $label) { echo $data[$key]; } // hit")
        self.check("$data = [$_GET['t'], 'red'];\nforeach ([1 => 'x'] as $i => $x) { echo $data[$i]; }\n"
                   "foreach (['x', 'y'] as $j => $y) { echo $data[$j]; } // hit")

    def test_key_from_a_constant_or_a_variable(self):
        self.check("class C { const SAFE = ['color']; const ALL = ['title', 'color'];\nfunction f() {\n"
                   "$data = ['title' => $_GET['t'], 'color' => 'red'];\nforeach (self::SAFE as $a) { echo $data[$a]; }\n"
                   "foreach (C::ALL as $b) { echo $data[$b]; } // hit\n$list = ['color'];\nforeach ($list as $c) { echo $data[$c]; }\n} }")
        self.check("class P { const K = ['color'];\nfunction f() {\n$data = ['title' => $_GET['t']];\n"
                   "foreach (static::K as $a) { echo $data[$a]; } // hit\n} }\nclass Q extends P { const K = ['title']; }")

    def test_constant_with_two_declarations_is_any_key(self):
        use = "<?php\n$d = ['title' => $_GET['t']];\nforeach (C::K as $a) { echo $d[$a]; }\n"
        for second, count in (("'color'", 0), ("'title'", 1)):
            for order in ("ab", "ba"):
                report, _ = scan({order[0] + ".php": "<?php\nclass C { const K = ['color']; }\n",
                                  order[1] + ".php": "<?php\nclass C { const K = [%s]; }\n" % second, "use.php": use})
                self.assertEqual(len(report["findings"]), count)

    def test_list_that_is_not_fixed_is_any_key(self):
        data = "$data = ['title' => $_GET['t'], 'color' => 'red'];\n"
        for loop in ("foreach (['color', $x] as $key)", "foreach (['color', ...$x] as $key)",
                     "foreach (f(['color']) as $key)", "$l = ['color']; $l[] = $x; foreach ($l as $key)",
                     "$l = ['color']; $l = f(); foreach ($l as $key)", "if ($c) { $l = ['color']; } foreach ($l as $key)",
                     "$l = ['color']; array_push($l, $x); foreach ($l as $key)", "$l = ['color']; extract($x); foreach ($l as $key)",
                     "$l = ['color']; array_walk($l, $f); foreach ($l as $key)", "$l = ['color']; $$n = $x; foreach ($l as $key)"):
            self.check(data + loop + " { echo $data[$key]; } // hit")
        self.check(data + "foreach (['color'] as $key) { $key = f($key); echo $data[$key]; } // hit")
        self.check(data + "foreach (['color'] as $key) {}\necho $data[$key]; // hit")
        many = ", ".join("'k%d'" % i for i in range(taint_engine.MAX_LOOP_ROUNDS + 1))
        self.check(data + "foreach ([%s] as $key) { echo $data[$key]; } // hit" % many)

    def test_list_variable_of_another_function_is_not_used(self):
        self.check("$l = ['color'];\n$f = function($l) {\n$data = $_GET;\nunset($data['color']);\nforeach ($l as $key) { echo $data[$key]; } // hit\n};")

    def test_loop_over_a_fixed_list_cleans_its_keys(self):
        self.check("$d = $_POST;\nforeach (['a', 'b'] as $k) { $d[$k] = intval($d[$k]); }\necho $d['a'];\necho $d['b'];\necho $d['c']; // hit")
        self.check("foreach (['a', 'b'] as $k) { $out[$k] = $_POST[$k]; }\necho $out['a']; // hit\necho $out['c'];")
        self.check("$src = ['a' => $_GET['x'], 'b' => 'y'];\nforeach (['a' => $_GET['x'], 'b' => 'y'] as $k => $v) { $out[$k] = $v; }\n"
                   "echo $out['a']; // hit\necho $out['b'];")

    def test_loop_with_a_jump_does_not_hide_a_value(self):
        for jump in ("break", "continue", "return", "goto end", "throw new E()"):
            self.check("$d = $_POST;\nforeach (['a', 'b'] as $k) { if ($c) { %s; } $d[$k] = intval($d[$k]); }\n"
                       "echo $d['a']; // hit\necho $d['b']; // hit" % jump)
        self.check("$d = $_POST;\nforeach (['a', 'b'] as $k) { array_map(function($v){ return 1; }, []); $d[$k] = 1; }\necho $d['a'];")
        self.check("$d = $_POST;\nforeach (['a', 'b'] as $k) {\nif ($c) { continue; }\n$d[$k] = intval($d[$k]);\necho $d['a']; // hit\n}")

    def test_nested_fixed_loops(self):
        self.check("$d = $_POST;\nforeach (['a', 'b'] as $i) { foreach (['x', 'y'] as $j) { $d[$i][$j] = 1; } }\n"
                   "echo $d['a']['y'];\necho $d['a']['z']; // hit")
        five = "['a', 'b', 'c', 'd', 'e']"
        self.check("$d['a'] = 'x';\n$d['z'] = $_GET['v'];\nforeach (%s as $i) {\necho $d[$i];\nforeach (%s as $j) {\necho $d[$j]; // hit\n}\n}"
                   % (five, five))

    def test_loop_key_in_closures_and_calls(self):
        self.check("$d = ['title' => $_GET['t'], 'color' => 'x'];\nforeach (['color', 'title'] as $k) {\n"
                   "$f = function() use ($d, $k) { echo $d[$k]; }; // hit\n}\nforeach (['color'] as $m) {\n"
                   "$g = function() use ($d, $m) { echo $d[$m]; };\n$h = fn() => print($d[$m]);\n$i = function($m) use ($d) { echo $d[$m]; }; // hit\n}")
        self.check("function show($k) {\n$d['title'] = $_GET['t'];\necho $d[$k];\n}\nforeach (['color'] as $k) { show($k); }")

    # ------------------------------------------------------------ project checks
    IP = "function ok_ip($ip) { return filter_var($ip, FILTER_VALIDATE_IP) !== false; }\n"

    def test_filter_var_compared_with_false(self):
        self.check("$v = $_GET['v'];\nif (filter_var($v, FILTER_VALIDATE_IP) !== false) { echo $v; }\n"
                   "if (false != filter_var($v, FILTER_VALIDATE_INT, FILTER_FLAG_IPV4 | FILTER_FLAG_IPV6)) { echo $v; }\n"
                   "if (filter_var($v, FILTER_VALIDATE_IP) === false) { echo $v; } // hit\n"
                   "if (filter_var($v, FILTER_VALIDATE_IP) !== true) { echo $v; } // hit\n"
                   "if (filter_var($v, FILTER_VALIDATE_URL) !== false) { echo $v; } // hit\n"
                   "if (filter_var($v, FILTER_VALIDATE_INT, ['options' => ['default' => 1]]) !== false) { echo $v; } // hit\n"
                   "if (filter_var($v, FILTER_VALIDATE_BOOLEAN, FILTER_NULL_ON_FAILURE) !== false) { echo $v; } // hit\n"
                   "if (filter_var($v, FILTER_VALIDATE_IP) === false) { exit; }\necho $v;")

    def test_simple_project_check(self):
        self.check(self.IP + "$ip = $_GET['ip'];\nif (ok_ip($ip)) { echo $ip; }\nif (!ok_ip($ip)) { echo $ip; } // hit\necho $ip; // hit\n"
                             "echo ok_ip($_GET['k']) ? $_GET['k'] : '';\nif (!ok_ip($ip)) { return; }\necho $ip;")
        for body in ("return is_numeric($v);", "return in_array($v, ['a', 'b'], true);", "return $v === 'a';",
                     "$list = ['a', 'b']; return in_array($v, $list);", "return (is_numeric($v) && f());"):
            self.check("function ok($v) { %s }\n$v = $_GET['v'];\nif (ok($v)) { echo $v; }" % body)

    def test_function_that_is_not_a_simple_check(self):
        for body in ("return !is_numeric($v);", "if (is_numeric($v)) { return true; } return true;",
                     "if ($v) { return is_numeric($v); }\nreturn true;", "$v = trim($v); return is_numeric($v);",
                     "return in_array($v, $list);", "return in_array($v, ['a', f()]);", "return is_numeric($v) || f();",
                     "return f($v);", "is_numeric($v);", "extract($_POST); return is_numeric($v);", "return ok($v);",
                     "yield 1; return is_numeric($v);", "return in_array($v, func());"):
            self.check("function ok($v) { %s }\n$v = $_GET['v'];\nif (ok($v)) { echo $v; } // hit".replace("\n}", "}")
                       % body.replace("\n", " "))
        self.check("function bad($v) { return !is_numeric($v); }\n$v = $_GET['v'];\nif (bad($v)) { exit; }\necho $v;")
        self.check("function bad($v) { if ($v) { return !is_numeric($v); } }\n$v = $_GET['v'];\nif (bad($v)) { exit; }\necho $v; // hit")

    def test_project_check_of_another_parameter(self):
        lib = "function ok($a, $b) { return is_numeric($b); }\n$x = $_GET['x'];\n$y = $_GET['y'];\n"
        self.check(lib + "if (ok($x, $y)) {\necho $x; // hit\necho $y;\n}\nif (ok(...$z)) { echo $y; } // hit\n"
                         "if (ok(b: $x, a: $y)) {\necho $x;\necho $y; // hit\n}\nif (ok($y)) { echo $y; } // hit")
        self.check("function ok(...$v) { return is_numeric($v); }\n$x = $_GET['x'];\nif (ok($x)) { echo $x; } // hit")

    def test_project_check_of_one_key(self):
        self.check("function ok($d) { return is_numeric($d['id']); }\n$d = $_POST;\nif (ok($d)) {\necho $d['id'];\necho $d['n']; // hit\n}\n"
                   "if (ok($d['s'])) {\necho $d['s']['id'];\necho $d['s']['n']; // hit\n}")

    def test_method_checks(self):
        lib = "class V { static function ok($v) { return is_numeric($v); }\nfunction num($v) { return self::ok($v); }\nfunction go($v) {\n%s\n} }\n" \
              "(new V())->go($_GET['v']);"
        for call in ("self::ok($v)", "V::ok($v)", "$this->num($v)", "(new V())->ok($v)", "$other->num($v)"):
            self.check(lib % ("if (%s) { echo $v; }\nelse { echo $v; } // hit" % call))
        for call in ("Vendor::ok($v)", "(new PDO())->ok($v)", "$this->missing($v)", "$this->$name($v)"):
            self.check(lib % ("if (%s) { echo $v; } // hit" % call))

    def test_ambiguous_check_needs_every_candidate(self):
        strict, loose = "return is_numeric($v);", "return $v != '';"
        for second, hit in ((strict, ""), (loose, " // hit")):
            self.check("class A { function ok($v) { %s } }\nclass B { function ok($v) { %s } }\n$v = $_GET['v'];\n"
                       "if ($o->ok($v)) { echo $v; }%s" % (strict, second, hit))
            files = {"a.php": "<?php\nfunction ok($v) { %s }\n" % strict, "b.php": "<?php\nfunction ok($v) { %s }\n" % second,
                     "c.php": "<?php\n$v = $_GET['v'];\nif (ok($v)) { echo $v; }\n"}
            self.assertEqual(len(scan(files)[0]["findings"]), 1 if hit else 0)
            self.check("class A { function ok($v) { %s }\nfunction go($v) {\nif ($this->ok($v)) { echo $v; }%s\n} }\n"
                       "class B extends A { function ok($v) { %s } }\n(new B())->go($_GET['v']);" % (strict, hit, second))

    # ------------------------------------------------------------ hook callbacks
    FIELD = "class F {\nstatic function show_field($key) {\n$d['title'] = $_GET['t'];\necho $d[$key]; %s\n}\n" \
            "function menu() { self::show_field('color');\n%s\n} }\nfunction show_plain($key) {\n$d['title'] = $_GET['t'];\necho $d[$key]; %s\n}\nshow_plain('color');\n"

    def test_registered_callback_can_get_any_key(self):
        for call in ("add_action('h', array('F', 'show_field'));", "add_filter('h', [__CLASS__, 'show_field'], 10, 2);",
                     "add_shortcode('s', [self::class, 'show_field']);", "\\add_action('h', 'F::show_field');",
                     "add_action('h', array(&$this, 'show_field'));", "add_action('h', callback: [$this, 'show_field']);",
                     "add_menu_page('t', 'm', 'cap', 'slug', [$this, 'show_field'], 'icon');",
                     "add_submenu_page('p', 't', 'm', 'cap', 'slug', [$this, 'show_field']);",
                     "register_rest_route('n', '/r', ['methods' => 'GET', 'callback' => [$this, 'show_field']]);",
                     "register_rest_route('n', '/r', [['callback' => [$this, 'show_field']], 'args' => []]);",
                     "register_rest_route('n', '/r', ['args' => ['a' => ['validate_callback' => [$this, 'show_field']]]]);"):
            self.check(self.FIELD % ("// hit", call, ""))
        self.check(self.FIELD % ("", "add_action('h', 'show_plain');", "// hit"))

    def test_other_strings_are_no_callbacks(self):
        for call in ("", "add_action('show_plain', 'missing');", "do_action('show_plain');", "f('show_plain');",
                     "add_menu_page('show_plain', 'show_plain', 'cap', 'show_plain');",
                     "register_rest_route('n', '/r', ['methods' => 'show_plain', 'callback' => $x]);"):
            self.check(self.FIELD % ("", call, ""))

    def test_callback_of_several_declarations_opens_each_one(self):
        lib = "<?php\nfunction show($key) { $d['title'] = $_GET['t']; echo $d[$key]; }\n"
        report, _ = scan({"a.php": lib, "b.php": lib, "c.php": "<?php\nshow('color');\nadd_action('h', 'show');\n"})
        self.assertEqual(len(report["findings"]), 2)
        self.assertEqual(report["diagnostics"], [])

    def test_callback_without_a_direct_call_is_unchanged(self):
        code = "function show($key) { $d['title'] = $_GET['t']; echo $d[$key]; }\n"
        for register in ("", "add_action('h', 'show');"):
            _, report = self.lines(code + register)
            self.assertEqual([f["source"]["label"] for f in report["findings"]], ["$_GET['t']"])

    def test_callback_that_passes_its_key_on(self):
        self.check("function show($key) {\n$d['title'] = $_GET['t'];\necho $d[$key]; // hit\n}\nfunction cb($k) { show($k); }\n"
                   "cb('color');\nadd_action('h', 'cb');")

    def test_file_order_does_not_change_the_output(self):
        files = {"a.php": "<?php\n" + self.IP + "function show($key) { $d = $_GET; echo $d[$key]; }\n",
                 "b.php": "<?php\nshow('a');\nadd_action('h', 'show');\n",
                 "c.php": "<?php\nforeach (array_map(fn($v) => trim($v), $_POST) as $k => $v) { if (ok_ip($k)) { echo $k; } echo $v; }\n"}
        first, _ = scan(files)
        second, _ = scan(dict(reversed(list(files.items()))))
        self.assertGreater(len(first["findings"]), 1)
        self.assertEqual(json.dumps(first, sort_keys=True), json.dumps(second, sort_keys=True))


class HookParameterSourceTests(unittest.TestCase):
    LOGINIZER = (
        "<?php\nadd_action('wp_login_failed', 'loginizer_login_failed');\n"
        "function loginizer_login_failed($username){\n    global $wpdb;\n"
        "    $wpdb->query(\"UPDATE t SET username = '\".$username.\"' WHERE ip = '1'\");\n}\n")

    def test_loginizer_login_failed_username_reaches_query(self):
        report, data = scan(self.LOGINIZER)
        found = by_class(report, "sqli")
        self.assertEqual(len(found), 1, rules(report))
        f = found[0]
        self.assertEqual(f["rule"], "php.sqli.wpdb_query")
        self.assertEqual((f["source"]["kind"], f["confidence"]), ("wp_hook_param", "medium"))
        self.assertEqual(slice_of(data, "a.php", f["source"]), "$username")
        self.assertEqual(f["scope"]["name"], "loginizer_login_failed")

    def test_method_and_closure_callbacks(self):
        method = ("<?php\nclass L {\n  function __construct(){ add_filter('authenticate', array($this, 'auth'), 30, 3); }\n"
                  "  function auth($user, $name, $pass){ global $wpdb;\n"
                  "    $wpdb->query(\"SELECT 1 FROM t WHERE a = '$user' AND n = '$name'\"); return $user; }\n}\n")
        report, data = scan(method)
        self.assertEqual([slice_of(data, "a.php", f["source"]) for f in by_class(report, "sqli")], ["$name"])
        closure = ("<?php\nadd_action('wp_authenticate', function($login, $pass){ global $wpdb;\n"
                   "  $wpdb->query(\"DELETE FROM t WHERE u = '$login'\"); });\n")
        report, data = scan(closure)
        self.assertEqual([f["source"]["kind"] for f in by_class(report, "sqli")], ["wp_hook_param"])

    def test_hook_not_in_table_is_not_a_source(self):
        report, _ = scan(self.LOGINIZER.replace("wp_login_failed", "wp_login"))
        self.assertEqual(report["findings"], [])

    def test_prepare_neutralizes_hook_argument(self):
        code = ("<?php\nadd_action('wp_login_failed', 'failed');\nfunction failed($username){ global $wpdb;\n"
                "  $wpdb->query($wpdb->prepare(\"UPDATE t SET username = %s\", $username));\n}\n")
        report, _ = scan(code)
        self.assertEqual(report["findings"], [])

    @staticmethod
    def auth_plugin(registration):
        return ("<?php\n" + registration + "\nfunction auth($user, $name, $pass){ global $wpdb;\n"
                "  $wpdb->query(\"SELECT 1 FROM t WHERE n = '$name'\"); return $user; }\n")

    def test_accepted_args_limits_seeded_positions(self):
        for registration, expected in (
                ("add_filter('authenticate', 'auth');", 0),
                ("add_filter('authenticate', 'auth', 10, 1);", 0),
                ("add_filter('authenticate', 'auth', 10, 2);", 1),
                ("add_filter('authenticate', 'auth', 10, 3);", 1),
                ("add_filter('authenticate', 'auth', accepted_args: 3);", 1),
                ("add_filter('authenticate', 'auth', 10, $n);", 0)):
            report, _ = scan(self.auth_plugin(registration))
            self.assertEqual(len(by_class(report, "sqli")), expected, registration)

    def test_core_sanitize_user_lowers_xss_confidence(self):
        code = ("<?php\nadd_action('wp_login_failed', 'failed');\n"
                "function failed($username){ echo $username; }\n")
        report, _ = scan(code)
        found = by_class(report, "xss")
        self.assertEqual(len(found), 1, rules(report))
        self.assertEqual(found[0]["confidence"], "low")
        self.assertIn(("sanitize_user", "weak"),
                      [(s["name"], s["effect"]) for s in found[0]["sanitizers"]])
        report, _ = scan(self.LOGINIZER)
        self.assertEqual(by_class(report, "sqli")[0]["confidence"], "medium")

    def test_plugin_sanitize_user_is_weak_for_xss(self):
        report, _ = scan("<?php\necho sanitize_user($_GET['u']);\n")
        found = by_class(report, "xss")
        self.assertEqual([f["confidence"] for f in found], ["low"])


# -------------------------------------------------------------- reviewed validators
IP = "function ip($v){ return lookup($v); }\n"                          # true_if_safe
BAD = "function bad($v){ return lookup($v); }\n"                        # false_if_safe
MUST = "function must($v){ if (!lookup($v)) { wp_die(); } }\n"          # exits_if_unsafe
CLEAN = "function clean($v){ return str_replace('<', '', $v); }\n"                # returns_clean


def as_files(code):
    if not isinstance(code, str):
        return code
    return {"a.php": "<?php\n" + code}


def function_ids(files, name):
    """Ids of every declaration of ``function name(`` in the files."""
    return [taint_engine.function_id(path, match.start()) for path, text in files.items()
            for match in re.finditer(r"function %s\(" % name, text)]


def reviews_of(files, specs):
    """Engine review entries for (name, kind, parameter, classes) specs, with the current digests."""
    sources = [(path, text.encode("utf-8")) for path, text in files.items()]
    out = []
    for name, kind, parameter, classes in specs:
        found = taint_engine.describe_functions(sources, function_ids(files, name))
        out.extend({"function_id": fid, "kind": kind, "parameter": parameter, "classes": list(classes.split()),
                    "digest": item["digest"]} for fid, item in found.items())
    return out


def reviewed(code, *specs):
    files = as_files(code)
    return scan(files, reviews=reviews_of(files, specs))[0]


def counts(report, cls="xss"):
    """(listed, suppressed) findings of one class."""
    return tuple(sum(f["class"] == cls for f in report[part]) for part in ("findings", "suppressed"))


TRUE_IP = ("ip", "true_if_safe", 0, "xss")
FALSE_BAD = ("bad", "false_if_safe", 0, "xss")
EXITS_MUST = ("must", "exits_if_unsafe", 0, "xss")
RETURNS_CLEAN = ("clean", "returns_clean", 0, "xss")


class CodeIgniterTests(unittest.TestCase):
    HEAD = "<?php defined('BASEPATH') or exit;\nclass C extends CI_Controller { function f() { %s } }\n"

    def found(self, body, head=HEAD):
        return sorted(f["rule"] for f in scan_project([("c.php", (head % body).encode())])["findings"])

    def test_request_methods(self):
        for call in ("$this->input->post('a')", "$this->input->get_post('a')", "$this->request->getGet('a')",
                     "request()->getPost('a')"):
            self.assertEqual(self.found("echo %s;" % call), ["php.xss.echo"], call)
        self.assertEqual(self.found("echo $this->input->post('a', TRUE);"), [])
        self.assertEqual(self.found("echo $this->other->post('a');"), [])

    def test_only_in_codeigniter_projects(self):
        self.assertEqual(self.found("echo $this->input->post('a');", "<?php class C { function f() { %s } }"), [])

    def test_raw_condition(self):
        rule = ["php.sqli.query_builder_where"]
        self.assertEqual(self.found("$d = $this->input->get('d'); $this->b->where(\"day = '\" . $d . \"'\");"), rule)
        self.assertEqual(self.found("$d = $this->input->get('d'); $this->b->where('day', $d);"), [])
        self.assertEqual(self.found("$d = $this->input->get('d'); $this->b->where(['day' => $d]);"), [])


class UploadConfidenceTests(unittest.TestCase):
    def test_another_comparison_gives_low_confidence(self):
        code = ("<?php $e = pathinfo($_FILES['f']['name'], PATHINFO_EXTENSION); $ok = 1;\n%s"
                "if ($ok) { move_uploaded_file($_FILES['f']['tmp_name'], 'up/' . $_FILES['f']['name']); }")
        for check, confidence in (("", "high"), ("if ($e != 'jpg' && $e != 'png') { $ok = 0; }\n", "low"),
                                  ("if ($_FILES['f']['name'] == '') { $ok = 0; }\n", "high")):
            found = scan_project([("u.php", (code % check).encode())])["findings"]
            self.assertEqual([(f["class"], f["confidence"]) for f in found], [("file_upload", confidence)], check)


class ReviewKindTests(unittest.TestCase):
    def check(self, code, spec, expected=(0, 1)):
        self.assertEqual(counts(reviewed(code, spec)), expected, code)

    def test_true_if_safe(self):
        self.check(IP + "$v = $_GET['v']; if (ip($v)) { echo $v; }\n", TRUE_IP)
        self.check(IP + "$v = $_GET['v']; if (!ip($v)) { return; } echo $v;\n", TRUE_IP)
        self.check(IP + "$v = $_GET['v']; echo ip($v) ? $v : '';\n", TRUE_IP)
        self.check(IP + "$v = $_GET['v']; if (ip($v)) {} else { echo $v; }\n", TRUE_IP, (1, 0))
        self.check(IP + "$v = $_GET['v']; if (ip($v)) {} echo $v;\n", TRUE_IP, (1, 0))

    def test_false_if_safe(self):
        self.check(BAD + "$v = $_GET['v']; if (bad($v)) { wp_die(); } echo $v;\n", FALSE_BAD)
        self.check(BAD + "$v = $_GET['v']; if (bad($v)) { echo $v; }\n", FALSE_BAD, (1, 0))

    def test_exits_if_unsafe(self):
        self.check(MUST + "$v = $_GET['v']; must($v); echo $v;\n", EXITS_MUST)
        self.check(MUST + "$v = $_GET['v']; (must($v)); echo $v;\n", EXITS_MUST)
        self.check(MUST + "$v = $_GET['v']; echo $v; must($v);\n", EXITS_MUST, (1, 0))
        for statement in ("$a && must($v);", "$x = must($v);", "if (must($v)) {}", "if ($a) { must($v); }"):
            self.check(MUST + "$v = $_GET['v']; %s echo $v;\n" % statement, EXITS_MUST, (1, 0))

    def test_returns_clean(self):
        self.check(CLEAN + "echo clean($_GET['v']);\n", RETURNS_CLEAN)
        self.check(CLEAN + "$v = clean($_GET['v']); echo \"<b>$v</b>\";\n", RETURNS_CLEAN)
        self.check("function clean($a, $b){ return $a . $b; }\necho clean('', $_GET['v']);\n", RETURNS_CLEAN, (1, 0))
        self.check("function clean($a){ return $a . $_GET['w']; }\necho clean($_GET['v']);\n", RETURNS_CLEAN, (1, 1))

    def test_wrong_class_and_wrong_parameter_stay_findings(self):
        self.check(IP + "$v = $_GET['v']; if (ip($v)) { echo $v; }\n", ("ip", "true_if_safe", 0, "sqli"), (1, 0))
        two = "function ip($a, $b){ return lookup($a); }\n$v = $_GET['v']; if (ip(1, $v)) { echo $v; }\n"
        self.check(two, TRUE_IP, (1, 0))
        self.check(two, ("ip", "true_if_safe", 1, "xss"))

    def test_class_of_each_sink_decides(self):
        code = IP + "global $wpdb; $v = $_GET['v']; if (ip($v)) { echo $v; $wpdb->query(\"SELECT '$v'\"); }\n"
        report = reviewed(code, TRUE_IP)
        self.assertEqual((counts(report), counts(report, "sqli")), ((0, 1), (1, 0)))

    def test_nullsafe_call_is_no_check(self):
        code = ("class C { function ok($v){ return lookup($v); } }\n$c = new C; $v = $_GET['v'];\n"
                "if (!$c?->ok($v)) {} else { echo $v; }\n")
        self.check(code.replace("?->", "->"), ("ok", "true_if_safe", 0, "xss"))
        self.check(code, ("ok", "true_if_safe", 0, "xss"), (1, 0))

    def test_wrapper_passes_the_check_to_its_callers(self):
        wrapper = IP + "function wrap($x){ return ip($x); }\n"
        self.check(wrapper + "$v = $_GET['v']; if (wrap($v)) { echo $v; }\n", TRUE_IP)
        self.check(CLEAN + "function wrap($x){ return clean($x); }\necho wrap($_GET['v']);\n", RETURNS_CLEAN)

    def test_suppressed_finding_names_the_validator(self):
        code = IP + "$v = $_GET['v']; if (ip($v)) { echo $v; }\n"
        report = reviewed(code, TRUE_IP)
        (finding,) = report["suppressed"]
        (fid,) = function_ids(as_files(code), "ip")
        self.assertEqual([(s["function_id"], s["name"], s["path"]) for s in finding["suppressed_by"]],
                         [(fid, "ip", "a.php")])
        self.assertEqual(finding["suppressed_by"][0]["span"]["start_line"], 2)
        self.assertEqual((report["validators"]["applied"], report["validators"]["ignored"]), ([fid], []))
        self.assertEqual(report["validators"]["by_finding"], {finding["id"]: [fid]})
        unreviewed_id = scan(as_files(code))[0]["findings"][0]["id"]
        self.assertEqual(finding["id"], unreviewed_id)


class ReviewTraceTests(unittest.TestCase):
    """A clean trace never hides an unclean one."""

    def listed(self, code, *specs):
        report = reviewed(code, *(specs or (RETURNS_CLEAN,)))
        self.assertEqual(counts(report), (1, 0), code)

    def hidden(self, code, *specs):
        report = reviewed(code, *(specs or (RETURNS_CLEAN,)))
        self.assertEqual(counts(report), (0, 1), code)

    def test_clean_and_unclean_trace_to_one_sink(self):
        both = ("if ($a) { $v = clean($x); } else { $v = $x; }", "if ($a) { $v = $x; } else { $v = clean($x); }",
                "$v = $a ? clean($x) : $x;", "$v = $a ? $x : clean($x);")
        for code in both:
            self.listed(CLEAN + "$x = $_GET['v']; %s echo $v;\n" % code)
        for values in ("clean($x), $x", "$x, clean($x)"):
            # through a function summary
            self.listed(CLEAN + "function out($v){ echo $v; }\n$x = $_GET['v'];\n" +
                        "".join("out(%s);\n" % v.strip() for v in values.split(",")))
            # through an array key
            self.listed(CLEAN + "$x = $_GET['v']; $d = array();\n" +
                        "".join("$d['k'] = %s; if ($a) " % v.strip() for v in values.split(",")) + "{} echo $d['k'];\n")
            self.listed(CLEAN + "$x = $_GET['v']; list($p, $q) = array(%s); echo $p . $q;\n" % values)
            # through a property
            self.listed(CLEAN + "class C { function a(){ $x = $_GET['v']; $this->p = %s; $this->p = %s; }\n"
                        "function c(){ echo $this->p; } }\n" % tuple(v.strip() for v in values.split(",")))
        self.hidden(CLEAN + "class C { function a(){ $this->p = clean($_GET['v']); } "
                    "function c(){ echo $this->p; } }\n")
        self.hidden(CLEAN + "function out($v){ echo $v; }\nout(clean($_GET['v']));\n")

    def test_check_marks_only_the_checked_key(self):
        code = IP + "if (!ip($_GET['ip'])) { wp_die(); } echo $_GET['%s'];\n"
        self.hidden(code % "ip", TRUE_IP)
        self.listed(code % "other", TRUE_IP)
        self.listed(IP + "if (!ip($_GET['ip'])) { wp_die(); } echo $_GET[$k];\n", TRUE_IP)
        data = IP + "$d = array('a' => $_GET['a'], 'b' => $_GET['b']); if (ip($d['a'])) { echo $d['%s']; }\n"
        self.hidden(data % "a", TRUE_IP)
        self.listed(data % "b", TRUE_IP)
        post = IP + "$d = $_POST; if (ip($d['a'])) { echo $d['%s']; }\n"
        self.hidden(post % "a", TRUE_IP)
        self.listed(post % "b", TRUE_IP)

    def test_checked_parameter_key_inside_a_function(self):
        code = IP + "function show($p){ if (ip($p['a'])) { echo $p['%s']; } }\nshow($_POST);\n"
        self.hidden(code % "a", TRUE_IP)
        self.listed(code % "b", TRUE_IP)

    def test_value_changed_after_the_review(self):
        changes = ("$v = urldecode($v);", "$v = str_replace('a', '<', $v);", "$v = stripslashes($v);",
                   "$v = wp_parse_args($v);", "$v = array_map('urldecode', $v);",
                   "$v = array_map(function($x){ return urldecode($x); }, $v);",
                   "$v = array_map(function($x){ return mystery($x); }, $v);",
                   "parse_str($v, $o); $v = $o;", "preg_match('/(.*)/', $v, $m); $v = $m;",
                   "$v = filter_var($v, FILTER_CALLBACK, $o);", "$v = fix($v);", "$v = change($v);",
                   "$v = sanitize_file_name($v);", "$v = array_map('basename', $v);",
                   "normalize($v);", "array_walk($v, 'decode');", "foreach ($v as &$item) {}",
                   "$v[] = mystery($v);")
        helpers = ("function fix($s){ return urldecode($s); }\nfunction change($s){ $t = substr($s, 1); return $t; }\n"
                   "function normalize(&$s){ $s = urldecode($s); }\n")
        for change in changes:
            self.listed(CLEAN + helpers + "$v = clean($_GET['v']); %s echo implode($v);\n" % change)
        for keep in ("$v = trim($v);", "$v = strtolower($v);", "$v = array_map('trim', $v);", "$v = sprintf('x%s', $v);",
                     "$v = 'a' . $v;", "$v = addslashes($v);", "$v = filter_var($v, FILTER_VALIDATE_URL);"):
            self.hidden(CLEAN + "$v = clean($_GET['v']); %s echo implode($v);\n" % keep)

    def test_review_of_the_argument_ends_when_the_callee_changes_it(self):
        check = IP + "$v = $_GET['v']; if (ip($v)) { out($v); }\n"
        self.hidden(check + "function out($s){ echo trim($s); }\n", TRUE_IP)
        self.listed(check + "function out($s){ echo urldecode($s); }\n", TRUE_IP)
        self.listed(check + "function out($s){ $t = urldecode($s); echo $t; }\n", TRUE_IP)
        self.listed(check + "function out($s){ echo mid(urldecode($s)); } function mid($m){ return $m; }\n", TRUE_IP)
        self.listed(check + "function out($s){ foreach ($s as $k => $x) { echo $k; } }\n", TRUE_IP)

    def test_array_keys_are_not_reviewed(self):
        self.listed(CLEAN + "$v = clean($_GET['v']); foreach ($v as $k => $x) { echo $k; }\n")
        self.listed(IP + "$v = $_GET['v']; if (ip($v)) { echo array_keys($v)[0]; }\n", TRUE_IP)
        self.listed(IP + "$v = $_GET['v']; if (ip($v)) { foreach (array_map('trim', $v) as $k => $x) echo $k; }\n",
                    TRUE_IP)

    def test_reassigned_variable(self):
        self.listed(IP + "$v = $_GET['v']; if (ip($v)) { $v = $_GET['w']; echo $v; }\n", TRUE_IP)
        self.listed(MUST + "$v = $_GET['v']; must($v); $v = $_GET['w']; echo $v;\n", EXITS_MUST)

    def test_second_name_can_change_the_reviewed_variable(self):
        code = IP + "%s $v = $_GET['v']; if (!ip($v)) { return; } %s echo $v;\n"
        self.hidden(code % ("", "$r = $v; $r = $_GET['w'];"), TRUE_IP)
        for before, after in (
                ("$r = &$v;", "$r = $_GET['w'];"),
                ("", "$r = &$v; $r = urldecode($r);"),
                ("", "$all = array(&$v); $all[0] = $_GET['w'];"),
                ("$f = function() use (&$v) { $v = $_GET['w']; };", "$f();"),
                ("function set(){ global $a, $v; $v = $_GET['w']; }", "set();"),
                ("function set(){ $GLOBALS['v'] = $_GET['w']; }", "set();"),
                ("", "extract($_POST);"), ("$n = 'v';", "$$n = $_POST['v'];")):
            self.listed(code % (before, after), TRUE_IP)
        self.listed(CLEAN + "$v = clean($_GET['v']); $r = &$v; $r = $_GET['w']; echo $v;\n")
        # The reference is in the function that gets the reviewed value.
        out = IP + "$v = $_GET['v']; if (ip($v)) { out($v); }\nfunction out($s){ %s echo $s; }\n"
        self.hidden(out % "$r = $s; $r = urldecode($r);", TRUE_IP)
        self.listed(out % "$r = &$s; $r = urldecode($r);", TRUE_IP)

    def test_exception_can_skip_the_validator(self):
        must = MUST + "$v = $_GET['v']; %s echo $v;\n"
        self.listed(must % "try { must($v); } catch (Exception $e) {}", EXITS_MUST)
        self.listed(MUST + "try { $v = $_GET['v']; must($v); } catch (Exception $e) {} echo $v;\n", EXITS_MUST)
        self.hidden(must % "try { must($v); } catch (Exception $e) { return; }", EXITS_MUST)
        self.hidden(must % "must($v); try { run(); } catch (Exception $e) {}", EXITS_MUST)
        self.hidden(must % "try { must($v); } finally { done(); }", EXITS_MUST)

    def test_jump_can_skip_the_validator(self):
        for loop in ("foreach ($list as $i) { $v = $_GET['v']; if ($i) continue; must($v); }",
                     "while ($i) { $v = $_GET['v']; if ($i) break; must($v); }",
                     "foreach (['a'] as $i) { $v = $_GET['v']; if ($x) break; must($v); }",
                     "$v = $_GET['v']; switch ($m) { case 1: if ($x) { break; } must($v); break; "
                     "default: must($v); }"):
            self.listed(MUST + loop + " echo $v;\n", EXITS_MUST)
        self.hidden(MUST + "$v = $_GET['v']; switch ($m) { case 1: must($v); break; default: must($v); } echo $v;\n",
                    EXITS_MUST)


class ReviewResolutionTests(unittest.TestCase):
    TWICE = {"a.php": "<?php\nfunction ip($v){ return lookup($v); }\n",
             "b.php": "<?php\nfunction ip($v){ return other($v); }\n",
             "c.php": "<?php\n$v = $_GET['v']; if (ip($v)) { echo $v; }\n"}

    def test_every_candidate_of_an_ambiguous_call_needs_a_review(self):
        entries = reviews_of(self.TWICE, [("ip", "true_if_safe", 0, "xss sqli")])
        self.assertEqual(len(entries), 2)
        self.assertEqual(counts(scan(self.TWICE, reviews=entries[:1])[0]), (1, 0))
        report = scan(self.TWICE, reviews=entries)[0]
        self.assertEqual(counts(report), (0, 1))
        self.assertEqual(len(report["suppressed"][0]["suppressed_by"]), 2)
        entries[1]["classes"] = ["sqli"]  # no class in common with xss
        entries[0]["classes"] = ["xss"]
        self.assertEqual(counts(scan(self.TWICE, reviews=entries)[0]), (1, 0))

    def test_ambiguous_returns_clean(self):
        files = dict(self.TWICE, **{"c.php": "<?php\necho ip($_GET['v']);\n",
                                    "a.php": "<?php\nfunction ip($v){ return $v; }\n",
                                    "b.php": "<?php\nfunction ip($v){ return trim($v); }\n"})
        entries = reviews_of(files, [("ip", "returns_clean", 0, "xss")])
        self.assertEqual(counts(scan(files, reviews=entries[:1])[0]), (1, 0))
        self.assertEqual(counts(scan(files, reviews=entries)[0]), (0, 1))

    def test_subclass_override_needs_its_own_review(self):
        base = ("class A { function ok($v){ return lookup($v); }\n"
                "  function run(){ $v = $_GET['v']; if ($this->ok($v)) { echo $v; } } }\n")
        spec = ("ok", "true_if_safe", 0, "xss")
        self.assertEqual(counts(reviewed(base, spec)), (0, 1))
        files = as_files(base + "class B extends A { function ok($v){ return true; } }\n")
        entries = reviews_of(files, [spec])
        self.assertEqual(counts(scan(files, reviews=entries[:1])[0]), (1, 0))
        self.assertEqual(counts(scan(files, reviews=entries)[0]), (0, 1))

    def test_array_map_callback(self):
        self.assertEqual(counts(reviewed(CLEAN + "echo implode(array_map('clean', $_GET['v']));\n", RETURNS_CLEAN)),
                         (0, 1))
        method = ("class C { function clean($v){ return $v; }\n"
                  "function run(){ echo implode(array_map([$this, 'clean'], $_GET['v'])); } }\n")
        self.assertEqual(counts(reviewed(method, RETURNS_CLEAN)), (1, 0))

    def test_outdated_and_unknown_reviews_are_ignored(self):
        code = ("function ip($v){ return helper($v); }\nfunction helper($v){ return lookup($v); }\n"
                "$v = $_GET['v']; if (ip($v)) { echo $v; }\n")
        files = as_files(code)
        (entry,) = reviews_of(files, [TRUE_IP])
        for changed in (code.replace("return helper($v)", "return !helper($v)"),
                        code.replace("return lookup($v)", "return true")):
            report = scan(as_files(changed), reviews=[entry])[0]
            self.assertEqual(counts(report), (1, 0))
            self.assertEqual((report["validators"]["applied"], report["validators"]["ignored"]),
                             ([], [entry["function_id"]]))
        bad = [dict(entry, function_id="V" + "0" * 16), dict(entry, kind="not_a_validator"),
               dict(entry, classes=[]), dict(entry, classes=["nope"]), dict(entry, parameter=1),
               dict(entry, parameter=None), dict(entry, parameter=True), {"function_id": entry["function_id"]}]
        for wrong in bad:
            report = scan(files, reviews=[wrong])[0]
            self.assertEqual(counts(report), (1, 0), wrong)
            self.assertEqual(report["validators"]["ignored"], [wrong["function_id"]])
        self.assertEqual(scan(files, reviews=[None, "x", {}])[0]["validators"]["ignored"], [])

    def test_digest_follows_callbacks_methods_and_constructors(self):
        code = ("function ip($v){ array_filter($v, 'a'); $this->b(); new C(); return 1; }\n"
                "function a(){ return 1; }\nclass D { function b(){ return 2; } }\n"
                "class C { function __construct(){ return 3; } }\n")
        files = as_files(code)
        (entry,) = reviews_of(files, [TRUE_IP])
        for part in ("return 1; }\nclass D", "return 2", "return 3"):
            changed = as_files(code.replace(part, part.replace("return ", "return 9 + ")))
            self.assertNotEqual(reviews_of(changed, [TRUE_IP])[0]["digest"], entry["digest"], part)

    def test_describe_functions(self):
        files = as_files("class C {\n  function ok($a, ...$b){ return 1; }\n}\n")
        sources = [(path, text.encode()) for path, text in files.items()]
        (fid,) = function_ids(files, "ok")
        self.assertRegex(fid, r"\AV[0-9a-f]{16}\Z")
        found = taint_engine.describe_functions(sources, [fid, "V" + "0" * 16])
        self.assertEqual(list(found), [fid])
        item = found[fid]
        self.assertEqual(sorted(item), ["digest", "id", "name", "parameters", "path", "span"])
        self.assertEqual((item["name"], item["parameters"], item["span"]["start_line"]), ("C::ok", ["a", "b"], 3))


class ReviewCandidateTests(unittest.TestCase):
    CODE = ("function show($s){ return $s; }\n"                                    # on the path
            "function validate($s){ return lookup($s); }\n"                        # in a condition
            "function unrelated($s){ return lookup($s); }\n"                       # other source
            "function logit($s){ return 1; }\n"                                    # not in a condition
            "function inner_check($s){ return lookup($s); }\n"
            "function wrap($w){ return inner_check($w); }\n"
            "function run(){ $v = $_GET['v']; if (!validate($_GET['v'])) { return; } $x = logit($v);\n"
            "  if (wrap($v)) {} echo show($v); }\n"
            "function elsewhere(){ if (unrelated($_GET['o'])) {} echo $_GET['z']; }\n")

    def names(self, report):
        return [f["name"] for f in report["validators"]["functions"]]

    def test_candidates_of_a_finding(self):
        report = scan(as_files(self.CODE), reviews=[])[0]
        self.assertEqual(self.names(report), ["validate"] + sorted(
            ["show", "wrap"], key=lambda name: function_ids(as_files(self.CODE), name)[0]))
        for function in report["validators"]["functions"]:
            self.assertEqual(function["findings"], 1)
            self.assertEqual(sorted(function), ["digest", "findings", "id", "name", "parameters", "path", "span"])
        (ids,) = report["validators"]["by_finding"].values()
        self.assertEqual(ids, [f["id"] for f in report["validators"]["functions"]])

    def test_source_reaches_a_validator_through_a_wrapper(self):
        code = ("function inner_check($s){ return lookup($s); }\n"
                "function wrap($w){ if (inner_check($w)) {} return $w; }\necho wrap($_GET['v']);\n")
        report = scan(as_files(code), reviews=[])[0]
        self.assertEqual(self.names(report), ["wrap"])  # no finding step or sink is inside wrap()
        code = ("function inner_check($s){ return lookup($s); }\n"
                "function wrap($w){ if (inner_check($w)) { echo $w; } }\nwrap($_GET['v']);\n")
        report = scan(as_files(code), reviews=[])[0]
        self.assertEqual(self.names(report), ["inner_check"])  # wrap() holds the sink

    def test_order_by_name_then_findings(self):
        code = ("function one($s){ return $s; }\nfunction two($s){ return $s; }\nfunction is_safe($s){ return 1; }\n"
                "$a = $_GET['a']; if (is_safe($a)) {} echo two(one($a)); print two($a);\n")
        report = scan(as_files(code), reviews=[])[0]
        self.assertEqual(self.names(report), ["is_safe", "two", "one"])

    def test_recording_does_not_change_findings(self):
        for code in (self.CODE, IP + "$v = $_GET['v']; if (ip($v)) { echo $v; }\n"):
            plain = scan(as_files(code))[0]
            self.assertEqual(plain, scan(as_files(code), reviews=None)[0])
            self.assertNotIn("suppressed", plain)
            self.assertNotIn("validators", plain)
            empty = scan(as_files(code), reviews=[])[0]
            self.assertEqual(empty.pop("suppressed"), [])
            empty.pop("validators")
            self.assertEqual(empty, plain)


if __name__ == "__main__":
    unittest.main()
