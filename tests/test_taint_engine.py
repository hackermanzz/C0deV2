"""Behaviour of the source-level taint engine on small owned PHP patterns.

The snippets are only parsed; nothing here executes PHP.
"""

import json
import unittest

from codevisor.analysis import taint_engine
from codevisor.analysis.taint_engine import scan_project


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
        self.assertEqual(report["engine_version"], 3)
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

    def test_literal_key_strong_update_and_element_join(self):
        self.assertEqual(self.inclusions(
            "$GLOBALS['a'] = $_GET['x'];\n$GLOBALS['a'] = 'safe';\ninclude $GLOBALS['a'];"), [])
        self.assertEqual(len(self.inclusions(
            "$GLOBALS['a']['b'] = $_GET['x'];\ninclude $GLOBALS['a']['c'];")), 1)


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


if __name__ == "__main__":
    unittest.main()
