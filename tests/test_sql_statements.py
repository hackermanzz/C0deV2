import time
import unittest
from unittest.mock import patch

from codevisor.analysis import sql_statements as ss, stored_values
from codevisor.analysis.entry_points import _Project
from codevisor.analysis.sql_statements import collect_statements, prepare, statement_reader

HOLE = ss.HOLE


def collect(code, **files):
    sources = {"app/page.php": ("<?php\n" + code).encode()}
    sources.update({"app/%s.php" % name: ("<?php\n" + text).encode() for name, text in files.items()})
    return collect_statements(sources)


def sql(code, **files):
    """[(line, SQL text or reason)] in the order of the code."""
    return [(item["line"], item["sql"] or item["reason"]) for item in collect(code, **files)["statements"]]


class CollectTests(unittest.TestCase):
    """B-1, B-2 and B-3 of the plan."""

    def test_concatenation_interpolation_and_constant(self):
        self.assertEqual(sql("""define('T', 'items');
mysqli_query($con, "SELECT a FROM t WHERE b='" . $_GET['b'] . "' AND c='$x'");
mysqli_query($con, "SELECT a FROM t WHERE b='{$row['id']}' AND c='$row[d]' AND d='{$this->e}'");
mysqli_query($con, 'SELECT a FROM ' . T . ' WHERE b=' . intval($_GET['b']));"""), [
            (3, "SELECT a FROM t WHERE b='1' AND c='1'"),
            (4, "SELECT a FROM t WHERE b='1' AND c='1' AND d='1'"),
            (5, "SELECT a FROM items WHERE b=1")])

    def test_several_lines_join_subquery_and_insert_select(self):
        self.assertEqual(sql("""$r = $con->query("SELECT a.x
  FROM a JOIN b ON b.i=a.i
  WHERE a.x IN (SELECT y FROM c WHERE z='$z')");
$con->query("INSERT INTO d(x) SELECT x FROM a WHERE i='$i'");"""), [
            (2, "SELECT a.x\n  FROM a JOIN b ON b.i=a.i\n  WHERE a.x IN (SELECT y FROM c WHERE z='1')"),
            (5, "INSERT INTO d(x) SELECT x FROM a WHERE i='1'")])

    def test_text_that_grows(self):
        self.assertEqual(sql("""$q = "SELECT a FROM t";
$q .= " WHERE b='$b'";
if ($c) { $q .= " AND c=1"; }
mysqli_query($con, $q);
$other = "SELECT z FROM never_sent";"""), [
            (5, "SELECT a FROM t WHERE b='1'"), (5, "SELECT a FROM t WHERE b='1' AND c=1")])

    def test_heredoc_nowdoc_and_sprintf(self):
        self.assertEqual(sql("""mysqli_query($con, <<<Q
SELECT a FROM t WHERE b='$b'
Q);
mysqli_query($con, <<<'Q'
SELECT a FROM u
Q);
mysqli_query($con, sprintf("SELECT %s FROM t WHERE b='%s' AND c=%d", 'a', $b, $c));"""), [
            (2, "SELECT a FROM t WHERE b='1'"), (5, "SELECT a FROM u"),
            (8, "SELECT a FROM t WHERE b='1' AND c=1")])

    def test_prepared_placeholders(self):
        self.assertEqual(sql("""$pdo->prepare("SELECT a FROM t WHERE b=:name AND c = ? LIMIT ?, 5");
$pdo->prepare("INSERT INTO t(a, b) VALUES (?, :b)");
$pdo->prepare("SELECT a FROM t WHERE b=':name ?'");"""), [
            (2, "SELECT a FROM t WHERE b=1 AND c = 1 LIMIT 1, 5"), (3, "INSERT INTO t(a, b) VALUES (1, 1)"),
            (4, "SELECT a FROM t WHERE b=':name ?'")])

    def test_words_outside_a_database_call_are_no_statement(self):
        found = collect("""// SELECT one FROM trending
echo "Update your cart from one page";
$message = "SELECT a FROM message";
log_it("DELETE FROM logs");
$dom->query('//div[@class="x"]');
?><p>select one from date</p><!-- INSERT INTO html VALUES (1) --><?php
mysqli_query($con, "SELECT a FROM t");""")
        self.assertEqual([item["sql"] for item in found["statements"]], ["SELECT a FROM t"])

    def test_words_in_a_string_or_a_comment_of_the_sql_stay_there(self):
        self.assertEqual(sql("""mysqli_query($con, "SELECT 'from one' AS a FROM t -- from two\\n WHERE b=1");"""),
                         [(2, "SELECT 'from one' AS a FROM t -- from two\n WHERE b=1")])

    def test_unknown_names_are_not_guessed(self):
        for text in ("SELECT a FROM $t", "SELECT a FROM `$t`", "SELECT a FROM tbl_$t", "SELECT a FROM x JOIN $t ON 1=1",
                     "SELECT $c FROM t", "INSERT INTO $t(a) VALUES (1)", "UPDATE $t SET a=1", "UPDATE t SET $c='1'",
                     "SELECT a FROM t ORDER BY $c", "SELECT a FROM t WHERE x.$c = 1", "SELECT a FROM t WHERE b=$x.c"):
            self.assertEqual(sql('mysqli_query($con, "%s");' % text), [(2, ss.NAME)], text)
        for text in ("SELECT a FROM t $where", "SELECT a FROM t WHERE $cond", "INSERT INTO t(a, $c) VALUES (1, 2)",
                     "SELECT a, $c FROM t", "SELECT a FROM t WHERE b=1 $more", "INSERT INTO t($c) VALUES (1)",
                     "SELECT a FROM t WHERE b = $f(1)", "SELECT * $x FROM t", "SELECT a FROM t WHERE $c = 1",
                     "INSERT INTO t(a) VALUES (1), $rows", "SELECT a FROM t WHERE b=1 AND $c",
                     "SELECT a FROM t WHERE b=$x bogus", "SELECT a FROM t WHERE b=$x $y", "SELECT a FROM t /* $x */"):
            self.assertEqual(sql('mysqli_query($con, "%s");' % text), [(2, ss.FRAGMENT)], text)

    def test_values_are_replaced(self):
        for text, wanted in (("b=$x", "b=1"), ("b IN ($x)", "b IN (1)"), ("b IN (1, $x)", "b IN (1, 1)"),
                             ("b BETWEEN $x AND $y", "b BETWEEN 1 AND 1"), ("b=MD5($x)", "b=MD5(1)"),
                             ("b LIKE '%$x%'", "b LIKE '%1%'"), ("b > c * $x", "b > c * 1"),
                             ("b=1 LIMIT $x, $y", "b=1 LIMIT 1, 1"), ("b=$x AND c=$y", "b=1 AND c=1")):
            self.assertEqual(sql('mysqli_query($con, "SELECT a FROM t WHERE %s");' % text),
                             [(2, "SELECT a FROM t WHERE " + wanted)], text)

    def test_wrapper_reports_the_line_of_its_caller(self):
        self.assertEqual(sql("""$db->run("SELECT a FROM t WHERE b='$b'");
helper("DELETE FROM u");
$db->run($unknown);""", db="""class Db { function run($q) { return $this->con->query($q); } }
function helper($sql) { global $con; return mysqli_query($con, $sql); }"""), [
            (2, "SELECT a FROM t WHERE b='1'"), (3, "DELETE FROM u"), (4, ss.UNKNOWN_TEXT)])

    def test_several_statements(self):
        self.assertEqual(sql("""mysqli_multi_query($con, "DELETE FROM a; UPDATE b SET c=';' WHERE d=1;");
mysqli_query($con, "SELECT a FROM t; DROP TABLE t");
mysqli_query($con, "SELECT a FROM t;");"""), [
            (2, "DELETE FROM a"), (2, "UPDATE b SET c=';' WHERE d=1"), (3, ss.SEVERAL), (4, "SELECT a FROM t")])

    def test_other_statements_and_tables_that_the_code_creates(self):
        found = collect("""mysqli_query($con, "CREATE TABLE IF NOT EXISTS `made` (id int)");
mysqli_query($con, "SET NAMES utf8");
mysqli_query($con, "CREATE TABLE $name (id int)");
mysqli_query($con, "SELECT /*!50000 a */ FROM t " . $x);""")
        self.assertEqual(found["creates"], ["made"])
        self.assertEqual([item["reason"] for item in found["statements"]], [ss.KIND, ss.KIND, ss.KIND, ss.FRAGMENT])

    def test_library_files_and_dead_code_are_ignored(self):
        found = collect_statements({
            "app/vendor/x.php": b"<?php mysqli_query($c, 'SELECT a FROM library');",
            "app/readme.txt": b"<?php mysqli_query($c, 'SELECT a FROM text');", "app/none.php": None,
            "app/a.php": b"<?php if (false) { mysqli_query($c, 'SELECT a FROM dead'); }"})
        self.assertEqual(found, {"statements": [], "creates": [], "omitted": 0})

    def test_limits(self):
        many = "\n".join("mysqli_query($c, 'SELECT a%d FROM t');" % at for at in range(ss.MAX_STATEMENTS + 5))
        found = collect(many)
        self.assertEqual((len(found["statements"]), found["omitted"]), (ss.MAX_STATEMENTS, 5))
        self.assertEqual(prepare("SELECT '" + "a" * ss.STATEMENT_LIMIT + "'"), (None, ss.LONG))
        # A long concatenation is read completely.
        self.assertEqual(sql("mysqli_query($c, 'SELECT a FROM t WHERE b=1'" + ".' AND c=2'" * 60 + ");"),
                         [(2, "SELECT a FROM t WHERE b=1" + " AND c=2" * 60)])

    def test_evaluation_steps_are_limited(self):
        # Each condition reads the variables before it twice, so the full evaluation doubles with each line.
        nested = "$a0 = $_GET['x'];\n" + "\n".join(
            "$a%d = $a%d; if ($a%d == 1 || $a%d == 2) { $a%d = 'x'; }" % (at, at - 1, at - 1, at - 1, at)
            for at in range(1, 40))
        started = time.monotonic()
        self.assertEqual(sql(nested + "\nmysqli_query($c, 'SELECT a FROM t WHERE b=' . $a39);\n"
                             "mysqli_query($c, 'SELECT a FROM u');"),
                         [(42, ss.UNKNOWN_TEXT), (43, "SELECT a FROM u")])
        self.assertLess(time.monotonic() - started, 10)
        with patch.object(ss, "TOTAL_STEPS", 3):
            self.assertEqual([line for line, text in sql("mysqli_query($c, 'SELECT a FROM t');\n" * 9)
                              if text == ss.UNKNOWN_TEXT][-1], 10)

    def test_unclosed_text(self):
        for text in ("SELECT a FROM t WHERE b='" + HOLE, "SELECT `a", "SELECT (((", "SELECT a FROM t WHERE b=:"):
            prepare(text)  # must not raise

class ReaderTests(unittest.TestCase):
    CODE = """<?php
function run($q) { global $c; return mysqli_query($c, $q); }
$pdo->prepare("UPDATE t SET a=:a, b=? WHERE c='$c'");
echo "x";
run("SELECT 1");
if (false) { mysqli_query($c, "SELECT 2"); }
"""

    def read(self, at, **options):
        project = _Project([("p.php", self.CODE.encode())])
        return statement_reader(project, **options)("p.php", self.CODE.index(at))

    def test_raw_texts_keep_holes_and_placeholders(self):
        self.assertIs(stored_values.HOLE, HOLE)
        whole = "UPDATE t SET a=:a, b=? WHERE c='%s'" % HOLE
        self.assertEqual(self.read("$pdo->", raw=True), [whole])
        self.assertEqual(self.read("run(\"", raw=True), ["SELECT 1"])
        self.assertEqual(self.read('mysqli_query($c, "', raw=True), [])
        self.assertIsNone(self.read("echo", raw=True))
        self.assertIsNone(self.read("mysqli_query($c, $q", raw=True))

    def test_the_end_names_one_of_the_calls_with_the_same_start(self):
        code = "<?php Db::get()->query('SELECT 1');"
        read = statement_reader(_Project([("p.php", code.encode())]), raw=True)
        start = code.index("Db")
        self.assertEqual(read("p.php", start, code.index(";")), ["SELECT 1"])
        self.assertIsNone(read("p.php", start, code.index("->")))

    def test_parts_without_raw(self):
        self.assertEqual(self.read("$pdo->"), (3, [["UPDATE t SET a=", ", b=", " WHERE c='", "'"]]))


if __name__ == "__main__":
    unittest.main()
