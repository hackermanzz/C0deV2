"""Stored cross-site scripting: a value that a page writes to a database column and another page prints.

The snippets are only parsed; nothing here executes PHP or SQL.
"""

import json
import time
import unittest

from codevisor.analysis.entry_points import _Project
from codevisor.analysis.sql_statements import statement_reader
from codevisor.analysis.stored_values import Database
from codevisor.analysis.taint_engine import scan_project

TABLES = {
    "users": [["id", "int(11)"], ["name", "varchar(255)"], ["billingAddress", "longtext"],
              ["billingPincode", "int(11)"]],
    "admin": [["id", "int(11)"], ["name", "varchar(255)"]],
}


def scan(files, tables=TABLES, **kwargs):
    sources = [(path, ("<?php\n" + text).encode("utf-8")) for path, text in files.items()]
    database = None if tables is None else Database(statement_reader(_Project(sources), raw=True), tables)
    return scan_project(sources, database=database, **kwargs)


def stored(report):
    return [f for f in report["findings"] if f["rule"] == "php.xss.stored"]


def columns(report):
    return sorted("%s.%s" % (f["stored"]["table"], f["stored"]["column"]) for f in stored(report))


def line_of(part):
    return part["path"], part["span"]["start_line"]


WRITE = "mysqli_query($c, \"insert into users(name) values('\".$_POST['n'].\"')\");\n"
READ = ("$q = mysqli_query($c, \"select * from users\");\n"
        "while ($row = mysqli_fetch_array($q)) { echo $row['name']; }\n")


class Base(unittest.TestCase):
    def found(self, write, read, expected=("users.name",), **kwargs):
        report = scan({"read.php": read, "write.php": write}, **kwargs)
        self.assertEqual(columns(report), sorted(expected), report["findings"])
        return stored(report)

    def clean(self, write, read):
        self.assertEqual(columns(scan({"read.php": read, "write.php": write})), [])


class ShapeTests(Base):
    def test_portal_style(self):
        write = ("if (isset($_POST['update'])) {\n"
                 "$baddress = $_POST['billingaddress'];\n"
                 "$query = mysqli_query($con, \"update users set billingAddress='$baddress',name='x' "
                 "where id='\".$_SESSION['id'].\"'\");\n}\n")
        read = ("$query = mysqli_query($con, \"select * from users where id='\".$_SESSION['id'].\"'\");\n"
                "while ($row = mysqli_fetch_array($query)) {\n"
                "?><textarea><?php echo $row['billingAddress'];?></textarea><?php\n}\n")
        (f,) = self.found(write, read, ["users.billingAddress"])
        self.assertEqual((f["class"], f["cwe"], f["severity"], f["confidence"]),
                         ("xss", "CWE-79", "medium", "medium"))
        self.assertEqual(f["title"], "Stored cross-site scripting: $_POST['billingaddress'] saved in "
                         "users.billingAddress reaches echo")
        self.assertEqual(line_of(f["sink"]), ("read.php", 4))
        self.assertEqual(line_of(f["source"]), ("write.php", 3))
        self.assertEqual(f["scope"]["path"], "read.php")
        data = f["stored"]
        self.assertEqual((data["table"], data["column"], data["type"], data["writes_omitted"]),
                         ("users", "billingAddress", "longtext", 0))
        self.assertEqual(line_of(data["read"]), ("read.php", 2))
        (w,) = data["writes"]
        self.assertEqual(line_of(w), ("write.php", 4))
        self.assertEqual(w["scope"]["path"], "write.php")
        for key in ("source", "steps", "sanitizers", "confidence", "interprocedural", "limitations", "title"):
            self.assertEqual(w[key], f[key], key)
        self.assertNotIn("read", w)
        reasons = [s["reason"] for s in f["steps"]]
        order = [reasons.index(text) for text in (
            "source $_POST['billingaddress']", "written to users.billingAddress",
            "read from users.billingAddress", "reaches echo output")]
        self.assertEqual(order, sorted(order))
        self.assertIn("One page stores the value and another request prints it. The scan does not check that "
                      "both use the same row.", f["limitations"])
        self.assertFalse(any("function boundary" in text for text in f["limitations"]))
        json.dumps(f)

    def test_read_page_before_and_after_the_write_page(self):
        for names in (("a_read.php", "b_write.php"), ("b_read.php", "a_write.php")):
            report = scan({names[0]: READ, names[1]: WRITE})
            self.assertEqual(columns(report), ["users.name"], names)

    def test_read_function_and_write_function(self):
        read = "function show($c) {\n" + READ + "}\n"
        write = "function save($c, $v) { mysqli_query($c, \"insert into users(name) values('$v')\"); }\n"
        for name in ("a.php", "c.php"):
            report = scan({"b.php": read + "show($c);\n", name: write + "save($c, $_GET['x']);\n"})
            (f,) = stored(report)
            self.assertEqual(line_of(f["stored"]["writes"][0]), (name, 2))  # the call inside the function
            self.assertEqual(f["source"]["label"], "$_GET['x']")

    def test_star_read_in_a_function_before_the_write_of_a_function(self):
        read = "function a_show($c) {\n" + READ + "}\n"
        write = "function z_save($c) { " + WRITE + " }\n"
        self.assertEqual(columns(scan({"a.php": read, "z.php": write})), ["users.name"])
        read = read.replace("select *", "select name")
        self.assertEqual(columns(scan({"a.php": read, "z.php": write})), ["users.name"])

    def test_star_read_on_the_top_level_after_a_function_write(self):
        write = "function save($c) { " + WRITE + " }\n"
        self.assertEqual(columns(scan({"a.php": READ, "z.php": write})), ["users.name"])

    def test_wrapper_function(self):
        lib = "function run($sql) { global $c; return mysqli_query($c, $sql); }\n"
        write = "run(\"insert into users(name) values('\".$_POST['n'].\"')\");\n"
        read = "$q = run('select name from users');\n$row = mysqli_fetch_assoc($q);\necho $row['name'];\n"
        (f,) = self.found(write, read + lib)
        self.assertEqual(line_of(f["stored"]["writes"][0]), ("write.php", 2))
        self.assertEqual(line_of(f["stored"]["read"]), ("read.php", 2))

    def test_values_through_a_call(self):
        write = ("function save($c, $v) { mysqli_query($c, \"insert into users(name) values('$v')\"); }\n"
                 "save($c, $_POST['n']);\n")
        self.found(write, READ)
        self.clean(write.replace("$_POST['n']", "htmlentities($_POST['n'])"), READ)
        self.clean(write.replace("$_POST['n']", "intval($_POST['n'])"), READ)

    def test_value_that_a_function_returns_from_the_database(self):
        read = ("function get($c) { $q = mysqli_query($c, 'select name from users');\n"
                "$row = mysqli_fetch_row($q); return $row[0]; }\n"
                "echo get($c);\n")
        self.found(WRITE, read)
        self.clean(WRITE, read.replace("echo get($c)", "echo htmlspecialchars(get($c))"))

    def test_stored_value_passed_to_a_function_that_prints(self):
        read = "function out($x) { echo $x; }\n" + READ.replace("echo $row['name'];", "out($row['name']);")
        self.found(WRITE, read)

    def test_class_property_keeps_the_stored_value(self):
        read = ("class P { private $name;\n"
                "function load($c) { $q = mysqli_query($c, 'select name from users');\n"
                "$row = mysqli_fetch_array($q); $this->name = $row['name']; }\n"
                "function show() { echo $this->name; } }\n")
        self.found(WRITE, read)


class WriteFormTests(Base):
    def test_statement_forms(self):
        for sql in ("insert into users(name) values('$v')",
                    "INSERT IGNORE INTO `users` (`id`, `name`) VALUES (1, '$v')",
                    "insert into users values(1, '$v', '', 0)",
                    "replace into users(name) values('$v')",
                    "insert into users set name='$v'",
                    "update users set name='$v' where id=1",
                    "update users set billingPincode=1, name='Hello $v' where id=1"):
            write = "$v = $_POST['n'];\nmysqli_query($c, \"%s\");\n" % sql
            self.assertEqual(columns(scan({"r.php": READ, "w.php": write})), ["users.name"], sql)

    def test_concatenation_parts_and_nested_strings(self):
        for code in ("mysqli_query($c, 'insert into users(name) values(\\''.$_GET['v'].'\\')');",
                     "$q = \"insert into users(name) values('\"; $q .= $_GET['v']; $q .= \"')\";\n"
                     "mysqli_query($c, $q);",
                     "$q = \"insert into users(name) \"; $q .= \"values('{$_GET['v']}')\";\nmysqli_query($c, $q);",
                     "$q = \"update users set \"; $q .= \"name='\".$_GET['v'].\"'\";\nmysqli_query($c, $q);",
                     "$t = 'users'; $v = $_GET['v'];\nmysqli_query($c, \"insert into $t(name) values('$v')\");",
                     "mysqli_query($c, \"update users set billingPincode='\".md5($x).\"', name='\".$_GET['v']."
                     "\"' where id='\".$id.\"'\");",
                     "mysqli_query($c, \"update users set billingPincode='\".md5($x).\"', name='$_GET[v]' "
                     "where id='\".$id.\"'\");",
                     "$v = $_GET['v'];\nmysqli_query($c, <<<SQL\ninsert into users(name) values('$v')\nSQL\n);",
                     "mysqli_query($c, (\"insert into users(name) values('\" . ($_GET['v'] ?? '') . \"')\"));",
                     "mysqli_query($c, \"insert into users(name) values('\" . ($x ? trim($_GET['v']) : '') . \"')\");"):
            self.assertEqual(columns(scan({"r.php": READ, "w.php": code + "\n"})), ["users.name"], code)

    def test_text_of_the_outer_concatenation_does_not_reach_call_arguments(self):
        write = ("function note($text) { return 1; }\n"
                 "mysqli_query($c, \"update users set billingPincode='\" . note(\"$_GET[v]\") . \"'\");\n"
                 "mysqli_query($c, \"update users set billingPincode='\" . note('a'.$_GET['v']) . \"'\");\n")
        self.clean(write, READ)

    def test_quote_and_unquoted_values(self):
        unquoted = "mysqli_query($c, \"insert into users(name) values(\".$_POST['n'].\")\");\n"
        self.clean(unquoted, READ)
        self.found("$pdo->exec(\"insert into users(name) values(\".$pdo->quote($_POST['n']).\")\");\n", READ)

    def test_sql_escape_keeps_the_flow(self):
        for escape in ("mysqli_real_escape_string($c, $_POST['n'])", "addslashes($_POST['n'])"):
            write = "$v = %s;\nmysqli_query($c, \"insert into users(name) values('$v')\");\n" % escape
            self.found(write, READ)

    def test_escape_before_the_write_or_at_the_output(self):
        for clean in ("htmlentities", "htmlspecialchars", "strip_tags", "intval", "md5", "number_format",
                      "(int)", "(float)"):
            write = WRITE.replace("$_POST['n']", "%s($_POST['n'])" % clean)
            self.clean(write, READ)
            self.clean(WRITE, READ.replace("echo $row['name']", "echo %s($row['name'])" % clean))

    def test_value_only_in_where(self):
        self.clean("mysqli_query($c, \"update users set billingPincode=1 where name='\".$_POST['n'].\"'\");\n", READ)

    def test_other_table_or_column(self):
        self.clean(WRITE.replace("users", "admin"), READ)
        self.clean(WRITE, READ.replace("$row['name']", "$row['billingAddress']"))
        self.clean(WRITE, READ.replace("select *", "select billingAddress"))

    def test_no_chain_of_writes(self):
        copy = ("$q = mysqli_query($c, 'select name from users');\n$row = mysqli_fetch_array($q);\n"
                "$n = $row['name'];\nmysqli_query($c, \"insert into admin(name) values('$n')\");\n")
        read = READ.replace("users", "admin")
        report = scan({"a.php": WRITE, "b.php": copy, "c.php": read})
        self.assertEqual(columns(report), [])
        through = copy.replace("mysqli_query($c, \"insert into admin(name) values('$n')\");", "save($c, $n);")
        save = "function save($c, $v) { mysqli_query($c, \"insert into admin(name) values('$v')\"); }\n"
        self.assertEqual(columns(scan({"a.php": WRITE, "b.php": through + save, "c.php": read})), [])

    def test_stored_value_is_not_reported_for_other_classes(self):
        read = ("$q = mysqli_query($c, 'select name from users');\n$row = mysqli_fetch_array($q);\n"
                "$n = $row['name'];\nmysqli_query($c, \"select * from admin where name='$n'\");\n"
                "system($n); include $n; header('Location: '.$n); $n();\n")
        report = scan({"a.php": WRITE, "b.php": read})
        self.assertEqual([f["class"] for f in report["findings"] if f["sink"]["path"] == "b.php"], [])


class ReadFormTests(Base):
    PDO = ("$pdo->prepare('insert into users(name) values(:n)')->execute(['n' => $_POST['n']]);\n")

    def test_read_forms(self):
        for read in (
                "foreach ($pdo->query('select * from users') as $row) { echo $row['name']; }",
                "$s = $pdo->prepare('select name from users where id=?'); $s->execute([1]);\n"
                "while ($row = $s->fetch()) { echo $row['name']; }",
                "$s = $pdo->query('select name from users');\nforeach ($s->fetchAll() as $row) { echo $row['name']; }",
                "$s = $pdo->query('select name from users');\necho $s->fetchColumn();",
                "$s = $pdo->query('select id, name from users');\necho $s->fetchColumn(1);",
                "$s = $pdo->query('select name from users');\n"
                "foreach ($s->fetchAll(PDO::FETCH_COLUMN) as $name) { echo $name; }",
                "$r = $db->query('select name from users');\n$row = $r->fetch_assoc(); echo $row['name'];",
                "$r = $db->query('select name from users');\n$row = $r->fetch_object(); echo $row->name;",
                "$r = $db->query('select name from users');\n$rows = $r->fetch_all(); echo $rows[0][0];",
                "$s = $db->prepare('select name from users'); $s->execute();\n$r = $s->get_result();\n"
                "$row = $r->fetch_array(); echo $row['name'];",
                "$s = $db->prepare('select id, name from users'); $s->execute();\n$s->bind_result($id, $name);\n"
                "while ($s->fetch()) { echo $name; }",
                "$s = mysqli_prepare($c, 'select name from users'); mysqli_stmt_execute($s);\n"
                "mysqli_stmt_bind_result($s, $name); mysqli_stmt_fetch($s); echo $name;",
                "$r = mysqli_execute_query($c, 'select name from users'); $row = mysqli_fetch_row($r); echo $row[0];",
                "$rows = mysqli_fetch_all(mysqli_query($c, 'select name from users')); echo $rows[0][0];",
                "foreach ($pdo->query('select name from users')->fetchAll() as $row) { echo $row['name']; }",
                "$r = DB::query('select name from users'); $row = $r->fetch(); echo $row['name'];",
                "$q = mysqli_query($c, 'select name as n from users'); $row = mysqli_fetch_array($q); echo $row['n'];",
                "$q = mysqli_query($c, 'select u.name shown from users u');\n"
                "$row = mysqli_fetch_array($q); echo $row['shown'];"):
            report = scan({"r.php": read + "\n", "w.php": self.PDO})
            self.assertEqual(columns(report), ["users.name"], read)
            (f,) = stored(report)
            self.assertEqual(f["stored"]["read"]["path"], "r.php", read)

    def test_connection_from_a_call(self):
        """`Db::get()` and `->query()` start at the same byte."""
        for connection in ("Db::get()", "$this->app->db()", "db()"):
            write = connection + "->query(\"insert into users(name) values('\".$_POST['n'].\"')\");\n"
            prepared = connection + "->prepare('insert into users(name) values(?)')->execute([$_POST['n']]);\n"
            read = "$r = " + connection + "->query('select * from users');\n$row = $r->fetch_assoc(); echo $row['name'];\n"
            chained = "echo " + connection + "->query('select name from users')->fetchColumn();\n"
            for given in (write, prepared):
                for shown in (read, chained):
                    self.found(given, shown)
                self.clean(given, read.replace("echo $row['name']", "echo $row['id']"))

    def test_fetch_column_position(self):
        read = "$s = $pdo->query('select id, name from users');\necho $s->fetchColumn(%d);\n"
        self.found(self.PDO, read % 1)
        self.clean(self.PDO, read % 0)

    def test_bind_result_position(self):
        read = ("$s = $db->prepare('select id, name from users');\n$s->bind_result($id, $name);\n"
                "$s->fetch(); echo $id;\n")
        self.clean(self.PDO, read)

    def test_fetch_of_an_object_without_stored_rows_is_unchanged(self):
        report = scan({"a.php": "class R { function fetch() { return $_GET['v']; } }\n"
                                "$r = new R(); echo $r->fetch();\n"})
        self.assertEqual([f["rule"] for f in report["findings"]], ["php.xss.echo"])

    def test_aliases_and_a_join_with_the_same_column_name(self):
        read = ("$q = mysqli_query($c, 'select a.name as boss, u.name from users u join admin a on a.id=u.id');\n"
                "$row = mysqli_fetch_array($q);\necho $row['%s'];\n")
        self.found(WRITE, read % "name")
        self.clean(WRITE, read % "boss")
        admin = WRITE.replace("users", "admin")
        self.found(admin, read % "boss", ["admin.name"])
        self.clean(admin, read % "name")

    def test_unqualified_column_of_the_table_that_declares_it(self):
        read = ("$q = mysqli_query($c, 'select billingAddress from admin, users');\n"
                "$row = mysqli_fetch_array($q); echo $row['billingAddress'];\n")
        write = WRITE.replace("(name)", "(billingAddress)")
        self.found(write, read, ["users.billingAddress"])
        self.clean(write.replace("users", "admin"), read)

    def test_table_that_the_sql_file_does_not_declare(self):
        write = WRITE.replace("users", "notes")
        read = READ.replace("users", "notes")
        (f,) = self.found(write, read, ["notes.name"])
        self.assertIsNone(f["stored"]["type"])
        self.found(write, read, ["notes.name"], tables={})

    def test_spelling_of_the_column(self):
        write = WRITE.replace("(name)", "(NAME)")
        self.found(write, READ)  # SELECT * gives the declared spelling
        self.clean(write, READ.replace("$row['name']", "$row['NAME']"))
        self.found(write.replace("users", "notes"), READ.replace("users", "notes").replace("'name'", "'NAME'"),
                   ["notes.NAME"])


class PreparedTests(Base):
    def found_write(self, write, line):
        (f,) = self.found(write, READ)
        self.assertEqual(line_of(f["stored"]["writes"][0]), ("write.php", line), write)
        self.assertEqual(f["source"]["label"], "$_POST['n']", write)

    def test_bound_values(self):
        sql = "'insert into users(billingPincode, name) values(?, ?)'"
        for write in (
                "$s = $db->prepare(%s);\n$s->bind_param('is', $_POST['p'], $_POST['n']); $s->execute();",
                "$s = mysqli_prepare($c, %s);\nmysqli_stmt_bind_param($s, 'is', $_POST['p'], $_POST['n']);",
                "$s = $db->prepare(%s);\n$s->execute([$_POST['p'], $_POST['n']]);",
                "$s = mysqli_prepare($c, %s);\nmysqli_stmt_execute($s, [1, $_POST['n']]);",
                "$s = $pdo->prepare(%s);\n$s->bindValue(2, $_POST['n']); $s->execute();",
                "$s = $pdo->prepare(%s);\n$s->bindParam(2, $_POST['n']); $s->execute();",
                "$x = 1;\nmysqli_execute_query($c, %s, [1, $_POST['n']]);",
                "$x = 1;\n$db->execute_query(%s, [1, $_POST['n']]);"):
            write = write % sql
            self.found_write(write + "\n", 2 if "prepare" in write else 3)

    def test_named_values(self):
        sql = "'update users set name=:n where id=:id'"
        for call in ("$s->execute([':n' => $_POST['n'], ':id' => 1]);", "$s->execute(['n' => $_POST['n']]);",
                     "$s->bindValue(':n', $_POST['n']);", "$s->bindParam('n', $_POST['n']);"):
            self.found_write("$s = $pdo->prepare(%s);\n%s\n" % (sql, call), 2)
            self.clean("$s = $pdo->prepare(%s);\n%s\n" % (sql, call.replace("':n'", "':id'").replace("'n'", "'id'")),
                       READ)

    def test_values_that_are_not_bound_to_a_column(self):
        sql = "$s = $db->prepare('update users set billingPincode=? where name=?');\n"
        for call in ("$s->execute([1, $_POST['n']]);", "$s->bind_param('ss', $x, $_POST['n']);",
                     "$s->bindValue(2, $_POST['n']);", "$s->bindValue(0, $_POST['n']);",
                     "$s->bindValue($k, $_POST['n']);"):
            self.clean(sql + call + "\n", READ)

    def test_number_types_and_escape(self):
        sql = "$s = $db->prepare('insert into users(name) values(?)');\n"
        for letter in "id":
            self.clean(sql + "$s->bind_param('%s', $_POST['n']);\n" % letter, READ)
        self.clean(sql + "$s->execute([htmlentities($_POST['n'])]);\n", READ)

    def test_statement_of_another_text_takes_no_values(self):
        self.clean("$s = $db->prepare('delete from users where name=?');\n$s->execute([$_POST['n']]);\n", READ)

    def test_prepared_write_in_a_function(self):
        write = ("function save($db, $v) { $s = $db->prepare('insert into users(name) values(?)');\n"
                 "$s->execute([$v]); }\nsave($db, $_POST['n']);\n")
        self.found_write(write, 2)


class FindingTests(Base):
    def test_number_column_has_low_confidence(self):
        write = WRITE.replace("(name)", "(billingPincode)")
        read = READ.replace("$row['name']", "$row['billingPincode']")
        (f,) = self.found(write, read, ["users.billingPincode"])
        self.assertEqual(f["confidence"], "low")
        self.assertIn("The SQL file declares users.billingPincode as int(11). A column of this type cannot store "
                      "HTML.", f["limitations"])

    def test_several_writes_make_one_finding(self):
        files = {"r.php": READ, "b.php": WRITE, "a.php": WRITE.replace("'n'", "'m'"),
                 "c.php": WRITE.replace("insert into users(name) values", "update users set name=")}
        report = scan(files)
        (f,) = stored(report)
        self.assertEqual([w["path"] for w in f["stored"]["writes"]], ["a.php", "b.php"])
        self.assertEqual(f["source"]["label"], "$_POST['m']")
        files["c.php"] = WRITE
        (g,) = stored(scan(files))
        self.assertEqual([w["path"] for w in g["stored"]["writes"]], ["a.php", "b.php", "c.php"])
        self.assertEqual(f["id"], g["id"])

    def test_best_write_comes_first(self):
        files = {"r.php": READ, "a.php": "$v = $request->get_param('v');\n"
                 "mysqli_query($c, \"insert into users(name) values('$v')\");\n", "b.php": WRITE}
        (f,) = stored(scan(files))
        self.assertEqual([w["confidence"] for w in f["stored"]["writes"]], ["medium", "low"])
        self.assertEqual((f["confidence"], f["stored"]["writes"][0]["path"]), ("medium", "b.php"))

    def test_one_finding_for_each_output_and_column(self):
        read = ("$q = mysqli_query($c, 'select * from users');\n$row = mysqli_fetch_array($q);\n"
                "echo $row['name'] . $row['billingAddress'];\necho $row['name'];\n")
        write = WRITE + WRITE.replace("(name)", "(billingAddress)")
        report = scan({"r.php": read, "w.php": write})
        self.assertEqual(columns(report), ["users.billingAddress", "users.name", "users.name"])
        self.assertEqual(len({f["id"] for f in stored(report)}), 3)

    def test_direct_findings_stay_next_to_stored_ones(self):
        write = ("$n = $_POST['n'];\necho $n;\nmysqli_query($c, \"insert into users(name) values('$n')\");\n"
                 "echo $n;\n")
        files = {"r.php": READ + "echo $_GET['q'];\n", "w.php": write}
        report, plain = scan(files), scan(files, tables=None)
        direct = [f for f in report["findings"] if f["rule"] != "php.xss.stored"]
        self.assertEqual(direct, plain["findings"])
        self.assertEqual(len(direct), 4)  # three echo and one SQL injection
        self.assertEqual(len(stored(report)), 1)

    def test_without_a_database_nothing_changes(self):
        files = {"r.php": READ, "w.php": WRITE}
        plain = scan(files, tables=None)
        self.assertEqual(plain["engine_version"], 6)
        self.assertEqual(columns(plain), [])
        self.assertEqual([f["class"] for f in plain["findings"]], ["sqli"])
        self.assertFalse(any("Stored" in text for text in plain["limitations"]))
        with_database = scan(files)
        self.assertTrue(any("Stored cross-site scripting" in text for text in with_database["limitations"]))
        self.assertEqual(with_database["coverage"], plain["coverage"])

    def test_stable_ids_for_a_reversed_file_order(self):
        sources = {"a.php": READ, "b.php": WRITE, "c.php": WRITE.replace("'n'", "'m'")}
        first = stored(scan(sources))
        second = stored(scan(dict(reversed(list(sources.items())))))
        self.assertEqual(first, second)

    def test_max_findings(self):
        read = "$q = mysqli_query($c, 'select name from users');\n$row = mysqli_fetch_array($q);\n" + \
            "echo $row['name'];\n" * 5
        report = scan({"r.php": read, "w.php": "$v = htmlentities($_GET['a']);\n" + WRITE}, max_findings=2)
        self.assertEqual(len(report["findings"]), 2)
        self.assertTrue(report["truncated"])

    def test_many_writes_of_one_column(self):
        files = {"w%02d.php" % i: WRITE for i in range(25)}
        report = scan({"r.php": READ, **files})
        (f,) = stored(report)
        self.assertEqual((len(f["stored"]["writes"]), f["stored"]["writes_omitted"]), (20, 5))
        self.assertEqual(f["stored"]["writes"][0]["path"], "w00.php")

    def test_column_limit(self):
        report = scan({"r.php": READ, **{"w%02d.php" % i: WRITE for i in range(40)}})
        (f,) = stored(report)
        self.assertEqual(f["stored"]["writes_omitted"], 12)
        self.assertIn("A database column has more than 32 write flows. The others were not followed.",
                      report["limitations"])

    def test_many_columns_keep_their_row_keys(self):
        names = ["c%02d" % i for i in range(90)]
        write = "".join("mysqli_query($c, \"update wide set %s='\".$_GET['%s'].\"'\");\n" % (n, n) for n in names)
        read = ("$q = mysqli_query($c, 'select * from wide');\n$row = mysqli_fetch_array($q);\necho $row['c89'];\n")
        report = scan({"r.php": read, "w.php": write}, tables={"wide": [[n, "text"] for n in names]})
        self.assertEqual(columns(report), ["wide.c89"])

    def test_many_pages_and_columns_finish_quickly(self):
        names = ["c%02d" % i for i in range(30)]
        write = "".join("$v%s = $_POST['%s'];\n" % (n, n) for n in names) + \
            "mysqli_query($c, \"insert into wide(%s) values(%s)\");\n" % (
                ",".join(names), ",".join("'$v%s'" % n for n in names))
        read = ("$q = mysqli_query($c, 'select * from wide');\nwhile ($row = mysqli_fetch_array($q)) {\n"
                + "".join("echo $row['%s'];\n" % n for n in names) + "}\n")
        files = {"r%02d.php" % i: read for i in range(20)}
        files.update({"w%02d.php" % i: write for i in range(20)})
        started = time.monotonic()
        report = scan(files, tables={"wide": [[n, "text"] for n in names]})
        self.assertLess(time.monotonic() - started, 40)
        self.assertFalse(report["truncated"], report["limitations"])
        self.assertEqual(len(stored(report)), 600)

    def test_long_sql_text(self):
        write = ("$q = 'insert into users(name) values';\n" + "$q .= '%s';\n" % ("(1)," * 5000) * 4
                 + "$q .= \"('$_GET[v]')\";\nmysqli_query($c, $q);\n")
        self.clean(write, READ)  # a longer text than the limit counts as unknown


class LimitTests(Base):
    def test_escaped_writes_do_not_use_up_the_column_limit(self):
        files = {"w%02d.php" % i: WRITE.replace("$_POST['n']", "htmlentities($_POST['n'])") for i in range(40)}
        self.assertEqual(columns(scan({"r.php": READ, "z.php": WRITE, **files})), ["users.name"])
        save = "function save($c, $v) { mysqli_query($c, \"insert into users(name) values('$v')\"); }\n"
        calls = "".join("save($c, htmlentities($_GET['a%d']));\n" % i for i in range(40))
        report = scan({"r.php": READ, "w.php": save + calls + "save($c, $_GET['b']);\n"})
        self.assertEqual(columns(report), ["users.name"])

    def test_one_source_with_two_writes(self):
        write = ("$v = $_GET['v'];\nmysqli_query($c, \"insert into users(name) values('$v')\");\n"
                 "mysqli_query($c, \"update users set name='$v'\");\n")
        (f,) = self.found(write, READ)
        self.assertEqual([line_of(w)[1] for w in f["stored"]["writes"]], [3, 4])

    def test_variable_with_a_new_value_has_no_known_text(self):
        write = ("$t = 'users';\nforeach ($tables as $t) {}\n"
                 "mysqli_query($c, \"insert into $t(name) values('$_GET[v]')\");\n")
        self.clean(write, READ)

    def test_assumed_flow_has_low_confidence(self):
        save = "function save($c, $v) { mysqli_query($c, \"insert into users(name) values('$v')\"); }\n"
        files = {"r.php": READ, "a.php": save, "b.php": save, "w.php": "save($c, $_GET['v']);\n"}
        (f,) = stored(scan(files))
        self.assertEqual(f["confidence"], "low")
        self.assertTrue(any(text.startswith("The engine assumed that this call runs save().")
                            for text in f["limitations"]), f["limitations"])
        (g,) = stored(scan({**files, "x.php": WRITE}))
        self.assertEqual((g["confidence"], g["stored"]["writes"][0]["path"]), ("medium", "x.php"))


    def test_sql_text_that_a_function_passes_on(self):
        write = ("function same($s) { return $s; }\n$v = $_GET['v'];\n"
                 "$q = \"insert into users(name) values('$v')\";\nmysqli_query($c, same($q));\n")
        self.found(write, READ)

    def test_wrapper_call_inside_a_quoted_value(self):
        write = ("function run($sql) { global $c; return mysqli_query($c, $sql); }\n"
                 "mysqli_query($c, \"update users set name='\" . run('select 1 from admin where id=' . $_GET['v'])"
                 " . \"'\");\n")
        self.clean(write, READ)

    def test_prepared_statement_is_not_a_value(self):
        report = scan({"a.php": "$s = $db->prepare('insert into users(name) values(?)');\n"
                                "echo $s; mysqli_query($c, $s);\n"})
        self.assertEqual(report["findings"], [])

    def test_best_variant_of_one_write(self):
        weak, plain = "out(sanitize_user($row['name']));", "out($row['name']);"
        for calls in ((weak, plain), (plain, weak)):
            read = ("function out($x) { echo $x; }\n$q = mysqli_query($c, 'select name from users');\n"
                    "$row = mysqli_fetch_array($q);\n%s\n%s\n" % calls)
            (f,) = self.found(WRITE, read)
            self.assertEqual((f["confidence"], len(f["stored"]["writes"])), ("medium", 1), calls)

    def test_a_proven_write_makes_the_finding_proven(self):
        write = "$pdo->exec(\"insert into users(name) values(\" . $pdo->quote(%s) . \")\");"
        save = "function save($pdo, $v) { %s }\n" % (write % "$v")
        files = {"r.php": READ, "a.php": save, "b.php": save, "w.php": "save($pdo, $_GET['v']);\n",
                 "x.php": write % "$_POST['n']" + "\n", "z.php": "header($_GET['h']);\n"}
        report = scan(files, max_findings=1)
        self.assertEqual([f["rule"] for f in report["findings"]], ["php.xss.stored"])

    def test_stored_rows_next_to_many_direct_keys(self):
        read = ("$q = mysqli_query($c, 'select name from users');\n$row = mysqli_fetch_array($q);\n"
                + "".join("$row['x%d'] = $_GET['x%d'];\n" % (i, i) for i in range(70)) + "echo $row['other'];\n")
        self.clean(WRITE, read)
        self.found(WRITE, read.replace("$row['other']", "$row['name']"))


class ReviewTests(Base):
    CHECK = "function clean_name($v) { return preg_replace('/x/', '', $v); }\n"

    def test_reviewed_write_is_suppressed_only_without_another_write(self):
        files = {"r.php": READ, "lib.php": self.CHECK,
                 "a.php": "$v = clean_name($_POST['n']);\nmysqli_query($c, \"insert into users(name) values('$v')\");\n"}
        report = scan(files, reviews=[])
        (function,) = report["validators"]["functions"]
        review = [{"function_id": function["id"], "digest": function["digest"], "kind": "returns_clean",
                   "parameter": 0, "classes": ["xss"]}]
        report = scan(files, reviews=review)
        self.assertEqual(stored(report), [])
        (f,) = report["suppressed"]
        self.assertEqual((f["rule"], [w["path"] for w in f["stored"]["writes"]]), ("php.xss.stored", ["a.php"]))
        self.assertEqual(f["suppressed_by"][0]["name"], "clean_name")
        report = scan({**files, "b.php": WRITE}, reviews=review)
        (g,) = stored(report)
        self.assertEqual([w["path"] for w in g["stored"]["writes"]], ["b.php"])
        self.assertEqual(report["suppressed"], [])


if __name__ == "__main__":
    unittest.main()
