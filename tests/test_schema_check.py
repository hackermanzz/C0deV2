import time
import unittest

from codevisor.sandbox import schema_check as sc
from codevisor.sandbox.schema_check import SchemaCheck, table_references, tokens_of, without_database

COPY = "cvm_check_1"


class Database:
    """A small stand-in for EXPLAIN: `needs` gives, for each statement, its (table, column) pairs in the order in
    which the server looks for them. Like the server, it names one problem at a time."""

    def __init__(self, tables, needs, errors=None):
        self.tables = {name: {"id", *columns} for name, columns in tables.items()}
        self.needs, self.errors = needs, errors or {}
        self.calls, self.rounds = [], 0

    def explain(self, statements):
        self.rounds += 1
        found = {}
        for at, sql in enumerate(statements):
            if sql in self.errors:
                found[at] = self.errors[sql]
                continue
            for need in self.needs.get(sql, ()):
                table, column, shown, place = (*need, None, None)[:4]
                if table not in self.tables:
                    found[at] = (1146, "Table '%s.%s' doesn't exist" % (COPY, table))
                elif column and column.lower() not in self.tables[table]:
                    found[at] = (1054, "Unknown column '%s' in '%s'" % (shown or column, place or "SELECT"))
                else:
                    continue
                break
        return found

    def add(self, table, column):
        self.calls.append(("add", table, column))
        if column is None:
            self.tables[table] = {"id"}
        else:
            self.tables[table].add(column.lower())

    def remove(self, table, column):
        self.calls.append(("remove", table, column))
        self.tables[table].discard(column.lower())


def run(statements, tables, needs, *, errors=None, views=(), creates=(), omitted=0, expired=lambda: False):
    """(report, fake database) for {SQL: needs}. The statements are on the lines 1, 2, 3 ..."""
    fake = Database(tables, needs, errors)
    items = [{"path": "app/a.php", "line": at + 1, "sql": sql, "reason": None} if isinstance(sql, str)
             else {"path": "app/a.php", "line": at + 1, "sql": None, "reason": sql[0]}
             for at, sql in enumerate(statements)]
    check = SchemaCheck({"statements": items, "creates": list(creates), "omitted": omitted, "repair": False},
                        database="shop", copy=COPY, tables={name: ["id", *columns] for name, columns in tables.items()},
                        views=views, explain=fake.explain, add=fake.add, remove=fake.remove, expired=expired)
    return check.run(), fake


def added(report):
    return [(item["table"], item["column"], [place["line"] for place in item["at"]]) for item in report["additions"]]


def reasons(report):
    return {item["line"]: item["reason"] for item in report["problems"]}


class SchemaCheckTests(unittest.TestCase):
    def test_complete_schema_needs_nothing(self):  # B-5
        report, fake = run(["SELECT a FROM t"], {"t": ["a"]}, {"SELECT a FROM t": [("t", "a")]})
        self.assertEqual(report, {"complete": True, "reason": "", "repaired": False, "checked": 1, "not_checked": 0,
                                  "additions": [], "problems": [], "broken": []})
        self.assertEqual((fake.calls, fake.rounds), ([], 1))

    def test_missing_table_columns_and_join(self):  # B-4
        insert = "INSERT INTO cart(a, b, c) VALUES (1, 1, 1)"
        join = "SELECT c.d FROM t JOIN cart c ON c.a=t.id"
        update = "UPDATE t SET x=1"
        report, _ = run([insert, join, update], {"t": []}, {
            insert: [("cart", None), ("cart", "a", "a", "INSERT INTO"), ("cart", "b", "b", "INSERT INTO"),
                     ("cart", "c", "c", "INSERT INTO")],
            join: [("t", None), ("cart", None), ("cart", "d", "c.d")], update: [("t", "x", "x", "SET")]})
        self.assertTrue(report["complete"])
        self.assertEqual(sorted(added(report), key=str), sorted([
            ("cart", None, [1, 2]), ("cart", "a", [1]), ("cart", "b", [1]), ("cart", "c", [1]), ("cart", "d", [2]),
            ("t", "x", [3])], key=str))
        self.assertEqual((report["checked"], report["not_checked"], report["problems"]), (3, 0, []))

    def test_statement_that_never_becomes_valid(self):  # B-7
        class Endless(Database):
            def explain(self, statements):
                self.rounds += 1
                return {0: (1054, "Unknown column 'c%d' in 'SELECT'" % self.rounds)}
        fake = Endless({"t": []}, {})
        check = {"statements": [{"path": "a.php", "line": 1, "sql": "SELECT x FROM t", "reason": None}], "creates": [],
                 "omitted": 0, "repair": False}
        report = SchemaCheck(check, database="shop", copy=COPY, tables={"t": ["id"]}, views=(), explain=fake.explain,
                             add=fake.add, remove=fake.remove).run()
        self.assertFalse(report["complete"])
        self.assertIn("80 rounds", report["reason"])
        self.assertEqual(len(report["additions"]), sc.MAX_ROUNDS)
        self.assertIn("stopped before", reasons(report)[1])

    def test_addition_and_time_limits(self):
        sql = {"SELECT * FROM t%d" % at: [("t%d" % at, None)] for at in range(sc.MAX_ADDITIONS + 3)}
        report, _ = run(list(sql), {}, sql)
        self.assertEqual((len(report["additions"]), report["complete"]), (sc.MAX_ADDITIONS, False))
        self.assertIn("200 additions", report["reason"])
        report, _ = run(["SELECT a FROM t"], {"t": []}, {"SELECT a FROM t": [("t", "a")]}, expired=lambda: True)
        self.assertIn("time limit", report["reason"])
        report, _ = run(["SELECT a FROM t"], {"t": ["a"]}, {}, omitted=7)
        self.assertEqual((report["complete"], report["not_checked"]), (False, 7))

    def test_statement_that_names_its_own_database(self):
        report, _ = run(["SELECT * FROM shop.cart"], {}, {"SELECT * FROM cart": [("cart", None)]})
        self.assertEqual(added(report), [("cart", None, [1])])

    def test_unsafe_names_are_never_created(self):  # B-8
        for name in ("ca`rt", "ca'rt", "a; DROP TABLE t", "n" * 65, "a.b", "a\u202eb", "a "):
            table = "SELECT * FROM `%s`" % name.replace("`", "``")
            column = "SELECT `%s` FROM t" % name.replace("`", "``")
            report, fake = run([table, column], {"t": []}, {table: [(name, None)], column: [("t", name)]})
            self.assertEqual((fake.calls, report["additions"]), ([], []), name)
            self.assertEqual(sorted(reasons(report)), [1, 2], name)
            self.assertIn("safely", reasons(report)[1])

    def test_message_that_names_something_else_is_refused(self):
        for message in ("Table '%s.other' doesn't exist" % COPY, "Table 'mysql.user' doesn't exist", "nonsense"):
            report, fake = run(["SELECT * FROM t"], {"x": []}, {}, errors={"SELECT * FROM t": (1146, message)})
            self.assertEqual((fake.calls, len(report["problems"])), ([], 1), message)

    def test_column_without_a_clear_table(self):
        join, derived = "SELECT z FROM a JOIN b ON a.id=b.id", "SELECT z FROM (SELECT id FROM a) d"
        alias, qualified = "SELECT id AS z FROM a WHERE z=1", "SELECT d.z FROM (SELECT id FROM a) d"
        report, fake = run([join, derived, alias, qualified], {"a": [], "b": []}, {
            join: [("a", "z")], derived: [("a", "z")], alias: [("a", "z", "z", "WHERE")],
            qualified: [("a", "z", "d.z")]})
        self.assertEqual((fake.calls, sorted(reasons(report))), ([], [1, 2, 3, 4]))
        self.assertIn("alias z", reasons(report)[3])

    def test_unclear_column_is_solved_by_another_statement(self):
        join, insert = "SELECT z FROM a JOIN b ON a.id=b.id", "INSERT INTO b(z) VALUES (1)"
        report, _ = run([join, insert], {"a": [], "b": []}, {join: [("b", "z")],
                                                            insert: [("b", "z", "z", "INSERT INTO")]})
        self.assertEqual((added(report), report["problems"]), ([("b", "z", [2])], []))

    def test_addition_that_does_not_help_is_taken_out(self):
        sql = "SELECT z FROM t"
        report, fake = run([sql], {"t": []}, {}, errors={sql: (1054, "Unknown column 'z' in 'SELECT'")})
        self.assertEqual(fake.calls, [("add", "t", "z"), ("remove", "t", "z")])
        self.assertEqual((report["additions"], sorted(reasons(report))), ([], [1]))

    def test_existing_column_in_a_wrong_place_is_no_difference(self):
        sql = "SELECT t.a FROM b, t"
        report, fake = run([sql], {"t": ["a"], "b": []}, {}, errors={sql: (1054, "Unknown column 't.a' in 'ON'")})
        self.assertEqual(fake.calls, [])
        self.assertIn("not available", reasons(report)[1])

    def test_letter_case_views_and_tables_of_the_code(self):
        a, b, c = "SELECT * FROM Orders", "SELECT z FROM v", "SELECT * FROM made"
        d = "SELECT Orders.z FROM orders"
        report, fake = run([a, b, c, d], {"orders": [], "v": []}, {
            a: [("Orders", None)], b: [("v", "z")], c: [("made", None)], d: [("orders", "z", "Orders.z")]},
            views=["v"], creates=["MADE"])
        self.assertEqual(fake.calls, [])
        self.assertIn("upper and lower case", reasons(report)[1])
        self.assertIn("view", reasons(report)[2])
        self.assertIn("own code creates it", reasons(report)[3])
        self.assertIn("in two ways", reasons(report)[4])

    def test_other_errors_are_recorded(self):
        sql = ["SELECT %d" % at for at in range(5)]
        report, _ = run([*sql, ("A variable.",)], {}, {}, errors={
            sql[0]: (1064, "near x"), sql[1]: (1142, "denied"), sql[2]: (1969, "time"),
            sql[3]: (1052, "Column 'id' in %s.t is ambiguous" % COPY)})
        self.assertEqual((report["complete"], report["checked"], report["not_checked"]), (True, 1, 5))
        self.assertEqual(len(report["problems"]), 5)
        self.assertNotIn(COPY, str(report))
        self.assertIn("Error 1052", reasons(report)[4])

    def test_statement_that_the_repair_breaks(self):
        old, new = "INSERT INTO t VALUES (1)", "SELECT z FROM t"

        class Positional(Database):
            def explain(self, statements):
                found = super().explain(statements)
                if len(self.tables["t"]) > 1:
                    found.update({at: (1136, "count") for at, sql in enumerate(statements) if sql == old})
                return found
        fake = Positional({"t": []}, {new: [("t", "z")]})
        items = [{"path": "a.php", "line": at, "sql": sql, "reason": None} for at, sql in ((1, old), (2, new))]
        report = SchemaCheck({"statements": items, "creates": [], "omitted": 0, "repair": False}, database="shop",
                             copy=COPY, tables={"t": ["id"]}, views=(), explain=fake.explain, add=fake.add,
                             remove=fake.remove).run()
        self.assertEqual(report["broken"], [{"path": "a.php", "line": 1}])
        report, _ = run([new], {"t": []}, {new: [("t", "z")]})
        self.assertEqual(report["broken"], [])


class StatementTextTests(unittest.TestCase):
    def tables(self, sql):
        return [(alias, table) for alias, table, _ in table_references(tokens_of(sql))[0]]

    def test_table_references(self):
        for sql, wanted in (
                ("SELECT * FROM a x, b AS y JOIN c ON 1=1 WHERE d=1", [("x", "a"), ("y", "b"), ("c", "c")]),
                ("SELECT EXTRACT(YEAR FROM d), TRIM(a FROM b) FROM t ORDER BY e, f", [("t", "t")]),
                ("INSERT INTO t(a) SELECT b FROM s ON DUPLICATE KEY UPDATE a=1", [("t", "t"), ("s", "s")]),
                ("DELETE a FROM a, b WHERE 'x FROM y'=1 /* FROM z */", [("a", "a"), ("b", "b")]),
                ("SELECT * FROM `shop`.`t``x` FOR UPDATE", [("t`x", "t`x")])):
            self.assertEqual(self.tables(sql), wanted, sql)
        self.assertEqual(table_references(tokens_of("UPDATE a SET b=1"))[1:], ("a", False))
        self.assertTrue(table_references(tokens_of("SELECT x FROM (SELECT 1) d"))[2])

    def test_own_database_name_is_removed(self):
        self.assertEqual(without_database("SELECT shop.t.a, 'shop.t' FROM `shop`.t WHERE a.shop.b=1", "shop"),
                         "SELECT t.a, 'shop.t' FROM t WHERE a.shop.b=1")
        self.assertEqual(without_database("SELECT * FROM other.t", "shop"), "SELECT * FROM other.t")

    def test_hostile_text_is_read_in_linear_time(self):
        for text in ("'" * 8000, "'\\" * 4000, "(" * 8000, "`" * 7999, "/*" * 4000, "FROM (" * 1300):
            started = time.monotonic()
            table_references(tokens_of(text))
            self.assertLess(time.monotonic() - started, 1, text[:10])


if __name__ == "__main__":
    unittest.main()
