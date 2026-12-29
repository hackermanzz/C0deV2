import random
import time
import unittest
from unittest.mock import patch

from codevisor.analysis import stored_values as sv
from codevisor.analysis.stored_values import (HOLE, Selected, holds_text, is_write, placeholder_columns,
                                              selected_columns, table_columns, written_column)

H = HOLE
TABLES = {"users": [["id", "int(11)"], ["name", "varchar(255)"], ["email", "varchar(255)"]]}
DUMP = """-- SQL Dump
/*!40101 SET NAMES utf8 */;
CREATE TABLE `users` (
  `id` int(11) NOT NULL,
  `billingAddress` longtext DEFAULT NULL, -- a comment, with a comma
  `price` decimal(10,2) unsigned,
  `state` enum('a,b','c)') NOT NULL,
  `key` varchar(10) COMMENT 'PRIMARY KEY (x), y',
  bare datetime,
  PRIMARY KEY (`id`),
  UNIQUE KEY `n` (`key`),
  KEY k (`price`),
  CONSTRAINT c FOREIGN KEY (`id`) REFERENCES other (`id`)
) ENGINE=InnoDB DEFAULT CHARSET=latin1;
INSERT INTO `users` VALUES (1,'CREATE TABLE fake (a int);',2,'a','b',NULL);
/* CREATE TABLE hidden (a int); */
CREATE TABLE IF NOT EXISTS shop.`Order Lines` (qty int, note text);
CREATE OR REPLACE TEMPORARY TABLE t2 (a blob)
"""


def column(prefix, tables=TABLES):
    return written_column(prefix, tables)


class DumpTests(unittest.TestCase):
    def test_columns_and_types(self):
        self.assertEqual(table_columns(DUMP), {
            "users": [["id", "int(11)"], ["billingAddress", "longtext"], ["price", "decimal(10,2)"],
                      ["state", "enum('a,b','c)')"], ["key", "varchar(10)"], ["bare", "datetime"]],
            "order lines": [["qty", "int"], ["note", "text"]],
            "t2": [["a", "blob"]]})

    def test_other_text_declares_nothing(self):
        for text in ("", "DROP TABLE a (b int);", "CREATE VIEW v (a) AS SELECT 1;", "CREATE TABLE a LIKE b;",
                     "CREATE TABLE", "SELECT 'CREATE TABLE a (b int)';", "CREATE INDEX i ON t (a);"):
            self.assertEqual(table_columns(text), {}, text)

    def test_limits(self):
        many = "".join("CREATE TABLE t%d (a int);" % at for at in range(sv.MAX_TABLES + 5))
        self.assertEqual(len(table_columns(many)), sv.MAX_TABLES)
        wide = "CREATE TABLE w (%s);" % ",".join("c%d int" % at for at in range(sv.MAX_COLUMNS + 5))
        self.assertEqual(len(table_columns(wide)["w"]), sv.MAX_COLUMNS)

    def test_types_that_cannot_hold_text(self):
        for kind in ("int(11)", "INT", "tinyint(1)", "decimal(10,2)", "double", "bit(1)", "boolean", "date",
                     "datetime", "timestamp", "time", "year", "enum('a')", "set('a','b')", "bigint unsigned"):
            self.assertFalse(holds_text(kind), kind)
        for kind in ("varchar(255)", "char(1)", "text", "longtext", "blob", "json", "", None, "geometry", "interval9"):
            self.assertTrue(holds_text(kind), kind)


class WrittenColumnTests(unittest.TestCase):
    def test_insert(self):
        first = "insert into users(name,email,contactno,password) values('"
        self.assertEqual(column(first), ("users", "name"))
        self.assertEqual(column(first + H + "','"), ("users", "email"))
        self.assertEqual(column("insert into t(a,b) value('"), ("t", "a"))
        self.assertEqual(column("INSERT IGNORE INTO `My Db`.`My Table`(`a b`) VALUES ("), ("my table", "a b"))
        self.assertEqual(column("REPLACE INTO t(a) VALUES ('"), ("t", "a"))
        self.assertEqual(column("Insert Low_Priority t (a) Values\n("), ("t", "a"))
        self.assertEqual(column("insert into t(a,b) values(1,2),(3,'"), ("t", "b"))
        self.assertEqual(column("insert into t(t.a) values('"), ("t", "a"))

    def test_insert_without_column_list_needs_the_declared_table(self):
        self.assertEqual(column("INSERT INTO users VALUES (NULL,'"), ("users", "name"))
        self.assertEqual(column("INSERT INTO `Users` VALUES ('" + H + "', '"), ("users", "name"))
        self.assertIsNone(column("INSERT INTO other VALUES ('"))
        self.assertIsNone(column("INSERT INTO users VALUES (1,2,3,'"))

    def test_value_text(self):
        for before in ("'H,H','", "'Hello " + H + "','", r"'a\'b, (c)','", "'it''s,)','", '"a\\",(","',
                       "md5(" + H + "),'", "md5('" + H + "'),'", "(select a from b where c=1),'", "NULL,",
                       "/* ,( */ '',\n'", "'x', -- ,(\n'", H + H + ",'", "now(),"):
            self.assertEqual(column("insert into t(a,b) values(" + before.replace("H", H)), ("t", "b"), before)
        self.assertEqual(column("insert into t(a) values('Hello "), ("t", "a"))
        self.assertEqual(column("insert into t(a) values(\"Hello "), ("t", "a"))
        self.assertEqual(column("insert into t(a) values('\\"), ("t", "a"))

    def test_update_and_insert_set(self):
        self.assertEqual(column("update users set billingAddress='" + H + "',billingState='"),
                         ("users", "billingState"))
        self.assertEqual(column("update  products set productImage1='"), ("products", "productImage1"))
        self.assertEqual(column("UPDATE userlog  SET logout = '"), ("userlog", "logout"))
        self.assertEqual(column("UPDATE LOW_PRIORITY t SET t.col = "), ("t", "col"))
        self.assertEqual(column("update ignore `db`.t as x set x.`a b` = '"), ("t", "a b"))
        self.assertEqual(column("update t u set a = a + 1, b=concat('x',"  "'y'), c='"), ("t", "c"))
        self.assertEqual(column("update t set " + H + "='x', b='"), ("t", "b"))
        self.assertEqual(column("insert into t set a='x', b='"), ("t", "b"))
        self.assertEqual(column("update t set `where`='"), ("t", "where"))

    def test_the_last_statement_counts(self):
        self.assertEqual(column("insert into ordersdetails (a) select x from cart where u='" + H
                                + "';update ordersdetails set orderNumber='"), ("ordersdetails", "orderNumber"))
        self.assertIsNone(column("update t set a='1'; select * from t where b='"))
        self.assertEqual(column("select ';'; update t set a='"), ("t", "a"))

    def test_places_that_are_no_column(self):
        for prefix in (
                "update users set a='" + H + "' where id='", "update t set a=1 order by '", "update t set a=1 limit ",
                "update t set password=md5('", "update t set a=concat('x','", "update t set a=(select b from c where d='",
                "update t set a= b + ", "update t, u set a='", "update t join u on 1=1 set a='",
                "update " + H + " set a='", "update tbl_" + H + " set a='", "update t set " + H + "='",
                "update t set a" + H + "='", "update t set `a" + H + "`='",
                "insert into " + H + "(a) values('", "insert into t(" + H + ") values('",
                "insert into t(a," + H + ") values('", "insert into t(a) values(md5('", "insert into t(a) values((select '",
                "insert into t(a) values(1,'", "insert into t(a) values('a' ", "insert into t(a) values('a'",
                "insert into t(a) values(x", "insert into t(a) values('1') on duplicate key update a='",
                "insert into t set a=1 on duplicate key update a='", "insert into t(a) select '",
                "insert into t(a) values(1) where b='", "insert into t(a) values -- ", "insert into t(a) values(/* ",
                "insert into t(a) values(`", "insert into t(", "insert into t(a) values", "update t set a=",
                "insert into t(a) values('x' -- ", "update t set a=if(x, b='", "update t set a=(select x, y='", "update t set a " + H + "='",
                "insert into t(a) values(1) on duplicate key update a=values('",
                "insert into t set a=1 on duplicate key update a=1, b='", "update t set a=1 where b=2, c='",
                "select * from t where a='", "delete from t where a='", "echo update ", "", "';", "values('"):
            if prefix == "update t set a=":
                self.assertEqual(column(prefix), ("t", "a"))
            else:
                self.assertIsNone(column(prefix), prefix)


class PlaceholderTests(unittest.TestCase):
    def test_positions_and_names(self):
        self.assertEqual(placeholder_columns("insert into t(a,b,c) values(?, md5(?), :c)", {}),
                         ([("t", "a"), None], {"c": [("t", "c")]}))
        self.assertEqual(placeholder_columns("update t set a=:v, b=? where id=?; update u set d=:v, e=:v, f=:w+1", {}),
                         ([("t", "b"), None], {"v": [("t", "a"), ("u", "d"), ("u", "e")], "w": [("u", "f")]}))
        self.assertEqual(placeholder_columns("update t set a=:x where b=:x and c=:y", {}),
                         ([], {"x": [("t", "a")], "y": []}))
        self.assertEqual(placeholder_columns("insert into users values(?,?)", TABLES),
                         ([("users", "id"), ("users", "name")], {}))

    def test_text_that_is_no_placeholder(self):
        self.assertEqual(placeholder_columns(
            "update t set a='?', b=\":n\", `c?`=1 /* ? :n */ , d=x::int -- ?\n", {}), ([], {}))


class SelectedTests(unittest.TestCase):
    def test_aliases_of_tables_and_columns(self):
        self.assertEqual(selected_columns(
            "select products.productName as pname, orders.quantity as qty, products.id from orders "
            "join products on orders.productId=products.id where orders.userId='" + H + "'"),
            [Selected(("products",), "productName", ("pname", "0")), Selected(("orders",), "quantity", ("qty", "1")),
             Selected(("products",), "id", ("id", "2"))])
        self.assertEqual(selected_columns("SELECT O.`a b` 'x y', name n FROM shop.Orders AS o, users"),
                         [Selected(("orders",), "a b", ("x y", "0")), Selected(("orders", "users"), "name", ("n", "1"))])
        self.assertEqual(selected_columns("select id,categoryName  from category"),
                         [Selected(("category",), "id", ("id", "0")),
                          Selected(("category",), "categoryName", ("categoryName", "1"))])

    def test_star(self):
        self.assertEqual(selected_columns("select * from users where id='" + H + "'"),
                         [Selected(("users",), None, ())])
        self.assertEqual(selected_columns(
            "select c.categoryName, s.*, c.id from category c join subcategory s on s.c=c.id"),
            [Selected(("category",), "categoryName", ("categoryName", "0")), Selected(("subcategory",), None, ()),
             Selected(("category",), "id", ("id",))])
        self.assertEqual(selected_columns("select *, a from t join u using (i);"),
                         [Selected(("t", "u"), None, ()), Selected(("t", "u"), "a", ("a",))])
        self.assertEqual(selected_columns("select z.*, z.a from t"), [])

    def test_entries_that_are_skipped_still_count(self):
        for entry in ("count(*)", "md5(a) as m", "'text'", "12", "1.5", "null", "a+1", "(select b from u) s",
                      "case when a then b end", "not a", "@v", "x.a"):
            self.assertEqual(selected_columns("select %s, name from t" % entry),
                             [Selected(("t",), "name", ("name", "1"))], entry)

    def test_holes(self):
        self.assertEqual(selected_columns("select a, " + H + ", b from t " + H + " where c=" + H
                                          + " order by " + H + " limit " + H),
                         [Selected(("t",), "a", ("a", "0")), Selected(("t",), "b", ("b",))])
        self.assertEqual(selected_columns("select a as " + H + ", md5(" + H + "), c" + H + ", b from t"),
                         [Selected(("t",), "a", ("0",)), Selected(("t",), "b", ("b", "3"))])
        for text in ("select a from " + H, "select a from tbl_" + H, "select a from t join " + H + " on 1",
                     "select a from t, " + H):
            self.assertIsNone(selected_columns(text), text)

    def test_modifiers(self):
        for word in ("DISTINCT", "all", "SQL_CALC_FOUND_ROWS"):
            self.assertEqual(selected_columns("SELECT %s a FROM t" % word), [Selected(("t",), "a", ("a", "0"))])

    def test_the_outer_from_clause_gives_the_tables(self):
        self.assertEqual(selected_columns(
            "select extract(year from d), a from t where b in (select c from u) group by a"),
            [Selected(("t",), "a", ("a", "1"))])

    def test_not_readable(self):
        for text in ("select a from t union select b from u", "(select a from t)", "with x as (select 1) select * from x",
                     "select a from (select a from t) d", "update t set a=1", "select 1", "show tables", "",
                     "select a from t; delete from t", "select a from"):
            self.assertIsNone(selected_columns(text), text)


class IsWriteTests(unittest.TestCase):
    def test_first_word_of_a_statement(self):
        for text in ("insert into t values(1)", " /* x */ UPDATE t set a=1", "Replace into t values(1)",
                     "delete from t; update t set a=1", "insert"):
            self.assertTrue(is_write(text), text)
        for text in ("select * from updates", "select 'x; update t'", "select update from t", "delete from t", "",
                     "select replace(a,'b','c') from t"):
            self.assertFalse(is_write(text), text)


class HostileTextTests(unittest.TestCase):
    def test_large_texts_are_fast(self):
        size = 65536
        texts = ["insert into t(a) values(" + "'x'," * (size // 4), "update t set " + "a=1," * (size // 4) + "b='",
                 "insert into t(a) values(" + "(" * size, "update t set " + "a." * (size // 2) + "a" + "=" * 100,
                 "insert into t(a) values('" + "''" * (size // 2), "insert into t values('" + "\\" * size,
                 "update t set a=?," * (size // 16), "insert into t(a) values(" + "?," * (size // 2),
                 "insert into t values(1);" * (size // 24), "select " + "a," * (size // 2) + "a from t",
                 "select a from " + "t," * (size // 2) + "t", "CREATE TABLE t (" + "a " * (size // 2),
                 "update " + ";" * size, "'" * size, "\"\\" * size, "`" * size, "/*" * size]
        wide = {"t": [["c%d" % at, "text"] for at in range(sv.MAX_COLUMNS)]}
        for text in texts:
            started = time.monotonic()
            written_column(text, wide)
            placeholder_columns(text, wide)
            selected_columns(text)
            is_write(text)
            table_columns(text)
            self.assertLess(time.monotonic() - started, 3, text[:40])

    def test_many_placeholders_are_read_once(self):
        with patch.object(sv, "written_column", side_effect=AssertionError), \
                patch.object(sv, "_value_places", wraps=sv._value_places) as places:
            found = placeholder_columns("insert into t(a) values(?)" + ",(?)" * 5000, {})[0]
        self.assertEqual((len(found), set(found), places.call_count), (5001, {("t", "a")}, 1))

    def test_random_token_soup_never_raises(self):
        words = ("insert into update set values select from where t a b ( ) , . = ? : ; ' \" ` * \\ /* */ -- # "
                 "as join on union create table key int " + H).split() + [" ", "\n"]
        generator = random.Random(1)
        for _ in range(4000):
            text = generator.choice(("", "insert into ", "update ", "select ", "create table ")) \
                + "".join(generator.choice(words) + generator.choice((" ", "")) for _ in range(generator.randrange(30)))
            written_column(text, TABLES)
            placeholder_columns(text, TABLES)
            selected_columns(text)
            is_write(text)
            table_columns(text)


if __name__ == "__main__":
    unittest.main()
