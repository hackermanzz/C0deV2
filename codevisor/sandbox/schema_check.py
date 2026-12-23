"""Compare an application's SQL statements with its database, and add what is missing (stdlib only).

The database itself names a missing table or column: each statement runs with EXPLAIN on an empty copy of the
tables. The copy gets the missing table or column, and the failed statements run again, because the database names
one problem at a time. Nothing here changes the application's database; the caller applies the additions there.

The statements and the SQL file are untrusted. Each statement travels as a hexadecimal literal to EXECUTE IMMEDIATE,
which accepts one statement only, in an account that can read and write nothing except the copy.
"""

import re
from collections import namedtuple

from codevisor.sandbox.confirm_protocol import (MAX_ADDITION_PLACES, MAX_ADDITIONS, MAX_SCHEMA_PROBLEMS, SCHEMA_NAME,
                                                validate_schema_report)

MAX_ROUNDS = 80
EXPLAINABLE = frozenset({"select", "insert", "update", "delete", "replace", "with"})
TOKEN = re.compile(r"""
    (?P<space>\s+)
  | (?P<comment>--(?=\s|\Z)[^\n]*|\#[^\n]*|/\*(?!M?!).*?(?:\*/|\Z))
  | (?P<string>'(?:[^'\\]|\\.|'')*(?:'|\\?\Z)|"(?:[^"\\]|\\.|"")*(?:"|\\?\Z))
  | (?P<name>`(?:[^`]|``)+`)
  | (?P<word>[\w$@\ue000]+)
  | (?P<op><=>|<=|>=|<>|!=|\|\||&&|:=|.)
""", re.S | re.X)
Token = namedtuple("Token", "kind text")
# Words that can follow a table reference, so they are not its alias.
AFTER_TABLE = frozenset("""on using where set values value select left right inner cross outer join natural straight_join
    group order having limit union except intersect for into use force ignore partition procedure lock as when offset
    window returning""".split())


def tokens_of(sql):
    """The tokens of a statement, without spaces and comments. An unclosed string runs to the end, so hostile text
    cannot make the search quadratic."""
    return [Token(match.lastgroup, match.group()) for match in TOKEN.finditer(sql)
            if match.lastgroup not in ("space", "comment")]


def _identifier(token):
    """The name that a token spells, or None."""
    if token.kind == "name":
        return token.text[1:-1].replace("``", "`")
    return token.text if token.kind == "word" and "@" not in token.text else None


def table_references(tokens):
    """(references, target, derived): each (alias or name, table, database or None), the table that an INSERT,
    REPLACE or UPDATE changes, and whether a subquery stands in the place of a table."""
    references, target, derived = [], None, False
    selects = [False]  # for each open parenthesis: does it contain a SELECT
    first = next((token.text.lower() for token in tokens if token.text != "("), "")
    index = 0

    def reference(at):
        """Read `table`, `db.table`, `table AS alias` at a position. Returns the next position."""
        nonlocal derived
        while at < len(tokens) and tokens[at].text == "(":
            following = tokens[at + 1].text.lower() if at + 1 < len(tokens) else ""
            if following in ("select", "with", "values"):
                derived = True
                return at
            selects.append(True)
            at += 1
        name = _identifier(tokens[at]) if at < len(tokens) else None
        if name is None:
            return at
        database, at = None, at + 1
        if at + 1 < len(tokens) and tokens[at].text == "." and _identifier(tokens[at + 1]) is not None:
            database, name, at = name, _identifier(tokens[at + 1]), at + 2
        alias = name
        if at < len(tokens) and tokens[at].text.lower() == "as" and at + 1 < len(tokens):
            at += 1
        if at < len(tokens) and _identifier(tokens[at]) is not None \
                and (tokens[at].kind == "name" or tokens[at].text.lower() not in AFTER_TABLE):
            alias, at = _identifier(tokens[at]), at + 1
        references.append((alias, name, database))
        return at

    listing = None  # depth at which a comma starts another table reference
    while index < len(tokens):
        token = tokens[index]
        word = token.text.lower() if token.kind == "word" else ""
        before = tokens[index - 1].text.lower() if index else ""
        index += 1
        if token.text == "(":
            selects.append(False)
        elif token.text == ")":
            if len(selects) > 1:
                selects.pop()
            if listing is not None and len(selects) < listing:
                listing = None
        elif word == "select":
            selects[-1], listing = True, None
        elif word == "from" and (selects[-1] or first == "delete" and len(selects) == 1) and before != "distinct" \
                or word in ("join", "straight_join") \
                or word == "into" and first in ("insert", "replace") and target is None \
                or word == "update" and first == "update" and before not in ("key", "for") and target is None:
            count = len(references)
            depth = len(selects)
            index = reference(index)
            if word in ("into", "update") and len(references) > count:
                target = references[-1][1]
            listing = depth if word in ("from", "update") else listing
        elif token.text == "," and listing == len(selects):
            index = reference(index)
        elif word in ("where", "set", "group", "order", "having", "limit", "values", "union"):
            listing = None
    return references, target, derived


def _aliases(tokens):
    """Lower-case names that the statement itself defines with AS."""
    return {_identifier(tokens[at + 1]).lower() for at, token in enumerate(tokens[:-1])
            if token.kind == "word" and token.text.lower() == "as" and _identifier(tokens[at + 1]) is not None}


def without_database(sql, database):
    """The statement without the qualifier `database.`, so that it reads the copy."""
    out, items = [], [(match.lastgroup, match.group()) for match in TOKEN.finditer(sql)]
    at = 0
    while at < len(items):
        token = Token(*items[at])
        if _identifier(token) == database and at + 2 < len(items) and items[at + 1][1] == "." \
                and items[at + 2][0] in ("name", "word") and (not out or out[-1] != "."):
            at += 2
            continue
        out.append(token.text)
        at += 1
    return "".join(out)


class SchemaCheck:
    """One check. `explain(list of SQL)` returns {position: (error code, message)}, and `add(table, column)` changes
    the copy (column None: a table with an `id` key). `remove(table, column)` takes a wrong column out again.
    `tables` maps each table and view of the supplied database to its columns, `views` are the names of the views,
    and `copy` is the name of the copy."""

    def __init__(self, check, *, database, copy, tables, views, explain, add, remove, expired=lambda: False):
        self.check, self.database, self.copy = check, database, copy
        self.tables = {table: {column.lower() for column in columns} for table, columns in tables.items()}
        self.views = set(views)
        self.explain, self.add, self.remove, self.expired = explain, add, remove, expired
        self.creates = {name.lower() for name in check["creates"]}
        self.additions = {}  # (table, lower-case column or None) -> addition
        self.problems = []
        self.places = {}     # statement -> its places in the code
        for item in check["statements"]:
            place = {"path": item["path"], "line": item["line"]}
            if item["sql"] is None:
                self.problems.append({**place, "reason": item["reason"]})
            else:
                places = self.places.setdefault(item["sql"], [])
                if place not in places:
                    places.append(place)
        self.statements = list(self.places)
        self.sent = [without_database(sql, database) for sql in self.statements]
        self.tokens = {}

    def run(self):
        """The validated report."""
        reason, wrong = "", {}  # position -> text, for a statement whose addition did not help
        errors = self._explain(range(len(self.statements)))
        accepted = [at for at in range(len(self.statements)) if at not in errors]
        tried = {}  # position -> (addition key, message) of the last round
        for _ in range(MAX_ROUNDS):
            # A statement with an unclear column is examined again, because another statement can add that column.
            settled, changed = dict(wrong), {}
            for at in sorted(set(errors) - set(wrong)):
                code, message = errors[at]
                key, name, problem = self._needed(at, code, message)
                if problem is None and key[1] is not None and key[1] in self.tables[key[0]]:
                    # The table has the column, so an addition does not help: the table is not available there.
                    if tried.get(at) == (key, message):
                        self._undo(key, at)
                    problem = wrong[at] = ("The statement uses the column %s in a place where its table %s is not "
                                           "available." % (name, key[0]))
                if problem is not None:
                    settled[at] = problem
                    continue
                if key not in changed and key not in self.additions \
                        and len(self.additions) + len(changed) >= MAX_ADDITIONS:
                    reason = "The check stopped at %d additions." % MAX_ADDITIONS
                    break
                changed.setdefault(key, (name, []))[1].append(at)
                tried[at] = (key, message)
            for key, (name, needs) in changed.items():
                if key not in self.additions:
                    self.add(key[0], None if key[1] is None else name)
                    self.additions[key] = {"table": key[0], "column": None if key[1] is None else name, "at": []}
                    if key[1] is None:
                        self.tables[key[0]] = {"id"}
                    else:
                        self.tables[key[0]].add(key[1])
                self._note(key, needs)
            if changed:
                errors = self._explain(sorted(errors))
            if not reason and self.expired():
                reason = "The check stopped at its time limit."
            if reason or not changed:
                break
        else:
            reason = "The check stopped after %d rounds." % MAX_ROUNDS
        settled = {at: settled.get(at, "The check stopped before it could settle this statement.") for at in errors}
        broken = []
        if self.additions:
            failed = self._explain(accepted)
            broken = [place for at in sorted(failed) for place in self.places[self.statements[at]]]
        if self.check["omitted"] and not reason:
            reason = "%d statements were not checked, because the application has too many." % self.check["omitted"]
        problems = self.problems + [{**place, "reason": text[:300]} for at, text in sorted(settled.items())
                                    for place in self.places[self.statements[at]]]
        return validate_schema_report({
            "complete": not reason, "reason": reason, "repaired": False,
            "checked": len(self.statements) - len(settled),
            "not_checked": len(settled) + len(self.problems) + self.check["omitted"],
            "additions": list(self.additions.values()), "problems": problems[:MAX_SCHEMA_PROBLEMS],
            "broken": broken[:MAX_SCHEMA_PROBLEMS]})

    def _explain(self, positions):
        positions = list(positions)
        found = self.explain([self.sent[at] for at in positions]) if positions else {}
        return {positions[place]: error for place, error in found.items()}

    def _note(self, key, positions):
        places = self.additions[key]["at"]
        for at in positions:
            for place in self.places[self.statements[at]]:
                if place not in places and len(places) < MAX_ADDITION_PLACES:
                    places.append(place)

    def _undo(self, key, at):
        """Take out an addition that only this statement asked for."""
        own = self.places[self.statements[at]]
        addition = self.additions.get(key)
        if addition and key[1] is not None and all(place in own for place in addition["at"]):
            self.remove(key[0], addition["column"])
            self.tables[key[0]].discard(key[1])
            del self.additions[key]

    def _needed(self, at, code, message):
        """((table, lower-case column or None), name, None) for a missing table or column, or (None, "", reason)."""
        if code == 1146:
            return self._missing_table(at, message)
        if code == 1054:
            return self._missing_column(at, message)
        text = " ".join(message.replace(self.copy + ".", "").replace(self.copy, self.database).split())
        if code == 1064:
            return None, "", "The database does not accept the text of this statement."
        if code in (1142, 1044):
            return None, "", "The statement uses another database."
        if code in (1969, 2006, 2013):
            return None, "", "The database did not check this statement in time."
        return None, "", "Error %d: %s" % (code, text[:200])

    def _read(self, at):
        if at not in self.tokens:
            tokens = tokens_of(self.sent[at])
            self.tokens[at] = (*table_references(tokens), _aliases(tokens))
        return self.tokens[at]

    def _missing_table(self, at, message):
        match = re.fullmatch(r"Table '%s\.(.*)' doesn't exist" % re.escape(self.copy), message)
        if not match:
            return None, "", "The statement uses another database."
        name = match[1]
        if name not in {table for _, table, _ in self._read(at)[0]}:
            return None, "", "The missing table could not be read from the statement."
        if not SCHEMA_NAME.fullmatch(name):
            return None, "", "The name of the missing table cannot be used safely."
        if name.lower() in self.creates:
            return None, "", "The table %s is missing. The application's own code creates it." % name
        similar = sorted(table for table in self.tables if table.lower() == name.lower())
        if similar:
            return None, "", ("The table %s is missing. The database has %s, and upper and lower case differ on this "
                              "server." % (name, similar[0]))
        return (name, None), name, None

    def _missing_column(self, at, message):
        match = re.fullmatch(r"Unknown column '(.*)' in '([^']*)'", message)
        if not match:
            return None, "", "The missing column could not be read from the statement."
        parts, place = match[1].split("."), match[2].upper()
        name, qualifier = parts[-1], parts[-2] if len(parts) > 1 else None
        if not SCHEMA_NAME.fullmatch(name):
            return None, "", "The name of the missing column cannot be used safely."
        references, target, derived, aliases = self._read(at)
        unclear = "The column %s is missing, and its table is not clear." % ".".join(parts)
        if qualifier is not None:
            tables = {table for alias, table, _ in references if alias.lower() == qualifier.lower()}
            if tables and qualifier not in {alias for alias, _, _ in references}:
                return None, "", ("The statement writes the table name %s in two ways. Upper and lower case differ on "
                                  "this server." % qualifier)
        elif place == "INSERT INTO" and target:
            tables = {target}
        elif name.lower() in aliases:
            return None, "", "The statement uses its own alias %s in a place where SQL does not permit it." % name
        else:
            tables = set() if derived else {table for _, table, _ in references}
        if len(tables) != 1:
            return None, "", unclear
        table = tables.pop()
        if table in self.views:
            return None, "", "The column %s is missing in the view %s. A repair does not change a view." % (name, table)
        if table not in self.tables or not SCHEMA_NAME.fullmatch(table):
            return None, "", unclear
        return (table, name.lower()), name, None
