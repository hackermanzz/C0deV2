"""Which database column an SQL text writes, and which columns it reads (pure functions over SQL text).

The text comes from the application's code. Each part that is not constant is a ``HOLE``. Nothing is guessed:
a form that these functions do not read gives no column.
"""

import re
from collections import namedtuple

from codevisor.sandbox.schema_check import TOKEN, _identifier, table_references, tokens_of

HOLE = "\ue000"  # stands for a part of the SQL text that is not constant
# read(path, start_byte, end_byte) gives the SQL texts of a database call, or None.
# tables is the result of table_columns().
Database = namedtuple("Database", "read tables")
# One entry of a select list. column is None for `*`. keys are the names under which a row gives the value.
Selected = namedtuple("Selected", "tables column keys")

MAX_TABLES, MAX_COLUMNS, MAX_DEFINITION = 500, 200, 20_000
WRITE_WORD = re.compile(r"\b(?:insert|replace|update)\b", re.I)
NOT_TEXT = frozenset("""tinyint smallint mediumint int integer bigint decimal dec numeric fixed float double real bit
    bool boolean serial date datetime timestamp time year enum set""".split())
NOT_COLUMN = frozenset("key primary unique constraint foreign index fulltext spatial check period".split())
MODIFIERS = frozenset("low_priority delayed high_priority ignore".split())
SELECT_MODIFIERS = frozenset("""all distinct distinctrow high_priority straight_join sql_small_result sql_big_result
    sql_buffer_result sql_cache sql_no_cache sql_calc_found_rows""".split())
# Words that can start an entry of a select list and are not a column.
NOT_SELECTABLE = frozenset("""null true false not case exists interval binary current_date current_time
    current_timestamp current_user""".split())
END_OF_FROM = frozenset("where group order having limit for lock procedure window into".split())


def table_columns(sql):
    """{table in lower case: [[column, type text such as "int(11)"], ...]} of the CREATE TABLE statements."""
    tables, statement = {}, []
    wanted = None  # does the statement start with CREATE; None before its first token
    for match in TOKEN.finditer(sql):
        kind, text = match.lastgroup, match.group()
        if kind in ("space", "comment"):
            continue
        if kind == "op" and text == ";":
            _create_table(statement, tables)
            statement, wanted = [], None
            continue
        if wanted is None:
            wanted = text.lower() == "create"
        if wanted and len(statement) < MAX_DEFINITION:
            statement.append((kind, text))
    _create_table(statement, tables)
    return tables


def _create_table(statement, tables):
    """Add the table of one CREATE TABLE statement to ``tables``."""
    tokens = tokens_of(" ".join(text for _, text in statement))
    at = 1
    while at < len(tokens) and tokens[at].text.lower() in ("or", "replace", "temporary"):
        at += 1
    if at >= len(tokens) or tokens[at].text.lower() != "table":
        return
    at += 1
    while at < len(tokens) and tokens[at].text.lower() in ("if", "not", "exists"):
        at += 1
    table, at = _name(tokens, at, len(tokens))
    if table is None or at >= len(tokens) or tokens[at].text != "(" \
            or len(tables) >= MAX_TABLES and table.lower() not in tables:
        return
    columns, item, depth = [], [], 1
    for token in tokens[at + 1:]:
        depth += 1 if token.text == "(" else -1 if token.text == ")" else 0
        if depth == 0 or depth == 1 and token.text == ",":
            _column(item, columns)
            item = []
            if depth == 0:
                break
        else:
            item.append(token)
    else:
        _column(item, columns)  # an unclosed definition
    tables[table.lower()] = columns


def _column(item, columns):
    name = _identifier(item[0]) if item else None
    if name is None or item[0].kind == "word" and name.lower() in NOT_COLUMN or len(columns) >= MAX_COLUMNS:
        return
    kind = item[1].text if len(item) > 1 and item[1].kind == "word" else ""
    if kind and len(item) > 2 and item[2].text == "(":
        for token in item[2:]:
            kind += token.text
            if token.text == ")":
                break
    columns.append([name, kind])


def holds_text(type_text):
    """False when a column of this type cannot store HTML. An unknown type can."""
    word = re.match(r"\s*([a-z]*)", (type_text or "").lower())[1]
    return word not in NOT_TEXT


def _name(tokens, at, end):
    """(last part of the name such as `db`.`table` at a position, next position), or (None, position)."""
    name = _identifier(tokens[at]) if at < end else None
    if name is None:
        return None, at
    at += 1
    while at + 1 < end and tokens[at].text == "." and _identifier(tokens[at + 1]) is not None:
        name, at = _identifier(tokens[at + 1]), at + 2
    return name, at


def _value_places(tokens, tables):
    """{position of a token: (table, column)} for each token that starts a value of an INSERT, REPLACE or UPDATE."""
    places, start = {}, 0
    for at, token in enumerate(tokens):
        if token.text == ";":
            _statement_places(tokens, start, at, tables, places)
            start = at + 1
    _statement_places(tokens, start, len(tokens), tables, places)
    return places


def _statement_places(tokens, start, end, tables, places):
    def word(at):
        return tokens[at].text.lower() if at < end and tokens[at].kind == "word" else ""

    first = word(start)
    if first not in ("insert", "replace", "update"):
        return
    at = start + 1
    while word(at) in MODIFIERS:
        at += 1
    if first != "update" and word(at) == "into":
        at += 1
    table, at = _name(tokens, at, end)
    if table is None or HOLE in table:
        return
    table = table.lower()
    if first == "update":
        if word(at) == "as":
            at += 1
        if word(at) != "set" and at < end and _identifier(tokens[at]) is not None:
            at += 1  # an alias
        if word(at) == "set":  # not so for a statement with several tables
            _assignment_places(tokens, at + 1, end, table, places)
        return
    columns = None
    if at < end and tokens[at].text == "(":
        columns = []
        while True:
            column, at = _name(tokens, at + 1, end)
            if column is None or HOLE in column or at >= end or tokens[at].text not in (",", ")"):
                return
            columns.append(column)
            if tokens[at].text == ")":
                break
        at += 1
    if word(at) in ("values", "value"):
        if columns is None:
            columns = [name for name, _ in tables.get(table, ())]
        _row_places(tokens, at + 1, end, table, columns, places)
    elif word(at) == "set" and columns is None:
        _assignment_places(tokens, at + 1, end, table, places)


def _row_places(tokens, at, end, table, columns, places):
    """The values of `(..), (..)`. A value inside a further parenthesis belongs to a function or a subquery."""
    depth, position = 0, 0
    for index in range(at, end):
        text = tokens[index].text
        if depth == 0:
            if text == "(":
                depth, position = 1, 0
            elif text != ",":
                return  # ON DUPLICATE KEY UPDATE
            continue
        if depth == 1 and tokens[index - 1].text in ("(", ",") and position < len(columns):
            places[index] = (table, columns[position])
        if text == "(":
            depth += 1
        elif text == ")":
            depth -= 1
        elif text == "," and depth == 1:
            position += 1


def _assignment_places(tokens, at, end, table, places):
    """The values of `a = .., b = ..`, up to WHERE, ORDER BY, LIMIT or ON DUPLICATE KEY UPDATE."""
    depth, begin, assigned = 0, at, False
    for index in range(at, end):
        kind, text = tokens[index]
        if text == "(":
            depth += 1
        elif text == ")":
            depth -= 1
        elif depth:
            continue
        elif text == ",":
            begin, assigned = index + 1, False
        elif text == "=" and not assigned:
            assigned = True
            column, after = _name(tokens, begin, index)
            if after == index and column is not None and HOLE not in column:
                places[index + 1] = (table, column)
        elif kind == "word" and text.lower() in ("where", "order", "limit", "on"):
            return


def written_column(prefix, tables):
    """(table, column) that receives the value after ``prefix``, or None.

    ``prefix`` is the SQL text before the value. Each earlier part that is not constant is a ``HOLE``.
    """
    if not WRITE_WORD.search(prefix):
        return None
    # A marker in the place of the value ends in an open string, in a word or in a comment.
    tokens = tokens_of(prefix + HOLE)
    if not tokens or not tokens[-1].text.endswith(HOLE) \
            or tokens[-1].kind != "string" and tokens[-1].text.strip(HOLE):
        return None
    return _value_places(tokens, tables).get(len(tokens) - 1)


def placeholder_columns(sql, tables):
    """([(table, column) or None for each `?`], {name of `:name`: [(table, column), ...]})."""
    tokens = tokens_of(sql)
    places = _value_places(tokens, tables)
    positions, names = [], {}
    for at, token in enumerate(tokens):
        if token.text == "?":
            positions.append(places.get(at))
        elif token.text == ":" and at + 1 < len(tokens) and tokens[at + 1].kind == "word" \
                and not (at and tokens[at - 1].text == ":"):
            found = names.setdefault(tokens[at + 1].text, {})
            if at in places:
                found[places[at]] = None  # a dict keeps the order and removes repetitions
    return positions, {name: list(found) for name, found in names.items()}


def is_write(sql):
    """True when a statement of the text starts with INSERT, REPLACE or UPDATE."""
    if not WRITE_WORD.search(sql):
        return False
    first = True
    for token in tokens_of(sql):
        if first and token.text.lower() in ("insert", "replace", "update"):
            return True
        first = token.text == ";"
    return False


def selected_columns(sql):
    """[Selected] of a SELECT statement, or None when the statement is not one that can be read."""
    tokens = tokens_of(sql)
    while tokens and tokens[-1].text == ";":
        tokens.pop()
    if not tokens or tokens[0].text.lower() != "select":
        return None
    at = 1
    while at < len(tokens) and tokens[at].text.lower() in SELECT_MODIFIERS:
        at += 1
    items, item, depth, source, end = [], [], 0, None, len(tokens)
    for index, (kind, text) in enumerate(tokens):
        word = text.lower() if kind == "word" else ""
        if word in ("union", "intersect", "except") or text == ";":
            return None
        depth += 1 if text == "(" else -1 if text == ")" else 0
        if depth == 0 and source is None and word == "from":
            source = index
        elif depth == 0 and source is not None and word in END_OF_FROM:
            end = min(end, index)
        elif source is None and index >= at:
            if depth == 0 and text == ",":
                items.append(item)
                item = []
            else:
                item.append(tokens[index])
    if source is None:
        return None
    items.append(item)
    # Only the outer FROM clause: the first token tells table_references that the clause is part of a SELECT.
    references, _, derived = table_references(tokens[:1] + tokens[source:end])
    if derived or not references or any(HOLE in name for _, name, _ in references):
        return None
    aliases = {alias.lower(): name.lower() for alias, name, _ in references}
    every = tuple(dict.fromkeys(name.lower() for _, name, _ in references))
    selected, known = [], True
    for position, item in enumerate(items):
        texts = [token.text for token in item]
        if texts and texts[-1] == "*" and (len(texts) == 1 or texts[-2] == "."):
            qualifier = _identifier(item[-3]) if len(item) > 2 else None
            tables = every if qualifier is None else \
                (aliases[qualifier.lower()],) if qualifier.lower() in aliases else ()
            if tables:
                selected.append(Selected(tables, None, ()))
            known = False
            continue
        found = _selected_column(item, aliases, every)
        if found:
            tables, column, key = found
            keys = () if key is None else (key,)
            keys += (str(position),) if known else ()
            if keys:
                selected.append(Selected(tables, column, keys))
        if texts and not "".join(texts).strip(HOLE):
            known = False  # a variable can supply several columns
    return selected


def _selected_column(item, aliases, every):
    """(tables, column, key or None) for `[t.]column [[AS] key]`, or None for another kind of entry."""
    column, at = _name(item, 0, len(item))
    if column is None or HOLE in column \
            or item[0].kind == "word" and (item[0].text.isdigit() or item[0].text.lower() in NOT_SELECTABLE):
        return None
    tables = every
    if at > 2:
        tables = (aliases.get(_identifier(item[at - 3]).lower()),)
        if tables == (None,):
            return None
    rest = item[at:]
    if len(rest) == 2 and rest[0].text.lower() == "as":
        rest = rest[1:]
    if not rest:
        return tables, column, column
    if len(rest) > 1 or rest[0].kind == "op":
        return None
    key = rest[0].text[1:-1] if rest[0].kind == "string" else _identifier(rest[0])
    return tables, column, None if key is None or HOLE in key else key
