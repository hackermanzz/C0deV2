"""Compact, read-only navigation projection for a revision's instruction model."""

from contextlib import contextmanager
from collections.abc import Iterable
import json
import os
from pathlib import Path
import sqlite3
import tempfile
import zlib


PAGE_SIZE = 24
CALL_CANDIDATE_LIMIT = 6
INDEX_NAME = ".explorer.sqlite"
_SCHEMA = 3
_SPAN_FIELDS = ("start_byte", "end_byte", "start_line", "end_line")


def _json(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def _write_anchor(db, scope_id, kind, ordinal, span, label, candidates=None):
    db.execute("INSERT INTO anchors VALUES (?,?,?,?,?,?,?,?,?)",
               (scope_id, kind, ordinal, *(span[field] for field in _SPAN_FIELDS), label, candidates))


def build_explorer_index(folder: Path, model, *, packets: Iterable[tuple[int, dict]] = (), flow=None,
                         references=None) -> None:
    """Atomically write a compact projection of a trusted schema-1 model."""
    folder = Path(folder)
    scopes = model["scopes"]
    scope_by_key = {scope["key"]: scope for scope in scopes}
    source_digests = {item["path"]: item["sha256"] for item in model["sources"]}
    fd, temp_name = tempfile.mkstemp(prefix=".explorer-", suffix=".tmp", dir=folder)
    os.close(fd)
    try:
        db = sqlite3.connect(temp_name)
        try:
            db.executescript("""
                PRAGMA journal_mode=DELETE;
                PRAGMA synchronous=FULL;
                CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
                CREATE TABLE scopes (id INTEGER PRIMARY KEY, name TEXT NOT NULL, path TEXT NOT NULL,
                  kind TEXT NOT NULL, line INTEGER, has_source INTEGER NOT NULL, search_text TEXT NOT NULL);
                CREATE INDEX scope_path ON scopes(path, id);
                CREATE TABLE files (path TEXT PRIMARY KEY, sha256 TEXT NOT NULL);
                CREATE TABLE calls (caller_id INTEGER NOT NULL, target_id INTEGER, spelling TEXT NOT NULL,
                  line INTEGER NOT NULL, ordinal INTEGER NOT NULL, status TEXT NOT NULL, reason TEXT NOT NULL,
                  PRIMARY KEY(caller_id, ordinal));
                CREATE INDEX calls_target ON calls(target_id, caller_id, ordinal);
                CREATE TABLE anchors (scope_id INTEGER NOT NULL, kind TEXT NOT NULL, ordinal INTEGER NOT NULL,
                  start_byte INTEGER NOT NULL, end_byte INTEGER NOT NULL,
                  start_line INTEGER NOT NULL, end_line INTEGER NOT NULL,
                  label TEXT NOT NULL, candidates TEXT,
                  PRIMARY KEY(scope_id, kind, ordinal)) WITHOUT ROWID;
                CREATE TABLE packets (scope_id INTEGER PRIMARY KEY, packet BLOB NOT NULL);
            """)
            db.execute("INSERT INTO meta VALUES ('schema', ?)", (str(_SCHEMA),))
            db.executemany("INSERT INTO files VALUES (?,?)", sorted(source_digests.items()))
            for scope in scopes:
                span = scope.get("span")
                line = span.get("start_line") if span else None
                db.execute("INSERT INTO scopes VALUES (?, ?, ?, ?, ?, ?, ?)", (
                    int(scope["id"]), scope["name"], scope["path"], scope["kind"], line,
                    int(span is not None), f"{scope['name']} {scope['path']}".casefold(),
                ))
                if scope.get("name_span"):
                    _write_anchor(db, scope["id"], "name", 0, scope["name_span"], scope["name"])
                if span:
                    _write_anchor(db, scope["id"], "declaration", 0, span, scope["name"])
                for instruction in scope.get("instructions", []):
                    if instruction.get("span"):
                        _write_anchor(db, scope["id"], "instruction", instruction["index"],
                                      instruction["span"], instruction["opcode"])
            ordinals = {}
            for call in model["calls"]:
                caller = scope_by_key[call["caller_key"]]
                caller_id = int(caller["id"])
                ordinal = ordinals.get(caller_id, 0)
                ordinals[caller_id] = ordinal + 1
                span = call["span"]
                targets = call.get("targets", [])
                target_id = int(scope_by_key[targets[0]]["id"]) if call["status"] == "resolved" and len(targets) == 1 else None
                possible = None
                if call["status"] == "ambiguous":
                    possible = _json({"candidate_count": len(targets),
                                      "ids": [scope_by_key[key]["id"] for key in targets[:CALL_CANDIDATE_LIMIT]]})
                _write_anchor(db, caller_id, "call", ordinal, span, call["spelling"], possible)
                db.execute("INSERT INTO calls VALUES (?,?,?,?,?,?,?)", (caller_id, target_id, call["spelling"],
                    int(span["start_line"]), ordinal, call["status"], call["reason"]))
            for scope_id, packet in packets:
                compressed = zlib.compress(_json(packet).encode("utf-8"), level=3)
                db.execute("INSERT INTO packets VALUES (?,?)", (scope_id, compressed))
            if flow is not None:
                db.execute("""CREATE TABLE blocks (scope_id INTEGER, start INTEGER, end INTEGER,
                              details TEXT NOT NULL, PRIMARY KEY(scope_id, start)) WITHOUT ROWID""")
                for cfg in flow["scopes"]:
                    for block in cfg["blocks"]:
                        details = {**block, "successors": block["successors"][:12],
                                   "limited": len(block["successors"]) > 12}
                        db.execute("INSERT INTO blocks VALUES (?,?,?,?)",
                                   (cfg["id"], block["start"], block["end"], _json(details)))
            db.execute("INSERT INTO meta VALUES ('files', ?)", (str(len(model["sources"])),))
            db.execute("INSERT INTO meta VALUES ('scopes', ?)", (str(len(scopes)),))
            if references:
                references.write(db)
            db.commit()
        finally:
            db.close()
        os.replace(temp_name, folder / INDEX_NAME)
    finally:
        try:
            os.unlink(temp_name)
        except FileNotFoundError:
            pass


def _page(page):
    try:
        page = max(1, int(page))
    except (ValueError, TypeError):
        page = 1
    return page


class ExplorerIndex:
    def __init__(self, db):
        self.db = db

    @staticmethod
    def _scope(row):
        if row is None:
            return None
        return {"id": row[0], "name": row[1], "path": row[2], "kind": row[3], "line": row[4], "has_source": bool(row[5])}

    def _scopes(self, ids):
        if not ids:
            return {}
        marks = ",".join("?" for _ in ids)
        ordered = tuple(sorted(ids))
        return {int(row[0]): self._scope(row) for row in self.db.execute(f"SELECT id,name,path,kind,line,has_source FROM scopes WHERE id IN ({marks})", ordered)}

    def counts(self):
        return {key: int(self.db.execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()[0]) for key in ("files", "scopes")}

    def scope(self, id):
        return self._scope(self.db.execute("SELECT id,name,path,kind,line,has_source FROM scopes WHERE id=?", (id,)).fetchone())

    def directory_matrix(self, row_page, col_page, row=None, col=None, site_page=1):
        """Count recorded sites, including a separate column for calls without a unique target."""
        self.db.create_function("directory", 1, lambda path: path.rpartition("/")[0] or "." if path else "",
                                deterministic=True)
        size = 6

        def directories(page):
            rows = self.db.execute("SELECT DISTINCT directory(path) FROM files ORDER BY 1 LIMIT ? OFFSET ?",
                                   (size + 1, (page - 1) * size)).fetchall()
            return [r[0] for r in rows[:size]], len(rows) > size

        sources, more_rows = directories(row_page)
        targets, more_cols = directories(col_page)
        targets.append("")
        grid = {"sources": sources, "targets": targets, "more_rows": more_rows, "more_cols": more_cols,
                "rows": row_page, "cols": col_page, "counts": {}, "sites": [], "site_page": site_page}
        if not sources:
            return grid
        query = """
            FROM calls c JOIN scopes s ON c.caller_id=s.id
            LEFT JOIN scopes t ON c.target_id=t.id AND c.status='resolved'
        """
        rows = ",".join("?" for _ in sources)
        cols = ",".join("?" for _ in targets)
        grid["counts"] = {(a,b): n for a,b,n in self.db.execute(
            "SELECT directory(s.path), directory(t.path), count(*) " + query +
            f" WHERE directory(s.path) IN ({rows}) AND directory(t.path) IN ({cols}) GROUP BY 1,2",
            (*sources, *targets))}
        if row in sources and col in targets:
            sites = self.db.execute(
                "SELECT c.caller_id,c.ordinal,c.spelling,s.path,c.line,c.status,c.reason,t.path,t.id " + query +
                " WHERE directory(s.path)=? AND directory(t.path)=? ORDER BY c.caller_id,c.ordinal LIMIT ? OFFSET ?",
                (row, col, PAGE_SIZE + 1, (site_page - 1) * PAGE_SIZE)).fetchall()
            grid.update(row=row, col=col, sites=sites[:PAGE_SIZE], more_sites=len(sites)>PAGE_SIZE)
        return grid

    def enclosing_scope(self, path, span):
        row = self.db.execute("""
            SELECT s.id FROM scopes s JOIN anchors a ON s.id=a.scope_id
            WHERE s.path=? AND a.kind='declaration' AND a.start_byte<=? AND a.end_byte>=?
            ORDER BY a.end_byte-a.start_byte, s.kind='file', s.id LIMIT 1
        """, (path, span["start_byte"], span["end_byte"])).fetchone()
        return self.scope(row[0]) if row else None

    def block_view(self, scope_id, start=None, line=None):
        """Return one recorded basic block and only its immediate normal successors."""
        if not self.db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='blocks'").fetchone():
            return None
        if start is None and line is not None:
            row = self.db.execute("""
                SELECT start FROM blocks WHERE scope_id=? AND start<=(
                    SELECT ordinal FROM anchors WHERE scope_id=? AND kind='instruction' AND start_line=?
                    ORDER BY ordinal LIMIT 1
                ) ORDER BY start DESC LIMIT 1
            """, (scope_id, scope_id, line)).fetchone()
            start = row[0] if row else None

        def read(number):
            row = self.db.execute("SELECT details FROM blocks WHERE scope_id=? AND start=?",
                                  (scope_id, number)).fetchone()
            if not row:
                return None
            block = json.loads(row[0])
            rows = self.db.execute("""
                SELECT start_line,start_byte,end_byte,ordinal FROM anchors
                WHERE scope_id=? AND kind='instruction' AND ordinal BETWEEN ? AND ?
                ORDER BY ordinal LIMIT 64
            """, (scope_id, block["start"], block["end"]))
            unique = {}
            for line, start, end, ordinal in rows:
                unique.setdefault((line, start, end), ordinal)
            block["lines"] = list(unique)[:5]
            block["first_instruction"] = next(iter(unique.values()), None)
            return block

        current = read(0 if start is None else start)
        if not current:
            return None
        for edge in current["successors"]:
            edge["block"] = read(edge["target"])
        previous = self.db.execute("SELECT max(start) FROM blocks WHERE scope_id=? AND start<?",
                                   (scope_id, current["start"])).fetchone()[0]
        following = self.db.execute("SELECT min(start) FROM blocks WHERE scope_id=? AND start>?",
                                    (scope_id, current["start"])).fetchone()[0]
        return {"current": current, "previous": previous, "following": following}

    def search(self, query="", file=None, page=1):
        page = _page(page)
        where, args = [], []
        if query:
            where.append("instr(search_text, ?) > 0")
            args.append(str(query).casefold())
        if file is not None:
            where.append("path=?")
            args.append(file)
        sqlwhere = " WHERE " + " AND ".join(where) if where else ""
        rows = self.db.execute("SELECT id,name,path,kind,line,has_source FROM scopes" + sqlwhere + " ORDER BY path COLLATE BINARY,id LIMIT ? OFFSET ?",
                               (*args, PAGE_SIZE + 1, (page - 1) * PAGE_SIZE)).fetchall()
        return {"items": [self._scope(row) for row in rows[:PAGE_SIZE]], "page": page, "has_next": len(rows) > PAGE_SIZE}

    def calls(self, id, direction="outgoing", page=1):
        page = _page(page)
        if direction not in {"outgoing", "incoming"}:
            return {"items": [], "page": page, "has_next": False}
        column = "caller_id" if direction == "outgoing" else "target_id"
        rows = self.db.execute(f"""
            SELECT c.caller_id,c.target_id,c.spelling,c.line,c.ordinal,c.status,c.reason,a.candidates
            FROM calls c LEFT JOIN anchors a ON a.scope_id=c.caller_id AND a.kind='call'
                AND a.ordinal=c.ordinal AND c.status='ambiguous'
            WHERE c.{column}=? ORDER BY c.caller_id,c.ordinal LIMIT ? OFFSET ?
            """, (id, PAGE_SIZE + 1, (page - 1) * PAGE_SIZE)).fetchall()
        page_rows = rows[:PAGE_SIZE]
        matches = [json.loads(row[-1]) if row[-1] else {} for row in page_rows]
        ids = {scope_id for row in page_rows for scope_id in row[:2] if scope_id is not None}
        ids.update(scope_id for group in matches for scope_id in group.get("ids", []))
        scopes = self._scopes(ids)
        items = []
        for (caller, target, spelling, line, ordinal, status, reason, _), possible in zip(page_rows, matches):
            items.append({"caller": scopes[caller], "target": scopes.get(target), "spelling": spelling,
                          "line": line, "ordinal": ordinal, "status": status, "reason": reason,
                          "candidates": [scopes[scope_id] for scope_id in possible.get("ids", [])],
                          "candidate_count": possible.get("candidate_count", 0)})
        return {"items": items, "page": page, "has_next": len(rows) > PAGE_SIZE}

    def source(self, id, kind, ordinal=None):
        ord_value = 0 if ordinal is None else ordinal
        row = self.db.execute("""
            SELECT files.path, files.sha256, a.start_byte, a.end_byte, a.start_line, a.end_line,
                a.label, a.candidates, calls.status, calls.reason
            FROM anchors a JOIN scopes ON scopes.id=a.scope_id JOIN files ON files.path=scopes.path
            LEFT JOIN calls ON a.kind='call' AND calls.caller_id=a.scope_id AND calls.ordinal=a.ordinal
            WHERE a.scope_id=? AND a.kind=? AND a.ordinal=?
            """, (id, kind, ord_value)).fetchone()
        if row is None:
            return None
        classification = {"name": "declaration-name", "instruction": "vld-physical-line"}.get(kind, kind)
        evidence = {"classification": classification}
        if kind == "call":
            evidence.update(status=row[8], reason=row[9])
            if row[7]:
                possible = json.loads(row[7])
                scopes = self._scopes(possible["ids"])
                evidence.update(candidate_count=possible["candidate_count"],
                                candidates=[scopes[scope_id] for scope_id in possible["ids"]])
        return {"path": row[0], "sha256": row[1], "span": dict(zip(_SPAN_FIELDS, row[2:6])),
                "label": row[6], "evidence": evidence}

    def packet(self, scope_id):
        row = self.db.execute("SELECT packet FROM packets WHERE scope_id=?", (scope_id,)).fetchone()
        return json.loads(zlib.decompress(row[0])) if row else None


@contextmanager
def open_explorer_index(folder: Path):
    """Yield a read-only index, or None when absent or incompatible."""
    path = Path(folder) / INDEX_NAME
    if path.is_symlink() or not path.is_file():
        yield None
        return
    db = None
    try:
        db = sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro&immutable=1", uri=True)
        if db.execute("SELECT value FROM meta WHERE key='schema'").fetchone() != (str(_SCHEMA),):
            db.close()
            yield None
            return
    except (sqlite3.Error, OSError, ValueError):
        if db is not None:
            db.close()
        yield None
        return
    try:
        yield ExplorerIndex(db)
    finally:
        db.close()
