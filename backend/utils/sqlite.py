import json
import sqlite3
import os
from contextlib import contextmanager
from hashlib import md5

#: Keys that never travel in a backup. `password` and `secret` are this instance's
#: credentials, and `auth_disabled` with `auth_disabled_host` are *whether it asks for
#: them* — a property of where this firegex is deployed, not of the configuration being
#: backed up. A backup that could carry them would be a backup that can turn a firewall's
#: authentication off on restore.
OWN_KEYS = ("password", "secret", "auth_disabled", "auth_disabled_host")


class SQLite:
    def __init__(self, db_name: str, schema: dict | None = None) -> None:
        self.conn: sqlite3.Connection | None = None
        self.db_name = db_name
        self.schema = schema or {}
        self.DB_VER = md5(json.dumps(self.schema).encode()).hexdigest()

    def connect(self) -> None:
        os.makedirs(os.path.dirname(self.db_name) or ".", exist_ok=True)
        self.conn = sqlite3.connect(self.db_name, check_same_thread=False)
        self.conn.row_factory = lambda cursor, row: {
            column[0]: value for column, value in zip(cursor.description, row)
        }

    def disconnect(self) -> None:
        if self.conn:
            self.conn.close()
        self.conn = None

    def create_schema(self, tables: dict) -> None:
        self.queries([
            "CREATE TABLE IF NOT EXISTS main.keys_values(key VARCHAR(100) PRIMARY KEY, value VARCHAR(100) NOT NULL);",
            *(
                f"CREATE TABLE IF NOT EXISTS main.{name}({', '.join(f'{c} {kind}' for c, kind in columns.items())});"
                for name, columns in tables.items() if name != "QUERY"
            ),
            *tables.get("QUERY", ()),
        ])

    @contextmanager
    def _transaction(self, keep: bool = True):
        """A cursor whose writes all land, or none of them; `keep=False` is always none."""
        cur = self.conn.cursor()
        try:
            cur.execute("BEGIN")
            yield cur
            cur.execute("COMMIT" if keep else "ROLLBACK")
        except Exception:
            # Asked rather than assumed: SQLite ends the transaction by itself on some
            # errors, and rolling back twice would hide the one that matters.
            if self.conn.in_transaction:
                cur.execute("ROLLBACK")
            raise
        finally:
            cur.close()

    def query(self, query: str, *values) -> list[dict]:
        return self.queries([(query, *values)])[0]

    def queries(self, queries: list[str | tuple]) -> list[list[dict]]:
        """Run every query in one transaction, and answer with each one's rows.

        One is either the statement alone or a tuple of the statement and its values.
        """
        with self._transaction() as cur:
            rows = []
            for query in queries:
                statement, *values = (query,) if isinstance(query, str) else query
                rows.append(cur.execute(statement, values).fetchall())
        return rows

    def delete(self) -> None:
        self.disconnect()
        os.remove(self.db_name)

    def init(self) -> None:
        self.connect()
        if self._version() != self.DB_VER:
            self.delete()
            self.connect()
            self.create_schema(self.schema)
            self.put('DB_VERSION', self.DB_VER)

    def _version(self) -> str | None:
        """The schema the file was made with, or `None` for one that holds none.

        Only a file that is new, or is not a database, holds none. Anything else that goes
        wrong is raised: the answer decides whether the file is **deleted**, and "database
        is locked" — a `run.py config` writing at that moment — or a disk error used to be
        taken for it, wiping every service and the password with them.
        """
        try:
            return self.get('DB_VERSION')
        except sqlite3.OperationalError as e:
            if "no such table" not in str(e):
                raise
        except sqlite3.DatabaseError:
            pass
        return None

    def get(self, key, default=None):
        rows = self.query('SELECT value FROM keys_values WHERE key = ?;', key)
        return rows[0]["value"] if rows else default

    def put(self, key, value) -> None:
        self.query(
            'INSERT INTO keys_values (key, value) VALUES (?, ?) '
            'ON CONFLICT (key) DO UPDATE SET value = excluded.value;', key, str(value))

    def dump(self) -> dict:
        """Every table's rows, but for the keys in `OWN_KEYS`."""
        if self.conn is None:
            self.connect()
        res = {}
        for table in self.query("SELECT name FROM sqlite_master WHERE type='table';"):
            rows = self.query(f'SELECT * FROM "{table["name"]}";')
            if table["name"] == "keys_values":
                rows = [row for row in rows if row["key"] not in OWN_KEYS]
            res[table["name"]] = rows
        return res

    def load(self, data: dict, dry_run: bool = False) -> None:
        """Replace the tables named in `data` with its rows, all in one transaction.

        `dry_run` does every write and then rolls it back: what an import uses to find out
        whether each of its databases *would* load before it changes any of them. Loaded
        one after another for real, a refusal from the third left the first two replaced —
        `keys_values` among them, which is where the password and the signing secret live.

        Tables and columns this database does not have are passed over, as is anything
        that is not a list of rows. Every identifier is quoted. Columns are taken from the
        table itself rather than from the backup, so quoting cannot let anything in, and
        leaving them bare made a column called `table` — the firewall's — a syntax error:
        no backup holding a single firewall rule could be imported at all.
        """
        if self.conn is None:
            self.connect()
        with self._transaction(keep=not dry_run) as cur:
            tables = {t["name"] for t in cur.execute(
                "SELECT name FROM sqlite_master WHERE type='table';").fetchall()}
            for table, rows in data.items():
                if table not in tables or not isinstance(rows, list) \
                        or not all(isinstance(row, dict) for row in rows):
                    continue
                known = {c["name"] for c in
                         cur.execute(f'PRAGMA table_info("{table}");').fetchall()}
                cur.execute(f'DELETE FROM "{table}";')
                columns = list(dict.fromkeys(c for row in rows for c in row if c in known))
                if not columns:
                    continue
                names = ", ".join(f'"{c}"' for c in columns)
                holes = ", ".join("?" for _ in columns)
                cur.executemany(f'INSERT INTO "{table}" ({names}) VALUES ({holes});',
                                [[row.get(c) for c in columns] for row in rows])
