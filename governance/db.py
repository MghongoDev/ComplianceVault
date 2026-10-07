"""DuckDB connection helper.

One place opens connections and ensures schemas exist, so pipeline modules
never hardcode paths or repeat schema DDL.
"""

from pathlib import Path

import duckdb

from governance.config import DEFAULT_DB_PATH


def connect(db_path: str | Path | None = None, read_only: bool = False) -> duckdb.DuckDBPyConnection:
    """Open a DuckDB connection, creating the parent directory if needed.

    DuckDB takes a file-level write lock: one writing process at a time.
    Close connections before handing the file to another process (e.g. dbt).
    """
    path = Path(db_path or DEFAULT_DB_PATH)
    path.parent.mkdir(parents=True, exist_ok=True)
    return duckdb.connect(str(path), read_only=read_only)


def ensure_schemas(con: duckdb.DuckDBPyConnection, *schemas: str) -> None:
    """Create the given schemas if they do not exist."""
    for schema in schemas:
        con.execute(f"create schema if not exists {schema}")
