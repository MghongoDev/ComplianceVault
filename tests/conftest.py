"""Shared pytest fixtures.

`governed_db` builds a small, isolated copy of the whole governed stack in a
tmp directory: bronze → silver → dbt views. Session-scoped so dbt runs once.
"""

import os
import subprocess
import sys
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(scope="session")
def governed_db(tmp_path_factory) -> Path:
    db_path = tmp_path_factory.mktemp("governed") / "governed.duckdb"

    from generator.generate_synthetic_customers import (
        generate_customers,
        load_to_bronze,
    )
    from governance.apply_governance import build_silver_layer

    load_to_bronze(generate_customers(60, seed=7), db_path=db_path)
    build_silver_layer(db_path)

    env = {**os.environ, "CV_DB_PATH": str(db_path)}
    for command in (["run"], ["test"]):
        result = subprocess.run(
            [sys.executable, "-m", "dbt.cli.main", *command, "--profiles-dir", "."],
            cwd=PROJECT_ROOT / "dbt",
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        if result.returncode != 0:
            raise RuntimeError(
                f"dbt {command[0]} failed against the test database:\n{result.stdout}\n{result.stderr}"
            )
    return db_path
