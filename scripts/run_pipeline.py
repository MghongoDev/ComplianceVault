"""Run the full pipeline: generate → detect → govern → dbt build → dbt test.

Usage:
    python scripts/run_pipeline.py [--rows 2000] [--seed 42] [--skip-dbt]
"""

import argparse
import os
import subprocess
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
DBT_DIR = PROJECT_ROOT / "dbt"

# Script entry point: make the project's packages importable.
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))


def run_dbt(command: list[str]) -> None:
    env = {**os.environ, "CV_DB_PATH": str(PROJECT_ROOT / "data" / "compliancevault.duckdb")}
    result = subprocess.run(
        [sys.executable, "-m", "dbt.cli.main", *command, "--profiles-dir", "."],
        cwd=DBT_DIR,
        env=env,
        check=False,
    )
    if result.returncode != 0:
        raise SystemExit(f"dbt {command[0]} failed with exit code {result.returncode}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rows", type=int, default=2000)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--skip-dbt", action="store_true", help="Stop after building silver")
    args = parser.parse_args()

    from generator.generate_synthetic_customers import (
        generate_customers,
        load_to_bronze,
    )
    from governance.apply_governance import build_silver_layer
    from governance.pii_detection import scan_table

    print("=== 1/4 Generating synthetic data into bronze ===")
    load_to_bronze(generate_customers(args.rows, seed=args.seed))

    print("\n=== 2/4 Scanning bronze for PII (Presidio) ===")
    scan_table()

    print("\n=== 3/4 Applying the bronze→silver governance boundary ===")
    build_silver_layer()

    if args.skip_dbt:
        print("\nSkipped dbt (--skip-dbt).")
        return

    print("\n=== 4/4 dbt build + governance tests ===")
    run_dbt(["run"])
    run_dbt(["test"])

    print("\nPipeline complete: bronze → silver → gold, all governance tests passing.")


if __name__ == "__main__":
    main()
