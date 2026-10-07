"""Central configuration for ComplianceVault.

Paths derive from this file's location, so the pipeline works no matter which
directory you run it from. Environment variables override every default:

- CV_DB_PATH       DuckDB file path (default: <repo>/data/compliancevault.duckdb)
- CV_SPACY_MODEL   spaCy model for Presidio (default: en_core_web_sm; use
                   en_core_web_lg in production for better recall)
- CV_HASH_SALT     Salt for deterministic hashes (default: compliancevault-2026)
"""

import os
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]


def _env_path(var_name: str, default: Path) -> Path:
    value = os.environ.get(var_name)
    return Path(value).expanduser() if value else default


DEFAULT_DB_PATH = _env_path("CV_DB_PATH", PROJECT_ROOT / "data" / "compliancevault.duckdb")

SPACY_MODEL = os.environ.get("CV_SPACY_MODEL", "en_core_web_sm")

# Salt for deterministic (join-safe) hashes. Overriding it invalidates every
# stored hash, including deletion-log entries, so treat changes as an event.
DETERMINISTIC_HASH_SALT = os.environ.get("CV_HASH_SALT", "compliancevault-2026")

SCHEMAS_BRONZE = "bronze"
SCHEMAS_SILVER = "silver"
SCHEMAS_GOLD = "gold"
SCHEMAS_AUDIT = "audit"
