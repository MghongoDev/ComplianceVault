"""Automated PII detection and classification for the bronze layer.

Presidio scans sampled values from every column and classifies them. Two
custom pattern recognizers cover the synthetic SSN and payment-token formats.
The scan output is persisted to bronze.pii_classification so downstream
masking logic reads a table instead of hardcoded column names.

Automated detection is a first pass, not ground truth: compare its output
against docs/data_classification.md and close any gap there.

Usage:
    python -m governance.pii_detection
"""

from collections import Counter

import duckdb
from presidio_analyzer import AnalyzerEngine, Pattern, PatternRecognizer

from governance import config
from governance.db import connect, ensure_schemas

# A column whose sampled values trip entities at least this often is treated as PII.
PII_DETECTION_THRESHOLD = 0.3

CLASSIFICATION_TABLE = "bronze.pii_classification"

_analyzer: AnalyzerEngine | None = None

# Faker emits SSNs as 123-45-6789 and card numbers as 16 digit groups; these
# patterns guarantee both are caught even when built-in validators reject
# synthetic values.
_CUSTOM_RECOGNIZERS = [
    PatternRecognizer(
        supported_entity="US_SSN_LIKE",
        patterns=[Pattern(name="ssn_pattern", regex=r"\d{3}-\d{2}-\d{4}", score=0.85)],
    ),
    PatternRecognizer(
        supported_entity="PAYMENT_TOKEN",
        patterns=[
            Pattern(name="cc_pattern", regex=r"\d{4}[- ]?\d{4}[- ]?\d{4}[- ]?\d{4}", score=0.85)
        ],
    ),
]


def get_analyzer() -> AnalyzerEngine:
    """Build the analyzer once per process with the configured spaCy model."""
    global _analyzer
    if _analyzer is not None:
        return _analyzer

    from presidio_analyzer.nlp_engine import NlpEngineProvider

    nlp_configuration = {
        "nlp_engine_name": "spacy",
        "models": [{"lang_code": "en", "model_name": config.SPACY_MODEL}],
    }
    nlp_engine = NlpEngineProvider(nlp_configuration=nlp_configuration).create_engine()
    analyzer = AnalyzerEngine(nlp_engine=nlp_engine, supported_languages=["en"])
    for recognizer in _CUSTOM_RECOGNIZERS:
        analyzer.registry.add_recognizer(recognizer)

    _analyzer = analyzer
    return _analyzer


def scan_column(
    con: duckdb.DuckDBPyConnection,
    table: str,
    column: str,
    sample_size: int = 200,
) -> dict:
    """Sample one column and run entity recognition against the values."""
    sample = con.execute(
        f"select {column} from {table} using sample {sample_size} rows"
    ).fetchall()

    analyzer = get_analyzer()
    entity_counts: Counter[str] = Counter()
    for (value,) in sample:
        if value is None:
            continue
        for result in analyzer.analyze(text=str(value), language="en"):
            entity_counts[result.entity_type] += 1

    detection_rate = sum(entity_counts.values()) / max(len(sample), 1)
    return {
        "column": column,
        "entities_detected": dict(entity_counts),
        "detection_rate": round(detection_rate, 3),
        "likely_pii": detection_rate > PII_DETECTION_THRESHOLD,
    }


def persist_classification(
    con: duckdb.DuckDBPyConnection,
    results: list[dict],
    table_name: str = CLASSIFICATION_TABLE,
) -> None:
    """Write scan results so downstream masking logic can read them programmatically."""
    con.execute(f"""
        create or replace table {table_name} (
            column_name varchar,
            likely_pii boolean,
            detection_rate double,
            entities_detected varchar,
            scanned_at timestamp default now()
        )
    """)
    con.executemany(
        f"insert into {table_name} (column_name, likely_pii, detection_rate, entities_detected, scanned_at)"
        " values (?, ?, ?, ?, now())",
        [
            [r["column"], r["likely_pii"], r["detection_rate"], str(r["entities_detected"])]
            for r in results
        ],
    )


def scan_table(db_path=None, table: str = "bronze.customers_raw") -> list[dict]:
    """Scan every column of a table, persist the classification, print a summary."""
    con = connect(db_path)
    try:
        columns = [row[0] for row in con.execute(f"describe {table}").fetchall()]
        results = [scan_column(con, table, column) for column in columns]
        persist_classification(con, results)
        for result in results:
            flag = "PII" if result["likely_pii"] else "  -"
            print(f"[{flag}] {result['column']}: {result['entities_detected']}")
        return results
    finally:
        con.close()


if __name__ == "__main__":
    scan_table()
