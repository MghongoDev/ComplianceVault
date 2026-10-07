"""Root conftest: ensures `generator` and `governance` are importable when
pytest is invoked from any directory. Import-order safety net; the real
configuration lives in pyproject.toml."""

import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))
