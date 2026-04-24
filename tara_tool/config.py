"""Project-wide configuration helpers.

The app is intentionally simple: all configuration stays in this file so the
Streamlit layer does not need hard-coded paths.
"""

from __future__ import annotations

import os
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = PROJECT_ROOT / "data"
OUTPUT_DIR = PROJECT_ROOT / "outputs"
CATALOG_PATH = DATA_DIR / "attack_catalog.json"

# Default Windows Graphviz location provided by the user. The helper below also
# works on Linux/macOS if Graphviz is already available on PATH.
DEFAULT_WINDOWS_GRAPHVIZ_BIN = Path(r"C:\Program Files\Graphviz\bin")


def ensure_output_dir() -> Path:
    """Create and return the directory used for generated diagrams."""
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    return OUTPUT_DIR


def ensure_graphviz_path(extra_path: str | Path | None = None) -> None:
    """Add Graphviz's bin directory to PATH when it exists.

    This is useful on Windows because the Python graphviz package calls the
    Graphviz executable named `dot`. Installing the Python package is not enough;
    Graphviz itself must also be installed.
    """
    candidates = []
    if extra_path:
        candidates.append(Path(extra_path))
    candidates.append(DEFAULT_WINDOWS_GRAPHVIZ_BIN)

    current_path = os.environ.get("PATH", "")
    for candidate in candidates:
        if candidate.exists() and str(candidate) not in current_path:
            os.environ["PATH"] = current_path + os.pathsep + str(candidate)
            current_path = os.environ["PATH"]
