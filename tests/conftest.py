import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).parent))

import fakes  # noqa: E402


@pytest.fixture
def offline(monkeypatch):
    """The engine with every external tool and network call replaced."""
    fakes.install(monkeypatch.setattr)
    for key in ("ENABLE_AI", "FULL_NMAP_SCAN", "TOP_200_NMAP_SCAN", "CUSTOM_NMAP_SCAN", "CUSTOM_NMAP_ARGS"):
        monkeypatch.delenv(key, raising=False)
