"""
Shared pytest fixtures for GhostRoute tests.
"""

from pathlib import Path

import pytest

FIXTURES_DIR = Path(__file__).parent / "fixtures"


@pytest.fixture
def fixtures_dir() -> Path:
    return FIXTURES_DIR


@pytest.fixture
def lanl_redteam_file(fixtures_dir: Path) -> Path:
    return fixtures_dir / "sample_lanl_redteam.txt"


@pytest.fixture
def lanl_auth_file(fixtures_dir: Path) -> Path:
    return fixtures_dir / "sample_lanl_auth.txt"


@pytest.fixture
def lanl_proc_file(fixtures_dir: Path) -> Path:
    return fixtures_dir / "sample_lanl_proc.txt"


@pytest.fixture
def evtx_json_file(fixtures_dir: Path) -> Path:
    return fixtures_dir / "sample.evtx.json"


@pytest.fixture
def mordor_file(fixtures_dir: Path) -> Path:
    return fixtures_dir / "sample_mordor.json"


@pytest.fixture
def goad_file(fixtures_dir: Path) -> Path:
    return fixtures_dir / "sample_goad.json"
