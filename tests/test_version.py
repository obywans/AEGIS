import tomllib
from pathlib import Path

from aegis import __version__


def test_runtime_version_matches_pyproject():
    pyproject = Path(__file__).parents[1] / "pyproject.toml"
    assert __version__ == tomllib.loads(pyproject.read_text(encoding="utf-8"))["project"]["version"]
