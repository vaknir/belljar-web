"""Wheel resources are read-only. An editable checkout keeps its original paths."""

import os
import tempfile
import tomllib
from importlib.metadata import version
from pathlib import Path

from . import locks

_PACKAGE = Path(__file__).resolve().parent
INSTALLED = (
    _PACKAGE.parent.name != "src"
    or not (_PACKAGE.parent.parent / "pyproject.toml").is_file()
)
ROOT = _PACKAGE / "_assets" if INSTALLED else _PACKAGE.parent.parent
VERSION = (
    version("belljar-web")
    if INSTALLED
    else tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]["version"]
)
HOME = Path.home() / ".local" / "share" / "belljar-web"
WORK = HOME / "versions" / VERSION if INSTALLED else ROOT


def prepare():
    locks.private_dir(HOME)
    if INSTALLED:
        for folder in (WORK.parent, WORK, WORK / "state"):
            locks.private_dir(folder)


def atomic(path: Path, body: bytes):
    """Replace only after the complete owner-only file is durable."""
    fd, temporary = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(body)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        Path(temporary).unlink(missing_ok=True)
