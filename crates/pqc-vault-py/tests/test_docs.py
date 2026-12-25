"""Every Python example in the documentation runs.

Each ```python block of this package's README and of the site sources
(`site/<lang>/*.md`) is a complete program: it is run on its own, with the
installed package, and must exit without an error.
"""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

import pytest

PACKAGE = Path(__file__).resolve().parents[1]
REPOSITORY = PACKAGE.parents[1]

BLOCK = re.compile(r"^```python\n(.*?)^```", re.M | re.S)


def examples():
    sources = [PACKAGE / "README.md", REPOSITORY / "README.md"]
    sources += sorted((REPOSITORY / "site").glob("*/*.md"))
    found = []
    for source in sources:
        if not source.is_file():
            continue
        text = source.read_text(encoding="utf-8").replace("\r\n", "\n")
        for number, block in enumerate(BLOCK.findall(text), start=1):
            name = f"{source.relative_to(REPOSITORY).as_posix()}#{number}"
            found.append(pytest.param(block, id=name))
    return found


EXAMPLES = examples()


def test_there_are_examples():
    assert EXAMPLES, "the README of the package has Python examples"


@pytest.mark.parametrize("code", EXAMPLES)
def test_example_runs(code: str, tmp_path: Path):
    script = tmp_path / "example.py"
    script.write_text(code, encoding="utf-8")
    result = subprocess.run(
        [sys.executable, "-X", "utf8", str(script)],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=120,
    )
    assert result.returncode == 0, result.stderr
