from __future__ import annotations

import os
import shutil
import subprocess
from typing import Callable

Log = Callable[[str], None]


def has_tool(name: str) -> bool:
    return shutil.which(name) is not None


def run_tool(args: list[str], timeout: int = 900, cwd: str | None = None, env: dict | None = None) -> tuple[int, str, str]:
    """Run an external scanner. Never uses a shell; args are passed as a list."""
    proc = subprocess.run(
        args, capture_output=True, text=True, encoding="utf-8", errors="replace",
        timeout=timeout, cwd=cwd, env={**os.environ, **env} if env else None,
    )
    return proc.returncode, proc.stdout, proc.stderr


def mask_secret(value: str) -> str:
    """Keep only a short prefix of a secret so it is never stored or sent in full."""
    value = value.strip()
    if len(value) <= 8:
        return "****"
    return value[:4] + "*" * min(12, len(value) - 4)
