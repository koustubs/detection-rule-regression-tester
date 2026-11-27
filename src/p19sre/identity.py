import platform
import sqlite3
import subprocess
import sys
import uuid
from datetime import datetime, timedelta, timezone
from importlib.metadata import version
from pathlib import Path

from .jsonio import canonical, sha256

REPO = Path(__file__).resolve().parents[2]
SOURCE_PARTS = ("src", "fixtures", "experiments", "pyproject.toml", "requirements.lock")


def source_tree(root=REPO):
    root = Path(root)
    files = []
    for part in SOURCE_PARTS:
        p = root / part
        if p.is_file():
            files.append(p)
        elif p.is_dir():
            files += [f for f in p.rglob("*") if f.is_file() and "__pycache__" not in f.parts and ".egg-info" not in str(f)]
    entries = sorted((f.relative_to(root).as_posix(), sha256(f.read_bytes())) for f in files)
    return {"sha256": sha256(canonical(entries)), "file_count": len(entries)}


def git_state(root=REPO):
    try:
        head = subprocess.run(["git", "-C", str(root), "rev-parse", "HEAD"], capture_output=True, text=True, timeout=30)
        status = subprocess.run(
            ["git", "-C", str(root), "status", "--porcelain", "--", *SOURCE_PARTS],
            capture_output=True, text=True, timeout=30,
        )
    except (OSError, subprocess.SubprocessError):
        return {"head": None, "source_clean": None}
    return {
        "head": head.stdout.strip() if head.returncode == 0 else None,
        "source_clean": status.returncode == 0 and not status.stdout.strip(),
    }


def runtime(root=REPO):
    lock = Path(root) / "requirements.lock"
    return {
        "python": sys.version.split()[0],
        "implementation": platform.python_implementation(),
        "platform": platform.platform(),
        "machine": platform.machine(),
        "sqlite_runtime": sqlite3.sqlite_version,
        "packages": {n: version(n) for n in ("pysigma", "pysigma-backend-sqlite", "pyyaml")},
        "lock_sha256": sha256(lock.read_bytes()) if lock.exists() else None,
    }


def stamp():
    utc = datetime.now(timezone.utc)
    ist = utc + timedelta(hours=5, minutes=30)
    return {"utc": utc.strftime("%Y-%m-%dT%H:%M:%SZ"), "ist_date": ist.strftime("%Y-%m-%d")}


def run_id(kind):
    return f"{kind}-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}-{uuid.uuid4().hex[:8]}"
