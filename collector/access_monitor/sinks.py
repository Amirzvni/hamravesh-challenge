from __future__ import annotations

import json
import os
import sys
import tempfile
import time
from pathlib import Path

RUN_SUFFIX = ".jsonl"


def _atomic_write(path: Path, data: str, mode: int = 0o640) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".tmp-", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except FileNotFoundError:
            pass
        raise


def write_stdout(docs: list[dict], stream=None) -> None:
    out = stream or sys.stdout
    for d in docs:
        out.write(json.dumps(d, ensure_ascii=False, sort_keys=False) + "\n")
    out.flush()


class FileSink:
    def __init__(self, output_dir: str, retention_days: float):
        self.root = Path(output_dir)
        self.runs = self.root / "runs"
        self.retention_seconds = retention_days * 86400

    def write(self, docs: list[dict], run_meta: dict) -> Path:
        stamp = run_meta["timestamp"].replace(":", "").replace("-", "")
        run_file = self.runs / f"{stamp}-{run_meta['run_id']}{RUN_SUFFIX}"
        _atomic_write(run_file, "".join(json.dumps(d, ensure_ascii=False) + "\n" for d in docs))
        _atomic_write(self.root / "latest.json",
                      json.dumps({"run": run_meta, "users": docs}, ensure_ascii=False, indent=2) + "\n")
        self._prune()
        return run_file

    def _prune(self) -> None:
        if self.retention_seconds <= 0:
            return
        cutoff = time.time() - self.retention_seconds
        for f in self.runs.glob(f"*{RUN_SUFFIX}"):
            try:
                if f.stat().st_mtime < cutoff:
                    f.unlink()
            except FileNotFoundError:
                pass
