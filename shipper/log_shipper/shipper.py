from __future__ import annotations

import json
import logging
import os
import tempfile
import threading
from pathlib import Path

from .es import Elasticsearch, ESError
from .transform import InvalidRecord, to_actions

log = logging.getLogger("log_shipper")
BATCH = 1000


class State:
    def __init__(self, path: Path, keep: int = 5000):
        self.path = path
        self.keep = keep
        self.done: dict[str, int] = {}
        if path.exists():
            try:
                self.done = json.loads(path.read_text()).get("done", {})
            except (ValueError, OSError):
                log.warning("state file unreadable, reprocessing is safe because ids are deterministic")

    def is_done(self, f: Path) -> bool:
        return self.done.get(f.name) == f.stat().st_size

    def mark(self, f: Path) -> None:
        self.done[f.name] = f.stat().st_size
        if len(self.done) > self.keep:
            for name in sorted(self.done)[: len(self.done) - self.keep]:
                del self.done[name]
        self.path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=self.path.parent, prefix=".state-")
        with os.fdopen(fd, "w") as fh:
            json.dump({"done": self.done}, fh)
        os.replace(tmp, self.path)


class Shipper:
    def __init__(self, es: Elasticsearch, runs_dir: Path, state: State, dead_letter: Path):
        self.es = es
        self.runs_dir = runs_dir
        self.state = state
        self.dead_letter = dead_letter

    def pending(self) -> list[Path]:
        if not self.runs_dir.exists():
            return []
        files = sorted(p for p in self.runs_dir.glob("*.jsonl") if not p.name.startswith("."))
        return [p for p in files if not self.state.is_done(p)]

    def ship_file(self, f: Path) -> int:
        actions = []
        rejected = 0
        with f.open("r", encoding="utf-8") as fh:
            for n, line in enumerate(fh, 1):
                line = line.strip()
                if not line:
                    continue
                try:
                    actions.extend(to_actions(json.loads(line)))
                except (ValueError, InvalidRecord) as exc:
                    rejected += 1
                    self._dead_letter(f.name, n, line, str(exc))
        sent = 0
        for i in range(0, len(actions), BATCH):
            sent += self.es.bulk(actions[i:i + BATCH])
        self.state.mark(f)
        log.info("shipped run file", extra={"file": f.name, "documents": sent, "rejected_lines": rejected})
        return sent

    def _dead_letter(self, name: str, line_no: int, line: str, reason: str) -> None:
        self.dead_letter.parent.mkdir(parents=True, exist_ok=True)
        with self.dead_letter.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps({"file": name, "line": line_no, "reason": reason, "raw": line[:4096]}) + "\n")
        log.warning("rejected record", extra={"file": name, "line": line_no, "reason": reason})

    def tick(self) -> int:
        total = 0
        for f in self.pending():
            try:
                total += self.ship_file(f)
            except (ESError, OSError) as exc:
                log.error("shipping failed, will retry", extra={"file": f.name, "error": str(exc)[:300]})
                break
        return total

    def run(self, poll_seconds: float, stop: threading.Event) -> None:
        while not stop.is_set():
            try:
                self.tick()
            except Exception as exc:
                log.error("unexpected shipper error", extra={"error": str(exc)[:300]})
            stop.wait(poll_seconds)
