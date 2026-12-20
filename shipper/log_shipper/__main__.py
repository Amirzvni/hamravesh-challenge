from __future__ import annotations

import argparse
import json
import logging
import os
import signal
import sys
import threading
from datetime import datetime, timezone
from pathlib import Path

from .es import Elasticsearch
from .setup import apply
from .shipper import Shipper, State

_RESERVED = set(vars(logging.makeLogRecord({})).keys()) | {"message", "asctime"}


class _Json(logging.Formatter):
    def format(self, r):
        p = {"ts": datetime.fromtimestamp(r.created, tz=timezone.utc).isoformat(timespec="milliseconds"),
             "level": r.levelname.lower(), "logger": r.name, "msg": r.getMessage()}
        p.update({k: v for k, v in vars(r).items() if k not in _RESERVED and not k.startswith("_")})
        return json.dumps(p, default=str)


def _secret(env_file: str, env_value: str) -> str:
    path = os.environ.get(env_file)
    if path:
        return Path(path).read_text(encoding="utf-8").strip()
    value = os.environ.get(env_value, "")
    if not value:
        raise SystemExit(f"{env_file} or {env_value} must be set")
    return value


def main(argv=None) -> int:
    h = logging.StreamHandler(sys.stderr)
    h.setFormatter(_Json())
    logging.basicConfig(level=os.environ.get("LOG_LEVEL", "INFO").upper(), handlers=[h])
    logging.getLogger("urllib3").setLevel(logging.WARNING)

    parser = argparse.ArgumentParser(prog="log_shipper")
    sub = parser.add_subparsers(dest="command")
    sub.add_parser("setup", help="create index templates, ILM policy, roles and users")
    sub.add_parser("run", help="ship collector run files to elasticsearch continuously")
    sub.add_parser("once", help="ship pending run files and exit")
    args = parser.parse_args(argv)

    url = os.environ.get("ES_URL", "http://elasticsearch:9200")
    ca = os.environ.get("ES_CA_CERT") or None

    if args.command == "setup":
        es = Elasticsearch(url, "elastic", _secret("ELASTIC_PASSWORD_FILE", "ELASTIC_PASSWORD"), ca_cert=ca)
        es.wait_ready()
        apply(es, int(os.environ.get("ES_RETENTION_DAYS", "90")),
              _secret("SHIPPER_ES_PASSWORD_FILE", "SHIPPER_ES_PASSWORD"),
              _secret("GRAFANA_ES_PASSWORD_FILE", "GRAFANA_ES_PASSWORD"))
        return 0

    es = Elasticsearch(url, os.environ.get("ES_USERNAME", "k8s_access_shipper"),
                       _secret("SHIPPER_ES_PASSWORD_FILE", "SHIPPER_ES_PASSWORD"), ca_cert=ca)
    es.wait_ready()
    output = Path(os.environ.get("OUTPUT_DIR", "/data/output"))
    state_dir = Path(os.environ.get("STATE_DIR", "/data/state"))
    shipper = Shipper(es, output / "runs", State(state_dir / "shipper-state.json"), state_dir / "dead-letter.jsonl")
    if args.command == "once":
        shipper.tick()
        return 0
    stop = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    signal.signal(signal.SIGINT, lambda *_: stop.set())
    shipper.run(float(os.environ.get("POLL_SECONDS", "15")), stop)
    return 0


if __name__ == "__main__":
    sys.exit(main())
