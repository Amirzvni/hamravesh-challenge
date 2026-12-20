from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

import requests

ROOT = Path(__file__).resolve().parents[1]
ES_VARS = {"$verb": "*", "$resource": "*", "$namespace": "*", "$user": "*"}
PROM_VARS = {"$namespace": ".*", "$resource": ".*", "$verb": ".*"}


def substitute(target: dict) -> dict:
    t = json.loads(json.dumps(target))
    ds_type = t["datasource"]["type"]
    key = "query" if ds_type == "elasticsearch" else "expr"
    for k, v in (ES_VARS if ds_type == "elasticsearch" else PROM_VARS).items():
        t[key] = t[key].replace(k, v)
    return t


def panels(board: dict):
    for p in board["panels"]:
        if p.get("type") == "row":
            continue
        yield p


def main() -> int:
    ap = argparse.ArgumentParser(description="Execute every dashboard panel query through the Grafana API")
    ap.add_argument("--url", default="http://127.0.0.1:3000")
    ap.add_argument("--password-file", default=str(ROOT / "secrets" / "grafana_admin_password"))
    ap.add_argument("--hours", type=int, default=24)
    args = ap.parse_args()

    auth = ("admin", Path(args.password_file).read_text().strip())
    now = int(time.time() * 1000)
    interval_ms = max(args.hours * 3600 * 1000 // 1000, 30000)
    failures = 0
    for path in sorted((ROOT / "grafana" / "dashboards").glob("*.json")):
        board = json.loads(path.read_text())
        print(f"# {board['title']}")
        for p in panels(board):
            body = {"from": str(now - args.hours * 3600 * 1000), "to": str(now),
                    "queries": [{**substitute(t), "intervalMs": interval_ms, "maxDataPoints": 1000}
                                for t in p["targets"]]}
            r = requests.post(f"{args.url}/api/ds/query", json=body, auth=auth, timeout=30)
            results = (r.json().get("results") or {}) if r.ok else {}
            errors = [v.get("error") for v in results.values() if v.get("error")]
            rows = sum(len((f.get("data", {}).get("values") or [[]])[0]) for v in results.values()
                       for f in v.get("frames", []))
            ok = r.ok and not errors and rows > 0
            failures += not ok
            print(f"  [{'ok' if ok else 'FAIL'}] {p['title']}: rows={rows}"
                  + (f" http={r.status_code}" if not r.ok else "") + (f" error={errors[0]}" if errors else ""))
    print(f"\n{failures} failing panel(s)")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
