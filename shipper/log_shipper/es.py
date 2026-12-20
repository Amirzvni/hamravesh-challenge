from __future__ import annotations

import json
import logging
import time

import requests

log = logging.getLogger("log_shipper.es")


class ESError(RuntimeError):
    pass


class Elasticsearch:
    def __init__(self, url: str, username: str, password: str, timeout: float = 30.0, ca_cert: str | None = None):
        self.url = url.rstrip("/")
        self.s = requests.Session()
        self.s.auth = (username, password)
        self.s.headers["Content-Type"] = "application/json"
        self.s.verify = ca_cert if ca_cert else True
        self.timeout = timeout

    def request(self, method: str, path: str, body=None, ndjson: str | None = None, ok=(200, 201)):
        headers = {}
        data = None
        if ndjson is not None:
            headers["Content-Type"] = "application/x-ndjson"
            data = ndjson.encode("utf-8")
        elif body is not None:
            data = json.dumps(body).encode("utf-8")
        resp = self.s.request(method, f"{self.url}{path}", data=data, headers=headers, timeout=self.timeout)
        if resp.status_code not in ok:
            raise ESError(f"{method} {path} -> HTTP {resp.status_code}: {resp.text[:300]}")
        return resp.json() if resp.content else {}

    def wait_ready(self, deadline_s: float = 300.0) -> None:
        end = time.monotonic() + deadline_s
        delay = 2.0
        while True:
            try:
                health = self.request("GET", "/_cluster/health")
                if health.get("status") in ("green", "yellow"):
                    return
            except (requests.RequestException, ESError) as exc:
                log.info("waiting for elasticsearch", extra={"error": str(exc)[:200]})
            if time.monotonic() > end:
                raise ESError("elasticsearch did not become ready in time")
            time.sleep(delay)
            delay = min(delay * 1.5, 15.0)

    def bulk(self, actions: list[tuple[str, str, dict]]) -> int:
        if not actions:
            return 0
        lines = []
        for index, doc_id, doc in actions:
            lines.append(json.dumps({"index": {"_index": index, "_id": doc_id}}))
            lines.append(json.dumps(doc, ensure_ascii=False))
        result = self.request("POST", "/_bulk?refresh=wait_for", ndjson="\n".join(lines) + "\n")
        if result.get("errors"):
            failed = [i for i in result.get("items", []) if (i.get("index") or {}).get("error")]
            sample = failed[0]["index"]["error"] if failed else {}
            raise ESError(f"bulk had {len(failed)} failed items, first: {json.dumps(sample)[:300]}")
        return len(actions)
