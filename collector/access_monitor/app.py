from __future__ import annotations

import logging
import signal
import threading
import time
import uuid
from collections import Counter
from datetime import datetime, timezone

from . import inventory as inv
from .kube import ForbiddenRequest, KubeError, ReadOnlyKubeClient
from .metrics import AccessCollector, serve
from .rbac import Engine
from .report import build_user_documents
from .sensitivity import analyze, load_policy
from .settings import Settings
from .sinks import FileSink, write_stdout

log = logging.getLogger("access_monitor")


class Collector:
    def __init__(self, settings: Settings, metrics: AccessCollector | None = None):
        self.s = settings
        self.metrics = metrics
        self.sink = FileSink(settings.output_dir, settings.retention_days)

    def run_once(self, emit_stdout: bool = True) -> list[dict]:
        started = time.time()
        run_id = str(uuid.uuid4())
        timestamp = datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
        try:
            inventory = inv.load(self.s.input_path)
            if inventory.issues:
                for issue in inventory.issues:
                    log.warning("input validation issue",
                                extra={"issue_code": issue.code, "detail": issue.message, "ref": issue.ref})
                if self.s.strict_input:
                    raise inv.InputError(f"{len(inventory.issues)} input validation issues in strict mode")
            policy = load_policy(self.s.policy_path)
            kube = ReadOnlyKubeClient(self.s.kubeconfig, self.s.kube_context, self.s.request_timeout)
            try:
                snapshot = kube.snapshot()
            finally:
                kube.close()
            missing_ns = sorted(set(policy.sensitive_namespaces) - set(snapshot.namespaces))
            if missing_ns:
                log.info("sensitive namespaces not present in cluster", extra={"namespaces": missing_ns})
            result = Engine(snapshot, self.s.include_implicit_groups).resolve(inventory)
            analysis = analyze(result.users, policy)
            docs = build_user_documents(result, analysis, run_id, timestamp, self.s.cluster_name,
                                        self.s.include_baseline_access, policy.exec_via_get)
            run_meta = {
                "run_id": run_id,
                "timestamp": timestamp,
                "cluster": self.s.cluster_name,
                "monitored_users": len(docs),
                "users_without_access": sum(1 for d in docs if not d["has_access"]),
                "input_issues": [i.as_dict() for i in inventory.issues],
                "dangling_bindings": result.dangling_bindings,
                "unresolved_rules": result.unresolved_rules,
                "orphaned_subjects": result.orphaned_subjects,
                "unmonitored_subjects": result.unmonitored_subjects,
                "discovery_failures": snapshot.discovery.failed_group_versions,
                "resource_versions": snapshot.resource_versions,
            }
            path = self.sink.write(docs, run_meta)
            if emit_stdout:
                write_stdout(docs)
            finished = time.time()
            if self.metrics:
                self.metrics.publish(
                    analysis, policy, len(docs), run_meta["users_without_access"],
                    dict(Counter(i.code for i in inventory.issues)), len(result.dangling_bindings),
                    len(result.unresolved_rules), len(snapshot.discovery.failed_group_versions),
                    finished, finished - started, result.orphaned_subjects, result.unmonitored_subjects,
                )
            log.info("collection succeeded", extra={"run_id": run_id, "users": len(docs), "file": str(path),
                                                    "duration_s": round(finished - started, 3)})
            return docs
        except Exception as exc:
            finished = time.time()
            kind = _error_kind(exc)
            if self.metrics:
                self.metrics.fail(finished, finished - started, kind)
            log.error("collection failed", extra={"run_id": run_id, "error_kind": kind, "error": str(exc)})
            raise


def _error_kind(exc: Exception) -> str:
    if isinstance(exc, KubeError):
        return {401: "unauthorized", 403: "forbidden"}.get(exc.status, "api_error")
    if isinstance(exc, ForbiddenRequest):
        return "guard_violation"
    if isinstance(exc, inv.InputError):
        return "input_invalid"
    if isinstance(exc, (OSError, TimeoutError)):
        return "io_error"
    return "internal_error"


def run_forever(settings: Settings) -> None:
    metrics = AccessCollector(settings.cluster_name)
    serve(metrics, settings.metrics_port, settings.metrics_addr)
    collector = Collector(settings, metrics)
    stop = threading.Event()

    def _stop(signum, _frame):
        log.info("shutdown requested", extra={"signal": signum})
        stop.set()

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    log.info("collector started", extra={"interval_s": settings.interval_seconds, "cluster": settings.cluster_name})
    next_run = time.monotonic()
    while not stop.is_set():
        try:
            collector.run_once()
        except Exception:
            pass
        next_run += settings.interval_seconds
        now = time.monotonic()
        if next_run <= now:
            skipped = int((now - next_run) // settings.interval_seconds) + 1
            log.warning("collection overran its interval", extra={"skipped_slots": skipped})
            next_run += skipped * settings.interval_seconds
        stop.wait(next_run - time.monotonic())
    log.info("collector stopped")
