from __future__ import annotations

import os
from dataclasses import dataclass


def _bool(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


@dataclass(frozen=True)
class Settings:
    kubeconfig: str
    kube_context: str | None
    input_path: str
    policy_path: str
    output_dir: str
    interval_seconds: int
    metrics_port: int
    metrics_addr: str
    cluster_name: str
    include_implicit_groups: bool
    include_baseline_access: bool
    strict_input: bool
    retention_days: float
    request_timeout: float
    log_level: str

    @classmethod
    def from_env(cls) -> "Settings":
        interval = int(os.environ.get("COLLECT_INTERVAL_SECONDS", "300"))
        if interval < 30:
            raise ValueError("COLLECT_INTERVAL_SECONDS must be at least 30")
        return cls(
            kubeconfig=os.environ.get("KUBECONFIG", "/run/secrets/kubeconfig"),
            kube_context=os.environ.get("KUBE_CONTEXT") or None,
            input_path=os.environ.get("INPUT_PATH", "/config/input.json"),
            policy_path=os.environ.get("POLICY_PATH", "/config/sensitivity.yaml"),
            output_dir=os.environ.get("OUTPUT_DIR", "/data/output"),
            interval_seconds=interval,
            metrics_port=int(os.environ.get("METRICS_PORT", "9108")),
            metrics_addr=os.environ.get("METRICS_ADDR", "0.0.0.0"),
            cluster_name=os.environ.get("CLUSTER_NAME", "default"),
            include_implicit_groups=_bool("INCLUDE_IMPLICIT_GROUPS", True),
            include_baseline_access=_bool("INCLUDE_BASELINE_ACCESS", False),
            strict_input=_bool("STRICT_INPUT", False),
            retention_days=float(os.environ.get("RETENTION_DAYS", "7")),
            request_timeout=float(os.environ.get("KUBE_REQUEST_TIMEOUT", "20")),
            log_level=os.environ.get("LOG_LEVEL", "INFO"),
        )
