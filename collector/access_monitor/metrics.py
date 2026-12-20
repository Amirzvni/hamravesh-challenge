from __future__ import annotations

import threading
from dataclasses import dataclass, field

from prometheus_client import start_http_server
from prometheus_client.core import CounterMetricFamily, GaugeMetricFamily
from prometheus_client.registry import Collector, CollectorRegistry

from .sensitivity import Analysis, Policy


@dataclass
class AccessState:
    namespace_counts: dict[tuple[str, str, str], int] = field(default_factory=dict)
    cluster_counts: dict[tuple[str, str], int] = field(default_factory=dict)
    path_counts: dict[str, int] = field(default_factory=dict)
    path_descriptions: dict[str, str] = field(default_factory=dict)
    user_paths: dict[str, set[str]] = field(default_factory=dict)
    user_sensitive: dict[str, int] = field(default_factory=dict)
    monitored_users: int = 0
    users_without_access: int = 0
    input_issues: dict[str, int] = field(default_factory=dict)
    dangling_bindings: int = 0
    unresolved_rules: int = 0
    discovery_failures: int = 0
    orphaned_subjects: list[dict] = field(default_factory=list)
    unmonitored_subjects: list[dict] = field(default_factory=list)
    last_success: float = 0.0


class AccessCollector(Collector):
    def __init__(self, cluster: str):
        self.cluster = cluster
        self._lock = threading.Lock()
        self._state = AccessState()
        self._has_state = False
        self._up = 0
        self._last_attempt = 0.0
        self._last_duration = 0.0
        self._runs = {"success": 0, "failure": 0}
        self._last_error = ""

    def publish(self, analysis: Analysis, policy: Policy, monitored: int, without_access: int,
                issues: dict[str, int], dangling: int, unresolved: int, discovery_failures: int,
                finished_at: float, duration: float, orphaned: list[dict] | None = None,
                unmonitored: list[dict] | None = None) -> None:
        state = AccessState(
            namespace_counts={k: len(v) for k, v in analysis.namespace_counts.items()},
            cluster_counts={k: len(v) for k, v in analysis.cluster_counts.items()},
            path_counts={k: len(v) for k, v in analysis.path_users.items()},
            path_descriptions={p.name: p.description for p in policy.paths},
            user_paths={},
            user_sensitive=dict(analysis.user_sensitive_counts),
            monitored_users=monitored,
            users_without_access=without_access,
            input_issues=dict(issues),
            dangling_bindings=dangling,
            unresolved_rules=unresolved,
            discovery_failures=discovery_failures,
            orphaned_subjects=list(orphaned or []),
            unmonitored_subjects=list(unmonitored or []),
            last_success=finished_at,
        )
        for path, users in analysis.path_users.items():
            for u in users:
                state.user_paths.setdefault(u, set()).add(path)
        with self._lock:
            self._state = state
            self._has_state = True
            self._up = 1
            self._last_attempt = finished_at
            self._last_duration = duration
            self._runs["success"] += 1
            self._last_error = ""

    def fail(self, finished_at: float, duration: float, error_kind: str) -> None:
        with self._lock:
            self._up = 0
            self._last_attempt = finished_at
            self._last_duration = duration
            self._runs["failure"] += 1
            self._last_error = error_kind

    def collect(self):
        with self._lock:
            s = self._state
            has_state = self._has_state
            up, attempt, duration = self._up, self._last_attempt, self._last_duration
            runs = dict(self._runs)
            last_error = self._last_error

        c = self.cluster
        g = GaugeMetricFamily("k8s_access_collector_up",
                              "1 if the last collection cycle succeeded, 0 otherwise", labels=["cluster", "last_error"])
        g.add_metric([c, last_error], up)
        yield g
        g = GaugeMetricFamily("k8s_access_collector_last_success_timestamp_seconds",
                              "Unix time of the last successful collection", labels=["cluster"])
        g.add_metric([c], s.last_success)
        yield g
        g = GaugeMetricFamily("k8s_access_collector_last_attempt_timestamp_seconds",
                              "Unix time of the last collection attempt", labels=["cluster"])
        g.add_metric([c], attempt)
        yield g
        g = GaugeMetricFamily("k8s_access_collector_last_duration_seconds",
                              "Duration of the last collection cycle", labels=["cluster"])
        g.add_metric([c], duration)
        yield g
        cnt = CounterMetricFamily("k8s_access_collector_runs", "Collection cycles by result",
                                  labels=["cluster", "result"])
        for result, n in sorted(runs.items()):
            cnt.add_metric([c, result], n)
        yield cnt

        if not has_state:
            return

        g = GaugeMetricFamily("k8s_namespace_sensitive_access_users_count",
                              "Monitored users allowed to perform verb on resource in a sensitive namespace",
                              labels=["namespace", "verb", "resource"])
        for (ns, verb, res), n in sorted(s.namespace_counts.items()):
            g.add_metric([ns, verb, res], n)
        yield g

        g = GaugeMetricFamily("k8s_cluster_wide_sensitive_access_users_count",
                              "Monitored users allowed to perform verb on a sensitive resource cluster-wide",
                              labels=["resource", "verb"])
        for (res, verb), n in sorted(s.cluster_counts.items()):
            g.add_metric([res, verb], n)
        yield g

        g = GaugeMetricFamily("k8s_privilege_escalation_users_count",
                              "Monitored users holding a known privilege escalation path", labels=["path", "description"])
        for path, n in sorted(s.path_counts.items()):
            g.add_metric([path, s.path_descriptions.get(path, "")], n)
        yield g

        g = GaugeMetricFamily("k8s_user_escalation_path",
                              "1 when the monitored user holds the escalation path", labels=["username", "path"])
        for user, paths in sorted(s.user_paths.items()):
            for path in sorted(paths):
                g.add_metric([user, path], 1)
        yield g

        g = GaugeMetricFamily("k8s_user_sensitive_permissions",
                              "Distinct sensitive (namespace, resource, verb) permissions held by a monitored user",
                              labels=["username"])
        for user, n in sorted(s.user_sensitive.items()):
            g.add_metric([user], n)
        yield g

        g = GaugeMetricFamily("k8s_access_monitored_users", "Users defined in the input inventory")
        g.add_metric([], s.monitored_users)
        yield g
        g = GaugeMetricFamily("k8s_access_users_without_access", "Monitored users with no RBAC access beyond the baseline")
        g.add_metric([], s.users_without_access)
        yield g
        g = GaugeMetricFamily("k8s_access_input_issues", "Validation issues found in the input inventory", labels=["code"])
        for code, n in sorted(s.input_issues.items()):
            g.add_metric([code], n)
        yield g
        g = GaugeMetricFamily("k8s_access_dangling_bindings",
                              "Bindings for monitored users that reference a missing role")
        g.add_metric([], s.dangling_bindings)
        yield g
        g = GaugeMetricFamily("k8s_access_unresolved_rules",
                              "Rules that could not be resolved against API discovery")
        g.add_metric([], s.unresolved_rules)
        yield g
        g = GaugeMetricFamily("k8s_access_discovery_failures", "API group versions that failed discovery")
        g.add_metric([], s.discovery_failures)
        yield g

        g = GaugeMetricFamily("k8s_rbac_orphaned_subject_binding",
                              "1 for each binding subject that names a missing ServiceAccount or namespace; "
                              "whoever creates it later inherits the role",
                              labels=["binding_kind", "binding_namespace", "binding", "role", "subject_namespace",
                                      "subject", "reason", "origin"])
        for o in _unique(s.orphaned_subjects, ("binding_kind", "binding_namespace", "binding_name", "role_name",
                                               "subject_namespace", "subject_name", "reason", "origin")):
            g.add_metric(list(o), 1)
        yield g

        g = GaugeMetricFamily("k8s_rbac_unmonitored_subject_binding",
                              "1 for each binding to a User or Group that is not in the input inventory",
                              labels=["binding_kind", "binding_namespace", "binding", "role", "subject_kind",
                                      "subject"])
        for o in _unique(s.unmonitored_subjects, ("binding_kind", "binding_namespace", "binding_name", "role_name",
                                                  "subject_kind", "subject_name")):
            g.add_metric(list(o), 1)
        yield g


def _unique(items: list[dict], keys: tuple[str, ...]) -> list[tuple[str, ...]]:
    return sorted({tuple(str(i.get(k, "")) for k in keys) for i in items})


def serve(collector: AccessCollector, port: int, addr: str = "0.0.0.0") -> CollectorRegistry:
    registry = CollectorRegistry(auto_describe=False)
    registry.register(collector)
    start_http_server(port, addr=addr, registry=registry)
    return registry
