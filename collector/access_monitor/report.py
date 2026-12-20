from __future__ import annotations

from collections import defaultdict

from .rbac import IMPLICIT_AUTHENTICATED_GROUP, EngineResult, Grant, UserAccess
from .sensitivity import Analysis
from .verbs import normalize, resource_key

CLUSTER_NS = "*"
BASELINE_BINDINGS = frozenset({"system:basic-user", "system:discovery", "system:public-info-viewer"})


def is_baseline(g: Grant) -> bool:
    return (g.binding_kind == "ClusterRoleBinding" and g.binding_name in BASELINE_BINDINGS
            and g.role_kind == "ClusterRole" and g.role_name == g.binding_name
            and g.subject == f"Group:{IMPLICIT_AUTHENTICATED_GROUP}")


def _accesses(ua: UserAccess, include_baseline: bool, exec_via_get: bool) -> list[dict]:
    table: dict[tuple[str, bool], dict[str, set[str]]] = defaultdict(lambda: defaultdict(set))
    restricted: dict[tuple[str, bool], dict[str, set[str]]] = defaultdict(lambda: defaultdict(set))
    for g in ua.grants:
        if not include_baseline and is_baseline(g):
            continue
        ns = CLUSTER_NS if g.is_cluster else g.namespace
        res, action = normalize(g.api_group, g.resource, g.verb, exec_via_get)
        key = resource_key(g.api_group, res)
        table[(ns, g.is_cluster)][key].add(action)
        if g.resource_names:
            restricted[(ns, g.is_cluster)][key].update(g.resource_names)
    out = []
    for (ns, is_cluster) in sorted(table, key=lambda k: (not k[1], k[0])):
        entry = {
            "namespace": ns,
            "resources": {k: sorted(v) for k, v in sorted(table[(ns, is_cluster)].items())},
            "is_cluster": is_cluster,
        }
        if restricted.get((ns, is_cluster)):
            entry["resource_names"] = {k: sorted(v) for k, v in sorted(restricted[(ns, is_cluster)].items())}
        out.append(entry)
    return out


def build_user_documents(result: EngineResult, analysis: Analysis, run_id: str, timestamp: str,
                         cluster: str, include_baseline: bool, exec_via_get: bool = False) -> list[dict]:
    docs = []
    for username in sorted(result.users):
        ua = result.users[username]
        u = ua.user
        non_baseline = [g for g in ua.grants if not is_baseline(g)]
        docs.append({
            "username": u.username,
            "groups": list(u.groups),
            "accesses": _accesses(ua, include_baseline, exec_via_get),
            "timestamp": timestamp,
            "run_id": run_id,
            "cluster": cluster,
            "first_name": u.first_name,
            "last_name": u.last_name,
            "record_id": u.record_id,
            "record_id_valid": u.record_id_valid,
            "source": {"id": u.source_id, "name": u.source_name},
            "effective_groups": list(ua.effective_groups),
            "has_access": bool(non_baseline),
            "non_resource_urls": {k: sorted(v) for k, v in sorted(ua.non_resource_urls.items())},
            "bindings": [
                {"binding_kind": b[0], "binding_namespace": b[1], "binding_name": b[2],
                 "role_kind": b[3], "role_name": b[4], "subject": b[5]}
                for b in sorted(ua.bindings)
            ],
            "risk": {
                "sensitive_permission_count": analysis.user_sensitive_counts.get(username, 0),
                "escalation_paths": analysis.user_findings.get(username, []),
            },
        })
    return docs
