from __future__ import annotations

from access_monitor.kube import APIResource, ClusterSnapshot, Discovery

CORE = [
    ("pods", True, ("create", "delete", "deletecollection", "get", "list", "patch", "update", "watch")),
    ("pods/exec", True, ("create", "get")),
    ("pods/log", True, ("get",)),
    ("secrets", True, ("create", "delete", "deletecollection", "get", "list", "patch", "update", "watch")),
    ("configmaps", True, ("create", "delete", "deletecollection", "get", "list", "patch", "update", "watch")),
    ("serviceaccounts", True, ("create", "delete", "get", "list", "patch", "update", "watch")),
    ("serviceaccounts/token", True, ("create",)),
    ("nodes", False, ("create", "delete", "get", "list", "patch", "update", "watch")),
    ("nodes/proxy", False, ("create", "delete", "get", "patch", "update")),
    ("namespaces", False, ("create", "delete", "get", "list", "patch", "update", "watch")),
]
RBAC = [
    ("roles", True), ("rolebindings", True), ("clusterroles", False), ("clusterrolebindings", False),
]
STD = ("create", "delete", "deletecollection", "get", "list", "patch", "update", "watch")


def discovery() -> Discovery:
    d = Discovery()
    for name, ns, verbs in CORE:
        d.add(APIResource("", "v1", name, ns, verbs))
    for name, ns in RBAC:
        d.add(APIResource("rbac.authorization.k8s.io", "v1", name, ns, STD))
    d.add(APIResource("apps", "v1", "deployments", True, STD))
    return d


def role(name, rules, namespace=None):
    meta = {"name": name}
    if namespace:
        meta["namespace"] = namespace
    return {"metadata": meta, "rules": rules}


def binding(name, role_kind, role_name, subjects, namespace=None):
    meta = {"name": name}
    if namespace:
        meta["namespace"] = namespace
    return {"metadata": meta, "roleRef": {"kind": role_kind, "name": role_name,
                                          "apiGroup": "rbac.authorization.k8s.io"}, "subjects": subjects}


def group(name):
    return {"kind": "Group", "name": name, "apiGroup": "rbac.authorization.k8s.io"}


def user(name):
    return {"kind": "User", "name": name, "apiGroup": "rbac.authorization.k8s.io"}


def snapshot(roles=(), role_bindings=(), cluster_roles=(), cluster_role_bindings=(), namespaces=None,
             service_accounts=None):
    return ClusterSnapshot(
        namespaces=namespaces or ["default", "dev-ns", "kube-system", "qa-ns"],
        roles=list(roles), role_bindings=list(role_bindings),
        cluster_roles=list(cluster_roles), cluster_role_bindings=list(cluster_role_bindings),
        discovery=discovery(), resource_versions={},
        service_accounts=None if service_accounts is None else frozenset(service_accounts),
    )


def inventory_doc(users):
    import base64
    import json
    src = base64.b64encode(json.dumps({"source": "AD", "rows_affected": len(users)}).encode()).decode()
    internals = {}
    for i, (username, groups) in enumerate(users):
        internals[f"00000000-0000-4000-8000-{i:012d}"] = {
            "source": "11111111-1111-4111-8111-111111111111", "username": username, "groups": groups,
            "first_name": "F", "last_name": "L",
        }
    return {"metadata": {"version": "v1"},
            "data": [{"configs": [{"id": "11111111-1111-4111-8111-111111111111", "data": src}],
                      "internals": internals}]}
