from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path

import yaml

from .rbac import Grant, UserAccess
from .verbs import normalize

BUILTIN_GROUP_SUFFIX = ".k8s.io"
BUILTIN_GROUPS = {"", "apps", "batch", "policy", "autoscaling", "extensions"}
SCOPES = {"cluster", "sensitive_namespace", "any"}


@dataclass(frozen=True)
class EscalationPath:
    name: str
    description: str
    scope: str
    resources: frozenset[str]
    verbs: frozenset[str]

    @property
    def full_wildcard(self) -> bool:
        return self.resources == frozenset({"*"}) and self.verbs == frozenset({"*"})


@dataclass(frozen=True)
class Policy:
    sensitive_namespaces: tuple[str, ...]
    namespace_resources: frozenset[str]
    cluster_resources: frozenset[str]
    count_restricted: bool
    exec_via_get: bool
    paths: tuple[EscalationPath, ...]


def load_policy(path: str | Path) -> Policy:
    with open(path, "r", encoding="utf-8") as fh:
        doc = yaml.safe_load(fh) or {}
    paths = []
    for name, spec in (doc.get("escalation_paths") or {}).items():
        scope = spec.get("scope", "any")
        if scope not in SCOPES:
            raise ValueError(f"escalation path {name}: unknown scope {scope}")
        paths.append(EscalationPath(name, spec.get("description", ""), scope,
                                    frozenset(spec.get("resources") or []), frozenset(spec.get("verbs") or [])))
    return Policy(
        sensitive_namespaces=tuple(doc.get("sensitive_namespaces") or []),
        namespace_resources=frozenset(doc.get("namespace_sensitive_resources") or []),
        cluster_resources=frozenset(doc.get("cluster_sensitive_resources") or []),
        count_restricted=bool(doc.get("count_resource_name_restricted_grants", True)),
        exec_via_get=bool(doc.get("exec_authorized_by_get", False)),
        paths=tuple(paths),
    )


def is_builtin_group(group: str) -> bool:
    return group in BUILTIN_GROUPS or group.endswith(BUILTIN_GROUP_SUFFIX)


def label_for(grant: Grant, exec_via_get: bool = False) -> tuple[str, str] | None:
    if not is_builtin_group(grant.api_group):
        return None
    return normalize(grant.api_group, grant.resource, grant.verb, exec_via_get)


def applies_to_namespace(grant: Grant, namespace: str) -> bool:
    if grant.is_cluster:
        return grant.namespaced is not False
    return grant.namespace == namespace


@dataclass
class Analysis:
    namespace_counts: dict[tuple[str, str, str], set[str]]
    cluster_counts: dict[tuple[str, str], set[str]]
    path_users: dict[str, set[str]]
    user_findings: dict[str, list[dict]]
    user_sensitive_counts: dict[str, int]


def analyze(users: dict[str, UserAccess], policy: Policy) -> Analysis:
    ns_counts: dict[tuple[str, str, str], set[str]] = defaultdict(set)
    cl_counts: dict[tuple[str, str], set[str]] = defaultdict(set)
    path_users: dict[str, set[str]] = {p.name: set() for p in policy.paths}
    findings: dict[str, list[dict]] = {}
    sensitive_counts: dict[str, int] = {}
    sensitive_ns = set(policy.sensitive_namespaces)

    for username, ua in users.items():
        user_paths: dict[str, dict] = {}
        tuples: set[tuple[str, str, str]] = set()
        for g in ua.grants:
            if g.resource_names and not policy.count_restricted:
                continue
            lab = label_for(g, policy.exec_via_get)
            if lab is None:
                continue
            res, action = lab
            for ns in policy.sensitive_namespaces:
                if res in policy.namespace_resources and applies_to_namespace(g, ns):
                    ns_counts[(ns, action, res)].add(username)
                    tuples.add((ns, res, action))
            if g.is_cluster and res in policy.cluster_resources:
                cl_counts[(res, action)].add(username)
                tuples.add(("*", res, action))
            for p in policy.paths:
                if not _path_matches(p, g, res, action, sensitive_ns):
                    continue
                path_users[p.name].add(username)
                entry = user_paths.setdefault(p.name, {
                    "path": p.name, "description": p.description, "evidence": set(),
                })
                where = "cluster" if g.is_cluster else g.namespace
                entry["evidence"].add(f"{g.binding_kind}/{g.binding_namespace + '/' if g.binding_namespace else ''}"
                                      f"{g.binding_name} -> {g.role_kind}/{g.role_name} via {g.subject} @ {where}")
        findings[username] = [
            {**v, "evidence": sorted(v["evidence"])} for _, v in sorted(user_paths.items())
        ]
        sensitive_counts[username] = len(tuples)
    return Analysis(dict(ns_counts), dict(cl_counts), path_users, findings, sensitive_counts)


def _path_matches(p: EscalationPath, g: Grant, res: str, action: str, sensitive_ns: set[str]) -> bool:
    if p.scope == "cluster" and not g.is_cluster:
        return False
    if p.scope == "sensitive_namespace" and not (g.is_cluster or g.namespace in sensitive_ns):
        return False
    if p.full_wildcard:
        return g.wildcard_resources and g.wildcard_verbs
    return res in p.resources and action in p.verbs
