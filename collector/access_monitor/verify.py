from __future__ import annotations

import json
import logging
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass

from . import inventory as inv
from .kube import ReadOnlyKubeClient
from .rbac import Engine, UserAccess
from .settings import Settings
from .verbs import SPECIAL_VERBS, VIRTUAL_RESOURCES

log = logging.getLogger("access_monitor.verify")

PROBE_RESOURCES = (
    ("", "secrets"), ("", "pods"), ("", "pods/exec"), ("", "pods/log"), ("", "configmaps"),
    ("", "nodes"), ("", "namespaces"), ("", "serviceaccounts"), ("", "serviceaccounts/token"),
    ("apps", "deployments"), ("rbac.authorization.k8s.io", "clusterroles"),
    ("rbac.authorization.k8s.io", "rolebindings"), ("", "users"),
)
PROBE_VERBS = ("get", "list", "watch", "create", "update", "patch", "delete", "escalate", "bind", "impersonate")


@dataclass(frozen=True)
class Probe:
    username: str
    namespace: str
    group: str
    resource: str
    verb: str


def engine_allows(ua: UserAccess, p: Probe) -> bool:
    for g in ua.grants:
        if g.resource_names or g.api_group != p.group or g.resource != p.resource or g.verb != p.verb:
            continue
        if g.is_cluster:
            return True
        if p.namespace and g.namespace == p.namespace:
            return True
    return False


def _probes(ua: UserAccess, namespaces: list[str], cluster_scoped: set[tuple[str, str]]) -> set[Probe]:
    out: set[Probe] = set()
    name = ua.user.username
    for g in ua.grants:
        if g.resource_names:
            continue
        if g.is_cluster:
            ns = "" if g.namespaced is False else "kube-system"
        else:
            ns = g.namespace
        out.add(Probe(name, ns, g.api_group, g.resource, g.verb))
    for group, res in PROBE_RESOURCES:
        for verb in PROBE_VERBS:
            if (group, res) in cluster_scoped or res in ("users",):
                out.add(Probe(name, "", group, res, verb))
            else:
                for ns in namespaces:
                    out.add(Probe(name, ns, group, res, verb))
    return out


def run(settings: Settings, workers: int = 8) -> int:
    inventory = inv.load(settings.input_path)
    kube = ReadOnlyKubeClient(settings.kubeconfig, settings.kube_context, settings.request_timeout,
                              allow_access_review=True)
    try:
        snapshot = kube.snapshot()
        result = Engine(snapshot, settings.include_implicit_groups).resolve(inventory)
        cluster_scoped = {k for k, r in snapshot.discovery.resources.items() if not r.namespaced}
        probes: list[tuple[UserAccess, Probe]] = []
        for ua in result.users.values():
            for p in _probes(ua, snapshot.namespaces, cluster_scoped):
                probes.append((ua, p))

        def check(item):
            ua, p = item
            base, _, sub = p.resource.partition("/")
            allowed = kube.subject_access_review(p.username, list(ua.effective_groups), p.verb, p.group, base,
                                                 p.namespace, sub)
            return p, allowed, engine_allows(ua, p)

        with ThreadPoolExecutor(max_workers=workers) as pool:
            results = list(pool.map(check, probes))
    finally:
        kube.close()

    supported: dict[tuple[str, str], set[str]] = {}
    for (group, res), api_res in snapshot.discovery.resources.items():
        supported[(group, res)] = set(api_res.verbs) | set(SPECIAL_VERBS.get((group, res), ()))
    for (group, res) in VIRTUAL_RESOURCES:
        supported.setdefault((group, res), set(SPECIAL_VERBS.get((group, res), ())))

    def meaningful(p: Probe) -> bool:
        verbs = supported.get((p.group, p.resource))
        return verbs is None or p.verb in verbs

    real = [(p, a, e) for p, a, e in results if a != e and meaningful(p)]
    pruned = [(p, a, e) for p, a, e in results if a != e and not meaningful(p)]
    summary = {
        "probes": len(results),
        "allowed_by_apiserver": sum(1 for _, a, _ in results if a),
        "allowed_by_engine": sum(1 for _, _, e in results if e),
        "agreements": sum(1 for _, a, e in results if a == e),
        "engine_over_reports": sum(1 for _, a, e in real if e and not a),
        "engine_under_reports": sum(1 for _, a, e in real if a and not e),
        "unsupported_verb_differences": len(pruned),
        "unsupported_verb_breakdown": dict(sorted(Counter(f"{p.resource}:{p.verb}" for p, _, _ in pruned).items())),
        "real_mismatches": [{"probe": p.__dict__, "apiserver": a, "engine": e} for p, a, e in real[:100]],
    }
    print(json.dumps(summary, indent=2))
    return 0 if not real else 1
