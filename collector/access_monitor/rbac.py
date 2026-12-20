from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field

from .inventory import Inventory, User
from .kube import ClusterSnapshot, Discovery
from .verbs import SPECIAL_VERBS, STANDARD_VERBS, VIRTUAL_RESOURCES

IMPLICIT_AUTHENTICATED_GROUP = "system:authenticated"
SA_PREFIX = "system:serviceaccount:"
BOOTSTRAP_LABEL = "kubernetes.io/bootstrapping"


@dataclass(frozen=True)
class Grant:
    scope: str
    namespace: str
    api_group: str
    resource: str
    verb: str
    namespaced: bool | None
    resource_names: tuple[str, ...]
    binding_kind: str
    binding_name: str
    binding_namespace: str
    role_kind: str
    role_name: str
    subject: str
    wildcard_resources: bool
    wildcard_verbs: bool

    @property
    def is_cluster(self) -> bool:
        return self.scope == "cluster"


@dataclass
class UserAccess:
    user: User
    effective_groups: tuple[str, ...]
    grants: list[Grant] = field(default_factory=list)
    non_resource_urls: dict[str, set[str]] = field(default_factory=lambda: defaultdict(set))
    bindings: set[tuple[str, str, str, str, str, str]] = field(default_factory=set)


@dataclass(frozen=True)
class ResolvedResource:
    group: str
    resource: str
    namespaced: bool | None
    verbs: tuple[str, ...]


@dataclass
class EngineResult:
    users: dict[str, UserAccess]
    dangling_bindings: list[dict]
    unresolved_rules: list[dict]
    orphaned_subjects: list[dict] = field(default_factory=list)
    unmonitored_subjects: list[dict] = field(default_factory=list)


def effective_groups(user: User, include_implicit: bool) -> tuple[str, ...]:
    groups = list(user.groups)
    if include_implicit:
        groups.append(IMPLICIT_AUTHENTICATED_GROUP)
        if user.username.startswith(SA_PREFIX):
            parts = user.username[len(SA_PREFIX):].split(":")
            if len(parts) == 2:
                groups += ["system:serviceaccounts", f"system:serviceaccounts:{parts[0]}"]
    return tuple(dict.fromkeys(groups))


def subject_matches(subject: dict, username: str, groups: tuple[str, ...]) -> bool:
    kind = subject.get("kind")
    name = subject.get("name", "")
    if kind == "User":
        return name == username
    if kind == "Group":
        return name in groups
    if kind == "ServiceAccount":
        ns = subject.get("namespace", "")
        return bool(ns) and username == f"{SA_PREFIX}{ns}:{name}"
    return False


def _resource_matches(rule_resource: str, resource: str) -> bool:
    if rule_resource == "*":
        return True
    if rule_resource == resource:
        return True
    if rule_resource.endswith("/*"):
        return resource.startswith(rule_resource[:-1])
    if rule_resource.startswith("*/"):
        _, _, sub = resource.partition("/")
        return bool(sub) and sub == rule_resource[2:]
    return False


def _verbs_for(group: str, resource: str, discovered: tuple[str, ...] | None, rule_verbs: list[str],
               explicit: bool) -> tuple[str, ...]:
    special = set(SPECIAL_VERBS.get((group, resource), ()))
    supported = (set(discovered) if discovered is not None else set(STANDARD_VERBS)) | special
    if "*" in rule_verbs:
        return tuple(sorted(supported))
    if explicit:
        return tuple(sorted(set(rule_verbs)))
    return tuple(sorted(set(rule_verbs) & supported))


def expand_rule(rule: dict, disc: Discovery) -> tuple[list[ResolvedResource], bool]:
    groups = rule.get("apiGroups") or []
    resources = rule.get("resources") or []
    verbs = rule.get("verbs") or []
    if not groups or not resources or not verbs:
        return [], False
    target_groups = sorted(disc.groups) if "*" in groups else groups
    out: dict[tuple[str, str], ResolvedResource] = {}
    for group in target_groups:
        catalog = {r.name: r for r in disc.in_group(group)}
        for vg, vr in VIRTUAL_RESOURCES:
            if vg == group and vr not in catalog:
                catalog[vr] = None
        for rr in resources:
            matched = [name for name in catalog if _resource_matches(rr, name)]
            if not matched and "*" not in rr:
                matched = [rr]
            for name in matched:
                api_res = catalog.get(name)
                if api_res is not None:
                    namespaced = api_res.namespaced
                    discovered = api_res.verbs
                elif (group, name) in VIRTUAL_RESOURCES:
                    namespaced = VIRTUAL_RESOURCES[(group, name)]
                    discovered = ()
                else:
                    namespaced = None
                    discovered = None
                v = _verbs_for(group, name, discovered, verbs, explicit=(rr == name))
                if v:
                    out[(group, name)] = ResolvedResource(group, name, namespaced, v)
    return list(out.values()), bool(out)


class Engine:
    def __init__(self, snapshot: ClusterSnapshot, include_implicit_groups: bool = True):
        self.snap = snapshot
        self.include_implicit = include_implicit_groups
        self.roles = {(r["metadata"].get("namespace", ""), r["metadata"]["name"]): r for r in snapshot.roles}
        self.cluster_roles = {r["metadata"]["name"]: r for r in snapshot.cluster_roles}
        self._rule_cache: dict[int, tuple[list[ResolvedResource], bool]] = {}

    def _expand(self, rule: dict) -> tuple[list[ResolvedResource], bool]:
        key = id(rule)
        if key not in self._rule_cache:
            self._rule_cache[key] = expand_rule(rule, self.snap.discovery)
        return self._rule_cache[key]

    def _role_for(self, binding: dict, cluster_scoped: bool) -> dict | None:
        ref = binding.get("roleRef") or {}
        kind, name = ref.get("kind"), ref.get("name", "")
        if kind == "ClusterRole":
            return self.cluster_roles.get(name)
        if kind == "Role" and not cluster_scoped:
            return self.roles.get((binding["metadata"].get("namespace", ""), name))
        return None

    def resolve(self, inventory: Inventory) -> EngineResult:
        result = EngineResult(users={}, dangling_bindings=[], unresolved_rules=[])
        for user in inventory.users:
            result.users[user.username] = UserAccess(user, effective_groups(user, self.include_implicit))

        bindings = [(b, True) for b in self.snap.cluster_role_bindings] + [(b, False) for b in self.snap.role_bindings]
        self._audit_subjects(bindings, inventory, result)
        seen_dangling: set[tuple] = set()
        seen_unresolved: set[tuple] = set()

        for binding, cluster_scoped in bindings:
            subjects = binding.get("subjects") or []
            matched_users: list[tuple[UserAccess, str]] = []
            for ua in result.users.values():
                for s in subjects:
                    if subject_matches(s, ua.user.username, ua.effective_groups):
                        matched_users.append((ua, f"{s.get('kind')}:{s.get('name')}"))
                        break
            if not matched_users:
                continue
            meta = binding["metadata"]
            ref = binding.get("roleRef") or {}
            bkind = "ClusterRoleBinding" if cluster_scoped else "RoleBinding"
            bns = "" if cluster_scoped else meta.get("namespace", "")
            role = self._role_for(binding, cluster_scoped)
            if role is None:
                key = (bkind, bns, meta["name"])
                if key not in seen_dangling:
                    seen_dangling.add(key)
                    result.dangling_bindings.append({
                        "binding_kind": bkind, "binding_namespace": bns, "binding_name": meta["name"],
                        "role_kind": ref.get("kind"), "role_name": ref.get("name"),
                        "affected_users": sorted(u.user.username for u, _ in matched_users),
                    })
                continue
            for ua, subject in matched_users:
                ua.bindings.add((bkind, bns, meta["name"], ref.get("kind", ""), ref.get("name", ""), subject))
            for rule in role.get("rules") or []:
                urls = rule.get("nonResourceURLs") or []
                if urls:
                    if cluster_scoped:
                        for ua, _ in matched_users:
                            for url in urls:
                                ua.non_resource_urls[url].update(rule.get("verbs") or [])
                    continue
                resolved, ok = self._expand(rule)
                if not ok:
                    rkey = (ref.get("kind"), ref.get("name"), repr(rule))
                    if rkey not in seen_unresolved:
                        seen_unresolved.add(rkey)
                        result.unresolved_rules.append({"role_kind": ref.get("kind"), "role_name": ref.get("name"),
                                                        "rule": rule})
                wildcard_res = "*" in (rule.get("resources") or [])
                wildcard_verbs = "*" in (rule.get("verbs") or [])
                names = tuple(rule.get("resourceNames") or ())
                for rr in resolved:
                    if not cluster_scoped and rr.namespaced is False:
                        continue
                    for verb in rr.verbs:
                        for ua, subject in matched_users:
                            ua.grants.append(Grant(
                                scope="cluster" if cluster_scoped else "namespace",
                                namespace="" if cluster_scoped else bns,
                                api_group=rr.group,
                                resource=rr.resource,
                                verb=verb,
                                namespaced=rr.namespaced,
                                resource_names=names,
                                binding_kind=bkind,
                                binding_name=meta["name"],
                                binding_namespace=bns,
                                role_kind=ref.get("kind", ""),
                                role_name=ref.get("name", ""),
                                subject=subject,
                                wildcard_resources=wildcard_res,
                                wildcard_verbs=wildcard_verbs,
                            ))
        return result

    def _audit_subjects(self, bindings: list[tuple[dict, bool]], inventory: Inventory, result: EngineResult) -> None:
        known_sas = self.snap.service_accounts
        namespaces = set(self.snap.namespaces)
        usernames = {u.username for u in inventory.users}
        groups = {g for u in inventory.users for g in u.groups}
        for binding, cluster_scoped in bindings:
            meta = binding["metadata"]
            ref = binding.get("roleRef") or {}
            where = {
                "binding_kind": "ClusterRoleBinding" if cluster_scoped else "RoleBinding",
                "binding_namespace": "" if cluster_scoped else meta.get("namespace", ""),
                "binding_name": meta["name"],
                "role_kind": ref.get("kind", ""),
                "role_name": ref.get("name", ""),
                "origin": "bootstrap" if (meta.get("labels") or {}).get(BOOTSTRAP_LABEL) == "rbac-defaults"
                else "custom",
            }
            for s in binding.get("subjects") or []:
                kind, name = s.get("kind", ""), s.get("name", "")
                if kind == "ServiceAccount":
                    ns = s.get("namespace", "")
                    if known_sas is None:
                        continue
                    if ns not in namespaces:
                        reason = "namespace_missing"
                    elif (ns, name) not in known_sas:
                        reason = "service_account_missing"
                    else:
                        continue
                    result.orphaned_subjects.append({**where, "subject_kind": kind, "subject_name": name,
                                                     "subject_namespace": ns, "reason": reason})
                elif name.startswith("system:"):
                    continue
                elif (kind == "User" and name not in usernames) or (kind == "Group" and name not in groups):
                    result.unmonitored_subjects.append({**where, "subject_kind": kind, "subject_name": name})
