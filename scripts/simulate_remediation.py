from __future__ import annotations

import argparse
import json
import sys
from dataclasses import replace
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "collector"))

from access_monitor import inventory as inv
from access_monitor.kube import ClusterSnapshot, ReadOnlyKubeClient
from access_monitor.rbac import Engine
from access_monitor.sensitivity import analyze, load_policy

KINDS = {
    "ClusterRole": "cluster_roles",
    "Role": "roles",
    "ClusterRoleBinding": "cluster_role_bindings",
    "RoleBinding": "role_bindings",
}
DEFAULT_DELETIONS = (
    "ClusterRoleBinding/amirhossein-rezvani",
    "ClusterRoleBinding/access-collector-binding",
    "ClusterRole/access-collector-role",
)


def _key(obj: dict) -> tuple[str, str]:
    meta = obj["metadata"]
    return meta.get("namespace", ""), meta["name"]


def _parse_ref(ref: str) -> tuple[str, tuple[str, str]]:
    kind, _, rest = ref.partition("/")
    ns, _, name = rest.rpartition("/")
    if kind not in KINDS or not name:
        raise SystemExit(f"cannot delete {ref!r}: expected Kind/name or Kind/namespace/name")
    return KINDS[kind], (ns, name)


def apply_offline(snap: ClusterSnapshot, manifests: list[dict], deletions: list[str]) -> ClusterSnapshot:
    lists = {attr: list(getattr(snap, attr)) for attr in KINDS.values()}
    for ref in deletions:
        attr, key = _parse_ref(ref)
        lists[attr] = [o for o in lists[attr] if _key(o) != key]
    for doc in manifests:
        attr = KINDS.get(doc.get("kind", ""))
        if attr is None:
            continue
        lists[attr] = [o for o in lists[attr] if _key(o) != _key(doc)] + [doc]
    return replace(snap, **lists)


def summarize(snap: ClusterSnapshot, inventory: inv.Inventory, policy) -> dict:
    result = Engine(snap).resolve(inventory)
    analysis = analyze(result.users, policy)
    return {
        "escalation_paths": {k: sorted(v) for k, v in sorted(analysis.path_users.items()) if v},
        "sensitive_permissions": dict(sorted(analysis.user_sensitive_counts.items())),
        "cluster_wide_secret_readers": sorted(analysis.cluster_counts.get(("secrets", "read"), set())),
        "orphaned_subjects": [f"{o['binding_name']} -> {o['subject_namespace']}/{o['subject_name']}"
                              for o in result.orphaned_subjects if o["origin"] == "custom"],
        "orphaned_bootstrap_subjects": sum(1 for o in result.orphaned_subjects if o["origin"] == "bootstrap"),
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="Show the effect of an RBAC manifest without applying it")
    ap.add_argument("--kubeconfig", default=str(ROOT / "secrets" / "kubeconfig"))
    ap.add_argument("--manifest", default=str(ROOT / "deploy" / "k8s" / "remediation.yaml"))
    ap.add_argument("--input", default=str(ROOT / "config" / "input.json"))
    ap.add_argument("--policy", default=str(ROOT / "config" / "sensitivity.yaml"))
    ap.add_argument("--delete", action="append", help="Kind/name or Kind/namespace/name removed before comparing")
    args = ap.parse_args()

    with open(args.manifest, "r", encoding="utf-8") as fh:
        manifests = [d for d in yaml.safe_load_all(fh) if d]
    deletions = args.delete if args.delete is not None else list(DEFAULT_DELETIONS)
    inventory = inv.load(args.input)
    policy = load_policy(args.policy)

    kube = ReadOnlyKubeClient(args.kubeconfig)
    try:
        before = kube.snapshot()
    finally:
        kube.close()
    after = apply_offline(before, manifests, deletions)

    print(json.dumps({
        "manifest": Path(args.manifest).name,
        "deleted": deletions,
        "before": summarize(before, inventory, policy),
        "after": summarize(after, inventory, policy),
    }, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
