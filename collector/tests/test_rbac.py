from pathlib import Path

from access_monitor import inventory as inv
from access_monitor.rbac import Engine
from access_monitor.report import build_user_documents
from access_monitor.sensitivity import analyze, load_policy

from .fixtures import binding, group, inventory_doc, role, snapshot, user

POLICY = Path(__file__).resolve().parents[2] / "config" / "sensitivity.yaml"


def resolve(snap, users, implicit=True):
    i = inv.parse(inventory_doc(users))
    return Engine(snap, implicit).resolve(i)


def perms(ua):
    return {(g.scope, g.namespace, g.api_group, g.resource, g.verb) for g in ua.grants}


def test_users_outside_inventory_are_ignored():
    snap = snapshot(
        roles=[role("admin", [{"apiGroups": ["*"], "resources": ["*"], "verbs": ["*"]}], "kube-system")],
        role_bindings=[binding("b", "Role", "admin", [user("sys-admin-user")], "kube-system")],
    )
    r = resolve(snap, [("alice", ["dev"])], implicit=False)
    assert list(r.users) == ["alice"]
    assert r.users["alice"].grants == []


def test_rolebinding_to_clusterrole_is_namespace_scoped_and_drops_cluster_resources():
    snap = snapshot(
        cluster_roles=[role("edit", [{"apiGroups": [""], "resources": ["secrets", "nodes"], "verbs": ["get"]}])],
        role_bindings=[binding("b", "ClusterRole", "edit", [group("dev")], "dev-ns")],
    )
    p = perms(resolve(snap, [("alice", ["dev"])], implicit=False).users["alice"])
    assert p == {("namespace", "dev-ns", "", "secrets", "get")}


def test_wildcard_readonly_includes_secrets_and_drops_unsupported_verbs():
    snap = snapshot(
        cluster_roles=[role("ro", [{"apiGroups": ["*"], "resources": ["*"], "verbs": ["get", "list", "watch"]}])],
        cluster_role_bindings=[binding("b", "ClusterRole", "ro", [group("cluster-readonly")])],
    )
    p = perms(resolve(snap, [("sara", ["cluster-readonly"])], implicit=False).users["sara"])
    assert ("cluster", "", "", "secrets", "list") in p
    assert ("cluster", "", "", "pods/exec", "get") in p
    assert ("cluster", "", "", "pods/exec", "list") not in p
    assert ("cluster", "", "", "serviceaccounts/token", "get") not in p


def test_star_verbs_on_clusterroles_include_escalate_and_bind():
    snap = snapshot(
        cluster_roles=[role("rbac", [{"apiGroups": ["rbac.authorization.k8s.io"], "resources": ["clusterroles"],
                                      "verbs": ["*"]}])],
        cluster_role_bindings=[binding("b", "ClusterRole", "rbac", [user("bob")])],
    )
    verbs = {g.verb for g in resolve(snap, [("bob", [])], implicit=False).users["bob"].grants}
    assert {"escalate", "bind"} <= verbs


def test_star_on_pods_does_not_grant_exec_subresource():
    snap = snapshot(
        roles=[role("dev", [{"apiGroups": [""], "resources": ["pods"], "verbs": ["*"]}], "dev-ns")],
        role_bindings=[binding("b", "Role", "dev", [group("dev")], "dev-ns")],
    )
    res = {g.resource for g in resolve(snap, [("alice", ["dev"])], implicit=False).users["alice"].grants}
    assert res == {"pods"}


def test_subresource_wildcard_patterns():
    snap = snapshot(
        roles=[role("r", [{"apiGroups": [""], "resources": ["pods/*"], "verbs": ["create"]}], "dev-ns")],
        role_bindings=[binding("b", "Role", "r", [group("dev")], "dev-ns")],
    )
    res = {g.resource for g in resolve(snap, [("alice", ["dev"])], implicit=False).users["alice"].grants}
    assert res == {"pods/exec"}


def test_custom_binding_to_system_authenticated_is_reported():
    snap = snapshot(
        cluster_roles=[role("leak", [{"apiGroups": [""], "resources": ["secrets"], "verbs": ["get"]}])],
        cluster_role_bindings=[binding("oops", "ClusterRole", "leak", [group("system:authenticated")])],
    )
    r = resolve(snap, [("alice", [])])
    assert ("cluster", "", "", "secrets", "get") in perms(r.users["alice"])
    docs = build_user_documents(r, analyze(r.users, load_policy(POLICY)), "rid", "ts", "c", False)
    assert docs[0]["has_access"] is True
    assert "secrets" in docs[0]["accesses"][0]["resources"]


def test_implicit_group_can_be_disabled():
    snap = snapshot(
        cluster_roles=[role("leak", [{"apiGroups": [""], "resources": ["secrets"], "verbs": ["get"]}])],
        cluster_role_bindings=[binding("oops", "ClusterRole", "leak", [group("system:authenticated")])],
    )
    assert resolve(snap, [("alice", [])], implicit=False).users["alice"].grants == []


def test_dangling_binding_grants_nothing_and_is_reported():
    snap = snapshot(role_bindings=[binding("b", "Role", "missing", [group("dev")], "dev-ns")])
    r = resolve(snap, [("alice", ["dev"])], implicit=False)
    assert r.users["alice"].grants == []
    assert r.dangling_bindings[0]["affected_users"] == ["alice"]


def test_clusterrolebinding_cannot_reference_role():
    snap = snapshot(
        roles=[role("r", [{"apiGroups": [""], "resources": ["pods"], "verbs": ["get"]}], "default")],
        cluster_role_bindings=[binding("b", "Role", "r", [group("dev")])],
    )
    r = resolve(snap, [("alice", ["dev"])], implicit=False)
    assert r.users["alice"].grants == []


def test_resource_names_are_preserved():
    snap = snapshot(
        roles=[role("r", [{"apiGroups": [""], "resources": ["secrets"], "resourceNames": ["db"], "verbs": ["get"]}],
                    "default")],
        role_bindings=[binding("b", "Role", "r", [group("dev")], "default")],
    )
    r = resolve(snap, [("alice", ["dev"])], implicit=False)
    docs = build_user_documents(r, analyze(r.users, load_policy(POLICY)), "rid", "ts", "c", False)
    assert docs[0]["accesses"][0]["resource_names"] == {"secrets": ["db"]}


def test_subject_names_are_case_sensitive():
    snap = snapshot(
        cluster_roles=[role("ro", [{"apiGroups": [""], "resources": ["secrets"], "verbs": ["get"]}])],
        cluster_role_bindings=[binding("b", "ClusterRole", "ro", [user("Alice")])],
    )
    assert resolve(snap, [("alice", [])], implicit=False).users["alice"].grants == []


def test_service_account_subject_requires_namespace_match():
    snap = snapshot(
        cluster_roles=[role("ro", [{"apiGroups": [""], "resources": ["secrets"], "verbs": ["get"]}])],
        cluster_role_bindings=[binding("b", "ClusterRole", "ro",
                                       [{"kind": "ServiceAccount", "name": "bot", "namespace": "ci"}])],
    )
    r = resolve(snap, [("system:serviceaccount:ci:bot", []), ("system:serviceaccount:other:bot", [])], implicit=False)
    assert r.users["system:serviceaccount:ci:bot"].grants
    assert not r.users["system:serviceaccount:other:bot"].grants


def test_non_resource_urls_only_from_cluster_role_bindings():
    cr = role("nr", [{"nonResourceURLs": ["/metrics"], "verbs": ["get"]}])
    snap = snapshot(cluster_roles=[cr],
                    cluster_role_bindings=[binding("b1", "ClusterRole", "nr", [group("a")])],
                    role_bindings=[binding("b2", "ClusterRole", "nr", [group("b")], "default")])
    r = resolve(snap, [("x", ["a"]), ("y", ["b"])], implicit=False)
    assert dict(r.users["x"].non_resource_urls) == {"/metrics": {"get"}}
    assert dict(r.users["y"].non_resource_urls) == {}


def _exec_snapshot(verbs):
    return snapshot(
        cluster_roles=[role("ro", [{"apiGroups": [""], "resources": ["pods/exec"], "verbs": verbs}])],
        cluster_role_bindings=[binding("b", "ClusterRole", "ro", [group("g")])],
    )


def test_get_on_exec_is_not_exec_unless_legacy_mode():
    from dataclasses import replace
    policy = load_policy(POLICY)
    r = resolve(_exec_snapshot(["get"]), [("sara", ["g"])], implicit=False)
    assert analyze(r.users, policy).path_users["pod_exec"] == set()
    docs = build_user_documents(r, analyze(r.users, policy), "rid", "ts", "c", False)
    assert docs[0]["accesses"][0]["resources"] == {"pods/exec": ["read"]}
    legacy = replace(policy, exec_via_get=True)
    assert analyze(r.users, legacy).path_users["pod_exec"] == {"sara"}


def test_create_on_exec_is_exec():
    r = resolve(_exec_snapshot(["create"]), [("sara", ["g"])], implicit=False)
    assert analyze(r.users, load_policy(POLICY)).path_users["pod_exec"] == {"sara"}


def test_bindings_to_missing_service_accounts_are_reported():
    sa = {"kind": "ServiceAccount", "name": "collector", "namespace": "kube-system"}
    gone_ns = {"kind": "ServiceAccount", "name": "bot", "namespace": "deleted-ns"}
    present = {"kind": "ServiceAccount", "name": "default", "namespace": "kube-system"}
    snap = snapshot(
        cluster_roles=[role("ro", [{"apiGroups": [""], "resources": ["pods"], "verbs": ["get"]}])],
        cluster_role_bindings=[binding("b", "ClusterRole", "ro", [sa, gone_ns, present])],
        service_accounts={("kube-system", "default")},
    )
    r = resolve(snap, [("alice", [])], implicit=False)
    assert sorted((o["subject_name"], o["reason"]) for o in r.orphaned_subjects) == [
        ("bot", "namespace_missing"), ("collector", "service_account_missing")]
    assert {o["origin"] for o in r.orphaned_subjects} == {"custom"}


def test_orphans_from_kubernetes_defaults_are_marked_bootstrap():
    b = binding("system:controller:route-controller", "ClusterRole", "ro",
                [{"kind": "ServiceAccount", "name": "route-controller", "namespace": "kube-system"}])
    b["metadata"]["labels"] = {"kubernetes.io/bootstrapping": "rbac-defaults"}
    snap = snapshot(cluster_roles=[role("ro", [{"apiGroups": [""], "resources": ["pods"], "verbs": ["get"]}])],
                    cluster_role_bindings=[b], service_accounts=set())
    assert [o["origin"] for o in resolve(snap, [("alice", [])], implicit=False).orphaned_subjects] == ["bootstrap"]


def test_orphan_check_is_skipped_without_service_account_list():
    sa = {"kind": "ServiceAccount", "name": "collector", "namespace": "kube-system"}
    snap = snapshot(
        cluster_roles=[role("ro", [{"apiGroups": [""], "resources": ["pods"], "verbs": ["get"]}])],
        cluster_role_bindings=[binding("b", "ClusterRole", "ro", [sa])],
    )
    assert resolve(snap, [("alice", [])], implicit=False).orphaned_subjects == []


def test_subjects_outside_inventory_are_listed_but_system_ones_are_not():
    snap = snapshot(
        roles=[role("admin", [{"apiGroups": ["*"], "resources": ["*"], "verbs": ["*"]}], "kube-system")],
        role_bindings=[binding("b", "Role", "admin",
                               [user("sys-admin-user"), user("alice"), group("dev"), group("ops"),
                                group("system:nodes"), user("system:kube-scheduler")], "kube-system")],
    )
    r = resolve(snap, [("alice", ["dev"])], implicit=False)
    assert sorted((o["subject_kind"], o["subject_name"]) for o in r.unmonitored_subjects) == [
        ("Group", "ops"), ("User", "sys-admin-user")]
