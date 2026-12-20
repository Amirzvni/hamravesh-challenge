from pathlib import Path

import pytest
from prometheus_client import CollectorRegistry, generate_latest

from access_monitor import inventory as inv
from access_monitor.kube import ForbiddenRequest, ReadOnlyKubeClient
from access_monitor.metrics import AccessCollector
from access_monitor.rbac import Engine
from access_monitor.sensitivity import analyze, load_policy

from .fixtures import binding, group, inventory_doc, role, snapshot

POLICY = load_policy(Path(__file__).resolve().parents[2] / "config" / "sensitivity.yaml")


def scrape(c: AccessCollector) -> str:
    reg = CollectorRegistry(auto_describe=False)
    reg.register(c)
    return generate_latest(reg).decode()


def analysis_for(snap, users):
    r = Engine(snap, False).resolve(inv.parse(inventory_doc(users)))
    return analyze(r.users, POLICY)


SRE = role("sre", [{"apiGroups": [""], "resources": ["secrets", "pods"], "verbs": ["get", "delete"]}])
SRE_BINDING = binding("sre", "ClusterRole", "sre", [group("sre-production")])
DUP_BINDING = binding("sre-dup", "ClusterRole", "sre", [group("devops")])


def test_cluster_grants_count_for_sensitive_namespaces_and_users_are_deduplicated():
    a = analysis_for(snapshot(cluster_roles=[SRE], cluster_role_bindings=[SRE_BINDING, DUP_BINDING]),
                     [("ali", ["sre-production", "devops"]), ("reza", ["sre-production"])])
    assert a.namespace_counts[("kube-system", "read", "secrets")] == {"ali", "reza"}
    assert a.namespace_counts[("default", "delete", "pods")] == {"ali", "reza"}
    assert a.cluster_counts[("secrets", "read")] == {"ali", "reza"}
    assert a.path_users["cluster_secrets_read"] == {"ali", "reza"}


def test_namespace_grant_outside_sensitive_namespaces_is_not_counted():
    r = role("dev", [{"apiGroups": [""], "resources": ["secrets"], "verbs": ["get"]}], "dev-ns")
    a = analysis_for(snapshot(roles=[r], role_bindings=[binding("b", "Role", "dev", [group("dev")], "dev-ns")]),
                     [("neda", ["dev"])])
    assert a.namespace_counts == {}
    assert a.cluster_counts == {}


def test_stale_series_disappear_and_failure_keeps_last_good_state():
    c = AccessCollector("test")
    a1 = analysis_for(snapshot(cluster_roles=[SRE], cluster_role_bindings=[SRE_BINDING]), [("ali", ["sre-production"])])
    c.publish(a1, POLICY, 1, 0, {}, 0, 0, 0, 1000.0, 1.0)
    out = scrape(c)
    assert 'k8s_cluster_wide_sensitive_access_users_count{resource="secrets",verb="read"} 1.0' in out

    a2 = analysis_for(snapshot(), [("ali", ["sre-production"])])
    c.publish(a2, POLICY, 1, 1, {}, 0, 0, 0, 2000.0, 1.0)
    out = scrape(c)
    assert 'resource="secrets"' not in out

    c.publish(a1, POLICY, 1, 0, {}, 0, 0, 0, 3000.0, 1.0)
    c.fail(4000.0, 1.0, "unauthorized")
    out = scrape(c)
    assert 'k8s_access_collector_up{cluster="test",last_error="unauthorized"} 0.0' in out
    assert 'k8s_cluster_wide_sensitive_access_users_count{resource="secrets",verb="read"} 1.0' in out
    assert "k8s_access_collector_last_success_timestamp_seconds{cluster=\"test\"} 3000.0" in out


def test_orphaned_and_unmonitored_subjects_are_exported():
    c = AccessCollector("test")
    where = {"binding_kind": "ClusterRoleBinding", "binding_namespace": "", "binding_name": "b", "role_name": "r"}
    orphan = {**where, "subject_namespace": "kube-system", "subject_name": "gone", "reason": "service_account_missing",
              "origin": "custom"}
    other = {**where, "subject_kind": "User", "subject_name": "sys-admin-user"}
    c.publish(analysis_for(snapshot(), []), POLICY, 0, 0, {}, 0, 0, 0, 1.0, 1.0, [orphan, orphan], [other])
    out = scrape(c)
    assert out.count("k8s_rbac_orphaned_subject_binding{") == 1
    assert 'subject="gone"' in out and 'reason="service_account_missing"' in out
    assert 'k8s_rbac_unmonitored_subject_binding{binding="b",binding_kind="ClusterRoleBinding"' in out
    assert 'subject="sys-admin-user",subject_kind="User"} 1.0' in out


def test_no_access_metrics_before_first_success():
    c = AccessCollector("test")
    c.fail(1.0, 1.0, "unauthorized")
    out = scrape(c)
    assert "k8s_namespace_sensitive_access_users_count" not in out


class _Stub(ReadOnlyKubeClient):
    def __init__(self, allow_sar=False):
        self._allow_sar = allow_sar


@pytest.mark.parametrize("method,path", [
    ("GET", "/api/v1/secrets"),
    ("GET", "/api/v1/namespaces/kube-system/secrets"),
    ("DELETE", "/apis/rbac.authorization.k8s.io/v1/clusterroles"),
    ("POST", "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings"),
    ("GET", "/api/v1/namespaces/default/pods/x/exec"),
    ("GET", "/api/v1/namespaces/kube-system/serviceaccounts/default/token"),
    ("POST", "/apis/authorization.k8s.io/v1/subjectaccessreviews"),
    ("GET", "/apis/rbac.authorization.k8s.io/v1/clusterroles/../../../api/v1/secrets"),
])
def test_guard_blocks_everything_outside_the_allowlist(method, path):
    with pytest.raises(ForbiddenRequest):
        _Stub()._check(method, path)


def test_guard_allows_rbac_reads_and_sar_only_when_enabled():
    _Stub()._check("GET", "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings")
    _Stub()._check("GET", "/apis/apps/v1")
    _Stub()._check("GET", "/api/v1/serviceaccounts")
    _Stub(allow_sar=True)._check("POST", "/apis/authorization.k8s.io/v1/subjectaccessreviews")


def test_insecure_kubeconfig_is_refused(tmp_path):
    cfg = tmp_path / "kc"
    cfg.write_text(
        "apiVersion: v1\nkind: Config\ncurrent-context: c\n"
        "clusters: [{name: c, cluster: {server: 'https://127.0.0.1:1', insecure-skip-tls-verify: true}}]\n"
        "users: [{name: u, user: {token: abc}}]\ncontexts: [{name: c, context: {cluster: c, user: u}}]\n"
    )
    with pytest.raises(ForbiddenRequest):
        ReadOnlyKubeClient(str(cfg))
