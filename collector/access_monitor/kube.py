from __future__ import annotations

import json
import logging
import re
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from kubernetes import client, config

log = logging.getLogger(__name__)

RBAC = "/apis/rbac.authorization.k8s.io/v1"
SAR_PATH = "/apis/authorization.k8s.io/v1/subjectaccessreviews"

READ_ALLOWLIST = (
    re.compile(r"^/api$"),
    re.compile(r"^/api/v1$"),
    re.compile(r"^/apis$"),
    re.compile(r"^/apis/[a-z0-9.-]+/[a-z0-9]+$"),
    re.compile(r"^/api/v1/namespaces$"),
    re.compile(r"^/api/v1/serviceaccounts$"),
    re.compile(r"^/apis/rbac\.authorization\.k8s\.io/v1/(roles|rolebindings|clusterroles|clusterrolebindings)$"),
)
WRITE_ALLOWLIST = (re.compile(r"^/apis/authorization\.k8s\.io/v1/subjectaccessreviews$"),)


class ForbiddenRequest(RuntimeError):
    pass


class KubeError(RuntimeError):
    def __init__(self, status: int, path: str, reason: str = ""):
        super().__init__(f"HTTP {status} on {path} {reason}".strip())
        self.status = status
        self.path = path


@dataclass(frozen=True)
class APIResource:
    group: str
    version: str
    name: str
    namespaced: bool
    verbs: tuple[str, ...]


@dataclass
class Discovery:
    resources: dict[tuple[str, str], APIResource] = field(default_factory=dict)
    groups: set[str] = field(default_factory=set)
    failed_group_versions: list[str] = field(default_factory=list)

    def add(self, res: APIResource) -> None:
        key = (res.group, res.name)
        prev = self.resources.get(key)
        if prev:
            res = APIResource(res.group, prev.version, res.name, prev.namespaced or res.namespaced,
                              tuple(sorted(set(prev.verbs) | set(res.verbs))))
        self.resources[key] = res
        self.groups.add(res.group)

    def in_group(self, group: str) -> list[APIResource]:
        return [r for (g, _), r in self.resources.items() if g == group]


@dataclass
class ClusterSnapshot:
    namespaces: list[str]
    roles: list[dict]
    role_bindings: list[dict]
    cluster_roles: list[dict]
    cluster_role_bindings: list[dict]
    discovery: Discovery
    resource_versions: dict[str, str]
    server_version: str = ""
    service_accounts: frozenset[tuple[str, str]] | None = None


class ReadOnlyKubeClient:
    def __init__(self, kubeconfig: str, context: str | None = None, timeout: float = 20.0,
                 allow_access_review: bool = False, page_size: int = 500):
        cfg = client.Configuration()
        config.load_kube_config(config_file=kubeconfig, context=context, client_configuration=cfg,
                                persist_config=False)
        if not cfg.verify_ssl:
            raise ForbiddenRequest("kubeconfig disables TLS verification; refusing to connect")
        self._api = client.ApiClient(cfg)
        self._host = cfg.host.rstrip("/")
        self._timeout = timeout
        self._allow_sar = allow_access_review
        self._page_size = page_size

    @property
    def server(self) -> str:
        return self._host

    def close(self) -> None:
        self._api.close()

    def _check(self, method: str, path: str) -> None:
        if method == "GET" and any(p.match(path) for p in READ_ALLOWLIST):
            return
        if method == "POST" and self._allow_sar and any(p.match(path) for p in WRITE_ALLOWLIST):
            return
        raise ForbiddenRequest(f"{method} {path} is outside the read-only allowlist")

    def _request(self, method: str, path: str, query: list[tuple[str, str]] | None = None,
                 body: dict | None = None) -> dict:
        self._check(method, path)
        headers = {"Accept": "application/json"}
        if body is not None:
            headers["Content-Type"] = "application/json"
        req = self._api.param_serialize(method=method, resource_path=path, query_params=query or [],
                                        header_params=headers, body=body, auth_settings=["BearerToken"])
        final_path = urlsplit(req[1]).path
        if final_path != path:
            raise ForbiddenRequest(f"serialized path {final_path} differs from requested path")
        resp = self._api.call_api(*req, _request_timeout=self._timeout)
        data = resp.read()
        if not 200 <= resp.status < 300:
            reason = ""
            try:
                reason = json.loads(data).get("message", "")
            except (ValueError, AttributeError):
                pass
            raise KubeError(resp.status, path, reason[:200])
        return json.loads(data)

    def get(self, path: str) -> dict:
        return self._request("GET", path)

    def list_all(self, path: str) -> tuple[list[dict], str]:
        items: list[dict] = []
        token = ""
        resource_version = ""
        while True:
            query = [("limit", str(self._page_size))]
            if token:
                query.append(("continue", token))
            page = self._request("GET", path, query)
            items.extend(page.get("items") or [])
            meta = page.get("metadata") or {}
            resource_version = resource_version or meta.get("resourceVersion", "")
            token = meta.get("continue") or ""
            if not token:
                return items, resource_version

    def subject_access_review(self, user: str, groups: list[str], verb: str, group: str, resource: str,
                              namespace: str = "", subresource: str = "") -> bool:
        attrs = {"verb": verb, "group": group, "resource": resource}
        if namespace:
            attrs["namespace"] = namespace
        if subresource:
            attrs["subresource"] = subresource
        body = {
            "apiVersion": "authorization.k8s.io/v1",
            "kind": "SubjectAccessReview",
            "spec": {"user": user, "groups": groups, "resourceAttributes": attrs},
        }
        result = self._request("POST", SAR_PATH, body=body)
        return bool((result.get("status") or {}).get("allowed"))

    def discover(self) -> Discovery:
        disc = Discovery()
        core = self.get("/api/v1")
        self._add_resources(disc, "", "v1", core)
        groups = self.get("/apis").get("groups") or []
        for g in groups:
            for v in g.get("versions") or []:
                gv = v.get("groupVersion", "")
                try:
                    payload = self.get(f"/apis/{gv}")
                except (KubeError, ValueError) as exc:
                    log.warning("discovery failed", extra={"group_version": gv, "error": str(exc)})
                    disc.failed_group_versions.append(gv)
                    disc.groups.add(g.get("name", ""))
                    continue
                self._add_resources(disc, g.get("name", ""), v.get("version", ""), payload)
        return disc

    @staticmethod
    def _add_resources(disc: Discovery, group: str, version: str, payload: dict) -> None:
        disc.groups.add(group)
        for r in payload.get("resources") or []:
            name = r.get("name")
            if not name:
                continue
            disc.add(APIResource(group, version, name, bool(r.get("namespaced")), tuple(r.get("verbs") or ())))

    def snapshot(self) -> ClusterSnapshot:
        versions: dict[str, str] = {}
        ns_items, versions["namespaces"] = self.list_all("/api/v1/namespaces")
        roles, versions["roles"] = self.list_all(f"{RBAC}/roles")
        rbs, versions["rolebindings"] = self.list_all(f"{RBAC}/rolebindings")
        crs, versions["clusterroles"] = self.list_all(f"{RBAC}/clusterroles")
        crbs, versions["clusterrolebindings"] = self.list_all(f"{RBAC}/clusterrolebindings")
        sas, versions["serviceaccounts"] = self.list_all("/api/v1/serviceaccounts")
        disc = self.discover()
        return ClusterSnapshot(
            namespaces=sorted(i["metadata"]["name"] for i in ns_items),
            roles=roles,
            role_bindings=rbs,
            cluster_roles=crs,
            cluster_role_bindings=crbs,
            discovery=disc,
            resource_versions=versions,
            service_accounts=frozenset((i["metadata"].get("namespace", ""), i["metadata"]["name"]) for i in sas),
        )
