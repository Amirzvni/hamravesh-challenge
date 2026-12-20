from __future__ import annotations

STANDARD_VERBS = ("get", "list", "watch", "create", "update", "patch", "delete", "deletecollection")

VERB_ALIASES = {
    "get": "read",
    "list": "read",
    "watch": "read",
    "create": "create",
    "update": "update",
    "patch": "patch",
    "delete": "delete",
    "deletecollection": "delete",
}

SPECIAL_VERBS = {
    ("rbac.authorization.k8s.io", "roles"): ("escalate", "bind"),
    ("rbac.authorization.k8s.io", "clusterroles"): ("escalate", "bind"),
    ("", "users"): ("impersonate",),
    ("", "groups"): ("impersonate",),
    ("", "serviceaccounts"): ("impersonate",),
    ("authentication.k8s.io", "uids"): ("impersonate",),
    ("authentication.k8s.io", "userextras"): ("impersonate",),
    ("certificates.k8s.io", "signers"): ("approve", "sign", "attest"),
    ("policy", "podsecuritypolicies"): ("use",),
}

VIRTUAL_RESOURCES = {
    ("", "users"): False,
    ("", "groups"): False,
    ("authentication.k8s.io", "uids"): False,
    ("authentication.k8s.io", "userextras"): False,
    ("certificates.k8s.io", "signers"): False,
}

STREAMING_SUBRESOURCES = {
    "pods/exec": ("pods", "exec"),
    "pods/attach": ("pods", "attach"),
    "pods/portforward": ("pods", "portforward"),
}

PROXY_SUBRESOURCES = {
    "pods/proxy": ("pods", "proxy"),
    "nodes/proxy": ("nodes", "proxy"),
    "services/proxy": ("services", "proxy"),
}


def normalize(api_group: str, resource: str, verb: str, exec_via_get: bool = False) -> tuple[str, str]:
    if api_group == "":
        if resource in PROXY_SUBRESOURCES:
            return PROXY_SUBRESOURCES[resource]
        if resource in STREAMING_SUBRESOURCES and (verb == "create" or (exec_via_get and verb == "get")):
            return STREAMING_SUBRESOURCES[resource]
    return resource, VERB_ALIASES.get(verb, verb)


def resource_key(api_group: str, resource: str) -> str:
    if not api_group:
        return resource
    base, _, sub = resource.partition("/")
    return f"{base}.{api_group}" + (f"/{sub}" if sub else "")
