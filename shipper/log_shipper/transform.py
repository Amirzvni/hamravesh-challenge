from __future__ import annotations

import hashlib
from datetime import datetime

USERS = "k8s-access-users"
GRANTS = "k8s-access-grants"
RISKS = "k8s-access-risks"
REQUIRED = ("username", "groups", "accesses", "timestamp", "run_id")


class InvalidRecord(ValueError):
    pass


def _id(*parts: str) -> str:
    return hashlib.sha256("\x1f".join(parts).encode("utf-8")).hexdigest()


def _index(prefix: str, ts: datetime) -> str:
    return f"{prefix}-{ts:%Y.%m}"


def _parse_ts(value: str) -> datetime:
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except (AttributeError, ValueError) as exc:
        raise InvalidRecord(f"bad timestamp {value!r}") from exc


def validate(doc: dict) -> None:
    if not isinstance(doc, dict):
        raise InvalidRecord("record is not an object")
    missing = [k for k in REQUIRED if k not in doc]
    if missing:
        raise InvalidRecord(f"missing fields: {missing}")
    if not isinstance(doc["username"], str) or not isinstance(doc["accesses"], list):
        raise InvalidRecord("username must be a string and accesses a list")
    if not isinstance(doc["groups"], list):
        raise InvalidRecord("groups must be a list")


def to_actions(doc: dict) -> list[tuple[str, str, dict]]:
    validate(doc)
    ts = _parse_ts(doc["timestamp"])
    run_id = str(doc["run_id"])
    username = doc["username"]
    cluster = str(doc.get("cluster", ""))
    full_name = " ".join(x for x in (doc.get("first_name"), doc.get("last_name")) if x)
    source = doc.get("source") or {}
    risk = doc.get("risk") or {}
    paths = risk.get("escalation_paths") or []
    common = {
        "@timestamp": doc["timestamp"],
        "run_id": run_id,
        "cluster": cluster,
        "username": username,
        "full_name": full_name,
        "groups": doc["groups"],
        "source_name": source.get("name"),
    }
    actions: list[tuple[str, str, dict]] = []
    grant_count = 0
    for access in doc["accesses"]:
        ns = str(access.get("namespace", ""))
        is_cluster = bool(access.get("is_cluster"))
        restricted = access.get("resource_names") or {}
        for resource, verbs in (access.get("resources") or {}).items():
            for verb in verbs:
                grant_count += 1
                actions.append((
                    _index(GRANTS, ts),
                    _id(run_id, username, ns, resource, verb),
                    {**common, "namespace": ns, "is_cluster": is_cluster,
                     "scope": "cluster" if is_cluster else "namespace",
                     "resource": resource, "verb": verb,
                     "resource_names_restricted": resource in restricted},
                ))
    for p in paths:
        actions.append((
            _index(RISKS, ts),
            _id(run_id, username, "risk", str(p.get("path"))),
            {**common, "path": p.get("path"), "description": p.get("description"),
             "evidence": p.get("evidence") or []},
        ))
    user_doc = {
        **common,
        "first_name": doc.get("first_name"),
        "last_name": doc.get("last_name"),
        "record_id": doc.get("record_id"),
        "record_id_valid": doc.get("record_id_valid"),
        "source_id": source.get("id"),
        "effective_groups": doc.get("effective_groups") or [],
        "has_access": bool(doc.get("has_access", grant_count > 0)),
        "grant_count": grant_count,
        "sensitive_permission_count": int(risk.get("sensitive_permission_count") or 0),
        "escalation_paths": [p.get("path") for p in paths],
        "accesses": doc["accesses"],
        "bindings": doc.get("bindings") or [],
        "non_resource_urls": doc.get("non_resource_urls") or {},
    }
    actions.append((_index(USERS, ts), _id(run_id, username), user_doc))
    return actions
