from __future__ import annotations

import logging

from .es import Elasticsearch
from .transform import GRANTS, RISKS, USERS

log = logging.getLogger("log_shipper.setup")

KW = {"type": "keyword", "ignore_above": 512}
COMMON = {
    "@timestamp": {"type": "date"},
    "run_id": KW,
    "cluster": KW,
    "username": KW,
    "full_name": KW,
    "groups": KW,
    "source_name": KW,
}
STORED_ONLY = {"type": "object", "enabled": False}

TEMPLATES = {
    GRANTS: {
        **COMMON,
        "namespace": KW,
        "is_cluster": {"type": "boolean"},
        "scope": KW,
        "resource": KW,
        "verb": KW,
        "resource_names_restricted": {"type": "boolean"},
    },
    RISKS: {
        **COMMON,
        "path": KW,
        "description": {"type": "text", "fields": {"raw": KW}},
        "evidence": KW,
    },
    USERS: {
        **COMMON,
        "first_name": KW,
        "last_name": KW,
        "record_id": KW,
        "record_id_valid": {"type": "boolean"},
        "source_id": KW,
        "effective_groups": KW,
        "has_access": {"type": "boolean"},
        "grant_count": {"type": "integer"},
        "sensitive_permission_count": {"type": "integer"},
        "escalation_paths": KW,
        "accesses": STORED_ONLY,
        "bindings": STORED_ONLY,
        "non_resource_urls": STORED_ONLY,
    },
}

ILM_POLICY = "k8s-access-retention"
WRITER_ROLE = "k8s_access_writer"
READER_ROLE = "k8s_access_reader"
INDEX_PATTERN = "k8s-access-*"


def apply(es: Elasticsearch, retention_days: int, shipper_password: str, grafana_password: str) -> None:
    es.request("PUT", f"/_ilm/policy/{ILM_POLICY}", {
        "policy": {"phases": {"hot": {"actions": {}},
                              "delete": {"min_age": f"{retention_days}d", "actions": {"delete": {}}}}}
    })
    for prefix, props in TEMPLATES.items():
        es.request("PUT", f"/_index_template/{prefix}", {
            "index_patterns": [f"{prefix}-*"],
            "priority": 200,
            "template": {
                "settings": {"number_of_shards": 1, "number_of_replicas": 0,
                             "index.lifecycle.name": ILM_POLICY,
                             "index.mapping.total_fields.limit": 200},
                "mappings": {"dynamic": "strict", "properties": props},
            },
        })
    es.request("PUT", f"/_security/role/{WRITER_ROLE}", {
        "cluster": ["monitor"],
        "indices": [{"names": [INDEX_PATTERN], "privileges": ["create_index", "create_doc", "index", "auto_configure"]}],
    })
    es.request("PUT", f"/_security/role/{READER_ROLE}", {
        "cluster": ["monitor"],
        "indices": [{"names": [INDEX_PATTERN], "privileges": ["read", "view_index_metadata"]}],
    })
    _upsert_user(es, "k8s_access_shipper", shipper_password, [WRITER_ROLE])
    _upsert_user(es, "grafana_reader", grafana_password, [READER_ROLE])
    log.info("elasticsearch bootstrap applied", extra={"retention_days": retention_days})


def _upsert_user(es: Elasticsearch, name: str, password: str, roles: list[str]) -> None:
    if len(password) < 16:
        raise ValueError(f"password for {name} must be at least 16 characters")
    es.request("PUT", f"/_security/user/{name}", {"password": password, "roles": roles, "enabled": True})
