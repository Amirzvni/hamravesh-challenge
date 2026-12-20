<div dir="rtl">

درود بی کران

فراتر از چالش فنی که فرمودید مشکلاتی داخل کلاستر مشاهده کردم از قبیل مشکلات RBAC.

فایل [`deploy/k8s/remediation.yaml`](deploy/k8s/remediation.yaml) را ساختم که در صورت دیپلوی میتوان این مشکلات را حل کرد.

</div>

# Kubernetes Access Monitor

Collects the effective RBAC permissions of a defined set of users from a Kubernetes cluster every 5 minutes, writes one JSON document per user to stdout and to disk, ships them to Elasticsearch, and exposes Prometheus metrics for sensitive access. Two Grafana dashboards visualise who can do what (Elasticsearch) and where the security risk is (Prometheus).

## Architecture

```
                 kubeconfig (docker secret, read-only)
                                │
                                ▼
┌──────────────────────────────────────────────┐   GET only (allowlisted RBAC + discovery paths)
│ collector  (python, every 300s)              │ ─────────────────────────────────────────────▶  Kubernetes API
│  input.json ─▶ validate ─▶ RBAC engine ─▶    │
│  sensitivity.yaml ─▶ risk analysis           │
│   ├─ stdout: one JSON per user               │
│   ├─ data/output/runs/<ts>-<run>.jsonl       │
│   ├─ data/output/latest.json                 │
│   └─ :9108/metrics ───────────────┐          │
└──────────────────────────────────────────────┘
                 │ files                       │ scrape
                 ▼                             ▼
┌─────────────────────────────┐        ┌──────────────┐
│ shipper (log processor)     │        │ Prometheus   │── alert rules
│  flatten ─▶ _bulk (idempot.)│        └──────┬───────┘
└──────────────┬──────────────┘               │
               ▼                              │
┌─────────────────────────────┐               │
│ Elasticsearch (auth on)     │               │
│  k8s-access-users-*         │               │
│  k8s-access-grants-*        │               │
│  k8s-access-risks-*         │               │
└──────────────┬──────────────┘               │
               └────────────┐   ┌─────────────┘
                            ▼   ▼
                         ┌─────────┐
                         │ Grafana │  127.0.0.1:3000
                         └─────────┘
```

## Quick start

Requirements: Docker with Compose v2, about 3 GB of free memory.

```bash
cp /path/to/provided-kubeconfig.yaml secrets/kubeconfig   # git-ignored
make up                                                   # generates random passwords, builds and starts everything
```

| Service | URL | Credentials |
|---|---|---|
| Grafana | http://127.0.0.1:3000 | `admin` / `secrets/grafana_admin_password` |
| Prometheus | http://127.0.0.1:9090 | none (loopback only) |
| Elasticsearch | http://127.0.0.1:9200 | `elastic` / `secrets/elastic_password` |

Other targets:

```bash
make logs              # follow collector and shipper
make once              # run a single collection and exit
make verify            # cross-check the RBAC engine against the API server (SubjectAccessReview)
make test              # unit tests (needs the Python deps from collector/ and shipper/ installed)
make check-dashboards  # execute every Grafana panel query and fail on errors or empty panels
make down / make clean
```

On Linux the app containers run with your UID (`APP_UID`/`APP_GID`, set by the Makefile) so they can read the `0600` secret files and write to `./data`.

## Output

One document per monitored user, printed to stdout and stored in `data/output/runs/*.jsonl` (append-only history) and `data/output/latest.json` (latest snapshot, written atomically):

```json
{
  "username": "reza.karimi",
  "groups": ["dev", "sre-production"],
  "accesses": [
    {"namespace": "*", "is_cluster": true,
     "resources": {"secrets": ["create", "delete", "patch", "read", "update"], "nodes": ["..."]}},
    {"namespace": "dev-ns", "is_cluster": false,
     "resources": {"pods": ["create", "delete", "patch", "read", "update"]}}
  ],
  "timestamp": "2026-12-20T06:10:45Z",
  "run_id": "…", "cluster": "amirhossein-rezvani",
  "first_name": "Reza", "last_name": "Karimi",
  "record_id": "…", "record_id_valid": true, "source": {"id": "…", "name": "AD"},
  "effective_groups": ["dev", "sre-production", "system:authenticated"],
  "has_access": true,
  "non_resource_urls": {"/healthz": ["get"]},
  "bindings": [{"binding_kind": "ClusterRoleBinding", "binding_name": "sre-production-binding", "…": "…"}],
  "risk": {"sensitive_permission_count": 95, "escalation_paths": [{"path": "cluster_secrets_read", "evidence": ["…"]}]}
}
```

* `namespace: "*"` with `is_cluster: true` is a grant from a ClusterRoleBinding (every namespace plus cluster-scoped resources).
* Verbs are normalised: `get/list/watch` → `read`, `delete/deletecollection` → `delete`, `create/update/patch` unchanged; `create` on `pods/exec|attach|portforward` becomes `exec`, `attach`, `portforward` on `pods` (`get` too when `exec_authorized_by_get` is on), and any verb on `pods|nodes|services/proxy` becomes `proxy` on the parent resource. Special verbs (`escalate`, `bind`, `impersonate`, `approve`, …) are kept.
* Non-core resources are written as `resource.group`, for example `deployments.apps`.
* A full sample is in [docs/results/latest-snapshot.json](docs/results/latest-snapshot.json).

## Metrics

| Metric | Labels | Meaning |
|---|---|---|
| `k8s_namespace_sensitive_access_users_count` | `namespace, verb, resource` | Users that can perform `verb` on `resource` in a sensitive namespace (cluster-wide grants included) |
| `k8s_cluster_wide_sensitive_access_users_count` | `resource, verb` | Users with a cluster-wide grant on a sensitive resource |
| `k8s_privilege_escalation_users_count` | `path, description` | Users holding each escalation path in `sensitivity.yaml` |
| `k8s_user_escalation_path` | `username, path` | 1 per user and escalation path (bounded by the inventory) |
| `k8s_user_sensitive_permissions` | `username` | Distinct sensitive (namespace, resource, verb) tuples per user |
| `k8s_access_collector_up`, `…_last_success_timestamp_seconds`, `…_runs_total` | | Collector health and freshness |
| `k8s_access_input_issues`, `k8s_access_dangling_bindings`, `k8s_access_unresolved_rules`, `k8s_access_discovery_failures` | | Data quality |
| `k8s_rbac_orphaned_subject_binding` | `binding, role, subject, reason, origin, …` | A binding names a ServiceAccount (or namespace) that does not exist. `origin` separates Kubernetes defaults (`bootstrap`) from `custom` ones |
| `k8s_rbac_unmonitored_subject_binding` | `binding, role, subject_kind, subject, …` | A binding grants something to a user or group that is not in the inventory |

Sensitive namespaces, resources and escalation paths are configured in [config/sensitivity.yaml](config/sensitivity.yaml). `exec_authorized_by_get` stays `false` for Kubernetes 1.35 and later, where exec, attach and port-forward need `create`; set it to `true` for older clusters, where `get` was enough. Alert rules are in [prometheus/rules/access-alerts.yml](prometheus/rules/access-alerts.yml).

## Dashboards

* **Kubernetes Access Explorer (Elasticsearch)**: pick verb, resource, namespace and user. It shows who holds that access, the number of distinct users over time (pick a day in the time picker to answer "who could read secrets on 2025-12-01"), the full access matrix and escalation paths for one user, and the raw per-user documents.
* **Kubernetes Access Risk (Prometheus)**: collector health and data age, headline risk numbers, users per escalation path, a user × path matrix, bindings the inventory cannot see (missing ServiceAccounts, users and groups outside the inventory), and both required metrics as tables, bar gauges and trends.

The dashboards are generated by [scripts/build_dashboards.py](scripts/build_dashboards.py) and provisioned read-only.

## Security design (summary)

* The collector sends only `GET` requests to an allowlist of RBAC and discovery paths. Anything else raises before a request is made, even though the provided credential is cluster-admin. `POST subjectaccessreviews` is allowed only in `verify` mode.
* The kubeconfig is never committed, is mounted as a Docker secret, and TLS verification can't be disabled (a kubeconfig with `insecure-skip-tls-verify` is refused). Tokens are redacted from logs.
* Elasticsearch runs with security enabled. A one-shot `es-setup` job creates a write-only user for the shipper and a read-only user for Grafana. Only `es-setup` sees the `elastic` password.
* Index templates use `dynamic: strict` and store per-user nested data as non-indexed objects, which prevents mapping explosion from arbitrary resource names.
* Published ports are bound to `127.0.0.1`. Containers run as non-root with read-only root filesystems, `cap_drop: ALL` and `no-new-privileges`. The shipper and Elasticsearch-only traffic stay on an `internal` network.
* On failure, metrics keep the last good snapshot, `k8s_access_collector_up` drops to 0 and alerts fire. A failed run never turns into "zero risky users".
* [deploy/k8s/rbac-readonly.yaml](deploy/k8s/rbac-readonly.yaml) is the least-privilege identity the collector should use in place of the provided cluster-admin token.
* [deploy/k8s/remediation.yaml](deploy/k8s/remediation.yaml) fixes the RBAC findings for the cluster owner. It is not applied by this project. `make simulate` shows its effect offline: it reads the live RBAC, swaps in the manifest locally and recomputes every escalation path.

## Repository layout

```
collector/        access collector (python): inventory validation, read-only client, RBAC engine, metrics
shipper/          log processing app: flattens collector output and bulk-indexes into Elasticsearch
config/           input.json (user inventory) and sensitivity.yaml (risk policy)
prometheus/       scrape config and alert rules
grafana/          provisioning and dashboards
deploy/k8s/       least-privilege RBAC for the collector, and the remediation manifest for the cluster owner
scripts/          secret generation, dashboard generator, dashboard smoke test, offline remediation simulation
docs/             generated results
```
