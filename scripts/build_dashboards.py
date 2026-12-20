from __future__ import annotations

import json
from itertools import count
from pathlib import Path

OUT = Path(__file__).resolve().parents[1] / "grafana" / "dashboards"
PROM = {"type": "prometheus", "uid": "prometheus"}
GRANTS = {"type": "elasticsearch", "uid": "es-grants"}
USERS = {"type": "elasticsearch", "uid": "es-users"}
RISKS = {"type": "elasticsearch", "uid": "es-risks"}
BOTH = "{__name__=~\"k8s_(namespace|cluster_wide)_sensitive_access_users_count\"}"


class Layout:
    def __init__(self):
        self.ids = count(1)
        self.y = 0
        self.x = 0
        self.row_h = 0

    def place(self, w: int, h: int) -> dict:
        if self.x + w > 24:
            self.y += self.row_h
            self.x = 0
            self.row_h = 0
        pos = {"x": self.x, "y": self.y, "w": w, "h": h}
        self.x += w
        self.row_h = max(self.row_h, h)
        return pos

    def row(self, title: str) -> dict:
        if self.x:
            self.y += self.row_h
        self.x, self.row_h = 0, 0
        panel = {"type": "row", "id": next(self.ids), "title": title, "collapsed": False,
                 "gridPos": {"x": 0, "y": self.y, "w": 24, "h": 1}, "panels": []}
        self.y += 1
        return panel


def thresholds(*steps):
    base = [{"color": "green", "value": None}]
    return {"mode": "absolute", "steps": base + [{"color": c, "value": v} for v, c in steps]}


def prom_target(expr, legend="", instant=False, fmt="time_series", ref="A"):
    return {"refId": ref, "datasource": PROM, "expr": expr, "legendFormat": legend, "instant": instant,
            "range": not instant, "format": fmt}


def stat(lay, title, expr, w=4, h=4, unit="none", th=None, desc="", mappings=None, color_mode="background"):
    return {
        "type": "stat", "id": next(lay.ids), "title": title, "description": desc, "datasource": PROM,
        "gridPos": lay.place(w, h),
        "targets": [prom_target(expr, instant=True)],
        "fieldConfig": {"defaults": {"unit": unit, "thresholds": th or thresholds(), "mappings": mappings or [],
                                     "color": {"mode": "thresholds"}}, "overrides": []},
        "options": {"reduceOptions": {"calcs": ["lastNotNull"], "fields": "", "values": False},
                    "colorMode": color_mode, "graphMode": "none", "textMode": "value", "justifyMode": "center"},
    }


def es_terms(id_, field, size=500, order_by="_term", order="asc"):
    return {"id": str(id_), "type": "terms", "field": field,
            "settings": {"size": str(size), "order": order, "orderBy": order_by, "min_doc_count": "1"}}


def es_target(ds, query, metrics, buckets, ref="A"):
    return {"refId": ref, "datasource": ds, "query": query, "alias": "", "metrics": metrics,
            "bucketAggs": buckets, "timeField": "@timestamp"}


PER_SNAPSHOT = [
    {"id": "1", "type": "count", "hide": True},
    {"id": "3", "type": "cardinality", "field": "run_id", "hide": True},
    {"id": "4", "type": "bucket_script", "field": "select field",
     "pipelineVariables": [{"name": "grants", "pipelineAgg": "1"}, {"name": "runs", "pipelineAgg": "3"}],
     "settings": {"script": "params.grants / params.runs"}},
]
PER_SNAPSHOT_ONLY = [{"id": "organize", "options": {"excludeByName": {"Count": True, "Unique Count": True},
                                                   "renameByName": {"Bucket Script": "Grants"}}}]


def es_var(name, label, field, ds=GRANTS, multi=True, include_all=True, query_filter=""):
    q = {"find": "terms", "field": field, "size": 1000}
    if query_filter:
        q["query"] = query_filter
    v = {"name": name, "label": label, "type": "query", "datasource": ds, "query": json.dumps(q),
         "refresh": 2, "sort": 1, "multi": multi, "includeAll": include_all, "current": {}, "options": [],
         "hide": 0}
    if include_all:
        v["allValue"] = "*"
    return v


def prom_var(name, label, metric, lbl):
    return {"name": name, "label": label, "type": "query", "datasource": PROM,
            "query": {"query": f"label_values({metric}, {lbl})", "refId": "PrometheusVariableQueryEditor-VariableQuery"},
            "definition": f"label_values({metric}, {lbl})", "refresh": 2, "sort": 1, "multi": True,
            "includeAll": True, "allValue": ".*", "current": {}, "options": [], "hide": 0}


def dashboard(uid, title, panels, variables, tags, time_from="now-24h", refresh="1m", desc=""):
    return {
        "uid": uid, "title": title, "description": desc, "tags": tags, "editable": False,
        "schemaVersion": 41, "version": 1, "graphTooltip": 1, "refresh": refresh,
        "time": {"from": time_from, "to": "now"}, "timezone": "utc",
        "templating": {"list": variables}, "annotations": {"list": []}, "links": [],
        "panels": panels,
    }


GRANT_FILTER = "verb:$verb AND resource:$resource AND namespace:$namespace AND username:$user"


def access_explorer() -> dict:
    lay = Layout()
    p = []
    p.append(lay.row("Who can do $verb on $resource"))
    p.append({
        "type": "stat", "id": next(lay.ids), "title": "Distinct users matching selection",
        "description": "Users that held the selected verb on the selected resource at any point in the time range.",
        "datasource": GRANTS, "gridPos": lay.place(6, 8),
        "targets": [es_target(GRANTS, GRANT_FILTER, [{"id": "1", "type": "cardinality", "field": "username"}],
                              [{"id": "2", "type": "date_histogram", "field": "@timestamp",
                                "settings": {"interval": "auto"}}])],
        "fieldConfig": {"defaults": {"unit": "none", "color": {"mode": "thresholds"},
                                     "thresholds": thresholds((1, "orange"), (5, "red"))}, "overrides": []},
        "options": {"reduceOptions": {"calcs": ["max"], "fields": "", "values": False}, "colorMode": "background",
                    "graphMode": "area", "textMode": "value"},
    })
    p.append({
        "type": "table", "id": next(lay.ids), "title": "Users with $verb on $resource",
        "description": "One row per user, namespace, resource and verb. Namespace * means a cluster-wide grant "
                       "through a ClusterRoleBinding. Last seen is the latest snapshot that contained the grant.",
        "datasource": GRANTS, "gridPos": lay.place(18, 8),
        "targets": [es_target(GRANTS, GRANT_FILTER,
                              [{"id": "1", "type": "max", "field": "@timestamp"},
                               {"id": "6", "type": "min", "field": "@timestamp"}],
                              [es_terms(2, "username"), es_terms(3, "namespace"), es_terms(4, "resource"),
                               es_terms(5, "verb")])],
        "fieldConfig": {"defaults": {"custom": {"filterable": True}}, "overrides": [
            {"matcher": {"id": "byName", "options": "Max @timestamp"},
             "properties": [{"id": "unit", "value": "dateTimeAsIso"}, {"id": "displayName", "value": "Last seen"}]},
            {"matcher": {"id": "byName", "options": "Min @timestamp"},
             "properties": [{"id": "unit", "value": "dateTimeAsIso"}, {"id": "displayName", "value": "First seen"}]},
            {"matcher": {"id": "byName", "options": "namespace"},
             "properties": [{"id": "mappings", "value": [{"type": "value", "options": {
                 "*": {"text": "* (cluster-wide)", "color": "red", "index": 0}}}]},
                            {"id": "custom.cellOptions", "value": {"type": "color-text"}}]},
        ]},
        "options": {"showHeader": True, "cellHeight": "sm", "sortBy": [{"displayName": "username", "desc": False}]},
    })
    p.append({
        "type": "timeseries", "id": next(lay.ids), "title": "Users holding the selected access over time",
        "description": "Pick a date in the time picker (for example 2025-12-01 00:00 to 23:59) to see who had the "
                       "access on that day.",
        "datasource": GRANTS, "gridPos": lay.place(24, 8),
        "targets": [es_target(GRANTS, GRANT_FILTER, [{"id": "1", "type": "cardinality", "field": "username"}],
                              [es_terms(3, "resource", 20, "_count", "desc"),
                               {"id": "2", "type": "date_histogram", "field": "@timestamp",
                                "settings": {"interval": "auto", "min_doc_count": "0"}}])],
        "fieldConfig": {"defaults": {"unit": "none", "decimals": 0, "custom": {"drawStyle": "line",
                                     "lineInterpolation": "stepAfter", "fillOpacity": 10, "spanNulls": True}},
                        "overrides": []},
        "options": {"legend": {"displayMode": "table", "placement": "right", "calcs": ["max", "lastNotNull"]},
                    "tooltip": {"mode": "multi"}},
    })
    p.append({
        "type": "barchart", "id": next(lay.ids), "title": "Matching grants per user",
        "description": "How many of the selected permissions each user holds in one snapshot. One grant is one "
                       "user, namespace, resource and verb. Averaged over the snapshots in the time range.",
        "datasource": GRANTS, "gridPos": lay.place(12, 9),
        "targets": [es_target(GRANTS, GRANT_FILTER, PER_SNAPSHOT,
                              [es_terms(2, "username", 100, "_count", "desc")])],
        "transformations": PER_SNAPSHOT_ONLY,
        "options": {"orientation": "horizontal", "showValue": "auto", "legend": {"showLegend": False},
                    "xTickLabelRotation": 0},
        "fieldConfig": {"defaults": {"color": {"mode": "palette-classic"}}, "overrides": []},
    })
    p.append({
        "type": "piechart", "id": next(lay.ids), "title": "Cluster-wide vs namespaced grants",
        "description": "Selected permissions split by where they apply, per snapshot. Cluster-wide grants come from "
                       "ClusterRoleBindings and apply in every namespace.",
        "datasource": GRANTS, "gridPos": lay.place(12, 9),
        "targets": [es_target(GRANTS, GRANT_FILTER, PER_SNAPSHOT, [es_terms(2, "scope")])],
        "transformations": PER_SNAPSHOT_ONLY,
        "options": {"pieType": "donut", "legend": {"displayMode": "table", "placement": "right",
                                                    "values": ["value", "percent"]},
                    "reduceOptions": {"calcs": ["lastNotNull"], "values": True}},
    })

    p.append(lay.row("All accesses of $user"))
    p.append({
        "type": "table", "id": next(lay.ids), "title": "Access matrix for $user",
        "description": "Every namespace, resource and verb the selected user held in the time range.",
        "datasource": GRANTS, "gridPos": lay.place(16, 14),
        "targets": [es_target(GRANTS, "username:$user",
                              [{"id": "1", "type": "max", "field": "@timestamp"}],
                              [es_terms(2, "username"), es_terms(3, "namespace"), es_terms(4, "resource"),
                               es_terms(5, "verb")])],
        "fieldConfig": {"defaults": {"custom": {"filterable": True}}, "overrides": [
            {"matcher": {"id": "byName", "options": "Max @timestamp"},
             "properties": [{"id": "unit", "value": "dateTimeAsIso"}, {"id": "displayName", "value": "Last seen"}]},
        ]},
        "options": {"showHeader": True, "cellHeight": "sm"},
    })
    p.append({
        "type": "table", "id": next(lay.ids), "title": "Escalation paths for $user",
        "datasource": RISKS, "gridPos": lay.place(8, 14),
        "targets": [es_target(RISKS, "username:$user", [{"id": "1", "type": "max", "field": "@timestamp"}],
                              [es_terms(2, "username"), es_terms(3, "path")])],
        "fieldConfig": {"defaults": {}, "overrides": [
            {"matcher": {"id": "byName", "options": "Max @timestamp"},
             "properties": [{"id": "unit", "value": "dateTimeAsIso"}, {"id": "displayName", "value": "Last seen"}]},
        ]},
        "options": {"showHeader": True, "cellHeight": "sm"},
    })
    p.append({
        "type": "table", "id": next(lay.ids), "title": "Latest snapshot documents for $user",
        "description": "Raw per-user documents as produced by the collector (bindings, groups, input record).",
        "datasource": USERS, "gridPos": lay.place(24, 10),
        "targets": [{"refId": "A", "datasource": USERS, "query": "username:$user", "alias": "",
                     "metrics": [{"id": "1", "type": "raw_data", "settings": {"size": "50"}}],
                     "bucketAggs": [], "timeField": "@timestamp"}],
        "transformations": [{"id": "organize", "options": {
            "includeByName": {"@timestamp": True, "username": True, "full_name": True, "groups": True,
                              "effective_groups": True, "source_name": True, "record_id": True,
                              "record_id_valid": True, "has_access": True, "grant_count": True,
                              "sensitive_permission_count": True, "escalation_paths": True},
            "indexByName": {"@timestamp": 0, "username": 1, "full_name": 2}}}],
        "options": {"showHeader": True, "cellHeight": "sm"},
    })

    p.append(lay.row("Inventory overview"))
    p.append({
        "type": "table", "id": next(lay.ids), "title": "Monitored users (latest values in range)",
        "datasource": USERS, "gridPos": lay.place(24, 9),
        "targets": [es_target(USERS, "*",
                              [{"id": "1", "type": "max", "field": "grant_count"},
                               {"id": "5", "type": "max", "field": "sensitive_permission_count"},
                               {"id": "6", "type": "max", "field": "@timestamp"}],
                              [es_terms(2, "username"), es_terms(3, "source_name"), es_terms(4, "has_access")])],
        "fieldConfig": {"defaults": {}, "overrides": [
            {"matcher": {"id": "byName", "options": "Max grant_count"},
             "properties": [{"id": "displayName", "value": "Grants"}]},
            {"matcher": {"id": "byName", "options": "Max sensitive_permission_count"},
             "properties": [{"id": "displayName", "value": "Sensitive permissions"},
                            {"id": "custom.cellOptions", "value": {"type": "color-background"}},
                            {"id": "thresholds", "value": thresholds((1, "orange"), (50, "red"))}]},
            {"matcher": {"id": "byName", "options": "Max @timestamp"},
             "properties": [{"id": "unit", "value": "dateTimeAsIso"}, {"id": "displayName", "value": "Last seen"}]},
        ]},
        "options": {"showHeader": True, "cellHeight": "sm"},
    })

    variables = [
        es_var("verb", "Verb", "verb"),
        es_var("resource", "Resource", "resource"),
        es_var("namespace", "Namespace", "namespace"),
        es_var("user", "User", "username", include_all=True, multi=False),
    ]
    return dashboard("k8s-access-explorer", "Kubernetes Access Explorer (Elasticsearch)", p, variables,
                     ["kubernetes", "rbac", "elasticsearch"], time_from="now-24h",
                     desc="Who can do what in the cluster, from the access collector snapshots stored in Elasticsearch.")


def risk_dashboard() -> dict:
    lay = Layout()
    p = []
    up_map = [{"type": "value", "options": {"0": {"text": "FAILING", "color": "red"},
                                            "1": {"text": "OK", "color": "green"}}}]
    p.append(lay.row("Collector health"))
    p.append(stat(lay, "Collector", "max(k8s_access_collector_up)", mappings=up_map,
                  th={"mode": "absolute", "steps": [{"color": "red", "value": None}, {"color": "green", "value": 1}]}))
    p.append(stat(lay, "Data age", "time() - max(k8s_access_collector_last_success_timestamp_seconds)", unit="s",
                  th=thresholds((600, "orange"), (900, "red")),
                  desc="Seconds since the last successful collection. Metrics older than 15 minutes are stale."))
    p.append(stat(lay, "Monitored users", "max(k8s_access_monitored_users)", color_mode="value"))
    p.append(stat(lay, "Users without access", "max(k8s_access_users_without_access)", color_mode="value"))
    p.append(stat(lay, "Input validation issues", "sum(k8s_access_input_issues) or vector(0)",
                  th=thresholds((1, "orange")), desc="Problems in the user inventory file, see collector logs."))
    p.append(stat(lay, "Dangling bindings", "max(k8s_access_dangling_bindings)", th=thresholds((1, "orange"))))

    p.append(lay.row("Risk summary"))
    p.append(stat(lay, "Users able to read ALL secrets",
                  'max(k8s_cluster_wide_sensitive_access_users_count{resource="secrets",verb="read"}) or vector(0)',
                  w=6, h=5, th=thresholds((1, "red"))))
    p.append(stat(lay, "Users with any escalation path",
                  "count(count by (username) (k8s_user_escalation_path)) or vector(0)", w=6, h=5,
                  th=thresholds((1, "orange"), (3, "red"))))
    p.append(stat(lay, "Users with write access in kube-system",
                  'count(count by (username) (k8s_user_escalation_path{path=~"cluster_secrets_write|workload_create|node_modify"})) or vector(0)',
                  w=6, h=5, th=thresholds((1, "red")),
                  desc="Users that can modify secrets, create workloads or modify nodes."))
    p.append(stat(lay, "Users able to exec into pods",
                  'max(k8s_privilege_escalation_users_count{path="pod_exec"}) or vector(0)', w=6, h=5,
                  th=thresholds((1, "red"))))

    p.append({
        "type": "bargauge", "id": next(lay.ids), "title": "Users per escalation path",
        "description": "How many monitored users hold each privilege escalation path defined in sensitivity.yaml.",
        "datasource": PROM, "gridPos": lay.place(12, 10),
        "targets": [prom_target("sort_desc(k8s_privilege_escalation_users_count > 0)", "{{path}}", instant=True)],
        "fieldConfig": {"defaults": {"unit": "none", "min": 0, "decimals": 0,
                                     "thresholds": thresholds((1, "orange"), (3, "red")),
                                     "color": {"mode": "thresholds"}}, "overrides": []},
        "options": {"orientation": "horizontal", "displayMode": "gradient", "showUnfilled": True,
                    "reduceOptions": {"calcs": ["lastNotNull"], "values": False}},
    })
    p.append({
        "type": "table", "id": next(lay.ids), "title": "Who holds which escalation path",
        "datasource": PROM, "gridPos": lay.place(12, 10),
        "targets": [prom_target("k8s_user_escalation_path", instant=True, fmt="table")],
        "transformations": [
            {"id": "groupingToMatrix", "options": {"columnField": "path", "rowField": "username",
                                                   "valueField": "Value", "emptyValue": "null"}},
        ],
        "fieldConfig": {"defaults": {"custom": {"cellOptions": {"type": "color-background"}, "align": "center"},
                                     "mappings": [{"type": "value", "options": {"1": {"text": "YES", "color": "red"}}},
                                                  {"type": "special", "options": {"match": "null", "result": {
                                                      "text": "-", "color": "transparent"}}}],
                                     "color": {"mode": "fixed", "fixedColor": "transparent"}},
                        "overrides": [{"matcher": {"id": "byName", "options": "username\\path"},
                                       "properties": [{"id": "custom.cellOptions", "value": {"type": "auto"}}]}]},
        "options": {"showHeader": True, "cellHeight": "sm"},
    })
    p.append({
        "type": "bargauge", "id": next(lay.ids), "title": "Sensitive permissions per user",
        "description": "Distinct (namespace, resource, verb) tuples on sensitive resources held by each user.",
        "datasource": PROM, "gridPos": lay.place(24, 8),
        "targets": [prom_target("sort_desc(k8s_user_sensitive_permissions)", "{{username}}", instant=True)],
        "fieldConfig": {"defaults": {"unit": "none", "min": 0, "thresholds": thresholds((1, "orange"), (50, "red")),
                                     "color": {"mode": "thresholds"}}, "overrides": []},
        "options": {"orientation": "vertical", "displayMode": "basic", "showUnfilled": True,
                    "reduceOptions": {"calcs": ["lastNotNull"], "values": False}},
    })

    p.append(lay.row("Bindings the inventory cannot see"))
    hidden = {"Time": True, "Value": True, "__name__": True, "instance": True, "job": True}
    p.append({
        "type": "table", "id": next(lay.ids), "title": "Bindings to missing ServiceAccounts",
        "description": "The subject does not exist. Whoever later creates a ServiceAccount with this name inherits "
                       "the role without any new RBAC change.",
        "datasource": PROM, "gridPos": lay.place(24, 6),
        "targets": [prom_target("k8s_rbac_orphaned_subject_binding", instant=True, fmt="table")],
        "transformations": [{"id": "organize", "options": {"excludeByName": hidden}}],
        "fieldConfig": {"defaults": {}, "overrides": []},
        "options": {"showHeader": True, "cellHeight": "sm"},
    })
    p.append({
        "type": "table", "id": next(lay.ids), "title": "Bindings to users and groups outside the inventory",
        "description": "Not evaluated by design, because only inventory users are monitored. Listed so that "
                       "privileged identities missing from the identity source are not invisible.",
        "datasource": PROM, "gridPos": lay.place(24, 7),
        "targets": [prom_target("k8s_rbac_unmonitored_subject_binding", instant=True, fmt="table")],
        "transformations": [{"id": "organize", "options": {"excludeByName": hidden}}],
        "fieldConfig": {"defaults": {}, "overrides": []},
        "options": {"showHeader": True, "cellHeight": "sm"},
    })

    p.append(lay.row("k8s_namespace_sensitive_access_users_count"))
    ns_sel = 'namespace=~"$namespace",verb=~"$verb",resource=~"$resource"'
    p.append({
        "type": "table", "id": next(lay.ids), "title": "Users with sensitive access per namespace",
        "description": "Includes cluster-wide grants, because a ClusterRoleBinding applies to every namespace.",
        "datasource": PROM, "gridPos": lay.place(12, 12),
        "targets": [prom_target(f"k8s_namespace_sensitive_access_users_count{{{ns_sel}}}", instant=True, fmt="table")],
        "transformations": [{"id": "organize", "options": {"excludeByName": {"Time": True, "__name__": True,
                                                                             "instance": True, "job": True},
                                                           "renameByName": {"Value": "users"}}}],
        "fieldConfig": {"defaults": {}, "overrides": [
            {"matcher": {"id": "byName", "options": "users"},
             "properties": [{"id": "custom.cellOptions", "value": {"type": "color-background"}},
                            {"id": "thresholds", "value": thresholds((1, "orange"), (3, "red"))}]}]},
        "options": {"showHeader": True, "cellHeight": "sm", "sortBy": [{"displayName": "users", "desc": True}]},
    })
    p.append({
        "type": "bargauge", "id": next(lay.ids), "title": "Users per namespace / verb (selected resources)",
        "datasource": PROM, "gridPos": lay.place(12, 12),
        "targets": [prom_target(f"sum by (namespace, verb) (k8s_namespace_sensitive_access_users_count{{{ns_sel}}})",
                                "{{namespace}} · {{verb}}", instant=True)],
        "fieldConfig": {"defaults": {"unit": "none", "min": 0, "thresholds": thresholds((1, "orange"), (10, "red")),
                                     "color": {"mode": "thresholds"}}, "overrides": []},
        "options": {"orientation": "horizontal", "displayMode": "lcd", "showUnfilled": True,
                    "reduceOptions": {"calcs": ["lastNotNull"], "values": False}},
    })

    p.append(lay.row("k8s_cluster_wide_sensitive_access_users_count"))
    cl_sel = 'verb=~"$verb",resource=~"$resource"'
    p.append({
        "type": "table", "id": next(lay.ids), "title": "Cluster-wide sensitive access",
        "datasource": PROM, "gridPos": lay.place(12, 12),
        "targets": [prom_target(f"k8s_cluster_wide_sensitive_access_users_count{{{cl_sel}}}", instant=True,
                                fmt="table")],
        "transformations": [
            {"id": "groupingToMatrix", "options": {"columnField": "verb", "rowField": "resource",
                                                   "valueField": "Value", "emptyValue": "zero"}}],
        "fieldConfig": {"defaults": {"custom": {"cellOptions": {"type": "color-background"}, "align": "center"},
                                     "thresholds": thresholds((1, "orange"), (3, "red")),
                                     "color": {"mode": "thresholds"}},
                        "overrides": [{"matcher": {"id": "byName", "options": "resource\\verb"},
                                       "properties": [{"id": "custom.cellOptions", "value": {"type": "auto"}}]}]},
        "options": {"showHeader": True, "cellHeight": "sm"},
    })
    p.append({
        "type": "timeseries", "id": next(lay.ids), "title": "Cluster-wide sensitive access over time",
        "datasource": PROM, "gridPos": lay.place(12, 12),
        "targets": [prom_target(f"k8s_cluster_wide_sensitive_access_users_count{{{cl_sel}}}",
                                "{{resource}} · {{verb}}")],
        "fieldConfig": {"defaults": {"unit": "none", "decimals": 0,
                                     "custom": {"lineInterpolation": "stepAfter", "fillOpacity": 0}},
                        "overrides": []},
        "options": {"legend": {"displayMode": "table", "placement": "right", "calcs": ["lastNotNull", "max"]},
                    "tooltip": {"mode": "multi", "sort": "desc"}},
    })

    variables = [
        prom_var("namespace", "Namespace", "k8s_namespace_sensitive_access_users_count", "namespace"),
        prom_var("resource", "Resource", BOTH, "resource"),
        prom_var("verb", "Verb", BOTH, "verb"),
    ]
    return dashboard("k8s-access-risk", "Kubernetes Access Risk (Prometheus)", p, variables,
                     ["kubernetes", "rbac", "security", "prometheus"], time_from="now-6h", refresh="30s",
                     desc="Operational view of risky RBAC access held by monitored users.")


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    for name, board in (("k8s-access-explorer.json", access_explorer()), ("k8s-access-risk.json", risk_dashboard())):
        (OUT / name).write_text(json.dumps(board, indent=2) + "\n", encoding="utf-8")
        print(f"wrote {OUT / name}")


if __name__ == "__main__":
    main()
