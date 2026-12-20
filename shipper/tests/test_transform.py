import json

import pytest

from log_shipper.shipper import Shipper, State
from log_shipper.transform import InvalidRecord, to_actions

DOC = {
    "username": "neda.ahmadi",
    "groups": ["dev", "qa"],
    "accesses": [
        {"namespace": "dev-ns", "is_cluster": False, "resources": {"pods": ["create", "read"]}},
        {"namespace": "default", "is_cluster": False, "resources": {"secrets": ["read"]},
         "resource_names": {"secrets": ["db"]}},
    ],
    "timestamp": "2026-12-20T06:10:45Z",
    "run_id": "r1",
    "cluster": "c",
    "first_name": "Neda",
    "last_name": "Ahmadi",
    "source": {"id": "s", "name": "AD"},
    "has_access": True,
    "risk": {"sensitive_permission_count": 1,
             "escalation_paths": [{"path": "workload_create", "description": "d", "evidence": ["e"]}]},
}


def test_flattens_into_grants_risks_and_user_docs():
    actions = to_actions(DOC)
    by_index = {}
    for index, _id, doc in actions:
        by_index.setdefault(index, []).append(doc)
    assert sorted(by_index) == ["k8s-access-grants-2026.12", "k8s-access-risks-2026.12", "k8s-access-users-2026.12"]
    grants = {(d["namespace"], d["resource"], d["verb"], d["resource_names_restricted"])
              for d in by_index["k8s-access-grants-2026.12"]}
    assert grants == {("dev-ns", "pods", "create", False), ("dev-ns", "pods", "read", False),
                      ("default", "secrets", "read", True)}
    user = by_index["k8s-access-users-2026.12"][0]
    assert user["grant_count"] == 3 and user["full_name"] == "Neda Ahmadi"


def test_ids_are_deterministic_so_replays_do_not_duplicate():
    assert [a[1] for a in to_actions(DOC)] == [a[1] for a in to_actions(json.loads(json.dumps(DOC)))]


def test_user_without_access_still_produces_a_user_doc():
    actions = to_actions({**DOC, "accesses": [], "has_access": False, "risk": {}})
    assert len(actions) == 1 and actions[0][2]["has_access"] is False


@pytest.mark.parametrize("bad", [{}, {"username": 1, "groups": [], "accesses": [], "timestamp": "x", "run_id": "r"},
                                 {**DOC, "timestamp": "not-a-date"}])
def test_invalid_records_are_rejected(bad):
    with pytest.raises(InvalidRecord):
        to_actions(bad)


class FakeES:
    def __init__(self, fail=False):
        self.fail = fail
        self.calls = []

    def bulk(self, actions):
        from log_shipper.es import ESError
        if self.fail:
            raise ESError("down")
        self.calls.append(actions)
        return len(actions)


def test_shipper_marks_done_only_after_success_and_dead_letters_bad_lines(tmp_path):
    runs = tmp_path / "runs"
    runs.mkdir()
    (runs / "a.jsonl").write_text(json.dumps(DOC) + "\n{not json}\n")
    (runs / ".tmp-partial").write_text("x")
    state = State(tmp_path / "state.json")
    failing = Shipper(FakeES(fail=True), runs, state, tmp_path / "dlq.jsonl")
    failing.tick()
    assert failing.pending() == [runs / "a.jsonl"]

    ok = Shipper(FakeES(), runs, State(tmp_path / "state.json"), tmp_path / "dlq.jsonl")
    assert ok.tick() == len(to_actions(DOC))
    assert ok.pending() == []
    assert "not json" in (tmp_path / "dlq.jsonl").read_text()
