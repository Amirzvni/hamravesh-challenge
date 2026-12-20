import json
from pathlib import Path

import pytest

from access_monitor import inventory as inv

from .fixtures import inventory_doc

INPUT = Path(__file__).resolve().parents[2] / "config" / "input.json"


def codes(i):
    return sorted(x.code for x in i.issues)


def test_task_input_loads_all_users_and_flags_issues():
    i = inv.load(INPUT)
    assert len(i.users) == 8
    assert {s.name for s in i.sources.values()} == {"AD", "LDAP"}
    bad = sorted(u.record_id for u in i.users if not u.record_id_valid)
    assert bad == [
        "d5e6f7g8-4567-8910-1121-314151617181",
        "e6f7g8h9-5678-9101-2131-415161718192",
        "f7g8h9i0-6789-1012-3141-516171819203",
    ]
    assert codes(i).count("user_invalid_uuid") == 3
    assert codes(i).count("source_rows_type") == 2
    assert codes(i).count("source_row_count_mismatch") == 2


def test_duplicate_json_keys_are_rejected(tmp_path):
    p = tmp_path / "in.json"
    p.write_text('{"metadata": {"version": "v1"}, "metadata": {"version": "v1"}, "data": []}')
    with pytest.raises(inv.InputError, match="duplicate JSON key"):
        inv.load(p)


def test_unsupported_version_is_rejected():
    with pytest.raises(inv.InputError):
        inv.parse({"metadata": {"version": "v2"}, "data": [{}]})


def test_duplicate_username_is_reported_and_kept_once():
    doc = inventory_doc([("a.b", ["dev"]), ("a.b", ["sre-production"])])
    i = inv.parse(doc)
    assert [u.username for u in i.users] == ["a.b"]
    assert "user_duplicate" in codes(i)


def test_reserved_group_and_bad_username_are_flagged():
    doc = inventory_doc([("ok.user", ["system:masters"]), ("bad user\n", ["dev"])])
    i = inv.parse(doc)
    assert [u.username for u in i.users] == ["ok.user"]
    assert "user_reserved_group" in codes(i)
    assert "user_invalid_username" in codes(i)


def test_undecodable_source_does_not_crash():
    doc = inventory_doc([("a.b", [])])
    doc["data"][0]["configs"][0]["data"] = "!!!not-base64"
    i = inv.parse(doc)
    assert "source_undecodable" in codes(i)
    assert len(i.users) == 1


def test_oversized_input_is_rejected(tmp_path, monkeypatch):
    p = tmp_path / "in.json"
    p.write_text(json.dumps(inventory_doc([("a.b", [])])))
    monkeypatch.setattr(inv, "MAX_INPUT_BYTES", 10)
    with pytest.raises(inv.InputError, match="too large"):
        inv.load(p)
