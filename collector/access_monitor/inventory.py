from __future__ import annotations

import base64
import binascii
import json
import re
import uuid
from dataclasses import dataclass, field
from pathlib import Path

MAX_INPUT_BYTES = 10 * 1024 * 1024
SUPPORTED_VERSIONS = {"v1"}
USERNAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._@:-]{0,252}$")
GROUP_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._@:/-]{0,252}$")


class InputError(ValueError):
    pass


@dataclass(frozen=True)
class Issue:
    code: str
    message: str
    ref: str = ""

    def as_dict(self) -> dict:
        return {"code": self.code, "message": self.message, "ref": self.ref}


@dataclass(frozen=True)
class Source:
    id: str
    name: str
    last_updated: str | None
    rows_affected: int | None
    replace: bool | None


@dataclass(frozen=True)
class User:
    record_id: str
    record_id_valid: bool
    username: str
    groups: tuple[str, ...]
    first_name: str
    last_name: str
    source_id: str
    source_name: str | None


@dataclass
class Inventory:
    version: str
    timestamp: str | None
    sources: dict[str, Source]
    users: list[User]
    issues: list[Issue] = field(default_factory=list)

    @property
    def usernames(self) -> set[str]:
        return {u.username for u in self.users}


def _reject_duplicate_keys(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise InputError(f"duplicate JSON key: {key!r}")
        out[key] = value
    return out


def _is_uuid(value: str) -> bool:
    try:
        return str(uuid.UUID(value)) == value.lower()
    except (ValueError, AttributeError, TypeError):
        return False


def _decode_source(raw: dict, issues: list[Issue]) -> Source | None:
    sid = raw.get("id")
    if not isinstance(sid, str) or not sid:
        issues.append(Issue("source_missing_id", "config entry has no id"))
        return None
    if not _is_uuid(sid):
        issues.append(Issue("source_invalid_uuid", "config id is not a valid UUID", sid))
    blob = raw.get("data", "")
    try:
        decoded = base64.b64decode(blob, validate=True).decode("utf-8").strip()
        payload = json.loads(decoded, object_pairs_hook=_reject_duplicate_keys)
    except (binascii.Error, UnicodeDecodeError, json.JSONDecodeError, InputError) as exc:
        issues.append(Issue("source_undecodable", f"config data could not be decoded: {exc.__class__.__name__}", sid))
        return Source(sid, "unknown", None, None, None)
    if not isinstance(payload, dict):
        issues.append(Issue("source_undecodable", "config data is not a JSON object", sid))
        return Source(sid, "unknown", None, None, None)
    rows = payload.get("rows_affected")
    rows_int: int | None = None
    if isinstance(rows, bool):
        rows = None
    if isinstance(rows, int):
        rows_int = rows
    elif isinstance(rows, str) and rows.isdigit():
        rows_int = int(rows)
        issues.append(Issue("source_rows_type", "rows_affected is a string, expected an integer", sid))
    elif rows is not None:
        issues.append(Issue("source_rows_type", "rows_affected is not numeric", sid))
    replace = payload.get("replace")
    return Source(
        id=sid,
        name=str(payload.get("source", "unknown")),
        last_updated=payload.get("last_updated"),
        rows_affected=rows_int,
        replace=replace if isinstance(replace, bool) else None,
    )


def _string_list(value) -> list[str] | None:
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        return None
    return value


def parse(document: dict) -> Inventory:
    if not isinstance(document, dict):
        raise InputError("input root must be an object")
    issues: list[Issue] = []
    metadata = document.get("metadata") or {}
    version = metadata.get("version")
    if version not in SUPPORTED_VERSIONS:
        raise InputError(f"unsupported input version: {version!r}")
    data = document.get("data")
    if not isinstance(data, list) or not data:
        raise InputError("input.data must be a non-empty list")

    sources: dict[str, Source] = {}
    users: list[User] = []
    seen_usernames: dict[str, str] = {}

    for block in data:
        if not isinstance(block, dict):
            raise InputError("input.data entries must be objects")
        for raw in block.get("configs") or []:
            if not isinstance(raw, dict):
                issues.append(Issue("source_malformed", "config entry is not an object"))
                continue
            src = _decode_source(raw, issues)
            if src:
                sources[src.id] = src
        internals = block.get("internals") or {}
        if not isinstance(internals, dict):
            raise InputError("internals must be an object")
        for record_id, rec in internals.items():
            if not isinstance(rec, dict):
                issues.append(Issue("user_malformed", "user record is not an object", record_id))
                continue
            valid_id = _is_uuid(record_id)
            if not valid_id:
                issues.append(Issue("user_invalid_uuid", "user record id is not a valid UUID", record_id))
            username = rec.get("username")
            if not isinstance(username, str) or not USERNAME_RE.match(username):
                issues.append(Issue("user_invalid_username", "username missing or contains disallowed characters", record_id))
                continue
            if username.startswith("system:"):
                issues.append(Issue("user_reserved_name", "username uses the reserved system: prefix", record_id))
            groups = _string_list(rec.get("groups", []))
            if groups is None:
                issues.append(Issue("user_invalid_groups", "groups must be a list of strings", record_id))
                groups = []
            clean_groups = []
            for g in groups:
                if not GROUP_RE.match(g):
                    issues.append(Issue("user_invalid_group", "group name contains disallowed characters", record_id))
                    continue
                if g.startswith("system:"):
                    issues.append(Issue("user_reserved_group", f"group {g} is a reserved system group", record_id))
                clean_groups.append(g)
            if len(set(clean_groups)) != len(clean_groups):
                issues.append(Issue("user_duplicate_group", "group listed more than once", record_id))
            source_id = rec.get("source", "")
            if source_id not in sources:
                issues.append(Issue("user_unknown_source", "user references a source that is not defined", record_id))
            if username in seen_usernames:
                issues.append(Issue("user_duplicate", f"username also defined in record {seen_usernames[username]}", record_id))
                continue
            seen_usernames[username] = record_id
            users.append(
                User(
                    record_id=record_id,
                    record_id_valid=valid_id,
                    username=username,
                    groups=tuple(dict.fromkeys(clean_groups)),
                    first_name=str(rec.get("first_name", "")),
                    last_name=str(rec.get("last_name", "")),
                    source_id=source_id,
                    source_name=sources[source_id].name if source_id in sources else None,
                )
            )

    for src in sources.values():
        actual = sum(1 for u in users if u.source_id == src.id)
        if src.rows_affected is not None and src.rows_affected != actual:
            issues.append(
                Issue(
                    "source_row_count_mismatch",
                    f"source {src.name} declares rows_affected={src.rows_affected} but {actual} users reference it",
                    src.id,
                )
            )

    return Inventory(
        version=version,
        timestamp=metadata.get("timestamp"),
        sources=sources,
        users=sorted(users, key=lambda u: u.username),
        issues=issues,
    )


def load(path: str | Path) -> Inventory:
    p = Path(path)
    size = p.stat().st_size
    if size > MAX_INPUT_BYTES:
        raise InputError(f"input file too large: {size} bytes")
    with p.open("rb") as fh:
        raw = fh.read(MAX_INPUT_BYTES + 1)
    try:
        document = json.loads(raw.decode("utf-8"), object_pairs_hook=_reject_duplicate_keys)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise InputError(f"input is not valid UTF-8 JSON: {exc}") from exc
    return parse(document)
