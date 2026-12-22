from __future__ import annotations

import hashlib
import json
import re
from collections import defaultdict
from datetime import datetime
from pathlib import PurePosixPath
from typing import Any, Iterable
from urllib.parse import urlsplit

from .permissions import indexed_unix_permissions


class ValidationError(ValueError):
    """Raised when harvested metadata violates the fixed pilot schema."""


_SAFE_ID = re.compile(r"^[a-z][a-z0-9_-]{0,31}$")
_KINDS = {"file", "directory"}


def validate_relative_path(path: str) -> str:
    if not isinstance(path, str):
        raise ValidationError("path must be a string")
    raw = path.strip()
    if not raw or raw.startswith(("/", "gfarm:", "~")) or "\\" in raw:
        raise ValidationError("path must be a non-empty relative POSIX path")
    if any(ord(char) < 32 for char in raw):
        raise ValidationError("control character in path")
    parts = PurePosixPath(raw).parts
    if any(part in ("", ".", "..") for part in parts) or len(parts) > 32:
        raise ValidationError("unsafe path")
    return "/".join(parts)


def validate_gfarm_root_uri(value: str) -> str:
    if not isinstance(value, str):
        raise ValidationError("Gfarm root URI must be a string")
    raw = value.strip().rstrip("/")
    try:
        parsed = urlsplit(raw)
    except ValueError as exc:
        raise ValidationError("invalid Gfarm root URI") from exc
    if (
        parsed.scheme != "gfarm"
        or parsed.netloc
        or parsed.query
        or parsed.fragment
        or not parsed.path.startswith("/")
    ):
        raise ValidationError("Gfarm root URI must use gfarm:///absolute/path")
    parts = PurePosixPath(parsed.path).parts
    if len(parts) < 2 or any(part in (".", "..") for part in parts):
        raise ValidationError("unsafe Gfarm root URI path")
    canonical_path = "/" + "/".join(part for part in parts if part != "/")
    if canonical_path != parsed.path.rstrip("/"):
        raise ValidationError("Gfarm root URI must be canonical")
    return f"gfarm://{canonical_path}"


def gfarm_locator(root_id: str, root_uri: str, relative_path: str) -> dict[str, str]:
    if not _SAFE_ID.fullmatch(root_id):
        raise ValidationError("invalid root_id")
    canonical_root = validate_gfarm_root_uri(root_uri)
    path = validate_relative_path(relative_path)
    root_path = urlsplit(canonical_root).path
    filepath = f"{root_path}/{path}"
    return {
        "protocol": "gfarm",
        "root_id": root_id,
        "root_uri": canonical_root,
        "relative_path": path,
        "filepath": filepath,
        "uri": f"gfarm://{filepath}",
        "access_method": "gfarm-client",
        "authorization": "gfarm-acl",
    }


def gfarm_object_binding(entry: dict[str, Any]) -> dict[str, Any]:
    """Normalize the immutable-enough Gfarm object identity captured at harvest time.

    A path is a locator, not an object identity: Gfarm can reuse an inode after a
    delete/recreate operation while increasing its generation.  Both values are
    therefore required together.  Older inventory sources remain loadable, but their
    binding is explicitly ``unknown`` and a live-authorized response must fail closed.
    """

    if isinstance(entry.get("inode"), bool) or isinstance(entry.get("generation"), bool):
        raise ValidationError("Gfarm inode and generation must be integers, not booleans")
    inode = _clean_nonnegative_int(entry.get("inode"))
    generation = _clean_nonnegative_int(entry.get("generation"))
    if (inode is None) != (generation is None):
        raise ValidationError("Gfarm inode and generation must be supplied together")
    observed_at = _clean_optional(entry.get("binding_observed_at"), 64)
    if inode is None:
        if observed_at is not None:
            raise ValidationError("binding_observed_at requires Gfarm inode and generation")
        return {
            "scheme": "unknown",
            "inode": None,
            "generation": None,
            "observed_at": None,
        }
    return {
        "scheme": "gfarm-inode-generation-v1",
        "inode": inode,
        "generation": generation,
        "observed_at": observed_at,
    }


def document_id(root_id: str, path: str) -> str:
    return hashlib.sha256(f"{root_id}\0{path}".encode("utf-8")).hexdigest()


def _clean_optional(value: Any, maximum: int = 512) -> str | None:
    if value is None:
        return None
    cleaned = str(value).strip()
    if not cleaned:
        return None
    if any(ord(char) < 32 and char not in "\t" for char in cleaned):
        raise ValidationError("control character in metadata value")
    return cleaned[:maximum]


def _clean_nonnegative_int(value: Any) -> int | None:
    if value is None or value == "":
        return None
    try:
        cleaned = int(value)
    except (TypeError, ValueError) as exc:
        raise ValidationError("metadata value must be an integer") from exc
    if cleaned < 0:
        raise ValidationError("metadata integer must be non-negative")
    return cleaned


def _execution_duration_ms(start_at: str | None, end_at: str | None) -> int | None:
    """Derive a non-negative elapsed time from timezone-aware ISO timestamps.

    Existing passports have historically allowed missing or malformed timestamps
    (the OpenSearch date mapping uses ``ignore_malformed``).  Keep those records
    loadable and expose no derived duration rather than manufacturing a value.
    """

    if start_at is None or end_at is None:
        return None

    def parse(value: str) -> datetime | None:
        candidate = f"{value[:-1]}+00:00" if value.endswith(("Z", "z")) else value
        try:
            timestamp = datetime.fromisoformat(candidate)
        except ValueError:
            return None
        if timestamp.tzinfo is None or timestamp.utcoffset() is None:
            return None
        return timestamp

    start = parse(start_at)
    end = parse(end_at)
    if start is None or end is None or end < start:
        return None
    elapsed = end - start
    return (
        (elapsed.days * 86_400 + elapsed.seconds) * 1_000
        + elapsed.microseconds // 1_000
    )


def _normalize_lineage_entry(lineage: dict[str, Any]) -> dict[str, str | None]:
    return {
        "relation": _clean_optional(lineage.get("relation"), 64),
        "parent_run_id": _clean_optional(lineage.get("parent_run_id"), 128),
        "parent_component_id": _clean_optional(
            lineage.get("parent_component_id"), 128
        ),
        "parent_output_id": _clean_optional(lineage.get("parent_output_id"), 128),
        "uri": _clean_optional(lineage.get("uri"), 4096),
        "inode": _clean_optional(lineage.get("inode"), 32),
        "generation": _clean_optional(lineage.get("generation"), 32),
        "size_bytes": _clean_optional(lineage.get("size_bytes"), 32),
        "mtime_utc": _clean_optional(lineage.get("mtime_utc"), 64),
        "checksum_algorithm": _clean_optional(
            lineage.get("checksum_algorithm"), 32
        ),
        "checksum": _clean_optional(lineage.get("checksum"), 128),
        "binding_source": _clean_optional(lineage.get("binding_source"), 64),
        "contract_path": _clean_optional(lineage.get("contract_path"), 4096),
        "parent_passport_sha256": _clean_optional(
            lineage.get("parent_passport_sha256"), 64
        ),
        "source_run_json_sha256": _clean_optional(
            lineage.get("source_run_json_sha256"), 64
        ),
        "stage_in_local_sha256": _clean_optional(
            lineage.get("stage_in_local_sha256"), 64
        ),
        "source_output_sha256": _clean_optional(
            lineage.get("source_output_sha256"), 64
        ),
    }


def _normalize_lineage(value: Any) -> dict[str, Any] | list[dict[str, Any]]:
    if isinstance(value, list):
        if not 2 <= len(value) <= 32 or any(not isinstance(item, dict) for item in value):
            raise ValidationError("multi-parent lineage must contain 2 to 32 objects")
        result = [_normalize_lineage_entry(item) for item in value]
        required = (
            "relation",
            "parent_run_id",
            "parent_component_id",
            "parent_output_id",
            "uri",
            "inode",
            "generation",
            "size_bytes",
            "mtime_utc",
            "checksum_algorithm",
            "checksum",
        )
        if any(item[name] is None for item in result for name in required):
            raise ValidationError("multi-parent lineage contains an incomplete parent")
        if any(
            item["relation"] != "wasDerivedFrom"
            or item["checksum_algorithm"] != "sha256"
            or not re.fullmatch(r"[0-9a-f]{64}", item["checksum"] or "")
            for item in result
        ):
            raise ValidationError("multi-parent lineage parent contract is invalid")
        for item in result:
            source = item["binding_source"]
            if source is None:
                continue
            if (
                source not in {
                    "static-predeclared-v1",
                    "dynamic-staged-input-run-json-v1",
                    "dynamic-same-task-run-json-v1",
                }
                or item["contract_path"] is None
                or not re.fullmatch(r"[0-9a-f]{64}", item["parent_passport_sha256"] or "")
            ):
                raise ValidationError("multi-parent lineage binding evidence is invalid")
            if source == "dynamic-staged-input-run-json-v1" and (
                not re.fullmatch(r"[0-9a-f]{64}", item["source_run_json_sha256"] or "")
                or item["stage_in_local_sha256"] != item["checksum"]
                or item["source_output_sha256"] != item["stage_in_local_sha256"]
            ):
                raise ValidationError("multi-parent dynamic stage-in evidence is invalid")
            if source == "dynamic-same-task-run-json-v1" and (
                not re.fullmatch(r"[0-9a-f]{64}", item["source_run_json_sha256"] or "")
                or item["source_output_sha256"] != item["checksum"]
                or item["stage_in_local_sha256"] is not None
            ):
                raise ValidationError("multi-parent dynamic same-task evidence is invalid")
        identities = [
            (
                item["parent_run_id"],
                item["parent_component_id"],
                item["parent_output_id"],
            )
            for item in result
        ]
        uris = [item["uri"] for item in result]
        if len(set(identities)) != len(identities) or len(set(uris)) != len(uris):
            raise ValidationError("multi-parent lineage contains a duplicate parent")
        return result
    return _normalize_lineage_entry(value if isinstance(value, dict) else {})


def normalize_passport(raw: dict[str, Any] | None) -> dict[str, Any]:
    raw = raw or {}
    software = raw.get("software") if isinstance(raw.get("software"), dict) else {}
    execution = raw.get("execution") if isinstance(raw.get("execution"), dict) else {}
    environment = raw.get("environment") if isinstance(raw.get("environment"), dict) else {}
    workflow = raw.get("workflow") if isinstance(raw.get("workflow"), dict) else {}
    provenance = raw.get("provenance") if isinstance(raw.get("provenance"), dict) else {}
    component = raw.get("component") if isinstance(raw.get("component"), dict) else {}
    raw_storage = raw.get("storage")
    if not isinstance(raw_storage, dict):
        raw_storage = raw.get("passport_storage")
    passport_storage = raw_storage if isinstance(raw_storage, dict) else {}
    lineage = _normalize_lineage(raw.get("lineage"))
    policy = raw.get("policy") if isinstance(raw.get("policy"), dict) else {}
    job_control = raw.get("job_control") if isinstance(raw.get("job_control"), dict) else {}
    mcp = job_control.get("mcp") if isinstance(job_control.get("mcp"), dict) else {}
    capture = raw.get("capture") if isinstance(raw.get("capture"), dict) else {}
    live_acl = raw.get("live_acl") if isinstance(raw.get("live_acl"), dict) else {}
    live_acl_profile = _clean_optional(live_acl.get("profile"), 64)
    if live_acl_profile not in {
        None,
        "posix-base-only-v1",
        "metadata-harvester-only-v1",
        "extended-acl-unclassified",
    }:
        raise ValidationError("unsupported live Gfarm ACL profile")
    modules = environment.get("modules", [])
    if isinstance(modules, str):
        modules = [item.strip() for item in modules.split(",") if item.strip()]
    if not isinstance(modules, list):
        raise ValidationError("environment.modules must be a list or comma-separated string")
    passport_digest = _clean_optional(raw.get("passport_digest"), 64)
    if passport_digest is not None and not re.fullmatch(r"[0-9a-f]{64}", passport_digest):
        raise ValidationError("passport_digest must be 64 lowercase hexadecimal characters")
    execution_start_at = _clean_optional(execution.get("start_at"), 64)
    execution_end_at = _clean_optional(execution.get("end_at"), 64)
    return {
        "schema_version": _clean_optional(raw.get("schema_version"), 32),
        "passport_id": _clean_optional(raw.get("passport_id"), 128),
        "run_id": _clean_optional(raw.get("run_id"), 128),
        "attempt_no": _clean_optional(raw.get("attempt_no"), 32),
        "output_id": _clean_optional(raw.get("output_id"), 128),
        "project": _clean_optional(raw.get("project")),
        "workflow": {
            "name": _clean_optional(workflow.get("name")),
            "version": _clean_optional(workflow.get("version")),
            "commit": _clean_optional(workflow.get("commit"), 128),
        },
        "component": {
            "id": _clean_optional(component.get("id"), 128),
            "name": _clean_optional(component.get("name"), 256),
            "definition_digest": _clean_optional(
                component.get("definitionDigest", component.get("definition_digest")), 128
            ),
        },
        "software": {
            "name": _clean_optional(software.get("name")),
            "version": _clean_optional(software.get("version")),
            "version_source": _clean_optional(
                software.get("version_source", software.get("versionSource")), 128
            ),
        },
        "execution": {
            "site": _clean_optional(execution.get("site")),
            "compute_system": _clean_optional(execution.get("compute_system")),
            "scheduler": _clean_optional(execution.get("scheduler")),
            "job_id": _clean_optional(execution.get("job_id")),
            "accepted_at": _clean_optional(execution.get("accepted_at"), 64),
            "start_at": execution_start_at,
            "end_at": execution_end_at,
            "duration_ms": _execution_duration_ms(
                execution_start_at, execution_end_at
            ),
            "status": _clean_optional(execution.get("status"), 64),
            "raw_terminal_state": _clean_optional(execution.get("raw_terminal_state"), 128),
            "return_code": _clean_optional(execution.get("return_code"), 32),
            "end_code": _clean_optional(execution.get("end_code"), 64),
            "user": _clean_optional(execution.get("user"), 128),
            "group": _clean_optional(execution.get("group"), 128),
            "node_num": _clean_optional(execution.get("node_num"), 32),
            "cpu_num": _clean_optional(execution.get("cpu_num"), 32),
            "resource_group": _clean_optional(execution.get("resource_group"), 128),
            "queue": _clean_optional(execution.get("queue"), 128),
        },
        "environment": {
            "compiler": _clean_optional(environment.get("compiler")),
            "mpi": _clean_optional(environment.get("mpi")),
            "modules": [value for item in modules if (value := _clean_optional(item, 256))][:128],
        },
        "provenance": {
            "container_image_digest": _clean_optional(provenance.get("container_image_digest"), 256),
            "command_executable": _clean_optional(provenance.get("command_executable")),
            "created_at": _clean_optional(provenance.get("created_at"), 64),
            "updated_at": _clean_optional(provenance.get("updated_at"), 64),
            "updated_at_epoch_seconds": _clean_nonnegative_int(
                provenance.get("updated_at_epoch_seconds")
            ),
        },
        "passport_storage": {
            "uri": _clean_optional(passport_storage.get("uri"), 4096),
            "root_id": _clean_optional(
                passport_storage.get("rootId", passport_storage.get("root_id")), 128
            ),
            "relative_path": _clean_optional(
                passport_storage.get("relativePath", passport_storage.get("relative_path")),
                4096,
            ),
            "inode": _clean_optional(passport_storage.get("inode"), 32),
            "generation": _clean_optional(passport_storage.get("generation"), 32),
            "size_bytes": _clean_optional(
                passport_storage.get("sizeBytes", passport_storage.get("size_bytes")), 32
            ),
            "mtime_utc": _clean_optional(
                passport_storage.get("mtimeUtc", passport_storage.get("mtime_utc")), 64
            ),
            "checksum_algorithm": _clean_optional(
                passport_storage.get(
                    "checksumAlgorithm", passport_storage.get("checksum_algorithm")
                ),
                32,
            ),
            "checksum": _clean_optional(passport_storage.get("checksum"), 128),
        },
        "lineage": lineage,
        "policy": {
            "owner": _clean_optional(policy.get("owner"), 128),
            "group": _clean_optional(policy.get("group"), 128),
            "mode": _clean_optional(policy.get("mode"), 32),
            "requested_mode": _clean_optional(
                policy.get("requestedMode", policy.get("requested_mode")), 32
            ),
            "acl_present": _clean_optional(
                policy.get("aclPresent", policy.get("acl_present")), 16
            ),
        },
        "live_acl": {
            "profile": live_acl_profile,
            "access_acl_sha256": _clean_optional(live_acl.get("access_acl_sha256"), 64),
            "owner_perms": _clean_optional(live_acl.get("owner_perms"), 3),
            "group_perms": _clean_optional(live_acl.get("group_perms"), 3),
            "mask_perms": _clean_optional(live_acl.get("mask_perms"), 3),
            "other_perms": _clean_optional(live_acl.get("other_perms"), 3),
            "metadata_harvester": _clean_optional(live_acl.get("metadata_harvester"), 128),
            "metadata_harvester_perms": _clean_optional(
                live_acl.get("metadata_harvester_perms"), 3
            ),
            "observed_at": _clean_optional(live_acl.get("observed_at"), 64),
        },
        "job_control": {
            "transport": _clean_optional(job_control.get("transport"), 128),
            "submission_intent_id": _clean_optional(
                job_control.get(
                    "submissionIntentId", job_control.get("submission_intent_id")
                ),
                256,
            ),
            "client_request_id": _clean_optional(
                job_control.get("clientRequestId", job_control.get("client_request_id")),
                256,
            ),
            "idempotency_key_digest": _clean_optional(
                job_control.get(
                    "idempotencyKeyDigest", job_control.get("idempotency_key_digest")
                ),
                128,
            ),
            "job_handle": _clean_optional(
                job_control.get("jobHandle", job_control.get("job_handle")), 128
            ),
            "adapter_version": _clean_optional(
                job_control.get("adapterVersion", job_control.get("adapter_version")), 128
            ),
            "adapter_source_digest": _clean_optional(
                job_control.get(
                    "adapterSourceDigest", job_control.get("adapter_source_digest")
                ),
                128,
            ),
            "state_mapping_version": _clean_optional(
                job_control.get(
                    "stateMappingVersion", job_control.get("state_mapping_version")
                ),
                128,
            ),
            "raw_response_digest": _clean_optional(job_control.get("raw_response_digest"), 128),
            "mcp": {
                "version": _clean_optional(mcp.get("version"), 128),
                "commit": _clean_optional(mcp.get("commit"), 128),
                "tool_contract_digest": _clean_optional(
                    mcp.get("toolContractDigest", mcp.get("tool_contract_digest")), 128
                ),
            },
        },
        "passport_digest": passport_digest,
        "capture": {
            "method": _clean_optional(capture.get("method")) or "gfarm-basic",
            "time": _clean_optional(capture.get("time")),
            "agent_version": _clean_optional(capture.get("agent_version")),
            "transport": _clean_optional(capture.get("transport"), 128),
            "collector_version": _clean_optional(capture.get("collector_version"), 128),
        },
    }


def normalize_entry(
    root_id: str,
    entry: dict[str, Any],
    run_id: str,
    passport: dict[str, Any] | None = None,
    *,
    root_uri: str,
) -> dict[str, Any]:
    if not _SAFE_ID.fullmatch(root_id):
        raise ValidationError("invalid root_id")
    path = validate_relative_path(entry.get("path", ""))
    kind = entry.get("type")
    if kind not in _KINDS:
        raise ValidationError(f"unsupported entry type: {kind!r}")
    try:
        size_bytes = int(entry.get("size_bytes", 0))
    except (TypeError, ValueError) as exc:
        raise ValidationError("size_bytes must be an integer") from exc
    if size_bytes < 0:
        raise ValidationError("size_bytes must be non-negative")
    normalized_passport = normalize_passport(passport)
    has_execution_metadata = any(
        value
        for section in ("workflow", "software", "execution", "environment", "provenance")
        for value in normalized_passport[section].values()
    ) or bool(
        normalized_passport["project"]
        or normalized_passport["passport_digest"]
        or normalized_passport["run_id"]
    )
    pure = PurePosixPath(path)
    result = {
        "document_id": document_id(root_id, path),
        "root_id": root_id,
        "path": path,
        "name": pure.name,
        "parent_path": "" if str(pure.parent) == "." else str(pure.parent),
        "kind": kind,
        "extension": pure.suffix.lower().lstrip("."),
        "mode": _clean_optional(entry.get("mode"), 32),
        "owner": _clean_optional(entry.get("owner"), 128),
        "group": _clean_optional(entry.get("group"), 128),
        "permissions": indexed_unix_permissions(
            entry.get("mode"),
            entry.get("acl_present"),
            normalized_passport["live_acl"]["profile"],
            normalized_passport["live_acl"],
        ),
        "size_bytes": size_bytes,
        "mtime_utc": _clean_optional(entry.get("mtime_utc"), 64),
        "metadata_profile": "M1" if has_execution_metadata else "M0",
        "last_seen_run_id": run_id,
        "gfarm": {
            **gfarm_locator(root_id, root_uri, path),
            "binding": gfarm_object_binding(entry),
        },
        **normalized_passport,
    }
    return result


def load_passports(lines: Iterable[str]) -> dict[tuple[str, str], dict[str, Any]]:
    records: list[dict[str, Any]] = []
    for number, line in enumerate(lines, start=1):
        if not line.strip():
            continue
        try:
            raw = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ValidationError(f"invalid passport JSON at line {number}") from exc
        if not isinstance(raw, dict):
            raise ValidationError(f"passport JSON at line {number} must be an object")
        records.append(raw)
    return load_passport_records(records)


def load_passport_records(records: Iterable[dict[str, Any]]) -> dict[tuple[str, str], dict[str, Any]]:
    passports: dict[tuple[str, str], dict[str, Any]] = {}
    for number, raw in enumerate(records, start=1):
        if not isinstance(raw, dict):
            raise ValidationError(f"passport record {number} must be an object")
        root_id = str(raw.get("root_id", ""))
        path = validate_relative_path(raw.get("path", ""))
        if not _SAFE_ID.fullmatch(root_id):
            raise ValidationError(f"invalid passport root_id at record {number}")
        key = (root_id, path)
        if key in passports:
            raise ValidationError(f"duplicate passport for {root_id}:{path}")
        passports[key] = raw
    return passports


def directory_aggregates(documents: list[dict[str, Any]]) -> list[dict[str, Any]]:
    aggregates: dict[str, dict[str, int]] = defaultdict(lambda: {"files": 0, "bytes": 0})
    directories = {doc["path"] for doc in documents if doc["kind"] == "directory"}
    for doc in documents:
        if doc["kind"] != "file":
            continue
        parents = list(PurePosixPath(doc["path"]).parents)
        for parent in parents:
            name = "" if str(parent) == "." else str(parent)
            aggregates[name]["files"] += 1
            aggregates[name]["bytes"] += doc["size_bytes"]
    result = [{"path": "", **aggregates[""]}]
    for path in sorted(directories, key=lambda value: (value.count("/"), value)):
        result.append({"path": path, **aggregates[path]})
    return result
