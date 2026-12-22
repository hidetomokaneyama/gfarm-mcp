from __future__ import annotations

import hashlib
import os
import re
from datetime import datetime, timezone
from pathlib import PurePosixPath
from typing import Any
from urllib.parse import urlsplit
from xml.etree import ElementTree

from hpci_mcp.core import CommandError, GfarmOps, PolicyError


PASSPORT_ATTR = "a3.execution_passport"
MAX_PASSPORT_BYTES = 128 * 1024
MAX_PASSPORTS_CEILING = 4096
MAX_OBJECT_BINDINGS_CEILING = 4096


def _bounded_env_limit(name: str, default: int, maximum: int) -> int:
    """Read one optional test-only capacity override without removing its ceiling."""

    raw = os.environ.get(name)
    if raw is None:
        return default
    if re.fullmatch(r"[1-9][0-9]{0,4}", raw) is None:
        raise PolicyError(f"{name} must be a positive decimal integer")
    value = int(raw)
    if value > maximum:
        raise PolicyError(f"{name} exceeds the reviewed test ceiling")
    return value


MAX_PASSPORTS = _bounded_env_limit(
    "HPCI_MCP_MAX_XML_PASSPORTS", 500, MAX_PASSPORTS_CEILING
)
MAX_OBJECT_BINDINGS = _bounded_env_limit(
    "HPCI_MCP_MAX_OBJECT_BINDINGS", 1000, MAX_OBJECT_BINDINGS_CEILING
)
MAX_LINEAGE_PARENTS = 32
MULTI_LINEAGE_SCHEMA = "2.2-trial-20260826"
OUTPUT_MODES = {"0600", "0640", "0644"}
_SAFE_LINEAGE_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
_LINEAGE_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_LINEAGE_BINDING_SOURCES = {
    "static-predeclared-v1",
    "dynamic-staged-input-run-json-v1",
    "dynamic-same-task-run-json-v1",
}
_UTC_TIMESTAMP = re.compile(
    r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]+)?Z$"
)
_XML_CLIENT_BIN = re.compile(r"^/opt/gfarm-[A-Za-z0-9._-]+/bin$")
_GFSTAT_BINDING = re.compile(r"Inode:\s+(\d+)\s+Gen:\s+(\d+)")
_GFSTAT_MODE = re.compile(r"Mode: \(([0-7]{4})\) Uid: \(([^)]+)\) Gid: \(\s*([^)]+)\)")
_GFSTAT_SIZE = re.compile(r"Size:\s+(\d+)\s+Filetype:")
_GFSTAT_MTIME = re.compile(
    r"^Modify:\s+([0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2})"
    r"(?:\.[0-9]+)?\s+([+-][0-9]{4})\s*$",
    re.MULTILINE,
)
_ACL_ENTRY = re.compile(
    r"^(default:)?(user|group|mask|other):([^:]*):([rwx-]{3})$"
)


def _bounded_text(value: str | None, maximum: int = 512) -> str | None:
    if value is None:
        return None
    cleaned = value.strip()
    if not cleaned:
        return None
    if any(ord(char) < 32 and char not in "\t\n\r" for char in cleaned):
        raise PolicyError("control character in XML passport value")
    return cleaned[:maximum]


def _single_child(root: ElementTree.Element, tag: str) -> ElementTree.Element | None:
    children = root.findall(tag)
    if len(children) > 1:
        raise PolicyError(f"duplicate XML passport element: {tag}")
    return children[0] if children else None


def _attributes(element: ElementTree.Element | None, names: tuple[str, ...]) -> dict[str, str | None]:
    if element is None:
        return {name: None for name in names}
    return {name: _bounded_text(element.get(name)) for name in names}


def _strict_attributes(
    element: ElementTree.Element | None,
    names: tuple[str, ...],
    maximums: dict[str, int],
) -> dict[str, str]:
    if element is None:
        raise PolicyError("schema version 2.2 requires the XML passport element")
    result: dict[str, str] = {}
    for name in names:
        value = element.get(name)
        maximum = maximums.get(name, 512)
        if (
            value is None
            or not value
            or value != value.strip()
            or len(value) > maximum
            or any(ord(char) < 32 or ord(char) == 127 for char in value)
        ):
            raise PolicyError(f"schema version 2.2 attribute {name} is missing or unsafe")
        result[name] = value
    return result


def _canonical_gfarm_uri(value: str) -> str:
    try:
        parsed = urlsplit(value)
    except ValueError as exc:
        raise PolicyError("schema version 2.2 Gfarm URI is invalid") from exc
    if (
        parsed.scheme != "gfarm"
        or parsed.netloc
        or parsed.query
        or parsed.fragment
        or not parsed.path.startswith("/")
    ):
        raise PolicyError("schema version 2.2 Gfarm URI is not authority-free")
    parts = PurePosixPath(parsed.path).parts
    if len(parts) < 2 or any(part in (".", "..") for part in parts):
        raise PolicyError("schema version 2.2 Gfarm URI path is unsafe")
    canonical_path = "/" + "/".join(part for part in parts if part != "/")
    if canonical_path != parsed.path.rstrip("/") or value != f"gfarm://{canonical_path}":
        raise PolicyError("schema version 2.2 Gfarm URI is not canonical")
    return value


def _valid_utc(value: str) -> bool:
    if not _UTC_TIMESTAMP.fullmatch(value):
        return False
    try:
        return datetime.fromisoformat(value[:-1] + "+00:00").utcoffset() is not None
    except ValueError:
        return False


def _parse_live_gfstat(text: str, uri: str) -> dict[str, Any]:
    """Parse one complete point-in-time Gfarm object fence."""

    binding = _GFSTAT_BINDING.search(text)
    mode = _GFSTAT_MODE.search(text)
    size = _GFSTAT_SIZE.search(text)
    mtime = _GFSTAT_MTIME.search(text)
    if not all((binding, mode, size, mtime)):
        raise CommandError("gfstat did not return a complete execution-passport fence")
    assert binding and mode and size and mtime
    timestamp = datetime.strptime(
        f"{mtime.group(1)} {mtime.group(2)}", "%Y-%m-%d %H:%M:%S %z"
    ).astimezone(timezone.utc)
    return {
        "uri": uri,
        "inode": binding.group(1),
        "generation": binding.group(2),
        "sizeBytes": size.group(1),
        "mtimeUtc": timestamp.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "mode": mode.group(1),
        "owner": mode.group(2).strip(),
        "group": mode.group(3).strip(),
    }


def parse_execution_passport(xml_text: str, root_id: str, relative_path: str) -> dict[str, Any]:
    encoded = xml_text.encode("utf-8")
    if len(encoded) > MAX_PASSPORT_BYTES:
        raise PolicyError("XML passport exceeds the byte limit")
    upper = xml_text.upper()
    if "<!DOCTYPE" in upper or "<!ENTITY" in upper:
        raise PolicyError("DTD and entity declarations are not permitted")
    try:
        root = ElementTree.fromstring(xml_text)
    except ElementTree.ParseError as exc:
        raise PolicyError("invalid XML passport") from exc
    if root.tag != "executionPassport":
        raise PolicyError("unexpected XML passport root element")
    schema_version = _bounded_text(root.get("schemaVersion"), 32)

    workflow = _attributes(
        _single_child(root, "workflowEngine"), ("name", "version", "commit")
    )
    site = _attributes(_single_child(root, "site"), ("name",))
    compute = _attributes(_single_child(root, "computeSystem"), ("name",))
    scheduler = _attributes(_single_child(root, "scheduler"), ("name", "jobId"))
    component = _attributes(
        _single_child(root, "component"), ("id", "name", "definitionDigest")
    )
    execution = _attributes(
        _single_child(root, "execution"),
        (
            "acceptedAt",
            "startAt",
            "endAt",
            "status",
            "rawTerminalState",
            "returnCode",
            "endCode",
            "user",
            "group",
            "nodeNum",
            "cpuNum",
            "resourceGroup",
            "queue",
        ),
    )
    storage_element = _single_child(root, "storage")
    storage_attribute_names = (
        "uri",
        "rootId",
        "relativePath",
        "inode",
        "generation",
        "sizeBytes",
        "mtimeUtc",
        "checksumAlgorithm",
        "checksum",
    )
    storage = _attributes(storage_element, storage_attribute_names)
    if schema_version == MULTI_LINEAGE_SCHEMA:
        storage = _strict_attributes(
            storage_element,
            storage_attribute_names,
            {
                "uri": 4096,
                "rootId": 128,
                "relativePath": 4096,
                "inode": 32,
                "generation": 32,
                "sizeBytes": 32,
                "mtimeUtc": 64,
                "checksumAlgorithm": 32,
                "checksum": 64,
            },
        )
        canonical_storage_uri = _canonical_gfarm_uri(storage["uri"])
        relative = storage["relativePath"]
        relative_parts = PurePosixPath(relative).parts
        if (
            storage["rootId"] != root_id
            or relative != relative_path
            or relative.startswith("/")
            or not relative_parts
            or any(part in ("", ".", "..") for part in relative_parts)
            or not canonical_storage_uri.endswith(f"/{relative}")
            or PurePosixPath(urlsplit(canonical_storage_uri).path).name
            != root.get("outputId")
        ):
            raise PolicyError("schema version 2.2 storage locator does not match the requested object")
        if any(not storage[name].isdigit() for name in ("inode", "generation", "sizeBytes")):
            raise PolicyError("schema version 2.2 storage binding is invalid")
        if not _valid_utc(storage["mtimeUtc"]):
            raise PolicyError("schema version 2.2 storage mtime is invalid")
        if (
            storage["checksumAlgorithm"] != "sha256"
            or not _LINEAGE_SHA256.fullmatch(storage["checksum"])
        ):
            raise PolicyError("schema version 2.2 storage checksum is invalid")
    lineage_attribute_names = (
        "relation",
        "parentRunId",
        "parentComponentId",
        "parentOutputId",
        "uri",
        "inode",
        "generation",
        "sizeBytes",
        "mtimeUtc",
        "checksumAlgorithm",
        "checksum",
    )
    singleton_lineages = root.findall("lineage")
    lineage_containers = root.findall("lineageParents")
    if len(singleton_lineages) > 1 or len(lineage_containers) > 1:
        raise PolicyError("duplicate XML passport lineage element")
    if singleton_lineages and lineage_containers:
        raise PolicyError("mixed singleton and multi-parent lineage is forbidden")
    lineage_elements: list[ElementTree.Element] = []
    if lineage_containers:
        if schema_version != MULTI_LINEAGE_SCHEMA:
            raise PolicyError("multi-parent lineage requires schema version 2.2")
        container = lineage_containers[0]
        if any(child.tag != "parent" for child in container):
            raise PolicyError("unexpected child in multi-parent lineage")
        lineage_elements = list(container)
        if not 2 <= len(lineage_elements) <= MAX_LINEAGE_PARENTS:
            raise PolicyError("multi-parent lineage cardinality is outside the safe bound")
        if container.get("count") != str(len(lineage_elements)):
            raise PolicyError("multi-parent lineage count does not match its children")
        for index, element in enumerate(lineage_elements, start=1):
            if element.get("ordinal") != str(index):
                raise PolicyError("multi-parent lineage ordinal is not canonical")
    elif singleton_lineages:
        lineage_elements = singleton_lineages
    lineage_entries = [
        _strict_attributes(
            element,
            lineage_attribute_names,
            {
                "relation": 64,
                "parentRunId": 128,
                "parentComponentId": 128,
                "parentOutputId": 128,
                "uri": 4096,
                "inode": 32,
                "generation": 32,
                "sizeBytes": 32,
                "mtimeUtc": 64,
                "checksumAlgorithm": 32,
                "checksum": 64,
            },
        )
        if schema_version == MULTI_LINEAGE_SCHEMA
        else _attributes(element, lineage_attribute_names)
        for element in lineage_elements
    ]
    if schema_version == MULTI_LINEAGE_SCHEMA:
        run_id = _bounded_text(root.get("runId"), 128)
        for element, entry in zip(lineage_elements, lineage_entries):
            if any(entry[name] is None for name in lineage_attribute_names):
                raise PolicyError("schema version 2.2 lineage parent is incomplete")
            if entry["relation"] != "wasDerivedFrom":
                raise PolicyError("schema version 2.2 lineage relation is invalid")
            if entry["parentRunId"] != run_id:
                raise PolicyError("schema version 2.2 lineage cannot cross WHEEL runs")
            for name in ("parentRunId", "parentComponentId", "parentOutputId"):
                if not _SAFE_LINEAGE_ID.fullmatch(entry[name] or ""):
                    raise PolicyError("schema version 2.2 lineage identity is unsafe")
            parent_uri = _canonical_gfarm_uri(entry["uri"] or "")
            if parent_uri == storage["uri"]:
                raise PolicyError("schema version 2.2 output cannot derive from itself")
            if PurePosixPath(urlsplit(parent_uri).path).name != entry["parentOutputId"]:
                raise PolicyError(
                    "schema version 2.2 parent output ID differs from its canonical URI basename"
                )
            binding_source = element.get("bindingSource")
            contract_path = element.get("contractPath")
            if (binding_source is None) != (contract_path is None):
                raise PolicyError(
                    "schema version 2.2 lineage binding source and contract path must appear together"
                )
            if binding_source is not None:
                if (
                    binding_source not in _LINEAGE_BINDING_SOURCES
                    or binding_source != binding_source.strip()
                    or contract_path is None
                    or contract_path != contract_path.strip()
                    or contract_path.startswith(("/", "~"))
                    or len(contract_path) > 4096
                ):
                    raise PolicyError("schema version 2.2 lineage contract binding is invalid")
                contract_parts = PurePosixPath(contract_path).parts
                if (
                    not contract_parts
                    or any(part in ("", ".", "..") for part in contract_parts)
                    or not parent_uri.endswith(f"/{contract_path}")
                    or PurePosixPath(contract_path).name != entry["parentOutputId"]
                ):
                    raise PolicyError(
                        "schema version 2.2 lineage contract path does not identify its parent URI"
                    )
                entry["bindingSource"] = binding_source
                entry["contractPath"] = contract_path
                parent_passport_digest = element.get("parentPassportDigest")
                if not _LINEAGE_SHA256.fullmatch(parent_passport_digest or ""):
                    raise PolicyError(
                        "schema version 2.2 lineage parent passport digest is invalid"
                    )
                entry["parentPassportDigest"] = parent_passport_digest
                source_run_digest = element.get("sourceRunJsonDigest")
                stage_in_digest = element.get("stageInLocalSha256")
                source_output_digest = element.get("sourceOutputSha256")
                if binding_source == "dynamic-staged-input-run-json-v1":
                    if (
                        not _LINEAGE_SHA256.fullmatch(source_run_digest or "")
                        or not _LINEAGE_SHA256.fullmatch(stage_in_digest or "")
                        or not _LINEAGE_SHA256.fullmatch(source_output_digest or "")
                        or stage_in_digest != entry["checksum"]
                        or source_output_digest != stage_in_digest
                    ):
                        raise PolicyError(
                            "schema version 2.2 dynamic stage-in lineage evidence is invalid"
                        )
                elif binding_source == "dynamic-same-task-run-json-v1":
                    if (
                        not _LINEAGE_SHA256.fullmatch(source_run_digest or "")
                        or not _LINEAGE_SHA256.fullmatch(source_output_digest or "")
                        or source_output_digest != entry["checksum"]
                        or stage_in_digest is not None
                    ):
                        raise PolicyError(
                            "schema version 2.2 dynamic same-task lineage evidence is invalid"
                        )
                elif any(
                    value is not None
                    for value in (source_run_digest, stage_in_digest, source_output_digest)
                ):
                    raise PolicyError(
                        "schema version 2.2 static lineage cannot carry dynamic evidence"
                    )
                entry["sourceRunJsonDigest"] = source_run_digest
                entry["stageInLocalSha256"] = stage_in_digest
                entry["sourceOutputSha256"] = source_output_digest
            else:
                entry["bindingSource"] = None
                entry["contractPath"] = None
                entry["parentPassportDigest"] = None
                entry["sourceRunJsonDigest"] = None
                entry["stageInLocalSha256"] = None
                entry["sourceOutputSha256"] = None
            if any(
                not (entry[name] or "").isdigit()
                for name in ("inode", "generation", "sizeBytes")
            ):
                raise PolicyError("schema version 2.2 lineage binding is invalid")
            if not _valid_utc(entry["mtimeUtc"] or ""):
                raise PolicyError("schema version 2.2 lineage mtime is invalid")
            if (
                entry["checksumAlgorithm"] != "sha256"
                or not _LINEAGE_SHA256.fullmatch(entry["checksum"] or "")
            ):
                raise PolicyError("schema version 2.2 lineage checksum is invalid")
    parent_identities = [
        (
            entry["parentRunId"],
            entry["parentComponentId"],
            entry["parentOutputId"],
        )
        for entry in lineage_entries
    ]
    parent_uris = [entry["uri"] for entry in lineage_entries]
    if (
        len(set(parent_identities)) != len(parent_identities)
        or len(set(parent_uris)) != len(parent_uris)
    ):
        raise PolicyError("duplicate XML passport lineage parent")
    policy_element = _single_child(root, "policy")
    policy_attribute_names = ("owner", "group", "mode", "requestedMode", "aclPresent")
    policy = (
        _strict_attributes(
            policy_element,
            policy_attribute_names,
            {"owner": 128, "group": 128, "mode": 4, "requestedMode": 4, "aclPresent": 5},
        )
        if schema_version == MULTI_LINEAGE_SCHEMA
        else _attributes(policy_element, policy_attribute_names)
    )
    if schema_version == MULTI_LINEAGE_SCHEMA:
        if policy["requestedMode"] not in OUTPUT_MODES:
            raise PolicyError("schema version 2.2 requires an approved requested mode")
        if policy["mode"] != policy["requestedMode"]:
            raise PolicyError("requested and observed XML passport modes differ")
    elif policy["requestedMode"] is not None:
        raise PolicyError("legacy XML passport schema cannot declare requestedMode")
    capture = _attributes(
        _single_child(root, "capture"), ("transport", "collectorVersion")
    )
    job_control_element = _single_child(root, "jobControl")
    job_control = _attributes(
        job_control_element,
        (
            "transport",
            "submissionIntentId",
            "clientRequestId",
            "idempotencyKeyDigest",
            "jobHandle",
            "adapterVersion",
            "adapterSourceDigest",
            "stateMappingVersion",
        ),
    )
    mcp = _attributes(
        _single_child(job_control_element, "mcp") if job_control_element is not None else None,
        ("version", "commit", "toolContractDigest"),
    )
    raw_response = _attributes(
        _single_child(job_control_element, "rawResponse")
        if job_control_element is not None
        else None,
        ("digest",),
    )
    software = _attributes(
        _single_child(root, "software"), ("name", "version", "versionSource")
    )
    container = _attributes(_single_child(root, "container"), ("imageDigest",))
    command = _attributes(_single_child(root, "command"), ("executable",))
    environment_element = _single_child(root, "environment")
    environment = _attributes(environment_element, ("compiler", "mpi"))
    modules: list[str] = []
    if environment_element is not None:
        for module in environment_element.findall("module")[:128]:
            name = _bounded_text(module.get("name") or module.text, 256)
            if name:
                modules.append(name)

    def child_text(tag: str, maximum: int = 512) -> str | None:
        element = _single_child(root, tag)
        return _bounded_text(element.text if element is not None else None, maximum)

    updated_epoch_text = child_text("updatedAtEpochSeconds", 32)
    if updated_epoch_text is not None:
        try:
            updated_epoch = int(updated_epoch_text)
        except ValueError as exc:
            raise PolicyError("updatedAtEpochSeconds must be an integer") from exc
        if updated_epoch < 0:
            raise PolicyError("updatedAtEpochSeconds must be non-negative")
    else:
        updated_epoch = None

    updated_at = child_text("updatedAt", 64)
    workflow_agent = "/".join(value for value in (workflow["name"], workflow["version"]) if value)

    def lineage_projection(entry: dict[str, str | None]) -> dict[str, str | None]:
        return {
            "relation": entry["relation"],
            "parent_run_id": entry["parentRunId"],
            "parent_component_id": entry["parentComponentId"],
            "parent_output_id": entry["parentOutputId"],
            "uri": entry["uri"],
            "inode": entry["inode"],
            "generation": entry["generation"],
            "size_bytes": entry["sizeBytes"],
            "mtime_utc": entry["mtimeUtc"],
            "checksum_algorithm": entry["checksumAlgorithm"],
            "checksum": entry["checksum"],
            "binding_source": entry.get("bindingSource"),
            "contract_path": entry.get("contractPath"),
            "parent_passport_sha256": entry.get("parentPassportDigest"),
            "source_run_json_sha256": entry.get("sourceRunJsonDigest"),
            "stage_in_local_sha256": entry.get("stageInLocalSha256"),
            "source_output_sha256": entry.get("sourceOutputSha256"),
        }

    lineage_value: dict[str, Any] | list[dict[str, Any]]
    if len(lineage_entries) > 1:
        lineage_value = [lineage_projection(entry) for entry in lineage_entries]
    elif lineage_entries:
        lineage_value = lineage_projection(lineage_entries[0])
    else:
        lineage_value = lineage_projection(
            {
                **{name: None for name in lineage_attribute_names},
                "bindingSource": None,
                "contractPath": None,
                "parentPassportDigest": None,
                "sourceRunJsonDigest": None,
                "stageInLocalSha256": None,
                "sourceOutputSha256": None,
            }
        )
    return {
        "root_id": root_id,
        "path": relative_path,
        "schema_version": _bounded_text(root.get("schemaVersion"), 32),
        "passport_id": _bounded_text(root.get("passportId"), 128),
        "run_id": _bounded_text(root.get("runId"), 128),
        "attempt_no": _bounded_text(root.get("attemptNo"), 32),
        "output_id": _bounded_text(root.get("outputId"), 128),
        "project": child_text("project"),
        "workflow": {
            "name": workflow["name"],
            "version": workflow["version"],
            "commit": workflow["commit"],
        },
        "component": component,
        "software": {
            "name": software["name"],
            "version": software["version"],
            "version_source": software["versionSource"],
        },
        "execution": {
            "site": site["name"],
            "compute_system": compute["name"],
            "scheduler": scheduler["name"],
            "job_id": scheduler["jobId"] or job_control["jobHandle"],
            "accepted_at": execution["acceptedAt"],
            "start_at": execution["startAt"],
            "end_at": execution["endAt"],
            "status": execution["status"],
            "raw_terminal_state": execution["rawTerminalState"],
            "return_code": execution["returnCode"],
            "end_code": execution["endCode"],
            "user": execution["user"],
            "group": execution["group"],
            "node_num": execution["nodeNum"],
            "cpu_num": execution["cpuNum"],
            "resource_group": execution["resourceGroup"],
            "queue": execution["queue"],
        },
        "environment": {
            "compiler": environment["compiler"],
            "mpi": environment["mpi"],
            "modules": modules,
        },
        "provenance": {
            "container_image_digest": container["imageDigest"],
            "command_executable": command["executable"],
            "created_at": child_text("createdAt", 64),
            "updated_at": updated_at,
            "updated_at_epoch_seconds": updated_epoch,
        },
        "storage": storage,
        "lineage": lineage_value,
        "policy": policy,
        "job_control": {
            **job_control,
            "mcp": mcp if any(mcp.values()) else None,
            "raw_response_digest": raw_response["digest"],
        },
        "capture": {
            "method": "wheel-gfarm-xmlattr",
            "time": updated_at,
            "agent_version": workflow_agent or None,
            "transport": capture["transport"],
            "collector_version": capture["collectorVersion"],
        },
        "passport_digest": hashlib.sha256(encoded).hexdigest(),
    }


def parse_access_acl(text: str) -> dict[str, Any]:
    """Return a fail-closed projection of one live Gfarm POSIX ACL."""

    entries: list[dict[str, Any]] = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        match = _ACL_ENTRY.fullmatch(line)
        if match is None:
            raise PolicyError("unexpected Gfarm ACL entry")
        entries.append(
            {
                "default": bool(match.group(1)),
                "tag": match.group(2),
                "name": match.group(3) or None,
                "perms": match.group(4),
            }
        )
    access = [entry for entry in entries if not entry["default"]]
    defaults = [entry for entry in entries if entry["default"]]
    base = {
        entry["tag"]: entry["perms"]
        for entry in access
        if entry["name"] is None and entry["tag"] in {"user", "group", "other", "mask"}
    }
    if not {"user", "group", "other"}.issubset(base):
        raise PolicyError("Gfarm ACL is missing a base access entry")
    named_users = [entry for entry in access if entry["tag"] == "user" and entry["name"]]
    named_groups = [entry for entry in access if entry["tag"] == "group" and entry["name"]]
    acl_present = bool(named_users or named_groups or "mask" in base or defaults)
    profile = "posix-base-only-v1"
    if acl_present:
        controlled = (
            len(named_users) == 1
            and named_users[0]["name"] == "example_harvester"
            and named_users[0]["perms"] in {"r--", "r-x"}
            and not named_groups
            and "mask" in base
            and not defaults
        )
        profile = (
            "metadata-harvester-only-v1"
            if controlled
            else "extended-acl-unclassified"
        )
    canonical = "\n".join(
        f"{int(entry['default'])}:{entry['tag']}:{entry['name'] or ''}:{entry['perms']}"
        for entry in sorted(
            entries,
            key=lambda item: (
                item["default"], item["tag"], item["name"] or "", item["perms"]
            ),
        )
    )
    harvester = named_users[0] if profile == "metadata-harvester-only-v1" else None
    return {
        "profile": profile,
        "acl_present": acl_present,
        "access_acl_sha256": hashlib.sha256(canonical.encode("utf-8")).hexdigest(),
        "owner_perms": base["user"],
        "group_perms": base["group"],
        "mask_perms": base.get("mask"),
        "other_perms": base["other"],
        "metadata_harvester": harvester["name"] if harvester else None,
        "metadata_harvester_perms": harvester["perms"] if harvester else None,
        "named_user_count": len(named_users),
        "named_group_count": len(named_groups),
        "default_acl_present": bool(defaults),
        "observed_at": datetime.now(timezone.utc).isoformat(),
    }


class PassportGfarmOps(GfarmOps):
    """Add two fixed-purpose read-only XML passport operations to GfarmOps."""

    XML_BINARIES = {"gffindxmlattr", "gfxattr"}
    ACL_BINARIES = {"gfgetfacl"}
    ALLOWED_BINARIES = GfarmOps.ALLOWED_BINARIES | XML_BINARIES | ACL_BINARIES

    def __init__(self, policy):
        super().__init__(policy)
        self.xml_gfarm_bin = os.environ.get(
            "HPCI_MCP_GFARM_XML_BIN", "/opt/gfarm-2.8.10-xml/bin"
        )
        if not _XML_CLIENT_BIN.fullmatch(self.xml_gfarm_bin):
            raise PolicyError("HPCI_MCP_GFARM_XML_BIN must be a fixed /opt Gfarm bin path")

    def _command(self, name: str, args: list[str]) -> list[str]:
        if name in self.XML_BINARIES:
            if any("\x00" in arg for arg in args):
                raise PolicyError("NUL byte in command argument")
            return [os.path.join(self.xml_gfarm_bin, name), *args]
        return super()._command(name, args)

    def policy_info(self) -> dict[str, Any]:
        result = super().policy_info()
        result.update(
            {
                "xml_passport_tools": ["find_xml_passports", "get_xml_passport"],
                "xml_passport_attr": PASSPORT_ATTR,
                "max_xml_passports": MAX_PASSPORTS,
                "raw_xml_returned": False,
                "root_uris": dict(sorted(self.policy.roots.items())),
                "object_binding_tool": "get_object_binding",
                "max_object_bindings": MAX_OBJECT_BINDINGS,
            }
        )
        return result

    def get_object_binding(self, root_id: str, relative_path: str) -> dict[str, Any]:
        """Return inode+generation for one governed non-symlink object.

        This is metadata only.  The pair is later used as a generation fence so a
        delete/recreate at the same path cannot inherit stale catalog metadata.
        """

        def call() -> dict[str, Any]:
            uri, normalized = self._resolve(root_id, relative_path)
            if not normalized:
                raise PolicyError("an object relative_path is required")
            self._assert_no_symlink(root_id, relative_path)
            result = self._run("gfstat", ["-l", uri], max_bytes=64 * 1024)
            match = _GFSTAT_BINDING.search(result.stdout)
            if match is None:
                raise CommandError("gfstat did not return an inode/generation binding")
            return {
                "root_id": root_id,
                "path": normalized,
                "inode": int(match.group(1)),
                "generation": int(match.group(2)),
                "binding_observed_at": datetime.now(timezone.utc).isoformat(),
                "binding_scheme": "gfarm-inode-generation-v1",
            }

        return self._audit(
            "get_object_binding",
            {"root_id": root_id, "relative_path": relative_path},
            call,
        )

    def find_xml_passports(
        self,
        root_id: str,
        updated_after_epoch: int = 0,
        relative_path: str = "",
        limit: int = 200,
    ) -> dict[str, Any]:
        """Find fixed A3 passport attributes using a numeric server-side XPath cursor."""

        def call() -> dict[str, Any]:
            try:
                cutoff = int(updated_after_epoch)
                safe_limit = int(limit)
            except (TypeError, ValueError) as exc:
                raise PolicyError("updated_after_epoch and limit must be integers") from exc
            if cutoff < 0:
                raise PolicyError("updated_after_epoch must be non-negative")
            safe_limit = max(1, min(safe_limit, MAX_PASSPORTS))
            uri, _ = self._resolve(root_id, relative_path)
            self._assert_no_symlink(root_id, relative_path)
            expression = f"//updatedAtEpochSeconds[number(.) > {cutoff}]"
            result = self._run(
                "gffindxmlattr",
                [expression, uri],
                max_bytes=self.policy.max_output_bytes,
                allow_truncate=True,
            )
            if result.truncated:
                raise CommandError("gffindxmlattr output exceeded the byte limit")
            candidates: list[dict[str, str]] = []
            for raw_line in result.stdout.splitlines():
                if not raw_line.strip():
                    continue
                fields = raw_line.split("\t", 1)
                if len(fields) != 2 or fields[1] != PASSPORT_ATTR:
                    continue
                relative = self._relative_from_uri(root_id, fields[0])
                self._resolve(root_id, relative)
                candidates.append({"path": relative, "attribute": PASSPORT_ATTR})
            candidates.sort(key=lambda item: item["path"])
            return {
                "updated_after_epoch": cutoff,
                "candidates": candidates[:safe_limit],
                "total_visible": len(candidates),
                "truncated": len(candidates) > safe_limit,
            }

        return self._audit(
            "find_xml_passports",
            {
                "root_id": root_id,
                "relative_path": relative_path,
                "updated_after_epoch": updated_after_epoch,
                "limit": limit,
            },
            call,
        )

    def get_xml_passport(self, root_id: str, relative_path: str) -> dict[str, Any]:
        """Return a passport proven against one bounded live-object observation."""

        def call() -> dict[str, Any]:
            uri, normalized = self._resolve(root_id, relative_path)
            if not normalized:
                raise PolicyError("a file relative_path is required")
            self._assert_no_symlink(root_id, relative_path)
            pre_result = self._run("gfstat", ["-l", uri], max_bytes=64 * 1024)
            live_pre = _parse_live_gfstat(pre_result.stdout, uri)
            result = self._run(
                "gfxattr",
                ["-g", "-x", uri, PASSPORT_ATTR],
                max_bytes=MAX_PASSPORT_BYTES,
            )
            passport = parse_execution_passport(result.stdout, root_id, normalized)
            acl_result = self._run("gfgetfacl", [uri], max_bytes=64 * 1024)
            live_acl = parse_access_acl(acl_result.stdout)
            post_result = self._run("gfstat", ["-l", uri], max_bytes=64 * 1024)
            live_post = _parse_live_gfstat(post_result.stdout, uri)
            fence_fields = (
                "uri",
                "inode",
                "generation",
                "sizeBytes",
                "mtimeUtc",
                "mode",
                "owner",
                "group",
            )
            if any(live_pre[name] != live_post[name] for name in fence_fields):
                raise PolicyError(
                    "live Gfarm object changed while reading its execution passport"
                )
            if passport.get("schema_version") == MULTI_LINEAGE_SCHEMA:
                storage = passport["storage"]
                if (
                    storage.get("rootId") != root_id
                    or storage.get("relativePath") != normalized
                    or storage.get("uri") != uri
                ):
                    raise PolicyError(
                        "schema version 2.2 storage locator differs from the live requested object"
                    )
                if {
                    "uri": storage.get("uri"),
                    "inode": storage.get("inode"),
                    "generation": storage.get("generation"),
                    "sizeBytes": storage.get("sizeBytes"),
                    "mtimeUtc": storage.get("mtimeUtc"),
                } != {
                    name: live_post[name]
                    for name in ("uri", "inode", "generation", "sizeBytes", "mtimeUtc")
                }:
                    raise PolicyError(
                        "execution passport storage binding differs from the live Gfarm object"
                    )
                policy = passport.get("policy", {})
                if any(
                    policy.get(xml_name) != live_post[live_name]
                    for xml_name, live_name in (
                        ("owner", "owner"),
                        ("group", "group"),
                        ("mode", "mode"),
                    )
                ):
                    raise PolicyError(
                        "execution passport storage policy differs from the live Gfarm object"
                    )
            xml_acl = passport.get("policy", {}).get("aclPresent")
            if xml_acl in {"true", "false"} and (xml_acl == "true") != live_acl["acl_present"]:
                raise PolicyError("execution passport ACL flag differs from live Gfarm ACL")
            passport["live_acl"] = live_acl
            passport["live_binding"] = live_post
            passport["bounded_point_in_time_check"] = {
                "scheme": "gfstat-pre-xml-acl-post-v1",
                "verified": True,
                "claim": "bounded-read-window-only",
                "immutable": False,
                "current_after_return": False,
            }
            return passport

        return self._audit(
            "get_xml_passport",
            {"root_id": root_id, "relative_path": relative_path},
            call,
        )
