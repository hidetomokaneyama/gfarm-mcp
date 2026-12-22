"""Bounded, read-only collection of one explicitly governed Gfarm prefix.

This is not a complete-root snapshot.  A publisher must preserve the accepted
documents outside ``scope`` and fence that baseline before replacing an alias.
Two observations detect mutations; they do not create a storage snapshot.
"""

from __future__ import annotations

import asyncio
from copy import deepcopy
import hashlib
import json
from pathlib import PurePosixPath
import re
from typing import Any, Awaitable, Callable

from .model import validate_gfarm_root_uri
from .priority import prioritize, validate_priorities


SCOPED_CONSISTENCY_SCHEMA = "a3-scoped-inventory-consistency-v1"
_ATTRIBUTE = "a3.execution_passport"
_ROOT_ID = re.compile(r"^[A-Za-z0-9_.-]{1,128}$")
_SHA256 = re.compile(r"^[0-9a-f]{64}$")


def canonical_bytes(value: Any) -> bytes:
    try:
        return json.dumps(
            value, ensure_ascii=False, sort_keys=True, separators=(",", ":"),
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError) as error:
        raise RuntimeError("scoped observation is not finite canonical JSON") from error


def canonical_sha256(value: Any) -> str:
    return hashlib.sha256(canonical_bytes(value)).hexdigest()


def validate_scope(value: Any) -> str:
    """Reject, rather than normalize, ambiguous relative path spellings."""
    if (
        not isinstance(value, str) or not value or len(value) > 4096
        or value.startswith(("/", "~", "gfarm:"))
        or any(ord(character) < 32 or ord(character) == 127 for character in value)
        or any(part in {"", ".", ".."} for part in value.split("/"))
        or len(value.split("/")) > 32
        or value != value.strip()
    ):
        raise RuntimeError("scope/path must be a canonical nonempty relative path")
    return value


def within_scope(path: str, scope: str) -> bool:
    return path == scope or path.startswith(scope + "/")


def _integer(value: Any, label: str, *, minimum: int = 0, text: bool = False) -> int:
    if text and isinstance(value, str) and re.fullmatch(r"0|[1-9][0-9]*", value):
        value = int(value)
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        raise RuntimeError(f"{label} is not a valid integer")
    return value


def _tool_json(result: Any) -> dict[str, Any]:
    # Inspect isError before structuredContent: error objects must never become
    # apparently valid metadata merely because the transport decoded JSON.
    if getattr(result, "isError", False):
        raise RuntimeError("read-only Gfarm MCP tool failed; scoped collection aborted")
    structured = getattr(result, "structuredContent", None)
    if isinstance(structured, dict):
        candidate = structured.get("result", structured)
        if isinstance(candidate, dict):
            return deepcopy(candidate)
    for item in getattr(result, "content", []):
        text = getattr(item, "text", None)
        if not isinstance(text, str):
            continue
        try:
            candidate = json.loads(text)
        except json.JSONDecodeError:
            continue
        if isinstance(candidate, dict):
            return candidate
    raise RuntimeError("read-only Gfarm MCP tool returned no JSON object")


async def _call(session: Any, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    return _tool_json(await session.call_tool(name, arguments))


def _policy(value: dict[str, Any], root_id: str) -> str:
    if (
        value.get("mode") != "read-only" or value.get("write_tools") != []
        or value.get("arbitrary_shell") is not False
        or value.get("absolute_paths") is not False
        or value.get("symlink_traversal") is not False
        or root_id not in value.get("root_ids", [])
        or value.get("object_binding_tool") != "get_object_binding"
        or set(value.get("xml_passport_tools", []))
        != {"find_xml_passports", "get_xml_passport"}
        or value.get("xml_passport_attr") != _ATTRIBUTE
        or value.get("raw_xml_returned") is not False
    ):
        raise RuntimeError("Gfarm MCP policy does not match the read-only scoped contract")
    roots = value.get("root_uris")
    uri = roots.get(root_id) if isinstance(roots, dict) else None
    try:
        canonical = validate_gfarm_root_uri(uri)
    except ValueError as error:
        raise RuntimeError("Gfarm MCP root URI is invalid") from error
    if uri != canonical:
        raise RuntimeError("Gfarm MCP root URI is not canonical")
    return canonical


def _binding(value: dict[str, Any], root_id: str, path: str) -> dict[str, Any]:
    if (
        value.get("root_id") != root_id or value.get("path") != path
        or value.get("binding_scheme") != "gfarm-inode-generation-v1"
        or not isinstance(value.get("binding_observed_at"), str)
        or not value["binding_observed_at"]
    ):
        raise RuntimeError("object binding identity or observation clock is invalid")
    _integer(value.get("inode"), "binding inode", minimum=1)
    _integer(value.get("generation"), "binding generation")
    return value


def stable_binding(value: dict[str, Any]) -> dict[str, Any]:
    stable = deepcopy(value)
    stable.pop("binding_observed_at", None)
    return stable


def stable_passport(value: dict[str, Any]) -> dict[str, Any]:
    stable = deepcopy(value)
    if isinstance(stable.get("live_acl"), dict):
        stable["live_acl"].pop("observed_at", None)
    return stable


def validate_scoped_consistency(snapshot: dict[str, Any]) -> None:
    """Verify that a collected artifact still matches its scoped fences.

    This checks the collector's immutable output, not current Gfarm state.  The
    observations digest records the two-pass attestation; it is deliberately not
    promoted into a full-root or point-in-time snapshot claim.
    """
    if not isinstance(snapshot, dict):
        raise RuntimeError("scoped snapshot must be an object")
    root_id = snapshot.get("root_id")
    scope = validate_scope(snapshot.get("scope"))
    if not isinstance(root_id, str) or _ROOT_ID.fullmatch(root_id) is None:
        raise RuntimeError("scoped snapshot root_id is invalid")
    root_uri = snapshot.get("root_uri")
    if validate_gfarm_root_uri(root_uri) != root_uri:
        raise RuntimeError("scoped snapshot root URI is not canonical")
    fence = snapshot.get("scoped_consistency")
    if not isinstance(fence, dict) or any(fence.get(key) != value for key, value in {
        "schema": SCOPED_CONSISTENCY_SCHEMA, "root_id": root_id,
        "root_uri": root_uri, "scope": scope,
        "claim": "scoped-two-pass-mutation-detection-only",
    }.items()):
        raise RuntimeError("scoped consistency identity/claim is invalid")
    if (
        fence.get("verified") is not True
        or any(fence.get(key) is not False for key in (
            "full_root_scan", "outside_scope_observed", "storage_point_in_time_snapshot", "current_after_return",
        ))
        or any(type(fence.get(key)) is not int or fence[key] != 2 for key in (
            "inventory_passes", "object_binding_passes", "xml_passport_discovery_passes", "scope_binding_passes",
        ))
        or snapshot.get("scan_truncated") is not False
        or snapshot.get("passport_source") != "gfarm-xmlattr"
        or type(snapshot.get("unreadable_passports")) is not int
        or snapshot["unreadable_passports"] != 0
        or snapshot.get("unreadable_passport_paths_sha256") != hashlib.sha256(b"").hexdigest()
        or "inventory_consistency" in snapshot
    ):
        raise RuntimeError("scoped consistency fence is incomplete or overclaims")
    for key in (
        "observations_sha256", "collected_entries_sha256", "collected_passports_sha256",
        "scope_binding_sha256", "inventory_entries_sha256", "object_bindings_sha256",
        "xml_passport_records_sha256",
    ):
        if not isinstance(fence.get(key), str) or _SHA256.fullmatch(fence[key]) is None:
            raise RuntimeError("scoped consistency SHA-256 is invalid: " + key)
    entries, passports = snapshot.get("entries"), snapshot.get("passports")
    if (
        not isinstance(entries, list) or not isinstance(passports, list)
        or any(not isinstance(row, dict) for row in [*entries, *passports])
    ):
        raise RuntimeError("scoped snapshot entries/passports are invalid")
    if canonical_sha256(entries) != fence["collected_entries_sha256"]:
        raise RuntimeError("scoped entries changed after collection")
    if canonical_sha256(passports) != fence["collected_passports_sha256"]:
        raise RuntimeError("scoped passports changed after collection")
    scope_binding = snapshot.get("scope_binding")
    if not isinstance(scope_binding, dict):
        raise RuntimeError("scoped root binding is invalid")
    _binding(scope_binding, root_id, scope)
    if canonical_sha256(scope_binding) != fence["scope_binding_sha256"]:
        raise RuntimeError("scoped root binding changed after collection")
    by_path: dict[str, dict[str, Any]] = {}
    for entry in entries:
        path = validate_scope(entry.get("path"))
        if path == scope or not within_scope(path, scope) or path in by_path:
            raise RuntimeError("scoped entry escaped, duplicated, or included its root")
        if entry.get("type") not in {"file", "directory"}:
            raise RuntimeError("scoped entry type is invalid")
        _integer(entry.get("inode"), "entry inode", minimum=1)
        _integer(entry.get("generation"), "entry generation")
        _integer(entry.get("size_bytes"), "entry size")
        if not isinstance(entry.get("binding_observed_at"), str) or not entry["binding_observed_at"]:
            raise RuntimeError("scoped entry binding clock is invalid")
        by_path[path] = entry
    for path in by_path:
        parent = str(PurePosixPath(path).parent)
        if parent != scope and by_path.get(parent, {}).get("type") != "directory":
            raise RuntimeError("scoped entry is missing its inventory parent directory")
    files = {path for path, entry in by_path.items() if entry["type"] == "file"}
    if (
        type(snapshot.get("object_bindings")) is not int or snapshot["object_bindings"] != len(files)
        or type(snapshot.get("directory_bindings")) is not int
        or snapshot["directory_bindings"] != len(entries) - len(files)
    ):
        raise RuntimeError("scoped binding counts are invalid")
    passport_projection = {}
    for passport in passports:
        path = validate_scope(passport.get("path"))
        if passport.get("root_id") != root_id or path not in files or path in passport_projection:
            raise RuntimeError("scoped passport identity is invalid")
        passport_projection[path] = stable_passport(passport)
    if canonical_sha256(passport_projection) != fence["xml_passport_records_sha256"]:
        raise RuntimeError("scoped passport projection changed after collection")
    raw_entries = [{key: value for key, value in row.items()
                    if key not in {"inode", "generation", "binding_observed_at"}} for row in entries]
    if canonical_sha256(raw_entries) != fence["inventory_entries_sha256"]:
        raise RuntimeError("scoped inventory projection changed after collection")


async def _bounded_map(
    paths: list[str], concurrency: int,
    callback: Callable[[str], Awaitable[dict[str, Any]]],
) -> dict[str, dict[str, Any]]:
    semaphore = asyncio.Semaphore(concurrency)

    async def one(path: str) -> tuple[str, dict[str, Any]]:
        async with semaphore:
            return path, await callback(path)

    tasks = [asyncio.create_task(one(path)) for path in paths]
    try:
        return dict(await asyncio.gather(*tasks))
    except BaseException:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        raise


async def _collect_pass(
    session: Any, root_id: str, scope: str, *, limit: int, xml_limit: int,
    concurrency: int,
    priority_paths: tuple[str, ...] = (),
) -> dict[str, Any]:
    policy = await _call(session, "policy_info", {})
    root_uri = _policy(policy, root_id)
    scan_limit = min(limit, _integer(policy.get("max_scan_entries"), "scan capacity", minimum=1))
    passport_limit = min(xml_limit, _integer(policy.get("max_xml_passports"), "XML capacity", minimum=1))
    binding_limit = _integer(policy.get("max_object_bindings"), "binding capacity", minimum=1)
    scope_binding = _binding(await _call(session, "get_object_binding", {
        "root_id": root_id, "relative_path": scope,
    }), root_id, scope)
    inventory = await _call(session, "inventory_page", {
        "root_id": root_id, "relative_path": scope, "cursor": 0, "limit": scan_limit,
    })
    entries = inventory.get("entries")
    if (
        inventory.get("scan_truncated") is not False
        or inventory.get("next_cursor") is not None
        or _integer(inventory.get("cursor"), "inventory cursor") != 0
        or not isinstance(entries, list) or len(entries) > scan_limit
        or _integer(inventory.get("total_visible"), "inventory count") != len(entries)
    ):
        raise RuntimeError("scoped inventory is truncated, paged, or incomplete")
    by_path: dict[str, dict[str, Any]] = {}
    for entry in entries:
        if not isinstance(entry, dict):
            raise RuntimeError("scoped inventory entry is not an object")
        path = validate_scope(entry.get("path"))
        if not within_scope(path, scope) or path == scope or path in by_path:
            raise RuntimeError("scoped inventory path escaped, duplicated, or included its root")
        if entry.get("type") not in {"file", "directory"}:
            raise RuntimeError("scoped inventory contains a non-file/directory object")
        _integer(entry.get("size_bytes"), "inventory size")
        if any(not isinstance(entry.get(key), str) or not entry[key]
               for key in ("owner", "group", "mode", "mtime_utc")):
            raise RuntimeError("scoped inventory metadata is incomplete")
        by_path[path] = deepcopy(entry)
    if len(by_path) + 1 > binding_limit:
        raise RuntimeError("scoped inventory exceeds binding capacity")
    file_paths = {path for path, entry in by_path.items() if entry["type"] == "file"}
    discovery = await _call(session, "find_xml_passports", {
        "root_id": root_id, "relative_path": scope,
        "updated_after_epoch": 0, "limit": passport_limit,
    })
    candidates = discovery.get("candidates")
    if (
        discovery.get("truncated") is not False
        or _integer(discovery.get("updated_after_epoch"), "XML cursor") != 0
        or not isinstance(candidates, list) or len(candidates) > passport_limit
        or _integer(discovery.get("total_visible"), "XML count") != len(candidates)
    ):
        raise RuntimeError("scoped XML discovery is truncated or incomplete")
    candidate_paths: set[str] = set()
    for candidate in candidates:
        if not isinstance(candidate, dict) or candidate.get("attribute") != _ATTRIBUTE:
            raise RuntimeError("scoped XML candidate is invalid")
        path = validate_scope(candidate.get("path"))
        if path not in file_paths or path in candidate_paths:
            raise RuntimeError("scoped XML candidate is duplicated or absent from file inventory")
        candidate_paths.add(path)

    async def get_binding(path: str) -> dict[str, Any]:
        return _binding(await _call(session, "get_object_binding", {
            "root_id": root_id, "relative_path": path,
        }), root_id, path)

    # Bind directories as well as files, retaining enough evidence to detect
    # replaced intermediate directories without reading the scope's parent.
    bindings = await _bounded_map(prioritize(by_path, priority_paths), concurrency, get_binding)

    async def get_passport(path: str) -> dict[str, Any]:
        value = await _call(session, "get_xml_passport", {
            "root_id": root_id, "relative_path": path,
        })
        live = value.get("live_binding")
        if (
            value.get("root_id") != root_id or value.get("path") != path
            or not isinstance(live, dict) or live.get("uri") != root_uri + "/" + path
            or not isinstance(value.get("passport_digest"), str)
            or _SHA256.fullmatch(value["passport_digest"]) is None
            or value.get("bounded_point_in_time_check") != {
                "scheme": "gfstat-pre-xml-acl-post-v1", "verified": True,
                "claim": "bounded-read-window-only", "immutable": False,
                "current_after_return": False,
            }
            or not isinstance(value.get("live_acl"), dict)
            or not isinstance(value["live_acl"].get("observed_at"), str)
        ):
            raise RuntimeError("scoped passport identity or bounded-read evidence is invalid")
        for key in ("inode", "generation"):
            if _integer(live.get(key), "passport " + key, text=True) != bindings[path][key]:
                raise RuntimeError("scoped passport and object binding differ")
        if _integer(live.get("sizeBytes"), "passport size", text=True) != by_path[path]["size_bytes"]:
            raise RuntimeError("scoped passport and inventory size differ")
        if any(live.get(key) != by_path[path][key] for key in ("owner", "group")):
            raise RuntimeError("scoped passport and inventory ownership differ")
        return value

    passports = await _bounded_map(prioritize(candidate_paths, priority_paths), concurrency, get_passport)
    # Preserve all returned response fields, sorting only unordered collections.
    # Only the two named server observation clocks are removed for comparison.
    stable_inventory = deepcopy(inventory)
    stable_inventory["entries"] = [deepcopy(by_path[path]) for path in sorted(by_path)]
    stable_discovery = deepcopy(discovery)
    stable_discovery["candidates"] = sorted(candidates, key=lambda row: row["path"])
    stable = {
        "policy": policy, "scope_binding": stable_binding(scope_binding),
        "inventory": stable_inventory, "discovery": stable_discovery,
        "bindings": {path: stable_binding(value) for path, value in sorted(bindings.items())},
        "passports": {path: stable_passport(value) for path, value in sorted(passports.items())},
    }
    for path, binding in bindings.items():
        by_path[path].update({key: binding[key] for key in ("inode", "generation", "binding_observed_at")})
    return {
        "root_uri": root_uri, "entries": [by_path[path] for path in sorted(by_path)],
        "passports": [passports[path] for path in sorted(passports)],
        "scope_binding": scope_binding, "stable": stable,
        "stable_sha256": canonical_sha256(stable),
    }


async def collect_scoped_inventory_session(
    session: Any, root_id: str, scope: str, *, limit: int = 5000,
    xml_limit: int = 4096, concurrency: int = 8,
    priority_paths: tuple[str, ...] = (),
) -> dict[str, Any]:
    """Collect through an already initialized authenticated read-only session.

    Entries are descendants only; ``scope_binding`` separately binds the scope
    root.  M0 files without XML are retained.  A discovered but unreadable XML
    record aborts the entire collection instead of silently becoming M0.
    """
    if not isinstance(root_id, str) or _ROOT_ID.fullmatch(root_id) is None:
        raise RuntimeError("scoped root_id is invalid")
    scope = validate_scope(scope)
    priorities = validate_priorities(priority_paths)
    if any(not within_scope(path, scope) for path in priorities):
        raise RuntimeError("priority path is outside the governed scope")
    for label, value, maximum in (("limit", limit, 10000), ("xml_limit", xml_limit, 10000),
                                  ("concurrency", concurrency, 32)):
        if _integer(value, label, minimum=1) > maximum:
            raise RuntimeError(f"scoped {label} exceeds its safe bound")
    observations = []
    for _ in range(2):
        observations.append(await _collect_pass(
            session, root_id, scope, limit=limit, xml_limit=xml_limit, concurrency=concurrency,
            priority_paths=tuple(priorities),
        ))
    first, second = observations
    if canonical_bytes(first["stable"]) != canonical_bytes(second["stable"]):
        raise RuntimeError("scoped metadata changed between complete observation passes")
    entries, passports = second["entries"], second["passports"]
    files = sum(entry["type"] == "file" for entry in entries)
    consistency = {
        "schema": SCOPED_CONSISTENCY_SCHEMA, "verified": True,
        "root_id": root_id, "root_uri": second["root_uri"], "scope": scope,
        "inventory_passes": 2, "object_binding_passes": 2,
        "xml_passport_discovery_passes": 2, "scope_binding_passes": 2,
        "observations_sha256": second["stable_sha256"],
        "collected_entries_sha256": canonical_sha256(entries),
        "collected_passports_sha256": canonical_sha256(passports),
        "scope_binding_sha256": canonical_sha256(second["scope_binding"]),
        "inventory_entries_sha256": canonical_sha256(second["stable"]["inventory"]["entries"]),
        "object_bindings_sha256": canonical_sha256(second["stable"]["bindings"]),
        "xml_passport_records_sha256": canonical_sha256(second["stable"]["passports"]),
        "claim": "scoped-two-pass-mutation-detection-only",
        "full_root_scan": False, "outside_scope_observed": False,
        "storage_point_in_time_snapshot": False, "current_after_return": False,
    }
    result = {
        "root_id": root_id, "root_uri": second["root_uri"], "scope": scope,
        "entries": entries, "passports": passports, "scan_truncated": False,
        "passport_source": "gfarm-xmlattr", "object_bindings": files,
        "directory_bindings": len(entries) - files, "scope_binding": second["scope_binding"],
        "unreadable_passports": 0,
        "unreadable_passport_paths_sha256": hashlib.sha256(b"").hexdigest(),
        "scoped_consistency": consistency,
    }
    validate_scoped_consistency(result)
    return result


async def collect_scoped_inventory(
    ssh_host: str, root_id: str, scope: str, *, ssh_jump: str | None = None,
    ssh_key: str = "/run/secrets/gfarm_mcp_ssh_key",
    known_hosts: str = "/run/secrets/gfarm_mcp_known_hosts", limit: int = 5000,
    xml_limit: int = 4096, concurrency: int = 8,
    priority_paths: tuple[str, ...] = (),
) -> dict[str, Any]:
    # Lazy import keeps pure contract validation independent of the MCP extra.
    from mcp import ClientSession, StdioServerParameters
    from mcp.client.stdio import stdio_client

    args = ["-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-o", "StrictHostKeyChecking=yes",
            "-o", f"UserKnownHostsFile={known_hosts}", "-i", ssh_key]
    if ssh_jump:
        args.extend(["-J", ssh_jump])
    if not isinstance(ssh_host, str) or not ssh_host or ssh_host.startswith("-"):
        raise RuntimeError("Gfarm MCP SSH host is invalid")
    args.append(ssh_host)
    parameters = StdioServerParameters(command="ssh", args=args)
    async with stdio_client(parameters) as (reader, writer):
        async with ClientSession(reader, writer) as session:
            await session.initialize()
            return await collect_scoped_inventory_session(
                session, root_id, scope, limit=limit, xml_limit=xml_limit, concurrency=concurrency,
                priority_paths=priority_paths,
            )
