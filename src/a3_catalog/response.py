from __future__ import annotations

from typing import Any


def access_instructions(gfarm: dict[str, Any]) -> dict[str, Any]:
    uri = gfarm.get("uri")
    if not isinstance(uri, str) or not uri.startswith("gfarm:///"):
        return {}
    binding = gfarm.get("binding", {})
    binding_ready = bool(
        isinstance(binding, dict)
        and binding.get("scheme") == "gfarm-inode-generation-v1"
        and isinstance(binding.get("inode"), int)
        and isinstance(binding.get("generation"), int)
        and not isinstance(binding.get("inode"), bool)
        and not isinstance(binding.get("generation"), bool)
    )
    return {
        "protocol": "gfarm",
        "client_context": "configured-gfarm-client",
        "authorization": gfarm.get("authorization", "gfarm-acl"),
        "permission_probe_argv": [
            "gfls",
            "-E",
            "0",
            "-e",
            "-d",
            "-1",
            "--",
            uri,
        ],
        "metadata_inspect_argv": ["gfstat", uri],
        "copy_argv": ["gfcp", uri, "<local-destination>"],
        "revalidated_at_query_time": False,
        "generation_fence_ready": binding_ready,
    }


def search_result(hit: dict[str, Any]) -> dict[str, Any]:
    source = hit.get("_source", {})
    gfarm = source.get("gfarm", {})
    return {
        "document_id": source.get("document_id"),
        "score": hit.get("_score"),
        "root_id": source.get("root_id"),
        "path": source.get("path"),
        "parent_path": source.get("parent_path"),
        "access_path": gfarm.get("uri"),
        "access": access_instructions(gfarm),
        "gfarm": gfarm,
        "name": source.get("name"),
        "kind": source.get("kind"),
        "mode": source.get("mode"),
        "owner": source.get("owner"),
        "group": source.get("group"),
        "permissions": source.get("permissions", {}),
        "size_bytes": source.get("size_bytes"),
        "mtime_utc": source.get("mtime_utc"),
        "metadata_profile": source.get("metadata_profile"),
        "schema_version": source.get("schema_version"),
        "passport_id": source.get("passport_id"),
        "run_id": source.get("run_id"),
        "attempt_no": source.get("attempt_no"),
        "output_id": source.get("output_id"),
        "project": source.get("project"),
        "workflow": source.get("workflow", {}),
        "component": source.get("component", {}),
        "software": source.get("software", {}),
        "execution": source.get("execution", {}),
        "environment": source.get("environment", {}),
        "provenance": source.get("provenance", {}),
        "passport_storage": source.get("passport_storage", {}),
        "lineage": source.get("lineage", {}),
        "policy": source.get("policy", {}),
        "live_acl": source.get("live_acl", {}),
        "job_control": source.get("job_control", {}),
        "passport_digest": source.get("passport_digest"),
        "capture": source.get("capture", {}),
        "last_seen_run_id": source.get("last_seen_run_id"),
        "matched_metadata_fields": sorted(hit.get("highlight", {}).keys()),
    }
