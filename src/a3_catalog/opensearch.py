from __future__ import annotations

import json
import re
from datetime import datetime
from typing import Any, Mapping

from .http import HttpError, JsonHttpClient
from .permissions import CallerIdentity, opensearch_permission_filter


INDEX_MAPPING = {
    "settings": {"index": {"number_of_shards": 1, "number_of_replicas": 0}},
    "mappings": {
        "dynamic": "strict",
        "properties": {
            "document_id": {"type": "keyword"},
            "root_id": {"type": "keyword"},
            "path": {"type": "text", "fields": {"keyword": {"type": "keyword"}}},
            "name": {"type": "text", "fields": {"keyword": {"type": "keyword"}}},
            "parent_path": {"type": "keyword"},
            "kind": {"type": "keyword"},
            "extension": {"type": "keyword"},
            "mode": {"type": "keyword"},
            "owner": {"type": "keyword"},
            "group": {"type": "keyword"},
            "permissions": {
                "properties": {
                    "scheme": {"type": "keyword"},
                    "mode_valid": {"type": "boolean"},
                    "acl_state": {"type": "keyword"},
                    "owner_readable": {"type": "boolean"},
                    "group_readable": {"type": "boolean"},
                    "other_readable": {"type": "boolean"},
                    "named_user": {"type": "keyword"},
                    "named_user_readable": {"type": "boolean"},
                }
            },
            "size_bytes": {"type": "long"},
            "mtime_utc": {"type": "date", "ignore_malformed": True},
            "metadata_profile": {"type": "keyword"},
            "last_seen_run_id": {"type": "keyword"},
            "passport_id": {"type": "keyword"},
            "run_id": {"type": "keyword"},
            "attempt_no": {"type": "keyword"},
            "output_id": {"type": "keyword"},
            "gfarm": {
                "properties": {
                    "protocol": {"type": "keyword"},
                    "root_id": {"type": "keyword"},
                    "root_uri": {"type": "keyword"},
                    "relative_path": {
                        "type": "text",
                        "fields": {"keyword": {"type": "keyword"}},
                    },
                    "filepath": {
                        "type": "text",
                        "fields": {"keyword": {"type": "keyword"}},
                    },
                    "uri": {"type": "keyword"},
                    "access_method": {"type": "keyword"},
                    "authorization": {"type": "keyword"},
                    "binding": {
                        "properties": {
                            "scheme": {"type": "keyword"},
                            "inode": {"type": "long"},
                            "generation": {"type": "long"},
                            "observed_at": {
                                "type": "date",
                                "ignore_malformed": True,
                            },
                        }
                    },
                }
            },
            "schema_version": {"type": "keyword"},
            "project": {"type": "text", "fields": {"keyword": {"type": "keyword"}}},
            "workflow": {
                "properties": {
                    "name": {"type": "text", "fields": {"keyword": {"type": "keyword"}}},
                    "version": {"type": "text", "fields": {"keyword": {"type": "keyword"}}},
                    "commit": {"type": "keyword"},
                }
            },
            "component": {
                "properties": {
                    "id": {"type": "keyword"},
                    "name": {"type": "text", "fields": {"keyword": {"type": "keyword"}}},
                    "definition_digest": {"type": "keyword"},
                }
            },
            "software": {
                "properties": {
                    "name": {"type": "text", "fields": {"keyword": {"type": "keyword"}}},
                    "version": {"type": "text", "fields": {"keyword": {"type": "keyword"}}},
                    "version_source": {"type": "keyword"},
                }
            },
            "execution": {
                "properties": {
                    "site": {"type": "keyword"},
                    "compute_system": {"type": "keyword"},
                    "scheduler": {"type": "keyword"},
                    "job_id": {"type": "keyword"},
                    "accepted_at": {"type": "date", "ignore_malformed": True},
                    "start_at": {"type": "date", "ignore_malformed": True},
                    "end_at": {"type": "date", "ignore_malformed": True},
                    "duration_ms": {"type": "long"},
                    "status": {"type": "keyword"},
                    "raw_terminal_state": {"type": "keyword"},
                    "return_code": {"type": "keyword"},
                    "end_code": {"type": "keyword"},
                    "user": {"type": "keyword"},
                    "group": {"type": "keyword"},
                    "node_num": {"type": "keyword"},
                    "cpu_num": {"type": "keyword"},
                    "resource_group": {"type": "keyword"},
                    "queue": {"type": "keyword"},
                }
            },
            "environment": {
                "properties": {
                    "compiler": {"type": "text", "fields": {"keyword": {"type": "keyword"}}},
                    "mpi": {"type": "text", "fields": {"keyword": {"type": "keyword"}}},
                    "modules": {"type": "text", "fields": {"keyword": {"type": "keyword"}}},
                }
            },
            "provenance": {
                "properties": {
                    "container_image_digest": {"type": "keyword"},
                    "command_executable": {
                        "type": "text",
                        "fields": {"keyword": {"type": "keyword"}},
                    },
                    "created_at": {"type": "date", "ignore_malformed": True},
                    "updated_at": {"type": "date", "ignore_malformed": True},
                    "updated_at_epoch_seconds": {"type": "long"},
                }
            },
            "passport_storage": {
                "properties": {
                    "uri": {"type": "keyword"},
                    "root_id": {"type": "keyword"},
                    "relative_path": {"type": "keyword"},
                    "inode": {"type": "keyword"},
                    "generation": {"type": "keyword"},
                    "size_bytes": {"type": "keyword"},
                    "mtime_utc": {"type": "date", "ignore_malformed": True},
                    "checksum_algorithm": {"type": "keyword"},
                    "checksum": {"type": "keyword"},
                }
            },
            "lineage": {
                "type": "nested",
                "properties": {
                    "relation": {"type": "keyword"},
                    "parent_run_id": {"type": "keyword"},
                    "parent_component_id": {"type": "keyword"},
                    "parent_output_id": {"type": "keyword"},
                    "uri": {"type": "keyword"},
                    "inode": {"type": "keyword"},
                    "generation": {"type": "keyword"},
                    "size_bytes": {"type": "keyword"},
                    "mtime_utc": {"type": "date", "ignore_malformed": True},
                    "checksum_algorithm": {"type": "keyword"},
                    "checksum": {"type": "keyword"},
                    "binding_source": {"type": "keyword"},
                    "contract_path": {"type": "keyword"},
                    "parent_passport_sha256": {"type": "keyword"},
                    "source_run_json_sha256": {"type": "keyword"},
                    "stage_in_local_sha256": {"type": "keyword"},
                    "source_output_sha256": {"type": "keyword"},
                }
            },
            "policy": {
                "properties": {
                    "owner": {"type": "keyword"},
                    "group": {"type": "keyword"},
                    "mode": {"type": "keyword"},
                    "requested_mode": {"type": "keyword"},
                    "acl_present": {"type": "keyword"},
                }
            },
            "live_acl": {
                "properties": {
                    "profile": {"type": "keyword"},
                    "access_acl_sha256": {"type": "keyword"},
                    "owner_perms": {"type": "keyword"},
                    "group_perms": {"type": "keyword"},
                    "mask_perms": {"type": "keyword"},
                    "other_perms": {"type": "keyword"},
                    "metadata_harvester": {"type": "keyword"},
                    "metadata_harvester_perms": {"type": "keyword"},
                    "observed_at": {"type": "date", "ignore_malformed": True},
                }
            },
            "job_control": {
                "properties": {
                    "transport": {"type": "keyword"},
                    "submission_intent_id": {"type": "keyword"},
                    "client_request_id": {"type": "keyword"},
                    "idempotency_key_digest": {"type": "keyword"},
                    "job_handle": {"type": "keyword"},
                    "adapter_version": {"type": "keyword"},
                    "adapter_source_digest": {"type": "keyword"},
                    "state_mapping_version": {"type": "keyword"},
                    "raw_response_digest": {"type": "keyword"},
                    "mcp": {
                        "properties": {
                            "version": {"type": "keyword"},
                            "commit": {"type": "keyword"},
                            "tool_contract_digest": {"type": "keyword"},
                        }
                    },
                }
            },
            "passport_digest": {"type": "keyword"},
            "capture": {
                "properties": {
                    "method": {"type": "keyword"},
                    "time": {"type": "date", "ignore_malformed": True},
                    "agent_version": {"type": "keyword"},
                    "transport": {"type": "keyword"},
                    "collector_version": {"type": "keyword"},
                }
            },
        },
    },
}

M0_FIELDS = [
    "name^5",
    "path^4",
    "gfarm.filepath^6",
    "gfarm.uri^6",
    "extension^2",
    "owner",
    "group",
]
M1_FIELDS = M0_FIELDS + [
    "run_id^8",
    "output_id^5",
    "project^5",
    "workflow.name^6",
    "workflow.version^5",
    "component.id^5",
    "component.name^5",
    "software.name^7",
    "software.version^7",
    "execution.site^5",
    "execution.compute_system^6",
    "execution.scheduler^5",
    "execution.job_id^4",
    "job_control.job_handle^4",
    "environment.compiler^4",
    "environment.mpi^4",
    "environment.modules^3",
    "provenance.command_executable^4",
    "provenance.container_image_digest^2",
    "lineage.parent_run_id^6",
    "lineage.parent_component_id^5",
    "lineage.parent_output_id^5",
]
_DOCUMENT_ID = re.compile(r"^[0-9a-f]{64}$")
_ROOT_ID = re.compile(r"^[A-Za-z0-9_.-]{1,128}$")
STRUCTURED_FILTER_FIELDS = {
    "run_id": "run_id",
    "project": "project.keyword",
    "workflow_name": "workflow.name.keyword",
    "workflow_version": "workflow.version.keyword",
    "software_name": "software.name.keyword",
    "software_version": "software.version.keyword",
    "site": "execution.site",
    "compute_system": "execution.compute_system",
    "scheduler": "execution.scheduler",
    "execution_user": "execution.user",
    "execution_status": "execution.status",
    "lineage_parent_run_id": "lineage.parent_run_id",
    "lineage_parent_component_id": "lineage.parent_component_id",
    "lineage_parent_output_id": "lineage.parent_output_id",
    "owner": "owner",
    "file_format": "extension",
    "compiler": "environment.compiler.keyword",
}

_NUMERIC_MODE_TO_SYMBOLIC = {
    "0600": "-rw-------",
    "0640": "-rw-r-----",
    "0644": "-rw-r--r--",
}
_RANGE_FILTER_FIELDS = {
    "size_bytes_lt": ("size_bytes", "lt"),
    "size_bytes_lte": ("size_bytes", "lte"),
    "size_bytes_gt": ("size_bytes", "gt"),
    "size_bytes_gte": ("size_bytes", "gte"),
    "size_bytes_eq": ("size_bytes", "eq"),
    "duration_ms_lt": ("execution.duration_ms", "lt"),
    "duration_ms_lte": ("execution.duration_ms", "lte"),
    "duration_ms_gt": ("execution.duration_ms", "gt"),
    "duration_ms_gte": ("execution.duration_ms", "gte"),
    "duration_ms_eq": ("execution.duration_ms", "eq"),
}
_DATE_RANGE_FILTER_FIELDS = {
    f"execution_{field}_{operator}": (f"execution.{field}", operator)
    for field in ("start_at", "end_at")
    for operator in ("lt", "lte", "gt", "gte")
}

SOURCE_FIELDS = [
    "document_id", "root_id", "path", "parent_path", "gfarm", "name", "kind", "extension",
    "mode", "owner", "group", "permissions", "size_bytes", "mtime_utc",
    "metadata_profile", "software", "execution", "schema_version", "project",
    "passport_id", "run_id", "attempt_no", "output_id", "component",
    "workflow", "environment", "provenance", "passport_storage", "lineage", "policy", "live_acl",
    "job_control", "passport_digest", "capture",
    "last_seen_run_id",
]


def _structured_filter_clauses(
    filters: Mapping[str, Any] | None,
) -> list[dict[str, Any]]:
    clauses: list[dict[str, Any]] = []
    lineage_clauses: list[dict[str, Any]] = []
    lineage_insert_at: int | None = None
    for name, raw_value in (filters or {}).items():
        if name in _DATE_RANGE_FILTER_FIELDS:
            if not isinstance(raw_value, str):
                raise ValueError(f"structured filter {name} must be an ISO timestamp string")
            value = raw_value.strip()
            candidate = f"{value[:-1]}+00:00" if value.endswith(("Z", "z")) else value
            try:
                timestamp = datetime.fromisoformat(candidate)
            except ValueError as error:
                raise ValueError(
                    f"structured filter {name} must be a timezone-aware ISO timestamp"
                ) from error
            if (
                not value
                or len(value) > 64
                or any(ord(char) < 32 or ord(char) == 127 for char in value)
                or timestamp.tzinfo is None
                or timestamp.utcoffset() is None
            ):
                raise ValueError(
                    f"structured filter {name} must be a timezone-aware ISO timestamp"
                )
            field, operator = _DATE_RANGE_FILTER_FIELDS[name]
            clauses.append({"range": {field: {operator: value}}})
            continue
        if name in _RANGE_FILTER_FIELDS:
            if isinstance(raw_value, bool) or not isinstance(raw_value, int) or raw_value < 0:
                raise ValueError(f"structured filter {name} must be a non-negative integer")
            field, operator = _RANGE_FILTER_FIELDS[name]
            if operator == "eq":
                clauses.append({"term": {field: raw_value}})
            else:
                clauses.append({"range": {field: {operator: raw_value}}})
            continue
        if name == "mode":
            if not isinstance(raw_value, str) or raw_value not in _NUMERIC_MODE_TO_SYMBOLIC:
                raise ValueError("structured filter mode must be one of 0600, 0640, or 0644")
            clauses.append({"term": {"mode": _NUMERIC_MODE_TO_SYMBOLIC[raw_value]}})
            continue
        if name not in STRUCTURED_FILTER_FIELDS:
            raise ValueError(f"unsupported structured filter: {name}")
        if not isinstance(raw_value, str):
            raise ValueError(f"structured filter {name} must be a string")
        value = raw_value.strip()
        if not value or len(value) > 128 or any(ord(char) < 32 for char in value):
            raise ValueError(f"structured filter {name} must be 1-128 printable characters")
        term = {"term": {STRUCTURED_FILTER_FIELDS[name]: value}}
        if name.startswith("lineage_parent_"):
            if lineage_insert_at is None:
                lineage_insert_at = len(clauses)
            lineage_clauses.append(term)
        else:
            clauses.append(term)
    if lineage_clauses:
        clauses.insert(
            lineage_insert_at if lineage_insert_at is not None else len(clauses),
            {
                "nested": {
                    "path": "lineage",
                    "query": {"bool": {"filter": lineage_clauses}},
                    "score_mode": "none",
                }
            },
        )
    return clauses


def search_body(
    query: str,
    limit: int,
    metadata_profile: str,
    filters: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    cleaned = query.strip()
    if not cleaned or len(cleaned) > 256 or any(ord(char) < 32 for char in cleaned):
        raise ValueError("query must be 1-256 printable characters")
    if metadata_profile not in {"M0", "M1"}:
        raise ValueError("metadata_profile must be M0 or M1")
    size = max(1, min(int(limit), 50))
    text_query: dict[str, Any] = {
        "multi_match": {
            "query": cleaned,
            "fields": M0_FIELDS,
            "type": "best_fields",
            "operator": "or",
        }
    }
    if metadata_profile == "M1":
        root_fields = [field for field in M1_FIELDS if not field.startswith("lineage.")]
        lineage_fields = [field for field in M1_FIELDS if field.startswith("lineage.")]
        text_query = {
            "bool": {
                "should": [
                    {
                        "multi_match": {
                            "query": cleaned,
                            "fields": root_fields,
                            "type": "best_fields",
                            "operator": "or",
                        }
                    },
                    {
                        "nested": {
                            "path": "lineage",
                            "query": {
                                "multi_match": {
                                    "query": cleaned,
                                    "fields": lineage_fields,
                                    "type": "best_fields",
                                    "operator": "or",
                                }
                            },
                            "score_mode": "max",
                        }
                    },
                ],
                "minimum_should_match": 1,
            }
        }
    filter_clauses = _structured_filter_clauses(filters)
    effective_query = (
        {"bool": {"must": [text_query], "filter": filter_clauses}}
        if filter_clauses
        else text_query
    )
    return {
        "size": size,
        "track_total_hits": True,
        "query": effective_query,
        "_source": SOURCE_FIELDS,
        "highlight": {
            "fields": {
                field.split("^")[0]: {}
                for field in (M0_FIELDS if metadata_profile == "M0" else M1_FIELDS)
                if not field.startswith("lineage.")
            },
            "require_field_match": True,
            "number_of_fragments": 0,
        },
    }


def authorized_search_body(
    query: str,
    limit: int,
    metadata_profile: str,
    identity: CallerIdentity,
    filters: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    body = search_body(query, limit, metadata_profile, filters)
    body["query"] = {
        "bool": {
            "must": [body["query"]],
            "filter": [opensearch_permission_filter(identity)],
        }
    }
    return body


def authorized_get_body(doc_id: str, identity: CallerIdentity) -> dict[str, Any]:
    if not _DOCUMENT_ID.fullmatch(doc_id):
        raise ValueError("document_id must be 64 lowercase hexadecimal characters")
    return {
        "size": 1,
        "track_total_hits": False,
        "query": {
            "bool": {
                "filter": [
                    {"ids": {"values": [doc_id]}},
                    opensearch_permission_filter(identity),
                ]
            }
        },
        "_source": SOURCE_FIELDS,
    }


def _validated_access_path(access_path: str) -> str:
    value = access_path.strip()
    if (
        not value.startswith("gfarm:///")
        or len(value) > 4096
        or any(ord(char) < 32 or ord(char) == 127 for char in value)
    ):
        raise ValueError("access_path must be a printable absolute gfarm:/// URI")
    return value


def authorized_uri_get_body(access_path: str, identity: CallerIdentity) -> dict[str, Any]:
    return {
        "size": 1,
        "track_total_hits": False,
        "query": {
            "bool": {
                "filter": [
                    {"term": {"gfarm.uri": _validated_access_path(access_path)}},
                    opensearch_permission_filter(identity),
                ]
            }
        },
        "_source": SOURCE_FIELDS,
    }


def authorized_directory_body(
    root_id: str,
    parent_path: str,
    identity: CallerIdentity,
    limit: int = 100,
) -> dict[str, Any]:
    """List direct file children of a server-derived directory with pre-filtered ACLs."""

    if not _ROOT_ID.fullmatch(root_id):
        raise ValueError("root_id is invalid")
    if (
        not isinstance(parent_path, str)
        or len(parent_path) > 4096
        or parent_path.startswith("/")
        or any(ord(char) < 32 or ord(char) == 127 for char in parent_path)
    ):
        raise ValueError("parent_path is invalid")
    size = max(1, min(int(limit), 100))
    return {
        "size": size,
        "track_total_hits": True,
        "query": {
            "bool": {
                "filter": [
                    {"term": {"root_id": root_id}},
                    {"term": {"parent_path": parent_path}},
                    {"term": {"kind": "file"}},
                    opensearch_permission_filter(identity),
                ]
            }
        },
        "sort": [{"gfarm.uri": {"order": "asc"}}],
        "aggs": {"caller_visible_bytes": {"sum": {"field": "size_bytes"}}},
        "_source": SOURCE_FIELDS,
    }


class OpenSearchClient:
    def __init__(self, base_url: str, index: str):
        self.http = JsonHttpClient(base_url)
        self.index = index

    def ensure_index(self) -> None:
        try:
            self.http.request("PUT", self.index, INDEX_MAPPING)
        except HttpError as exc:
            if "resource_already_exists_exception" not in str(exc):
                raise
        self.http.request(
            "PUT",
            f"{self.index}/_mapping",
            {"dynamic": "strict", "properties": INDEX_MAPPING["mappings"]["properties"]},
        )

    def bulk_upsert(self, documents: list[dict[str, Any]]) -> dict[str, Any]:
        lines: list[str] = []
        for document in documents:
            doc_id = document["document_id"]
            if not _DOCUMENT_ID.fullmatch(doc_id):
                raise ValueError("invalid document_id")
            lines.append(json.dumps({"index": {"_index": self.index, "_id": doc_id}}, separators=(",", ":")))
            lines.append(json.dumps(document, ensure_ascii=False, separators=(",", ":")))
        payload = ("\n".join(lines) + "\n").encode("utf-8") if lines else b""
        if not payload:
            return {"errors": False, "items": []}
        response = self.http.request("POST", "_bulk?refresh=wait_for", payload, content_type="application/x-ndjson")
        if response.get("errors"):
            failures = [item for item in response.get("items", []) if item.get("index", {}).get("error")]
            raise HttpError(f"OpenSearch bulk request had {len(failures)} failed items")
        return response

    def reconcile_root(self, root_id: str, document_ids: list[str]) -> dict[str, Any]:
        """Delete only stale, regenerable documents for one complete root snapshot."""

        if not _ROOT_ID.fullmatch(root_id):
            raise ValueError("invalid root_id")
        if not document_ids:
            raise ValueError("refusing to reconcile a root from an empty document set")
        if len(document_ids) != len(set(document_ids)):
            raise ValueError("duplicate document_id in reconciliation set")
        if any(not _DOCUMENT_ID.fullmatch(doc_id) for doc_id in document_ids):
            raise ValueError("invalid document_id in reconciliation set")
        response = self.http.request(
            "POST",
            f"{self.index}/_delete_by_query?refresh=true&conflicts=proceed",
            {
                "query": {
                    "bool": {
                        "filter": [{"term": {"root_id": root_id}}],
                        "must_not": [{"ids": {"values": sorted(document_ids)}}],
                    }
                }
            },
        )
        failures = response.get("failures", []) if isinstance(response, dict) else []
        if failures:
            raise HttpError(f"OpenSearch reconciliation had {len(failures)} failures")
        return response

    def ensure_alias(self, alias: str) -> None:
        if not re.fullmatch(
            r"a3-gfarm-passports-(?:current|v[0-9]+|live-refinement-lab-current)",
            alias,
        ):
            raise ValueError("invalid OpenSearch alias")
        self.http.request("PUT", f"{self.index}/_alias/{alias}")

    def search(
        self,
        query: str,
        limit: int = 10,
        metadata_profile: str = "M1",
        filters: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        return self.http.request(
            "POST", f"{self.index}/_search", search_body(query, limit, metadata_profile, filters)
        )

    def search_authorized(
        self,
        query: str,
        identity: CallerIdentity,
        limit: int = 10,
        metadata_profile: str = "M1",
        filters: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        return self.http.request(
            "POST",
            f"{self.index}/_search",
            authorized_search_body(query, limit, metadata_profile, identity, filters),
        )

    def get(self, doc_id: str) -> dict[str, Any]:
        if not _DOCUMENT_ID.fullmatch(doc_id):
            raise ValueError("document_id must be 64 lowercase hexadecimal characters")
        return self.http.request("GET", f"{self.index}/_doc/{doc_id}")

    def get_authorized(self, doc_id: str, identity: CallerIdentity) -> dict[str, Any]:
        response = self.http.request(
            "POST", f"{self.index}/_search", authorized_get_body(doc_id, identity)
        )
        hits = response.get("hits", {}).get("hits", [])
        if len(hits) != 1:
            # Deliberately do not distinguish nonexistent from unauthorized IDs.
            raise KeyError("document not found or not visible to the authenticated caller")
        return hits[0]

    def get_authorized_by_uri(
        self, access_path: str, identity: CallerIdentity
    ) -> dict[str, Any]:
        response = self.http.request(
            "POST", f"{self.index}/_search", authorized_uri_get_body(access_path, identity)
        )
        hits = response.get("hits", {}).get("hits", [])
        if len(hits) != 1:
            # Deliberately do not distinguish nonexistent from unauthorized URIs.
            raise KeyError("file not found or not visible to the authenticated caller")
        return hits[0]

    def list_directory_authorized(
        self,
        seed_access_path: str,
        identity: CallerIdentity,
        limit: int = 100,
    ) -> dict[str, Any]:
        seed = self.get_authorized_by_uri(seed_access_path, identity)
        source = seed.get("_source", {})
        if source.get("kind") != "file":
            raise ValueError("seed_access_path must identify a file")
        root_id = source.get("root_id")
        parent_path = source.get("parent_path")
        if not isinstance(root_id, str) or not isinstance(parent_path, str):
            raise RuntimeError("indexed seed is missing root_id or parent_path")
        response = self.http.request(
            "POST",
            f"{self.index}/_search",
            authorized_directory_body(root_id, parent_path, identity, limit),
        )
        return {"seed": seed, "directory_response": response}

    def status(self) -> dict[str, Any]:
        health = self.http.request("GET", "_cluster/health")
        index_health = self.http.request("GET", f"_cluster/health/{self.index}")
        count = self.http.request("GET", f"{self.index}/_count")
        return {
            "cluster_status": health.get("status"),
            "timed_out": health.get("timed_out"),
            "index": self.index,
            "index_status": index_health.get("status"),
            "index_unassigned_shards": index_health.get("unassigned_shards"),
            "documents": count.get("count"),
        }

    def status_authorized(self, identity: CallerIdentity) -> dict[str, Any]:
        health = self.http.request("GET", "_cluster/health")
        index_health = self.http.request("GET", f"_cluster/health/{self.index}")
        count = self.http.request(
            "POST",
            f"{self.index}/_count",
            {"query": opensearch_permission_filter(identity)},
        )
        return {
            "cluster_status": health.get("status"),
            "timed_out": health.get("timed_out"),
            "index": self.index,
            "index_status": index_health.get("status"),
            "index_unassigned_shards": index_health.get("unassigned_shards"),
            # The MCP caller sees only its authorized count, not the raw index size.
            "documents": count.get("count"),
            "document_count_scope": "authenticated-caller-visible",
        }
