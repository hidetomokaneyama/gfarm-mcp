from __future__ import annotations

import hashlib
import os
from typing import Any

from mcp.server.fastmcp import FastMCP

from .audit import audit_call
from .opensearch import OpenSearchClient
from .permissions import CallerIdentity, source_is_readable
from .response import search_result
from .semantic_search import (
    SEMANTIC_MODEL,
    SEMANTIC_PROJECTION,
    SEMANTIC_SYNC_ALIAS,
    SEMANTIC_SYNC_SEARCH_PIPELINE,
    SemanticSearchClient,
)


SEARCH = OpenSearchClient(
    os.environ.get("OPENSEARCH_URL", "http://opensearch.invalid:9200"),
    os.environ.get("OPENSEARCH_INDEX", "a3-gfarm-passports-v1"),
)
SEMANTIC = SemanticSearchClient(
    os.environ.get("OPENSEARCH_URL", "http://opensearch.invalid:9200"),
    os.environ.get("OPENSEARCH_SEMANTIC_INDEX", SEMANTIC_SYNC_ALIAS),
    os.environ.get("OPENSEARCH_SEMANTIC_PIPELINE", SEMANTIC_SYNC_SEARCH_PIPELINE),
)
IDENTITY = CallerIdentity.from_environment()
MCP = FastMCP(
    "A3 Gfarm metadata catalog read-only",
    instructions=(
        "Search execution-passport metadata only. This server cannot read file contents, "
        "write or delete catalog records, execute arbitrary OpenSearch DSL, or access paths "
        "outside the indexed example_storage test root. Report missing metadata as missing."
    ),
)


def _source(hit: dict[str, Any]) -> dict[str, Any]:
    return search_result(hit)


def _filters(
    project: str = "",
    workflow_name: str = "",
    workflow_version: str = "",
    software_name: str = "",
    software_version: str = "",
    site: str = "",
    compute_system: str = "",
    scheduler: str = "",
    owner: str = "",
    mode: str = "",
    file_format: str = "",
    compiler: str = "",
    size_bytes_lt: int = -1,
    size_bytes_lte: int = -1,
    size_bytes_gt: int = -1,
    size_bytes_gte: int = -1,
    size_bytes_eq: int = -1,
    run_id: str = "",
    execution_user: str = "",
    execution_status: str = "",
    execution_start_at_lt: str = "",
    execution_start_at_lte: str = "",
    execution_start_at_gt: str = "",
    execution_start_at_gte: str = "",
    execution_end_at_lt: str = "",
    execution_end_at_lte: str = "",
    execution_end_at_gt: str = "",
    execution_end_at_gte: str = "",
    duration_ms_lt: int = -1,
    duration_ms_lte: int = -1,
    duration_ms_gt: int = -1,
    duration_ms_gte: int = -1,
    duration_ms_eq: int = -1,
) -> dict[str, Any]:
    filters: dict[str, Any] = {
        name: value
        for name, value in {
            "run_id": run_id,
            "project": project,
            "workflow_name": workflow_name,
            "workflow_version": workflow_version,
            "software_name": software_name,
            "software_version": software_version,
            "site": site,
            "compute_system": compute_system,
            "scheduler": scheduler,
            "execution_user": execution_user,
            "execution_status": execution_status,
            "owner": owner,
            "mode": mode,
            "file_format": file_format,
            "compiler": compiler,
            "execution_start_at_lt": execution_start_at_lt,
            "execution_start_at_lte": execution_start_at_lte,
            "execution_start_at_gt": execution_start_at_gt,
            "execution_start_at_gte": execution_start_at_gte,
            "execution_end_at_lt": execution_end_at_lt,
            "execution_end_at_lte": execution_end_at_lte,
            "execution_end_at_gt": execution_end_at_gt,
            "execution_end_at_gte": execution_end_at_gte,
        }.items()
        if value
    }
    filters.update(
        {
            name: value
            for name, value in {
                "size_bytes_lt": size_bytes_lt,
                "size_bytes_lte": size_bytes_lte,
                "size_bytes_gt": size_bytes_gt,
                "size_bytes_gte": size_bytes_gte,
                "size_bytes_eq": size_bytes_eq,
                "duration_ms_lt": duration_ms_lt,
                "duration_ms_lte": duration_ms_lte,
                "duration_ms_gt": duration_ms_gt,
                "duration_ms_gte": duration_ms_gte,
                "duration_ms_eq": duration_ms_eq,
            }.items()
            if value >= 0
        }
    )
    return filters


def _total(response: dict[str, Any]) -> int:
    raw = response.get("hits", {}).get("total", 0)
    return int(raw.get("value", 0) if isinstance(raw, dict) else raw)


def _authorized_results(response: dict[str, Any]) -> list[dict[str, Any]]:
    hits = response.get("hits", {}).get("hits", [])
    if any(not source_is_readable(hit.get("_source", {}), IDENTITY) for hit in hits):
        raise RuntimeError("authorization invariant failed for a returned search hit")
    return [_source(hit) for hit in hits]


def _retrieval_result(response: dict[str, Any], mode: str) -> dict[str, Any]:
    results = _authorized_results(response)
    return {
        "retrieval_mode": mode,
        "embedding_model": SEMANTIC_MODEL,
        "embedding_projection": SEMANTIC_PROJECTION,
        "vector_index": SEMANTIC.index,
        "path_fields_embedded": False,
        "authorization": "caller identity resolved server-side; pre-filter plus result audit",
        "total": _total(response),
        "total_scope": "authorized top-k candidate set; not the full catalog cardinality",
        "returned": len(results),
        "results": results,
    }


@MCP.tool()
def search_passports(
    query: str,
    limit: int = 10,
    metadata_profile: str = "M1",
    project: str = "",
    workflow_name: str = "",
    workflow_version: str = "",
    software_name: str = "",
    software_version: str = "",
    site: str = "",
    compute_system: str = "",
    scheduler: str = "",
    owner: str = "",
    mode: str = "",
    file_format: str = "",
    compiler: str = "",
    size_bytes_lt: int = -1,
    size_bytes_lte: int = -1,
    size_bytes_gt: int = -1,
    size_bytes_gte: int = -1,
    size_bytes_eq: int = -1,
    run_id: str = "",
    execution_user: str = "",
    execution_status: str = "",
    execution_start_at_lt: str = "",
    execution_start_at_lte: str = "",
    execution_start_at_gt: str = "",
    execution_start_at_gte: str = "",
    execution_end_at_lt: str = "",
    execution_end_at_lte: str = "",
    execution_end_at_gt: str = "",
    execution_end_at_gte: str = "",
    duration_ms_lt: int = -1,
    duration_ms_lte: int = -1,
    duration_ms_gt: int = -1,
    duration_ms_gte: int = -1,
    duration_ms_eq: int = -1,
) -> dict:
    """Search with BM25 plus optional exact metadata filters; caller ACLs always apply."""
    filters = _filters(
        project, workflow_name, workflow_version, software_name,
        software_version, site, compute_system, scheduler,
        owner, mode, file_format, compiler, size_bytes_lt, size_bytes_lte,
        size_bytes_gt, size_bytes_gte, size_bytes_eq,
        run_id=run_id,
        execution_user=execution_user,
        execution_status=execution_status,
        execution_start_at_lt=execution_start_at_lt,
        execution_start_at_lte=execution_start_at_lte,
        execution_start_at_gt=execution_start_at_gt,
        execution_start_at_gte=execution_start_at_gte,
        execution_end_at_lt=execution_end_at_lt,
        execution_end_at_lte=execution_end_at_lte,
        execution_end_at_gt=execution_end_at_gt,
        execution_end_at_gte=execution_end_at_gte,
        duration_ms_lt=duration_ms_lt,
        duration_ms_lte=duration_ms_lte,
        duration_ms_gt=duration_ms_gt,
        duration_ms_gte=duration_ms_gte,
        duration_ms_eq=duration_ms_eq,
    )

    def call() -> dict:
        response = SEARCH.search_authorized(
            query, IDENTITY, limit, metadata_profile, filters
        )
        hits = response.get("hits", {})
        total = hits.get("total", {})
        return {
            "metadata_profile": metadata_profile,
            "total": total.get("value", total) if isinstance(total, dict) else total,
            "results": _authorized_results(response),
        }

    return audit_call(
        "search_passports",
        {
            "query_sha256": hashlib.sha256(query.encode("utf-8")).hexdigest(),
            "filters_sha256": hashlib.sha256(
                repr(sorted(filters.items())).encode("utf-8")
            ).hexdigest(),
            "limit": limit,
            "metadata_profile": metadata_profile,
        },
        call,
    )


@MCP.tool()
def semantic_search_passports(
    query: str,
    limit: int = 10,
    project: str = "",
    workflow_name: str = "",
    workflow_version: str = "",
    software_name: str = "",
    software_version: str = "",
    site: str = "",
    compute_system: str = "",
    scheduler: str = "",
    owner: str = "",
    mode: str = "",
    file_format: str = "",
    compiler: str = "",
    size_bytes_lt: int = -1,
    size_bytes_lte: int = -1,
    size_bytes_gt: int = -1,
    size_bytes_gte: int = -1,
    size_bytes_eq: int = -1,
    run_id: str = "",
    execution_user: str = "",
    execution_status: str = "",
    execution_start_at_lt: str = "",
    execution_start_at_lte: str = "",
    execution_start_at_gt: str = "",
    execution_start_at_gte: str = "",
    execution_end_at_lt: str = "",
    execution_end_at_lte: str = "",
    execution_end_at_gt: str = "",
    execution_end_at_gte: str = "",
    duration_ms_lt: int = -1,
    duration_ms_lte: int = -1,
    duration_ms_gt: int = -1,
    duration_ms_gte: int = -1,
    duration_ms_eq: int = -1,
) -> dict:
    """Cross-lingual concept search; exact filters and caller ACLs apply before k-NN."""
    filters = _filters(
        project, workflow_name, workflow_version, software_name,
        software_version, site, compute_system, scheduler,
        owner, mode, file_format, compiler, size_bytes_lt, size_bytes_lte,
        size_bytes_gt, size_bytes_gte, size_bytes_eq,
        run_id=run_id,
        execution_user=execution_user,
        execution_status=execution_status,
        execution_start_at_lt=execution_start_at_lt,
        execution_start_at_lte=execution_start_at_lte,
        execution_start_at_gt=execution_start_at_gt,
        execution_start_at_gte=execution_start_at_gte,
        execution_end_at_lt=execution_end_at_lt,
        execution_end_at_lte=execution_end_at_lte,
        execution_end_at_gt=execution_end_at_gt,
        execution_end_at_gte=execution_end_at_gte,
        duration_ms_lt=duration_ms_lt,
        duration_ms_lte=duration_ms_lte,
        duration_ms_gt=duration_ms_gt,
        duration_ms_gte=duration_ms_gte,
        duration_ms_eq=duration_ms_eq,
    )

    return audit_call(
        "semantic_search_passports",
        {
            "query_sha256": hashlib.sha256(query.encode("utf-8")).hexdigest(),
            "filters_sha256": hashlib.sha256(
                repr(sorted(filters.items())).encode("utf-8")
            ).hexdigest(),
            "limit": limit,
        },
        lambda: _retrieval_result(
            SEMANTIC.search_semantic(query, IDENTITY, limit, filters), "semantic"
        ),
    )


@MCP.tool()
def hybrid_search_passports(
    query: str,
    limit: int = 10,
    project: str = "",
    workflow_name: str = "",
    workflow_version: str = "",
    software_name: str = "",
    software_version: str = "",
    site: str = "",
    compute_system: str = "",
    scheduler: str = "",
    owner: str = "",
    mode: str = "",
    file_format: str = "",
    compiler: str = "",
    size_bytes_lt: int = -1,
    size_bytes_lte: int = -1,
    size_bytes_gt: int = -1,
    size_bytes_gte: int = -1,
    size_bytes_eq: int = -1,
    run_id: str = "",
    execution_user: str = "",
    execution_status: str = "",
    execution_start_at_lt: str = "",
    execution_start_at_lte: str = "",
    execution_start_at_gt: str = "",
    execution_start_at_gte: str = "",
    execution_end_at_lt: str = "",
    execution_end_at_lte: str = "",
    execution_end_at_gt: str = "",
    execution_end_at_gte: str = "",
    duration_ms_lt: int = -1,
    duration_ms_lte: int = -1,
    duration_ms_gt: int = -1,
    duration_ms_gte: int = -1,
    duration_ms_eq: int = -1,
) -> dict:
    """Fuse lexical and multilingual semantic search with exact filters and caller ACLs."""
    filters = _filters(
        project, workflow_name, workflow_version, software_name,
        software_version, site, compute_system, scheduler,
        owner, mode, file_format, compiler, size_bytes_lt, size_bytes_lte,
        size_bytes_gt, size_bytes_gte, size_bytes_eq,
        run_id=run_id,
        execution_user=execution_user,
        execution_status=execution_status,
        execution_start_at_lt=execution_start_at_lt,
        execution_start_at_lte=execution_start_at_lte,
        execution_start_at_gt=execution_start_at_gt,
        execution_start_at_gte=execution_start_at_gte,
        execution_end_at_lt=execution_end_at_lt,
        execution_end_at_lte=execution_end_at_lte,
        execution_end_at_gt=execution_end_at_gt,
        execution_end_at_gte=execution_end_at_gte,
        duration_ms_lt=duration_ms_lt,
        duration_ms_lte=duration_ms_lte,
        duration_ms_gt=duration_ms_gt,
        duration_ms_gte=duration_ms_gte,
        duration_ms_eq=duration_ms_eq,
    )
    return audit_call(
        "hybrid_search_passports",
        {
            "query_sha256": hashlib.sha256(query.encode("utf-8")).hexdigest(),
            "filters_sha256": hashlib.sha256(
                repr(sorted(filters.items())).encode("utf-8")
            ).hexdigest(),
            "limit": limit,
        },
        lambda: _retrieval_result(
            SEMANTIC.search_hybrid(query, IDENTITY, limit, filters), "hybrid"
        ),
    )


@MCP.tool()
def find_similar_passports(
    document_id: str = "",
    access_path: str = "",
    limit: int = 10,
    project: str = "",
    workflow_name: str = "",
    workflow_version: str = "",
    software_name: str = "",
    software_version: str = "",
    site: str = "",
    compute_system: str = "",
    scheduler: str = "",
    owner: str = "",
    mode: str = "",
    file_format: str = "",
    compiler: str = "",
    size_bytes_lt: int = -1,
    size_bytes_lte: int = -1,
    size_bytes_gt: int = -1,
    size_bytes_gte: int = -1,
    size_bytes_eq: int = -1,
    run_id: str = "",
    execution_user: str = "",
    execution_status: str = "",
    execution_start_at_lt: str = "",
    execution_start_at_lte: str = "",
    execution_start_at_gt: str = "",
    execution_start_at_gte: str = "",
    execution_end_at_lt: str = "",
    execution_end_at_lte: str = "",
    execution_end_at_gt: str = "",
    execution_end_at_gte: str = "",
    duration_ms_lt: int = -1,
    duration_ms_lte: int = -1,
    duration_ms_gt: int = -1,
    duration_ms_gte: int = -1,
    duration_ms_eq: int = -1,
) -> dict:
    """Find conceptually similar visible passports from one visible file/passport seed."""
    filters = _filters(
        project, workflow_name, workflow_version, software_name,
        software_version, site, compute_system, scheduler,
        owner, mode, file_format, compiler, size_bytes_lt, size_bytes_lte,
        size_bytes_gt, size_bytes_gte, size_bytes_eq,
        run_id=run_id,
        execution_user=execution_user,
        execution_status=execution_status,
        execution_start_at_lt=execution_start_at_lt,
        execution_start_at_lte=execution_start_at_lte,
        execution_start_at_gt=execution_start_at_gt,
        execution_start_at_gte=execution_start_at_gte,
        execution_end_at_lt=execution_end_at_lt,
        execution_end_at_lte=execution_end_at_lte,
        execution_end_at_gt=execution_end_at_gt,
        execution_end_at_gte=execution_end_at_gte,
        duration_ms_lt=duration_ms_lt,
        duration_ms_lte=duration_ms_lte,
        duration_ms_gt=duration_ms_gt,
        duration_ms_gte=duration_ms_gte,
        duration_ms_eq=duration_ms_eq,
    )

    def call() -> dict:
        found = SEMANTIC.find_similar(
            IDENTITY,
            document_id=document_id,
            access_path=access_path,
            limit=limit,
            filters=filters,
        )
        seed = found["seed"]
        if not source_is_readable(seed.get("_source", {}), IDENTITY):
            raise RuntimeError("authorization invariant failed for the similar-search seed")
        result = _retrieval_result(found["response"], "similar")
        result["seed"] = _source(seed)
        return result

    seed_key = document_id or access_path
    return audit_call(
        "find_similar_passports",
        {
            "seed_sha256": hashlib.sha256(seed_key.encode("utf-8")).hexdigest(),
            "filters_sha256": hashlib.sha256(
                repr(sorted(filters.items())).encode("utf-8")
            ).hexdigest(),
            "limit": limit,
        },
        call,
    )


@MCP.tool()
def list_same_directory_passports(
    seed_access_path: str,
    limit: int = 100,
) -> dict:
    """Return a bounded caller-visible manifest for the seed file's direct directory."""

    def call() -> dict:
        found = SEARCH.list_directory_authorized(seed_access_path, IDENTITY, limit)
        seed = found["seed"]
        response = found["directory_response"]
        seed_source = seed.get("_source", {})
        if not source_is_readable(seed_source, IDENTITY):
            raise RuntimeError("authorization invariant failed for the directory seed")
        results = _authorized_results(response)
        total = _total(response)
        gfarm = seed_source.get("gfarm", {})
        root_uri = gfarm.get("root_uri") if isinstance(gfarm, dict) else None
        parent_path = seed_source.get("parent_path")
        if not isinstance(root_uri, str) or not isinstance(parent_path, str):
            raise RuntimeError("directory seed is missing canonical Gfarm metadata")
        directory_uri = root_uri.rstrip("/")
        if parent_path:
            directory_uri += "/" + parent_path
        byte_agg = response.get("aggregations", {}).get("caller_visible_bytes", {})
        return {
            "retrieval_mode": "same-directory-manifest",
            "seed": _source(seed),
            "directory_access_path": directory_uri,
            "scope": "direct files only; non-recursive; authenticated-caller-visible",
            "caller_visible_total": total,
            "caller_visible_bytes": int(byte_agg.get("value", 0)),
            "returned": len(results),
            "complete": len(results) == total,
            "results": results,
            "bulk_download_authorized": False,
            "next_action": (
                "Obtain explicit user approval, then live-probe each returned access_path "
                "with its permission_probe_argv before any gfcp."
            ),
        }

    return audit_call(
        "list_same_directory_passports",
        {
            "seed_sha256": hashlib.sha256(seed_access_path.encode("utf-8")).hexdigest(),
            "limit": limit,
        },
        call,
    )


@MCP.tool()
def get_passport(document_id: str) -> dict:
    """Return one indexed metadata passport by its deterministic SHA-256 identifier."""
    return audit_call(
        "get_passport",
        {"document_id": document_id},
        lambda: _source(SEARCH.get_authorized(document_id, IDENTITY)),
    )


@MCP.tool()
def catalog_status() -> dict:
    """Return index health and caller-visible document count without cluster internals."""
    return audit_call(
        "catalog_status", {}, lambda: SEARCH.status_authorized(IDENTITY)
    )


def main() -> None:
    MCP.run(transport="stdio")


if __name__ == "__main__":
    main()
