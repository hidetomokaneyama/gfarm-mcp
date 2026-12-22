from __future__ import annotations

import copy
import hashlib
import json
import math
import os
import re
import struct
from pathlib import Path
from typing import Any, Mapping, Protocol, Sequence

from .http import HttpError, JsonHttpClient
from .opensearch import (
    INDEX_MAPPING,
    M1_FIELDS,
    SOURCE_FIELDS,
    _structured_filter_clauses,
    _validated_access_path,
)
from .permissions import CallerIdentity, opensearch_permission_filter
from .vector_search import semantic_text


SEMANTIC_VECTOR_DIMENSION = 384
SEMANTIC_MODEL = "sentence-transformers/paraphrase-multilingual-MiniLM-L12-v2"
SEMANTIC_INDEX = "a3-gfarm-passports-semantic-lab-v1"
SEMANTIC_SEARCH_PIPELINE = "a3-gfarm-semantic-hybrid-lab-v1"
SEMANTIC_SYNC_ALIAS = "a3-gfarm-passports-semantic-current-v1"
SEMANTIC_SYNC_SEARCH_PIPELINE = "a3-gfarm-semantic-current-hybrid-v1"
LIVE_REFINEMENT_SEMANTIC_INDEX = (
    "a3-gfarm-passports-live-refinement-semantic-lab-v1"
)
LIVE_REFINEMENT_SEMANTIC_SEARCH_PIPELINE = (
    "a3-gfarm-live-refinement-semantic-hybrid-lab-v1"
)
PW1_FORMAL_SEMANTIC_INDEX = "a3-gfarm-passports-pw1-formal-semantic-v1"
PW1_FORMAL_SEMANTIC_SEARCH_PIPELINE = "a3-gfarm-pw1-formal-hybrid-v1"
SEMANTIC_PROJECTION = "hpc-passport-concepts-path-free-v2"
_DOCUMENT_ID = re.compile(r"^[0-9a-f]{64}$")
_SEMANTIC_SOURCE_FIELDS = [
    *SOURCE_FIELDS,
    "semantic_text",
    "embedding_model",
    "embedding_projection",
]


class EmbeddingProvider(Protocol):
    model_name: str
    dimension: int

    def embed_documents(self, texts: Sequence[str]) -> list[list[float]]: ...

    def embed_query(self, text: str) -> list[float]: ...


def _validated_query(query: str) -> str:
    cleaned = query.strip()
    if (
        not cleaned
        or len(cleaned) > 512
        or any(ord(char) < 32 or ord(char) == 127 for char in cleaned)
    ):
        raise ValueError("query must be 1-512 printable characters")
    return cleaned


def _validated_vector(vector: Sequence[float]) -> list[float]:
    if any(
        isinstance(value, bool) or not isinstance(value, (int, float))
        for value in vector
    ):
        raise ValueError("embedding must contain only JSON numeric values")
    values = [float(value) for value in vector]
    if len(values) != SEMANTIC_VECTOR_DIMENSION:
        raise ValueError(
            f"embedding dimension must be {SEMANTIC_VECTOR_DIMENSION}, got {len(values)}"
        )
    if not all(math.isfinite(value) for value in values):
        raise ValueError("embedding contains a non-finite value")
    norm = math.sqrt(sum(value * value for value in values))
    if norm <= 0:
        raise ValueError("embedding has zero norm")
    return values


def semantic_vector_float32_sha256(vector: Sequence[float]) -> str:
    """Hash the vector representation used by the OpenSearch k-NN field.

    FastEmbed produces float32 vectors and OpenSearch's ``knn_vector`` field
    operates on float32 values.  Comparing this canonical representation is
    strict enough to detect indexed-vector drift while avoiding differences
    caused only by JSON's decimal rendering of the same float32 value.
    """

    values = _validated_vector(vector)
    try:
        encoded = struct.pack(f">{SEMANTIC_VECTOR_DIMENSION}f", *values)
    except (OverflowError, struct.error) as error:
        raise ValueError("embedding is not representable as finite float32") from error
    if not all(math.isfinite(value) for value in struct.unpack(
        f">{SEMANTIC_VECTOR_DIMENSION}f", encoded
    )):
        raise ValueError("embedding is not representable as finite float32")
    return hashlib.sha256(encoded).hexdigest()


def reviewed_document_embeddings(
    documents: Sequence[Mapping[str, Any]],
    provider: EmbeddingProvider,
    *,
    require_projection_separation: bool = False,
) -> tuple[list[str], list[list[float]]]:
    """Recompute document embeddings with the reviewed model contract.

    ``require_projection_separation`` is used by the formal 200-object
    capture.  It rejects nondeterministic output for identical path-free text
    and a collapsed provider that maps different texts to the same vector.
    The latter turns the old all-documents-one-hot fixture into an explicit
    failure instead of apparently valid semantic evidence.
    """

    if (
        getattr(provider, "model_name", None) != SEMANTIC_MODEL
        or isinstance(getattr(provider, "dimension", None), bool)
        or getattr(provider, "dimension", None) != SEMANTIC_VECTOR_DIMENSION
    ):
        raise RuntimeError("embedding provider is not the reviewed model contract")
    texts = [semantic_text(document) for document in documents]
    vectors = provider.embed_documents(texts)
    if not isinstance(vectors, list) or len(vectors) != len(documents):
        raise RuntimeError("embedding provider returned the wrong number of vectors")
    validated = [_validated_vector(vector) for vector in vectors]
    if require_projection_separation:
        digest_by_text: dict[str, str] = {}
        text_by_digest: dict[str, str] = {}
        for text, vector in zip(texts, validated):
            digest = semantic_vector_float32_sha256(vector)
            previous_digest = digest_by_text.setdefault(text, digest)
            if previous_digest != digest:
                raise RuntimeError(
                    "embedding provider is nondeterministic for identical semantic text"
                )
            previous_text = text_by_digest.setdefault(digest, text)
            if previous_text != text:
                raise RuntimeError(
                    "embedding provider collapses distinct semantic projections"
                )
        if len(digest_by_text) < 2:
            raise RuntimeError("formal semantic corpus has no projection diversity")
    return texts, validated


class FastEmbedProvider:
    """Lazy, offline-by-default multilingual ONNX embedding provider."""

    dimension = SEMANTIC_VECTOR_DIMENSION

    def __init__(
        self,
        model_name: str = SEMANTIC_MODEL,
        cache_dir: str | Path = "/var/lib/a3-catalog-models/fastembed",
        *,
        local_files_only: bool = True,
        threads: int = 2,
    ):
        if model_name != SEMANTIC_MODEL:
            raise ValueError(f"unreviewed semantic model: {model_name}")
        self.model_name = model_name
        self.cache_dir = str(cache_dir)
        self.local_files_only = bool(local_files_only)
        self.threads = max(1, min(int(threads), 16))
        self._model: Any | None = None

    @classmethod
    def from_environment(cls) -> "FastEmbedProvider":
        local = os.environ.get("SEMANTIC_LOCAL_FILES_ONLY", "true").strip().lower()
        if local not in {"true", "false"}:
            raise ValueError("SEMANTIC_LOCAL_FILES_ONLY must be true or false")
        return cls(
            model_name=os.environ.get("SEMANTIC_EMBEDDING_MODEL", SEMANTIC_MODEL),
            cache_dir=os.environ.get(
                "SEMANTIC_MODEL_CACHE", "/var/lib/a3-catalog-models/fastembed"
            ),
            local_files_only=local == "true",
            threads=int(os.environ.get("SEMANTIC_THREADS", "2")),
        )

    def _instance(self) -> Any:
        if self._model is None:
            try:
                from fastembed import TextEmbedding
            except ImportError as exc:  # pragma: no cover - exercised in the container
                raise RuntimeError("fastembed is not installed in the Catalog MCP image") from exc
            self._model = TextEmbedding(
                model_name=self.model_name,
                cache_dir=self.cache_dir,
                threads=self.threads,
                providers=["CPUExecutionProvider"],
                local_files_only=self.local_files_only,
            )
        return self._model

    def embed_documents(self, texts: Sequence[str]) -> list[list[float]]:
        cleaned = [str(text).strip() for text in texts]
        if any(
            not text
            or len(text) > 4096
            or any(ord(char) < 32 or ord(char) == 127 for char in text)
            for text in cleaned
        ):
            raise ValueError("semantic document text must be 1-4096 characters")
        vectors = list(self._instance().embed(cleaned, batch_size=32, parallel=None))
        return [_validated_vector(vector.tolist()) for vector in vectors]

    def embed_query(self, text: str) -> list[float]:
        return self.embed_documents([_validated_query(text)])[0]


def semantic_index_mapping() -> dict[str, Any]:
    mapping = copy.deepcopy(INDEX_MAPPING)
    mapping["settings"]["index"]["knn"] = True
    properties = mapping["mappings"]["properties"]
    properties["semantic_text"] = {"type": "text"}
    properties["semantic_embedding"] = {
        "type": "knn_vector",
        "dimension": SEMANTIC_VECTOR_DIMENSION,
        "method": {
            "name": "hnsw",
            "engine": "lucene",
            "space_type": "cosinesimil",
            "parameters": {"m": 16, "ef_construction": 100},
        },
    }
    properties["embedding_model"] = {"type": "keyword"}
    properties["embedding_projection"] = {"type": "keyword"}
    return mapping


def semantic_hybrid_pipeline() -> dict[str, Any]:
    return {
        "description": "A3 semantic lab: equal-weight lexical and multilingual dense retrieval",
        "phase_results_processors": [
            {
                "normalization-processor": {
                    "normalization": {"technique": "min_max"},
                    "combination": {
                        "technique": "arithmetic_mean",
                        "parameters": {"weights": [0.5, 0.5]},
                    },
                }
            }
        ],
    }


def ensure_reviewed_search_pipeline(
    http: JsonHttpClient,
    pipeline_name: str,
) -> dict[str, Any]:
    """Create a missing reviewed pipeline or accept only its exact definition.

    Search-pipeline ``PUT`` is an upsert API.  Blindly calling it can overwrite
    an administrator-owned or concurrently modified global pipeline.  The
    formal publisher therefore writes only after an observed 404 and always
    re-reads the exact named definition; an existing definition must already
    be byte-equivalent after canonical JSON normalization.
    """

    if pipeline_name != PW1_FORMAL_SEMANTIC_SEARCH_PIPELINE:
        raise ValueError("create-only pipeline verification is formal-surface only")
    expected = semantic_hybrid_pipeline()
    try:
        response = http.request("GET", f"_search/pipeline/{pipeline_name}")
    except HttpError as error:
        message = str(error).lower()
        if "404" not in message and "not found" not in message:
            raise
        http.request("PUT", f"_search/pipeline/{pipeline_name}", expected)
        response = http.request("GET", f"_search/pipeline/{pipeline_name}")
    if not isinstance(response, Mapping) or set(response) != {pipeline_name}:
        raise RuntimeError("formal semantic pipeline response is not exact")
    try:
        observed_bytes = json.dumps(
            response[pipeline_name],
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        ).encode("utf-8")
        expected_bytes = json.dumps(
            expected,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError) as error:
        raise RuntimeError("formal semantic pipeline is not finite canonical JSON") from error
    if observed_bytes != expected_bytes:
        raise RuntimeError("formal semantic pipeline differs from reviewed definition")
    return copy.deepcopy(expected)


def semantic_documents(
    documents: Sequence[Mapping[str, Any]],
    provider: EmbeddingProvider,
    *,
    require_projection_separation: bool = False,
) -> list[dict[str, Any]]:
    texts, vectors = reviewed_document_embeddings(
        documents,
        provider,
        require_projection_separation=require_projection_separation,
    )
    projected: list[dict[str, Any]] = []
    for document, text, vector in zip(documents, texts, vectors):
        item = copy.deepcopy(dict(document))
        item["semantic_text"] = text
        item["semantic_embedding"] = _validated_vector(vector)
        item["embedding_model"] = provider.model_name
        item["embedding_projection"] = SEMANTIC_PROJECTION
        projected.append(item)
    return projected


def _authorization_and_filters(
    identity: CallerIdentity, filters: Mapping[str, Any] | None
) -> list[dict[str, Any]]:
    return [opensearch_permission_filter(identity), *_structured_filter_clauses(filters)]


def semantic_authorized_search_body(
    vector: Sequence[float],
    identity: CallerIdentity,
    limit: int = 10,
    filters: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    size = max(1, min(int(limit), 50))
    return {
        "size": size,
        "track_total_hits": True,
        "query": {
            "knn": {
                "semantic_embedding": {
                    "vector": _validated_vector(vector),
                    "k": max(50, size),
                    "filter": {"bool": {"filter": _authorization_and_filters(identity, filters)}},
                }
            }
        },
        "_source": _SEMANTIC_SOURCE_FIELDS,
    }


def semantic_hybrid_authorized_search_body(
    query: str,
    vector: Sequence[float],
    identity: CallerIdentity,
    limit: int = 10,
    filters: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    cleaned = _validated_query(query)
    size = max(1, min(int(limit), 50))
    return {
        "size": size,
        "track_total_hits": True,
        "query": {
            "hybrid": {
                "queries": [
                    {
                        "multi_match": {
                            "query": cleaned,
                            "fields": [*M1_FIELDS, "semantic_text^3"],
                            "type": "best_fields",
                            "operator": "or",
                        }
                    },
                    {
                        "knn": {
                            "semantic_embedding": {
                                "vector": _validated_vector(vector),
                                "k": max(50, size),
                            }
                        }
                    },
                ],
                "filter": {
                    "bool": {"filter": _authorization_and_filters(identity, filters)}
                },
            }
        },
        "_source": _SEMANTIC_SOURCE_FIELDS,
    }


def authorized_seed_body(
    identity: CallerIdentity,
    *,
    document_id: str = "",
    access_path: str = "",
) -> dict[str, Any]:
    if bool(document_id) == bool(access_path):
        raise ValueError("provide exactly one of document_id or access_path")
    if document_id:
        if not _DOCUMENT_ID.fullmatch(document_id):
            raise ValueError("document_id must be 64 lowercase hexadecimal characters")
        seed_filter = {"ids": {"values": [document_id]}}
    else:
        seed_filter = {"term": {"gfarm.uri": _validated_access_path(access_path)}}
    return {
        "size": 1,
        "track_total_hits": False,
        "query": {
            "bool": {
                "filter": [seed_filter, opensearch_permission_filter(identity)]
            }
        },
        "_source": [*_SEMANTIC_SOURCE_FIELDS, "semantic_embedding"],
    }


def similar_authorized_search_body(
    vector: Sequence[float],
    seed_document_id: str,
    identity: CallerIdentity,
    limit: int = 10,
    filters: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    if not _DOCUMENT_ID.fullmatch(seed_document_id):
        raise ValueError("seed_document_id must be 64 lowercase hexadecimal characters")
    size = max(1, min(int(limit), 50))
    permission_filters = _authorization_and_filters(identity, filters)
    return {
        "size": size,
        "track_total_hits": True,
        "query": {
            "knn": {
                "semantic_embedding": {
                    "vector": _validated_vector(vector),
                    "k": max(50, size),
                    "filter": {
                        "bool": {
                            "filter": permission_filters,
                            "must_not": [{"ids": {"values": [seed_document_id]}}],
                        }
                    },
                }
            }
        },
        "_source": _SEMANTIC_SOURCE_FIELDS,
    }


class SemanticSearchClient:
    def __init__(
        self,
        base_url: str,
        index: str = SEMANTIC_INDEX,
        pipeline: str | None = None,
        provider: EmbeddingProvider | None = None,
        token: str | None = None,
    ):
        reviewed_pairs = {
            SEMANTIC_INDEX: SEMANTIC_SEARCH_PIPELINE,
            SEMANTIC_SYNC_ALIAS: SEMANTIC_SYNC_SEARCH_PIPELINE,
            LIVE_REFINEMENT_SEMANTIC_INDEX: (
                LIVE_REFINEMENT_SEMANTIC_SEARCH_PIPELINE
            ),
            PW1_FORMAL_SEMANTIC_INDEX: PW1_FORMAL_SEMANTIC_SEARCH_PIPELINE,
        }
        selected_pipeline = pipeline or reviewed_pairs.get(index)
        if index not in reviewed_pairs or reviewed_pairs[index] != selected_pipeline:
            raise ValueError("semantic index/pipeline pair is not a reviewed test surface")
        self.http = JsonHttpClient(
            base_url,
            token=token,
            timeout=180,
            allow_redirects=(index != PW1_FORMAL_SEMANTIC_INDEX),
        )
        self.index = index
        self.pipeline = selected_pipeline
        self.provider = provider or FastEmbedProvider.from_environment()

    def ensure_index(self) -> None:
        try:
            self.http.request("PUT", self.index, semantic_index_mapping())
        except HttpError as exc:
            if "resource_already_exists_exception" not in str(exc):
                raise
            self.http.request(
                "PUT",
                f"{self.index}/_mapping",
                {
                    "dynamic": "strict",
                    "properties": semantic_index_mapping()["mappings"]["properties"],
                },
            )
        self.http.request(
            "PUT", f"_search/pipeline/{self.pipeline}", semantic_hybrid_pipeline()
        )

    def bulk_upsert(
        self, documents: Sequence[Mapping[str, Any]]
    ) -> list[dict[str, Any]]:
        projected = semantic_documents(
            documents,
            self.provider,
            require_projection_separation=(
                self.index == PW1_FORMAL_SEMANTIC_INDEX
            ),
        )
        for offset in range(0, len(projected), 25):
            lines: list[str] = []
            for document in projected[offset : offset + 25]:
                doc_id = document["document_id"]
                if not _DOCUMENT_ID.fullmatch(doc_id):
                    raise ValueError("invalid document_id")
                lines.append(
                    json.dumps(
                        {"index": {"_index": self.index, "_id": doc_id}},
                        separators=(",", ":"),
                    )
                )
                lines.append(
                    json.dumps(document, ensure_ascii=False, separators=(",", ":"))
                )
            response = self.http.request(
                "POST",
                "_bulk?refresh=wait_for",
                ("\n".join(lines) + "\n").encode("utf-8"),
                content_type="application/x-ndjson",
            )
            if response.get("errors"):
                raise HttpError("semantic index bulk request reported failures")
        return projected

    def search_semantic(
        self,
        query: str,
        identity: CallerIdentity,
        limit: int = 10,
        filters: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        vector = self.provider.embed_query(_validated_query(query))
        return self.http.request(
            "POST",
            f"{self.index}/_search",
            semantic_authorized_search_body(vector, identity, limit, filters),
        )

    def search_hybrid(
        self,
        query: str,
        identity: CallerIdentity,
        limit: int = 10,
        filters: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        vector = self.provider.embed_query(_validated_query(query))
        return self.http.request(
            "POST",
            f"{self.index}/_search?search_pipeline={self.pipeline}",
            semantic_hybrid_authorized_search_body(
                query, vector, identity, limit, filters
            ),
        )

    def find_seed(
        self,
        identity: CallerIdentity,
        *,
        document_id: str = "",
        access_path: str = "",
    ) -> dict[str, Any]:
        response = self.http.request(
            "POST",
            f"{self.index}/_search",
            authorized_seed_body(
                identity, document_id=document_id, access_path=access_path
            ),
        )
        hits = response.get("hits", {}).get("hits", [])
        if len(hits) != 1:
            raise KeyError("seed not found or not visible to the authenticated caller")
        return hits[0]

    def find_similar(
        self,
        identity: CallerIdentity,
        *,
        document_id: str = "",
        access_path: str = "",
        limit: int = 10,
        filters: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        seed = self.find_seed(
            identity, document_id=document_id, access_path=access_path
        )
        source = seed.get("_source", {})
        vector = source.get("semantic_embedding")
        seed_id = source.get("document_id")
        if not isinstance(vector, list) or not isinstance(seed_id, str):
            raise RuntimeError("semantic seed is missing its embedding or document ID")
        response = self.http.request(
            "POST",
            f"{self.index}/_search",
            similar_authorized_search_body(vector, seed_id, identity, limit, filters),
        )
        seed_public = copy.deepcopy(seed)
        seed_public.get("_source", {}).pop("semantic_embedding", None)
        return {"seed": seed_public, "response": response}
