from __future__ import annotations

import copy
import hashlib
import math
import re
import unicodedata
from typing import Any, Mapping
from urllib.parse import urlsplit

from .opensearch import (
    INDEX_MAPPING,
    M1_FIELDS,
    SOURCE_FIELDS,
    _structured_filter_clauses,
)
from .permissions import CallerIdentity, opensearch_permission_filter


VECTOR_DIMENSION = 256
VECTOR_MODEL = "feature-hash-char-token-v1"
VECTOR_INDEX = "a3-gfarm-passports-vector-lab-v1"
VECTOR_SEARCH_PIPELINE = "a3-gfarm-hybrid-lab-v1"

_SCIENCE_CONCEPT_EXPANSIONS = {
    "cfd": "computational fluid dynamics fluid flow simulation",
    "molecular-dynamics": "molecular dynamics atomistic biomolecular trajectory",
    "particle-simulation": "particle atomistic materials simulation",
    "electronic-structure": "electronic structure first principles calculation",
    "machine-learning": "machine learning deep learning neural network training",
    "quantum-chemistry": "quantum chemistry molecular electronic structure calculation",
    "weather-modeling": "weather forecast atmospheric modeling simulation",
}
_SAFE_EXECUTABLE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,127}$")
_SECRET_ARGUMENT = re.compile(
    r"(?i)(?:bearer\s+|(?:api[-_]?key|access[-_]?token|token|password|passwd|secret)\s*[:=])"
)
_JWT_SHAPED = re.compile(
    r"^[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}$"
)


def _clean_text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, list):
        return " ".join(_clean_text(item) for item in value if item is not None)
    return str(value).strip()


def _semantic_concepts(environment: Mapping[str, Any]) -> list[str]:
    """Return only explicitly namespaced scientific concepts from raw module metadata.

    Module lists can contain user/group visibility labels, absolute paths, and exact
    versions.  Treating the whole list as embedding input would reintroduce precisely the
    locator and authorization material that the semantic projection is meant to exclude.
    """

    raw = environment.get("modules")
    values = raw if isinstance(raw, list) else [raw] if raw is not None else []
    concepts: list[str] = []
    for value in values:
        item = _clean_text(value)
        if item.lower().startswith("science-domain/"):
            key = item.split("/", 1)[1].strip().lower()
            concept = _SCIENCE_CONCEPT_EXPANSIONS.get(
                key, key.replace("-", " ").strip()
            )
            if concept:
                concepts.append(concept)
    return concepts


def _safe_executable_name(value: Any) -> str:
    """Reduce provenance executables to a non-secret, locator-free basename."""

    raw = _clean_text(value)
    if (
        not raw
        or any(ord(character) < 32 or ord(character) == 127 for character in raw)
    ):
        return ""
    # command_executable is not a command line.  If malformed input contains
    # arguments, retain at most the executable token and never inspect/emit the
    # remaining values.
    token = raw.split(maxsplit=1)[0].strip("'\"")
    if "://" in token:
        parsed = urlsplit(token)
        token = parsed.path
    elif _SECRET_ARGUMENT.search(raw):
        return ""
    token = token.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1]
    if not _SAFE_EXECUTABLE.fullmatch(token) or _JWT_SHAPED.fullmatch(token):
        return ""
    return token


def semantic_text(document: Mapping[str, Any]) -> str:
    """Build the path-free, non-secret text projected into a vector side index.

    Names, paths, identities, modes, job IDs, exact versions, timestamps, and digests are
    intentionally excluded.  They remain ordinary metadata for authorization, filtering,
    result display, and access-path resolution, but must not influence semantic similarity.
    """
    workflow = document.get("workflow") if isinstance(document.get("workflow"), Mapping) else {}
    software = document.get("software") if isinstance(document.get("software"), Mapping) else {}
    execution = document.get("execution") if isinstance(document.get("execution"), Mapping) else {}
    environment = document.get("environment") if isinstance(document.get("environment"), Mapping) else {}
    provenance = document.get("provenance") if isinstance(document.get("provenance"), Mapping) else {}
    fields = [
        ("project", document.get("project")),
        ("workflow", workflow.get("name")),
        ("software", software.get("name")),
        ("site", execution.get("site")),
        ("compute system", execution.get("compute_system")),
        ("scheduler", execution.get("scheduler")),
        ("compiler", environment.get("compiler")),
        ("MPI", environment.get("mpi")),
        ("scientific concepts", _semantic_concepts(environment)),
        ("executable", _safe_executable_name(provenance.get("command_executable"))),
    ]
    parts = [f"{label}: {_clean_text(value)}" for label, value in fields if _clean_text(value)]
    return "; ".join(parts)[:4096]


def feature_hash_vector(text: str, dimension: int = VECTOR_DIMENSION) -> list[float]:
    """Create a deterministic lexical-vector baseline without an external ML model.

    This is intentionally not described as a semantic embedding.  It is a negative/control
    baseline for exercising OpenSearch k-NN, hybrid fusion, and permission pre-filtering.
    """
    if dimension < 32 or dimension > 4096:
        raise ValueError("dimension must be between 32 and 4096")
    normalized = unicodedata.normalize("NFKC", text).lower().strip()
    if not normalized or any(ord(char) < 32 and char not in "\t\n\r" for char in normalized):
        raise ValueError("text must be non-empty and contain no control characters")
    tokens = re.findall(r"[\w.+/-]+", normalized, flags=re.UNICODE)
    compact = " ".join(tokens)
    features = [f"tok:{token}" for token in tokens]
    features.extend(f"tri:{compact[index:index + 3]}" for index in range(max(0, len(compact) - 2)))
    vector = [0.0] * dimension
    for feature in features:
        digest = hashlib.blake2b(feature.encode("utf-8"), digest_size=16).digest()
        index = int.from_bytes(digest[:8], "big") % dimension
        sign = 1.0 if digest[8] & 1 else -1.0
        vector[index] += sign
    norm = math.sqrt(sum(value * value for value in vector))
    if norm == 0:
        raise ValueError("text produced an empty feature vector")
    return [round(value / norm, 8) for value in vector]


def vector_document(document: Mapping[str, Any]) -> dict[str, Any]:
    projected = copy.deepcopy(dict(document))
    text = semantic_text(projected)
    projected["semantic_text"] = text
    projected["semantic_embedding"] = feature_hash_vector(text)
    projected["embedding_model"] = VECTOR_MODEL
    return projected


def vector_index_mapping() -> dict[str, Any]:
    mapping = copy.deepcopy(INDEX_MAPPING)
    mapping["settings"]["index"]["knn"] = True
    properties = mapping["mappings"]["properties"]
    properties["semantic_text"] = {"type": "text"}
    properties["semantic_embedding"] = {
        "type": "knn_vector",
        "dimension": VECTOR_DIMENSION,
        "method": {
            "name": "hnsw",
            "engine": "lucene",
            "space_type": "cosinesimil",
            "parameters": {"m": 16, "ef_construction": 64},
        },
    }
    properties["embedding_model"] = {"type": "keyword"}
    return mapping


def hybrid_search_pipeline() -> dict[str, Any]:
    return {
        "description": "A3 vector lab: fixed equal-weight BM25 and k-NN fusion",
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


def hybrid_authorized_search_body(
    query: str,
    identity: CallerIdentity,
    limit: int = 10,
    filters: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    cleaned = query.strip()
    if not cleaned or len(cleaned) > 256 or any(ord(char) < 32 for char in cleaned):
        raise ValueError("query must be 1-256 printable characters")
    size = max(1, min(int(limit), 50))
    global_filters = [opensearch_permission_filter(identity), *_structured_filter_clauses(filters)]
    return {
        "size": size,
        "track_total_hits": True,
        "query": {
            "hybrid": {
                "queries": [
                    {
                        "multi_match": {
                            "query": cleaned,
                            "fields": [*M1_FIELDS, "semantic_text^2"],
                            "type": "best_fields",
                            "operator": "or",
                        }
                    },
                    {
                        "knn": {
                            "semantic_embedding": {
                                "vector": feature_hash_vector(cleaned),
                                "k": max(50, size),
                            }
                        }
                    },
                ],
                "filter": {"bool": {"filter": global_filters}},
            }
        },
        "_source": [*SOURCE_FIELDS, "semantic_text", "embedding_model"],
    }
