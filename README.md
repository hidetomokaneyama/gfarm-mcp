# Gfarm MCP interfaces

Three Python servers expose different operations through the Model Context Protocol (MCP). They are research implementations for [Gfarm](https://github.com/oss-tsukuba/gfarm), not components of the upstream Gfarm distribution. The companion [Gfarm adapter](https://github.com/hidetomokaneyama/gfarm-adapter) builds the catalog used for search.

| Server | What it does | Start after configuration |
| --- | --- | --- |
| [Metadata reader](src/hpci_mcp/server.py) | Reads scoped Gfarm metadata, XML attributes and object identifiers. | `PYTHONPATH=src python3.11 -B -m hpci_mcp.server` |
| [Catalog search](src/a3_catalog/server.py) | Queries structured and semantic indexes and returns candidate files. | `PYTHONPATH=src python3.11 -B -m a3_catalog.server` |
| [URI download](uri_download/server.py) | Streams files through a remote Gfarm helper to a new local directory. | `python3.11 -B uri_download/server.py` |

These components accompany *Supporting AI-Agent-Assisted Research in Existing HPC Infrastructure through Expanded Metadata* (HPC Asia 2027). This repository contains source code and tests, not a working site configuration or the evaluation records.

## Quick start: offline tests

Use Python 3.11 on a POSIX host. Clone into a directory owned by your user, without world-writable ancestors. Do not use a shared temporary directory. From the repository root, run:

```sh
python3.11 -I -S -B check_metadata.py
python3.11 -I -S -B uri_download/run_tests.py
```

Expect 10 metadata and search checks and 45 transfer tests. These use the standard library, stub MCP registration, and use local synthetic streams instead of Gfarm or SSH. No network access, credentials or model downloads are needed. They do not exercise live transport or measure performance.

## Using the servers

Use one isolated environment per role. The original source and search services used `mcp==1.28.1`; semantic search also used `fastembed==0.8.0`. The receiver used `mcp==1.27.0` separately. Keep this repository and the adapter on separate Python paths because they share the package name `a3_catalog`. Use an MCP client to launch each configured process over stdio from this checkout. Do not use the example hostnames or identities as live settings.

### 1. Inspect metadata

Configure an authenticated Gfarm client and a trusted map of allowed roots in `HPCI_MCP_ROOTS_JSON`, for example `{"example_root":"gfarm:///example-data"}`. Configure `HPCI_MCP_GFARM_BIN`, `HPCI_MCP_GFARM_XML_BIN` and a private `HPCI_MCP_AUDIT_LOG`. The XML-enabled Gfarm tools must be installed separately. Call `policy_info` first, then use a returned root ID and a relative path with `inventory_page` or `get_object_binding`.

Review the full tool list before exposing the reader. It includes administrative observations such as bounded log reads beyond the adapter's five required tools. Limit privileges, roots and enabled operations to the caller's needs.

### 2. Find a candidate

Provision a compatible OpenSearch catalog and set `OPENSEARCH_URL`, `OPENSEARCH_INDEX`, and, if used, `OPENSEARCH_SEMANTIC_INDEX`, `OPENSEARCH_SEMANTIC_PIPELINE` and the local embedding cache. Use read-only cluster access. Set `CATALOG_MCP_AUDIT_LOG` to a private path.

A trusted server-side launcher must derive `CATALOG_MCP_CALLER` and comma-separated `CATALOG_MCP_GROUPS` from the authenticated caller. Set `CATALOG_MCP_GROUPS_RESOLVED=true` only after resolving membership. Never accept these settings from an untrusted client. For example, call `search_passports` with:

```json
{"query":"GROMACS","software_name":"GROMACS","limit":5}
```

Inspect a match with `get_passport` using its document ID. The index is a snapshot: matching a query is not permission to download, nor proof that a file has not changed.

### 3. Retrieve selected files

This is the URI-based implementation, not the older fixed-list service. It needs a separately provisioned SSH transport, [remote helper](uri_download/remote.py) and [shared protocol module](uri_download/common.py) on a Gfarm client host. Review the placeholder account, UID, host and host-key checks, helper and binary paths, and allowed receiving directories in the source. Configure them privately and keep keys, credential files and site configuration out of Git. Do not disable the identity checks. The helper uses the current Gfarm caller's permissions, not a per-URI application allowlist.

1. Call `policy_info` on the download server to inspect limits. It does not contact the remote host.
2. Call `preflight_downloads` with a list of canonical Gfarm URIs, a new directory under an allowed parent, and optional parallelism. A preflight reads metadata only.
3. For an explicitly requested transfer, use `download_files` with the same arguments. Provide `expected_sha256` as a URI-to-digest map from a trusted storage record to compare received bytes against that record. Without that map a transfer check alone cannot identify the originally stored file.

Parallelism is per request, default 4 and range 1–8. The destination must not exist; its parent must already exist. Inspect failures before retrying and never reuse a failed destination. Files are saved on the receiving host, not returned as payloads to the MCP client. Pre/post observations do not make retrieval atomic.

## License

[MIT](LICENSE). External dependencies and models have their own terms.
