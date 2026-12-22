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

Expect 17 metadata, search and health checks and 69 transfer tests. These use the standard library, stub MCP registration, and use local synthetic streams instead of Gfarm or SSH. No network access, credentials or model downloads are needed. They do not exercise live transport or measure performance.

## Using the servers

Use one isolated environment per role. The original source and search services used `mcp==1.28.1`; semantic search also used `fastembed==0.8.0`. The receiver used `mcp==1.27.0` separately. Keep this repository and the adapter on separate Python paths because they share the package name `a3_catalog`. Use an MCP client to launch each configured process over stdio from this checkout. Do not use the example hostnames or identities as live settings.

### 1. Inspect metadata

Configure an authenticated Gfarm client and a trusted map of allowed roots in `HPCI_MCP_ROOTS_JSON`, for example `{"example_root":"gfarm:///example-data"}`. Configure `HPCI_MCP_GFARM_BIN`, `HPCI_MCP_GFARM_XML_BIN` and a private `HPCI_MCP_AUDIT_LOG`. The XML-enabled Gfarm tools must be installed separately. Call `policy_info` first, then use a returned root ID and a relative path with `inventory_page` or `get_object_binding`.

#### Check that Gfarm is usable

`gfarm_whoami` returns the Gfarm user name the reader acts as (`gfwhoami`).

`gfarm_health` runs `gfwhoami`, `gfmdhost -l`, `gfdf` and `gfhost -lvu` in parallel. It returns `ok: true` only when all three checks pass:

| Check | Passes when |
| --- | --- |
| `metadata` | `gfmdhost -l` reaches a master metadata server in `+` state |
| `file_servers` | `gfhost -lvu` finds at least one accessible file server: it answered the load query and the authenticated connection succeeded |
| `capacity` | `gfdf` shows more than `min_free_bytes` free on an accessible file server that is not read-only. The default is Gfarm's `minimum_free_disk_space` default of 512 MiB, set by `HPCI_MCP_MIN_FREE_BYTES`; gfmd does not schedule writes below it |

The result also lists:

- `failed_checks`;
- the metadata servers and their states;
- counts of file servers by state (`up`, `gfsd_refused`, `connection_failed`, `unreachable`);
- up to 32 file servers that could not be reached, each with the reason `gfhost -v` gave.

Interface addresses are dropped. Pass `root_id` to query the Gfarm of an allowed root (`-P`). Both tools are read-only and audited like the others.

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
4. If a batch fails and the user asks to retry, call `retry_failed_downloads` with the failed directory as `previous_destination_dir` and a new `destination_dir`. See below.
5. Call `download_status` with a batch directory to see each file's state and whether a retry is needed. It reads only local receipts; with `verify` it also re-checks passed files.

Tools carry MCP annotations: `policy_info` and `download_status` are local and read-only, `preflight_downloads` is read-only but contacts the remote host, and the two transfer tools create a new local directory without overwriting anything or writing to Gfarm. When the client sends a progress token, the transfer tools report bytes received through MCP progress notifications about every 2 seconds. A client that has gone away never fails a transfer.

Parallelism is per request, default 4 and range 1–8. Larger files start first, which shortens a batch whose sizes differ; results and receipts keep the request order. The destination must not exist; its parent must already exist. Files are saved on the receiving host, not returned as payloads to the MCP client. Pre/post observations do not make retrieval atomic.

#### Time limits

Each file has a stream budget of at least 300 seconds, extended for large files at an assumed minimum rate of 256 KiB/s and capped at one hour (256 MiB gets 1,024 seconds). A stream that delivers no bytes for 120 seconds is abandoned as stalled instead of waiting for the whole budget. The remote helper applies the same size-based budget to `gfexport`, so deploy the updated `remote.py` and `common.py` together. The framing is unchanged, so an older helper still works with this server but keeps its fixed 300-second limit.

#### Retries inside a batch

`download_files` retries each file up to `max_attempts` times (1–5, default 3; 1 turns retries off), waiting 5, 20, 60 and 120 seconds before attempts 2 to 5. Only failures that a later attempt may get past are retried:

| Retried | Not retried |
| --- | --- |
| ssh connection failure (ssh exit status 255) | Received bytes differ from `expected_sha256` |
| Stalled stream or exceeded time budget | Source metadata or ACL changed since the preflight |
| Remote helper `TimeoutError`, `RuntimeError` (for example an unavailable file server) or connection errors | Remote `ValueError` (not a regular file, size mismatch) |
| Footer digest differs from the bytes received | Local errors such as a full disk or an existing file |

The preflight retries only ssh connection failures and remote time-outs, because a preflight `RuntimeError` usually means a missing file or denied access. Before each new attempt, the failed attempt's `.partial` file is removed from the new batch directory. Every receipt records `attempts` and the type of each failed attempt. Only fixed reasons and exception type names are kept, never remote or ssh messages. By default the first final failure stops new transfers. Set `continue_on_failure` to transfer the remaining files anyway, then retry only the failures.

#### Retrying a failed batch

A failed or interrupted destination is never written to again. `retry_failed_downloads` reads its `_request.json` and per-file receipts, and builds a new directory with the same local names:

- Files that passed earlier are checked again against their receipts (size and SHA-256) and copied locally instead of downloaded again.
- All other files, including any whose earlier copy has changed, are preflighted and downloaded again, with the same `expected_sha256` map.
- It also works when the earlier run left neither `_result.json` nor `_interrupted.json` (for example after a crash). The new `_request.json` records `retry_of` and the earlier batch's state.
- If nothing is left to retry, it returns `NOTHING_TO_RETRY` and creates no directory.

The earlier directory can be deleted once the new one is complete.

## License

[MIT](LICENSE). External dependencies and models have their own terms.
