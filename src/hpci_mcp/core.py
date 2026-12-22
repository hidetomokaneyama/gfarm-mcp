from __future__ import annotations

import hashlib
import json
import os
import re
import selectors
import subprocess
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import PurePosixPath
from typing import Any, Callable


class PolicyError(RuntimeError):
    """Raised when an operation violates the server-side policy."""


class CommandError(RuntimeError):
    """Raised when an allow-listed Gfarm command fails."""


@dataclass(frozen=True)
class Policy:
    roots: dict[str, str]
    gfarm_config: str = "/etc/gfarm2.example.conf"
    gfarm_bin: str = "/opt/gfarm/bin"
    audit_log: str = "/var/log/hpci-mcp/audit.jsonl"
    max_output_bytes: int = 512 * 1024
    max_scan_entries: int = 5000
    max_list_entries: int = 200
    max_timeout_seconds: int = 30
    log_prefixes: tuple[str, ...] = ("logs",)
    log_extensions: tuple[str, ...] = (".log", ".txt")
    max_log_bytes: int = 1024 * 1024

    @classmethod
    def from_env(cls) -> "Policy":
        roots_raw = os.environ.get(
            "HPCI_MCP_ROOTS_JSON",
            '{"example_root":"gfarm:///example-data"}',
        )
        roots = json.loads(roots_raw)
        if not isinstance(roots, dict) or not roots:
            raise PolicyError("HPCI_MCP_ROOTS_JSON must be a non-empty object")
        clean_roots: dict[str, str] = {}
        for root_id, uri in roots.items():
            if not re.fullmatch(r"[a-z][a-z0-9_-]{0,31}", str(root_id)):
                raise PolicyError(f"invalid root id: {root_id!r}")
            if not str(uri).startswith("gfarm:///"):
                raise PolicyError("every root must be an absolute gfarm:/// URI")
            clean_roots[str(root_id)] = str(uri).rstrip("/")
        prefixes = tuple(
            item.strip().strip("/")
            for item in os.environ.get("HPCI_MCP_LOG_PREFIXES", "logs").split(",")
            if item.strip()
        )
        return cls(
            roots=clean_roots,
            gfarm_config=os.environ.get("GFARM_CONFIG_FILE", "/etc/gfarm2.example.conf"),
            gfarm_bin=os.environ.get("HPCI_MCP_GFARM_BIN", "/opt/gfarm/bin"),
            audit_log=os.environ.get("HPCI_MCP_AUDIT_LOG", "/var/log/hpci-mcp/audit.jsonl"),
            max_output_bytes=int(os.environ.get("HPCI_MCP_MAX_OUTPUT_BYTES", str(512 * 1024))),
            max_scan_entries=int(os.environ.get("HPCI_MCP_MAX_SCAN_ENTRIES", "5000")),
            max_list_entries=int(os.environ.get("HPCI_MCP_MAX_LIST_ENTRIES", "200")),
            max_timeout_seconds=int(os.environ.get("HPCI_MCP_TIMEOUT_SECONDS", "30")),
            log_prefixes=prefixes,
            max_log_bytes=int(os.environ.get("HPCI_MCP_MAX_LOG_BYTES", str(1024 * 1024))),
        )


@dataclass
class CommandResult:
    stdout: str
    stderr: str
    returncode: int
    truncated: bool


_EMAIL = re.compile(r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b", re.I)
_SECRET_ASSIGNMENT = re.compile(
    r"(?i)\b(api[_-]?key|access[_-]?token|auth[_-]?token|token|secret|password|passwd)"
    r"\s*[:=]\s*([^\s,;]+)"
)
_PRIVATE_KEY = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")
_GFLINE = re.compile(
    r"^(?P<mode>\S+)\s+\d+\s+(?P<owner>\S+)\s+(?P<group>\S+)\s+"
    r"(?P<size>\d+)\s+(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d+)\s+"
    r"(?P<when>\S+)\s+(?P<name>.+)$"
)


def redact_text(value: str) -> str:
    value = _EMAIL.sub("<redacted-email>", value)
    value = _SECRET_ASSIGNMENT.sub(lambda m: f"{m.group(1)}=<redacted>", value)
    value = _PRIVATE_KEY.sub("<redacted-private-key>", value)
    return value


def _parse_mtime(month: str, day: str, when: str) -> str | None:
    now = datetime.now(timezone.utc)
    try:
        if ":" in when:
            parsed = datetime.strptime(
                f"{now.year} {month} {day} {when}", "%Y %b %d %H:%M"
            ).replace(tzinfo=timezone.utc)
            if parsed.timestamp() > now.timestamp() + 86400:
                parsed = parsed.replace(year=parsed.year - 1)
        else:
            parsed = datetime.strptime(
                f"{when} {month} {day}", "%Y %b %d"
            ).replace(tzinfo=timezone.utc)
        return parsed.isoformat()
    except ValueError:
        return None


class GfarmOps:
    ALLOWED_BINARIES = {
        "gfls",
        "gfstat",
        "gfquota",
        "gfhost",
        "gfcksum",
        "gfdf",
        "gfexport",
        "gfwhoami",
    }

    def __init__(self, policy: Policy):
        self.policy = policy

    @classmethod
    def from_env(cls) -> "GfarmOps":
        return cls(Policy.from_env())

    def _environment(self) -> dict[str, str]:
        return {
            "PATH": f"{self.policy.gfarm_bin}:/usr/bin:/bin",
            "GFARM_CONFIG_FILE": self.policy.gfarm_config,
            "HOME": os.path.expanduser("~"),
            "LANG": "C",
            "LC_ALL": "C",
        }

    def _command(self, name: str, args: list[str]) -> list[str]:
        if name not in self.ALLOWED_BINARIES:
            raise PolicyError(f"command is not allow-listed: {name}")
        if any("\x00" in arg for arg in args):
            raise PolicyError("NUL byte in command argument")
        return [os.path.join(self.policy.gfarm_bin, name), *args]

    def _run(
        self,
        name: str,
        args: list[str],
        *,
        timeout: int | None = None,
        max_bytes: int | None = None,
        allow_truncate: bool = False,
    ) -> CommandResult:
        argv = self._command(name, args)
        timeout = min(timeout or self.policy.max_timeout_seconds, self.policy.max_timeout_seconds)
        max_bytes = min(max_bytes or self.policy.max_output_bytes, self.policy.max_output_bytes)
        proc = subprocess.Popen(
            argv,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=self._environment(),
            close_fds=True,
        )
        assert proc.stdout is not None and proc.stderr is not None
        selector = selectors.DefaultSelector()
        selector.register(proc.stdout, selectors.EVENT_READ, "stdout")
        selector.register(proc.stderr, selectors.EVENT_READ, "stderr")
        buffers = {"stdout": bytearray(), "stderr": bytearray()}
        total = 0
        deadline = time.monotonic() + timeout
        truncated = False
        try:
            while selector.get_map():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    proc.kill()
                    raise CommandError(f"{name} timed out after {timeout}s")
                events = selector.select(min(remaining, 0.25))
                if not events and proc.poll() is not None:
                    break
                for key, _ in events:
                    chunk = os.read(key.fileobj.fileno(), 8192)
                    if not chunk:
                        selector.unregister(key.fileobj)
                        continue
                    available = max_bytes - total
                    if available > 0:
                        buffers[key.data].extend(chunk[:available])
                        total += min(len(chunk), available)
                    if len(chunk) > available:
                        truncated = True
                        proc.kill()
                        break
                if truncated:
                    break
            returncode = proc.wait(timeout=2)
        finally:
            selector.close()
            if proc.poll() is None:
                proc.kill()
                proc.wait()
        result = CommandResult(
            stdout=buffers["stdout"].decode("utf-8", "replace"),
            stderr=buffers["stderr"].decode("utf-8", "replace"),
            returncode=returncode,
            truncated=truncated,
        )
        if result.returncode != 0 and not (allow_truncate and result.truncated):
            detail = redact_text(result.stderr.strip())[:2000]
            raise CommandError(f"{name} failed ({result.returncode}): {detail}")
        return result

    def _resolve(self, root_id: str, relative_path: str = "") -> tuple[str, str]:
        if root_id not in self.policy.roots:
            raise PolicyError(f"unknown root_id: {root_id}")
        raw = relative_path.strip()
        if raw in ("", "."):
            return self.policy.roots[root_id], ""
        if raw.startswith(("/", "gfarm:", "~")) or "\\" in raw:
            raise PolicyError("relative_path must be a relative POSIX path")
        if any(ord(char) < 32 for char in raw):
            raise PolicyError("control character in path")
        parts = PurePosixPath(raw).parts
        if not parts or len(parts) > 16 or any(part in ("", ".", "..") for part in parts):
            raise PolicyError("unsafe relative_path")
        normalized = "/".join(parts)
        return f"{self.policy.roots[root_id]}/{normalized}", normalized

    def _assert_no_symlink(self, root_id: str, relative_path: str) -> None:
        _, normalized = self._resolve(root_id, relative_path)
        prefixes = [""]
        if normalized:
            parts = normalized.split("/")
            prefixes.extend("/".join(parts[:index]) for index in range(1, len(parts) + 1))
        for prefix in prefixes:
            uri, _ = self._resolve(root_id, prefix)
            result = self._run("gfstat", ["-l", uri], max_bytes=32 * 1024)
            if "Filetype: symbolic link" in result.stdout:
                raise PolicyError("symbolic links are not permitted")

    def _relative_from_uri(self, root_id: str, uri: str) -> str:
        root = self.policy.roots[root_id]
        if uri == root:
            return ""
        prefix = root + "/"
        if not uri.startswith(prefix):
            raise PolicyError("Gfarm output escaped configured root")
        return uri[len(prefix) :]

    def _parse_listing(self, root_id: str, base_uri: str, output: str) -> list[dict[str, Any]]:
        current_uri = base_uri.rstrip("/")
        entries: list[dict[str, Any]] = []
        for raw_line in output.splitlines():
            line = raw_line.rstrip()
            if not line:
                continue
            if line.startswith("gfarm:///") and line.endswith(":"):
                current_uri = line[:-1].rstrip("/")
                continue
            match = _GFLINE.match(line)
            if not match:
                continue
            name = match.group("name")
            if name in (".", ".."):
                continue
            full_uri = f"{current_uri}/{name}"
            relative = self._relative_from_uri(root_id, full_uri)
            mode = match.group("mode")
            kind = {"d": "directory", "l": "symlink", "-": "file"}.get(mode[:1], "other")
            entries.append(
                {
                    "path": relative,
                    "type": kind,
                    "mode": mode,
                    "owner": match.group("owner"),
                    "group": match.group("group"),
                    "size_bytes": int(match.group("size")),
                    "mtime_utc": _parse_mtime(
                        match.group("month"), match.group("day"), match.group("when")
                    ),
                }
            )
        return entries

    def _scan(self, root_id: str, relative_path: str) -> tuple[list[dict[str, Any]], bool]:
        uri, _ = self._resolve(root_id, relative_path)
        self._assert_no_symlink(root_id, relative_path)
        result = self._run(
            "gfls",
            ["-laR", uri],
            max_bytes=self.policy.max_output_bytes,
            allow_truncate=True,
        )
        entries = self._parse_listing(root_id, uri, result.stdout)
        policy_truncated = len(entries) > self.policy.max_scan_entries
        return entries[: self.policy.max_scan_entries], result.truncated or policy_truncated

    def _audit(self, tool: str, arguments: dict[str, Any], call: Callable[[], Any]) -> Any:
        started = time.monotonic()
        args_hash = hashlib.sha256(
            json.dumps(arguments, sort_keys=True, ensure_ascii=True).encode("utf-8")
        ).hexdigest()[:16]
        success = False
        result_bytes = 0
        error_type: str | None = None
        try:
            result = call()
            result_bytes = len(json.dumps(result, ensure_ascii=False).encode("utf-8"))
            success = True
            return result
        except Exception as exc:
            error_type = type(exc).__name__
            raise
        finally:
            record = {
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "caller": os.environ.get("SUDO_USER") or os.environ.get("USER") or "unknown",
                "tool": tool,
                "arguments_sha256_16": args_hash,
                "success": success,
                "error_type": error_type,
                "result_bytes": result_bytes,
                "duration_ms": round((time.monotonic() - started) * 1000, 2),
            }
            line = json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n"
            fd = os.open(
                self.policy.audit_log,
                os.O_WRONLY | os.O_APPEND | os.O_CREAT,
                0o600,
            )
            try:
                os.write(fd, line.encode("utf-8"))
            finally:
                os.close(fd)

    def policy_info(self) -> dict[str, Any]:
        return {
            "mode": "read-only",
            "root_ids": sorted(self.policy.roots),
            "write_tools": [],
            "arbitrary_shell": False,
            "absolute_paths": False,
            "symlink_traversal": False,
            "max_list_entries": self.policy.max_list_entries,
            "max_scan_entries": self.policy.max_scan_entries,
            "max_output_bytes": self.policy.max_output_bytes,
            "grep_log_prefixes": list(self.policy.log_prefixes),
        }

    def inventory_page(
        self,
        root_id: str,
        relative_path: str = "",
        cursor: int = 0,
        limit: int = 200,
    ) -> dict[str, Any]:
        """Return one stable page from a bounded, metadata-only recursive scan.

        The complete bounded scan is repeated for each request. Catalog consumers should
        request up to ``max_scan_entries`` in one call and reject ``next_cursor`` or
        ``scan_truncated``. This avoids cross-scan drift in the small pilot namespace.
        """

        def call() -> dict[str, Any]:
            try:
                cursor_safe = int(cursor)
                limit_safe = int(limit)
            except (TypeError, ValueError) as exc:
                raise PolicyError("cursor and limit must be integers") from exc
            if cursor_safe < 0:
                raise PolicyError("cursor must be non-negative")
            limit_safe = max(1, min(limit_safe, self.policy.max_scan_entries))
            entries, scan_truncated = self._scan(root_id, relative_path)
            page = entries[cursor_safe : cursor_safe + limit_safe]
            following = cursor_safe + len(page)
            next_cursor = following if following < len(entries) else None
            return {
                "entries": page,
                "cursor": cursor_safe,
                "next_cursor": next_cursor,
                "total_visible": len(entries),
                "scan_truncated": scan_truncated,
            }

        return self._audit(
            "inventory_page",
            {
                "root_id": root_id,
                "relative_path": relative_path,
                "cursor": cursor,
                "limit": limit,
            },
            call,
        )

    def list_path(self, root_id: str, relative_path: str = "", limit: int = 100) -> dict[str, Any]:
        def call() -> dict[str, Any]:
            limit_safe = max(1, min(limit, self.policy.max_list_entries))
            uri, _ = self._resolve(root_id, relative_path)
            self._assert_no_symlink(root_id, relative_path)
            result = self._run("gfls", ["-la", uri])
            entries = self._parse_listing(root_id, uri, result.stdout)
            return {"entries": entries[:limit_safe], "truncated": len(entries) > limit_safe}

        return self._audit(
            "list_path",
            {"root_id": root_id, "relative_path": relative_path, "limit": limit},
            call,
        )

    def stat(self, root_id: str, relative_path: str = "") -> dict[str, Any]:
        def call() -> dict[str, Any]:
            uri, normalized = self._resolve(root_id, relative_path)
            self._assert_no_symlink(root_id, relative_path)
            result = self._run("gfstat", ["-l", uri], max_bytes=64 * 1024)
            fields: dict[str, Any] = {"path": normalized}
            for line in result.stdout.splitlines():
                if line.strip().startswith("File:"):
                    continue
                if ":" in line:
                    key, value = line.split(":", 1)
                    fields[key.strip().lower().replace(" ", "_")] = redact_text(value.strip())
            return fields

        return self._audit(
            "stat", {"root_id": root_id, "relative_path": relative_path}, call
        )

    def du_summary(self, root_id: str, relative_path: str = "") -> dict[str, Any]:
        def call() -> dict[str, Any]:
            entries, truncated = self._scan(root_id, relative_path)
            files = [entry for entry in entries if entry["type"] == "file"]
            return {
                "files": len(files),
                "directories": sum(entry["type"] == "directory" for entry in entries),
                "logical_bytes": sum(entry["size_bytes"] for entry in files),
                "scanned_entries": len(entries),
                "truncated": truncated,
            }

        return self._audit(
            "du_summary", {"root_id": root_id, "relative_path": relative_path}, call
        )

    def top_n_files(
        self, root_id: str, relative_path: str = "", count: int = 10
    ) -> dict[str, Any]:
        def call() -> dict[str, Any]:
            count_safe = max(1, min(count, 50))
            entries, truncated = self._scan(root_id, relative_path)
            files = sorted(
                (entry for entry in entries if entry["type"] == "file"),
                key=lambda entry: entry["size_bytes"],
                reverse=True,
            )
            return {"files": files[:count_safe], "scanned_entries": len(entries), "truncated": truncated}

        return self._audit(
            "top_n_files",
            {"root_id": root_id, "relative_path": relative_path, "count": count},
            call,
        )

    def file_age_histogram(self, root_id: str, relative_path: str = "") -> dict[str, Any]:
        def call() -> dict[str, Any]:
            entries, truncated = self._scan(root_id, relative_path)
            now = datetime.now(timezone.utc)
            buckets = {"0_1_days": 0, "2_7_days": 0, "8_30_days": 0, "31_90_days": 0, "over_90_days": 0, "unknown": 0}
            for entry in entries:
                if entry["type"] != "file" or not entry["mtime_utc"]:
                    if entry["type"] == "file":
                        buckets["unknown"] += 1
                    continue
                age_days = max(0, (now - datetime.fromisoformat(entry["mtime_utc"])).days)
                if age_days <= 1:
                    buckets["0_1_days"] += 1
                elif age_days <= 7:
                    buckets["2_7_days"] += 1
                elif age_days <= 30:
                    buckets["8_30_days"] += 1
                elif age_days <= 90:
                    buckets["31_90_days"] += 1
                else:
                    buckets["over_90_days"] += 1
            return {"buckets": buckets, "scanned_entries": len(entries), "truncated": truncated}

        return self._audit(
            "file_age_histogram",
            {"root_id": root_id, "relative_path": relative_path},
            call,
        )

    def quota_status(self, root_id: str) -> dict[str, Any]:
        def call() -> dict[str, Any]:
            self._resolve(root_id, "")
            result = self._run("gfquota", ["-h", "-u", "example_harvester"], max_bytes=64 * 1024)
            fields: dict[str, str] = {}
            for line in result.stdout.splitlines():
                if ":" in line:
                    key, value = line.split(":", 1)
                    fields[key.strip()] = value.strip()
            return fields

        return self._audit("quota_status", {"root_id": root_id}, call)

    def gfdf_summary(self, root_id: str) -> dict[str, Any]:
        def call() -> dict[str, Any]:
            uri, _ = self._resolve(root_id, "")
            result = self._run("gfdf", ["-h", "-P", uri], max_bytes=128 * 1024)
            lines = [redact_text(line) for line in result.stdout.splitlines() if line.strip()]
            matching = [line for line in lines if "example_storage-" in line]
            separator_indexes = [index for index, line in enumerate(lines) if set(line) == {"-"}]
            totals = []
            if separator_indexes and separator_indexes[-1] + 1 < len(lines):
                totals = [lines[separator_indexes[-1] + 1]]
            return {
                "matching_gfsd_rows": matching[:16],
                "total_rows": totals[:2],
                "matching_count": len(matching),
                "truncated": len(matching) > 16,
            }

        return self._audit("gfdf_summary", {"root_id": root_id}, call)

    def gfhost_health(self, root_id: str) -> dict[str, Any]:
        def call() -> dict[str, Any]:
            uri, _ = self._resolve(root_id, "")
            result = self._run("gfhost", ["-l", "-P", uri], max_bytes=128 * 1024)
            rows = []
            for line in result.stdout.splitlines():
                if "example_storage-" not in line:
                    continue
                fields = line.split()
                if len(fields) < 7:
                    continue
                rows.append(
                    {
                        "load_1_5_15": fields[0],
                        "status": fields[1],
                        "architecture": fields[2],
                        "cpu_count": fields[3],
                        "hostname": fields[4],
                        "port": fields[5],
                    }
                )
            return {"hosts": rows[:16], "host_count": len(rows), "truncated": len(rows) > 16}

        return self._audit("gfhost_health", {"root_id": root_id}, call)

    def checksum_verify(
        self, root_id: str, relative_path: str, expected_checksum: str
    ) -> dict[str, Any]:
        def call() -> dict[str, Any]:
            expected = expected_checksum.strip().lower()
            if not re.fullmatch(r"[0-9a-f]{32,128}", expected):
                raise PolicyError("expected_checksum must be a hexadecimal digest")
            uri, normalized = self._resolve(root_id, relative_path)
            self._assert_no_symlink(root_id, relative_path)
            result = self._run("gfcksum", ["-l", uri], max_bytes=64 * 1024)
            digests = re.findall(r"\b[0-9a-fA-F]{32,128}\b", result.stdout)
            if not digests:
                raise CommandError("gfcksum returned no checksum")
            actual = digests[0].lower()
            return {"path": normalized, "actual_checksum": actual, "matches": actual == expected}

        return self._audit(
            "checksum_verify",
            {
                "root_id": root_id,
                "relative_path": relative_path,
                "expected_checksum_sha256_16": hashlib.sha256(
                    expected_checksum.encode("utf-8")
                ).hexdigest()[:16],
            },
            call,
        )

    def grep_log(
        self,
        root_id: str,
        relative_path: str,
        literal: str,
        max_matches: int = 20,
    ) -> dict[str, Any]:
        def call() -> dict[str, Any]:
            _, normalized = self._resolve(root_id, relative_path)
            if not any(normalized == prefix or normalized.startswith(prefix + "/") for prefix in self.policy.log_prefixes):
                raise PolicyError("path is outside configured log prefixes")
            if PurePosixPath(normalized).suffix.lower() not in self.policy.log_extensions:
                raise PolicyError("only approved text log extensions are permitted")
            if not literal or len(literal) > 128 or any(ord(char) < 32 for char in literal):
                raise PolicyError("literal must be 1-128 printable characters")
            self._assert_no_symlink(root_id, relative_path)
            uri, _ = self._resolve(root_id, relative_path)
            result = self._run(
                "gfexport",
                [uri],
                max_bytes=min(self.policy.max_log_bytes, self.policy.max_output_bytes),
                allow_truncate=True,
            )
            needle = literal.casefold()
            matches = []
            for number, line in enumerate(result.stdout.splitlines(), start=1):
                if needle in line.casefold():
                    matches.append({"line": number, "text": redact_text(line[:2000])})
                    if len(matches) >= max(1, min(max_matches, 50)):
                        break
            return {"matches": matches, "input_truncated": result.truncated}

        return self._audit(
            "grep_log",
            {
                "root_id": root_id,
                "relative_path": relative_path,
                "literal_sha256_16": hashlib.sha256(literal.encode("utf-8")).hexdigest()[:16],
                "max_matches": max_matches,
            },
            call,
        )
