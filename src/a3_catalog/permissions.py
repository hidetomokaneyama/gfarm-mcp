from __future__ import annotations

import os
import re
from dataclasses import dataclass
from typing import Any, Mapping


_UNIX_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]{0,63}$")
_SYMBOLIC_MODE = re.compile(r"^[bcdlps-]?[r-][w-][xSs-][r-][w-][xSs-][r-][w-][xTt-]$")
_OCTAL_MODE = re.compile(r"^(?:0o)?[0-7]{3,6}$")
_ACL_PERMS = re.compile(r"^[r-][w-][x-]$")
_REVIEWED_ACL_STATE = "metadata-harvester-only-v2"


class PermissionConfigurationError(RuntimeError):
    """Raised when an authenticated caller cannot be resolved safely."""


@dataclass(frozen=True)
class CallerIdentity:
    """Server-resolved identity; MCP clients never supply these values as tool arguments."""

    name: str
    groups: tuple[str, ...]

    @classmethod
    def from_environment(cls, environ: Mapping[str, str] | None = None) -> "CallerIdentity":
        values = os.environ if environ is None else environ
        caller = values.get("CATALOG_MCP_CALLER", "").strip()
        resolved = values.get("CATALOG_MCP_GROUPS_RESOLVED", "").strip().lower()
        raw_groups = values.get("CATALOG_MCP_GROUPS", "")
        if not _UNIX_NAME.fullmatch(caller):
            raise PermissionConfigurationError("authenticated catalog caller is missing or invalid")
        if resolved != "true":
            raise PermissionConfigurationError("catalog caller groups were not resolved by the server")
        group_values = [item.strip() for item in raw_groups.split(",") if item.strip()]
        if not group_values or len(group_values) > 128:
            raise PermissionConfigurationError("catalog caller has no trustworthy group set")
        if any(not _UNIX_NAME.fullmatch(group) for group in group_values):
            raise PermissionConfigurationError("catalog caller group set contains an invalid name")
        return cls(caller, tuple(sorted(set(group_values))))


def indexed_unix_permissions(
    mode: Any,
    acl_present: Any = None,
    trusted_acl_profile: Any = None,
    trusted_acl: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Derive fixed search predicates from an inventory mode, failing closed on ambiguity.

    A mode string alone does not prove that a Gfarm object has no named ACL.  In
    particular, the reviewed Gfarm 2.8.10 ``gfls`` output does not append the GNU
    ``ls``-style ``+`` marker.  Therefore only an explicit ``acl_present=False``
    supplied by an ACL-aware harvester/test fixture proves absence. A supported
    extended ACL additionally needs the observed entries, not just its profile
    label. Gfarm's native stat/gfls group bits describe the owning-group entry,
    NOT the ACL mask (unlike Linux POSIX ACL stat). Gfarm 2.8.9/2.8.10
    server/gfmd/acl.c saves GROUP_OBJ in mode, reconstructs it from mode on
    ACL reads, and applies the separately stored mask during access checks.
    """

    raw = str(mode).strip() if mode is not None else ""
    explicit_acl = acl_present if isinstance(acl_present, bool) else None
    acl_state = "present" if explicit_acl is True else "absent" if explicit_acl is False else "unknown"
    if trusted_acl_profile == "posix-base-only-v1":
        acl_state = "present" if explicit_acl is True else "absent"
    elif trusted_acl_profile == "metadata-harvester-only-v1":
        acl_state = "present"
    elif trusted_acl_profile == "extended-acl-unclassified":
        acl_state = "present"
    elif trusted_acl_profile in {None, ""}:
        pass
    else:
        raise ValueError("unsupported trusted ACL profile")
    symbolic = raw
    if symbolic.endswith("+"):
        symbolic = symbolic[:-1]
        acl_state = "present"

    owner_readable = group_readable = other_readable = False
    valid = False
    access_bits = 0
    if _SYMBOLIC_MODE.fullmatch(symbolic):
        bits = symbolic[-9:]
        # Uppercase S/T indicate a special bit without execute permission;
        # lowercase s/t still include execute. Only ordinary rwx are compared.
        access_bits = sum(weight for character, weight in zip(
            bits, (0o400, 0o200, 0o100, 0o040, 0o020, 0o010, 0o004, 0o002, 0o001)
        ) if character in {"r", "w", "x", "s", "t"})
        owner_readable = bits[0] == "r"
        group_readable = bits[3] == "r"
        other_readable = bits[6] == "r"
        valid = True
    elif _OCTAL_MODE.fullmatch(raw):
        numeric = raw[2:] if raw.startswith("0o") else raw
        access_bits = int(numeric[-3:], 8)
        owner_readable = bool(access_bits & 0o400)
        group_readable = bool(access_bits & 0o040)
        other_readable = bool(access_bits & 0o004)
        valid = True

    named_user = ""
    named_user_readable = False
    if trusted_acl_profile == "metadata-harvester-only-v1" and isinstance(trusted_acl, Mapping):
        fields = ("owner_perms", "group_perms", "mask_perms", "other_perms", "metadata_harvester_perms")
        complete = (
            trusted_acl.get("profile") == trusted_acl_profile
            and explicit_acl is not False
            and trusted_acl.get("metadata_harvester") == "example_harvester"
            and trusted_acl.get("metadata_harvester_perms") in {"r--", "r-x"}
            and re.fullmatch(r"[0-9a-f]{64}", str(trusted_acl.get("access_acl_sha256", ""))) is not None
            and all(_ACL_PERMS.fullmatch(str(trusted_acl.get(key, ""))) for key in fields)
        )
        if complete and valid:
            mask_readable = trusted_acl["mask_perms"][0] == "r"
            # A contradictory base ACL/mode observation is not an
            # authorization source. Compare ALL rwx bits, not merely read.
            # The mask is not a replacement for Gfarm's owning-group bits.
            acl_base_bits = 0
            for field, shift in (("owner_perms", 6), ("group_perms", 3), ("other_perms", 0)):
                perms = trusted_acl[field]
                acl_base_bits |= ((4 if perms[0] == "r" else 0)
                    | (2 if perms[1] == "w" else 0)
                    | (1 if perms[2] == "x" else 0)) << shift
            consistent = access_bits == acl_base_bits
            if consistent:
                acl_state = _REVIEWED_ACL_STATE
                group_readable = trusted_acl["group_perms"][0] == "r" and mask_readable
                named_user = trusted_acl["metadata_harvester"]
                named_user_readable = trusted_acl["metadata_harvester_perms"][0] == "r" and mask_readable

    return {
        "scheme": "unix-mode-v1",
        "mode_valid": valid,
        "acl_state": acl_state,
        "owner_readable": owner_readable,
        "group_readable": group_readable,
        "other_readable": other_readable,
        "named_user": named_user,
        "named_user_readable": named_user_readable,
    }


def opensearch_permission_filter(identity: CallerIdentity) -> dict[str, Any]:
    """Return a query-time authorization filter with no client-controlled identity."""

    return {
        "bool": {
            "filter": [
                {"term": {"permissions.scheme": "unix-mode-v1"}},
                {"term": {"permissions.mode_valid": True}},
                {
                    "terms": {
                        "permissions.acl_state": [
                            "absent",
                            _REVIEWED_ACL_STATE,
                        ]
                    }
                },
            ],
            "should": [
                {
                    "bool": {
                        "filter": [
                            {"term": {"owner": identity.name}},
                            {"term": {"permissions.owner_readable": True}},
                        ]
                    }
                },
                {
                    "bool": {
                        "must_not": [{"term": {"owner": identity.name}}],
                        "filter": [
                            {"term": {"permissions.acl_state": _REVIEWED_ACL_STATE}},
                            {"term": {"permissions.named_user": identity.name}},
                            {"term": {"permissions.named_user_readable": True}},
                        ],
                    }
                },
                {
                    "bool": {
                        "must_not": [
                            {"term": {"owner": identity.name}},
                            {"term": {"permissions.named_user": identity.name}},
                        ],
                        "filter": [
                            {"terms": {"group": list(identity.groups)}},
                            {"term": {"permissions.group_readable": True}},
                        ]
                    }
                },
                {
                    "bool": {
                        "must_not": [
                            {"term": {"owner": identity.name}},
                            {"term": {"permissions.named_user": identity.name}},
                            {"terms": {"group": list(identity.groups)}},
                        ],
                        "filter": [{"term": {"permissions.other_readable": True}}],
                    }
                },
            ],
            "minimum_should_match": 1,
        }
    }


def source_is_readable(document: Mapping[str, Any], identity: CallerIdentity) -> bool:
    """Defence-in-depth check for an OpenSearch hit already permission-filtered server-side."""

    permissions = document.get("permissions", {})
    if not isinstance(permissions, Mapping):
        return False
    if (
        permissions.get("scheme") != "unix-mode-v1"
        or permissions.get("mode_valid") is not True
        or permissions.get("acl_state")
        not in {"absent", _REVIEWED_ACL_STATE}
    ):
        return False
    if document.get("owner") == identity.name:
        return permissions.get("owner_readable") is True
    if permissions.get("named_user") == identity.name:
        return (
            permissions.get("acl_state") == _REVIEWED_ACL_STATE
            and permissions.get("named_user_readable") is True
        )
    if document.get("group") in identity.groups:
        return permissions.get("group_readable") is True
    return permissions.get("other_readable") is True
