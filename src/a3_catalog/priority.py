"""Strict, bounded read priorities. Hints never substitute for current reads."""
from pathlib import PurePosixPath
from typing import Iterable


def validate_priorities(paths: Iterable[str]) -> list[str]:
    values = list(paths)
    if len(values) > 256:
        raise ValueError("at most 256 priority paths are allowed")
    for value in values:
        if (not isinstance(value, str) or not value or len(value) > 4096
                or value.startswith(("/", "~", "gfarm:")) or "\\" in value
                or value != value.strip() or any(ord(c) < 32 or ord(c) == 127 for c in value)
                or any(p in {"", ".", ".."} for p in value.split("/"))
                or len(value.split("/")) > 32 or str(PurePosixPath(value)) != value):
            raise ValueError("priority path must be canonical and root-relative")
    return list(dict.fromkeys(values))


def prioritize(paths: Iterable[str], priorities: Iterable[str]) -> list[str]:
    order = validate_priorities(priorities)
    def key(path):
        rank = next((i for i, prefix in enumerate(order)
                     if path == prefix or path.startswith(prefix + "/")), len(order))
        return rank, path
    return sorted(paths, key=key)
