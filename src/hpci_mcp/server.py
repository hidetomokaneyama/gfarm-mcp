from __future__ import annotations

from mcp.server.fastmcp import FastMCP

from hpci_mcp.xml_metadata import PassportGfarmOps


OPS = PassportGfarmOps.from_env()
MCP = FastMCP(
    "HPCI Gfarm read-only test",
    instructions=(
        "Read-only, metadata-first access to the example_storage Gfarm test environment. "
        "Use only root_id values returned by policy_info. Absolute paths, symbolic-link "
        "traversal, arbitrary commands, writes, deletion, chmod, chown and sudo are unavailable. "
        "XML passport tools return a bounded structured projection, never raw file contents."
    ),
)


@MCP.tool()
def policy_info() -> dict:
    """Return enforced roots, output limits, and unavailable write capabilities."""
    return OPS.policy_info()


@MCP.tool()
def list_path(root_id: str, relative_path: str = "", limit: int = 100) -> dict:
    """List one directory without recursion; paths must be relative to an allowed root_id."""
    return OPS.list_path(root_id, relative_path, limit)


@MCP.tool()
def inventory_page(
    root_id: str,
    relative_path: str = "",
    cursor: int = 0,
    limit: int = 200,
) -> dict:
    """Return a page from a bounded recursive metadata scan; never returns file contents."""
    return OPS.inventory_page(root_id, relative_path, cursor, limit)


@MCP.tool()
def find_xml_passports(
    root_id: str,
    updated_after_epoch: int = 0,
    relative_path: str = "",
    limit: int = 200,
) -> dict:
    """Find fixed A3 execution-passport attributes newer than a numeric cursor."""
    return OPS.find_xml_passports(root_id, updated_after_epoch, relative_path, limit)


@MCP.tool()
def get_xml_passport(root_id: str, relative_path: str) -> dict:
    """Return one validated structured A3 execution passport without raw file data."""
    return OPS.get_xml_passport(root_id, relative_path)


@MCP.tool()
def get_object_binding(root_id: str, relative_path: str) -> dict:
    """Return a Gfarm inode/generation binding for one governed object."""
    return OPS.get_object_binding(root_id, relative_path)


@MCP.tool()
def stat(root_id: str, relative_path: str = "") -> dict:
    """Return metadata for one non-symlink path inside an allowed root."""
    return OPS.stat(root_id, relative_path)


@MCP.tool()
def du_summary(root_id: str, relative_path: str = "") -> dict:
    """Summarize logical bytes and entry counts, subject to a bounded metadata scan."""
    return OPS.du_summary(root_id, relative_path)


@MCP.tool()
def top_n_files(root_id: str, relative_path: str = "", count: int = 10) -> dict:
    """Return the largest files found by a bounded metadata-only scan."""
    return OPS.top_n_files(root_id, relative_path, count)


@MCP.tool()
def file_age_histogram(root_id: str, relative_path: str = "") -> dict:
    """Return file-count age buckets from a bounded metadata-only scan."""
    return OPS.file_age_histogram(root_id, relative_path)


@MCP.tool()
def quota_status(root_id: str) -> dict:
    """Return quota values for the fixed example_storage test service account."""
    return OPS.quota_status(root_id)


@MCP.tool()
def gfdf_summary(root_id: str) -> dict:
    """Return capacity rows limited to example_storage test storage servers and totals."""
    return OPS.gfdf_summary(root_id)


@MCP.tool()
def gfhost_health(root_id: str) -> dict:
    """Return health rows limited to example_storage test storage servers."""
    return OPS.gfhost_health(root_id)


@MCP.tool()
def checksum_verify(root_id: str, relative_path: str, expected_checksum: str) -> dict:
    """Compare Gfarm's checksum metadata with an expected hexadecimal digest."""
    return OPS.checksum_verify(root_id, relative_path, expected_checksum)


@MCP.tool()
def grep_log(
    root_id: str,
    relative_path: str,
    literal: str,
    max_matches: int = 20,
) -> dict:
    """Search a literal in an explicitly approved log prefix; output is capped and redacted."""
    return OPS.grep_log(root_id, relative_path, literal, max_matches)


def main() -> None:
    MCP.run(transport="stdio")


if __name__ == "__main__":
    main()
