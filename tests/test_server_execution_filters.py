from __future__ import annotations

import importlib.util
import inspect
import os
import sys
import types
import unittest
from pathlib import Path
from unittest.mock import patch


class FakeFastMCP:
    def __init__(self, *_args, **_kwargs):
        pass

    def tool(self):
        return lambda function: function


def load_server_module():
    mcp = types.ModuleType("mcp")
    mcp_server = types.ModuleType("mcp.server")
    fastmcp = types.ModuleType("mcp.server.fastmcp")
    fastmcp.FastMCP = FakeFastMCP
    module_path = Path(__file__).parents[1] / "src" / "a3_catalog" / "server.py"
    spec = importlib.util.spec_from_file_location(
        "a3_catalog._server_execution_filters_test", module_path
    )
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    with patch.dict(
        sys.modules,
        {"mcp": mcp, "mcp.server": mcp_server, "mcp.server.fastmcp": fastmcp},
    ), patch.dict(
        os.environ,
        {
            "CATALOG_MCP_CALLER": "example_user",
            "CATALOG_MCP_GROUPS": "example_group",
            "CATALOG_MCP_GROUPS_RESOLVED": "true",
        },
    ):
        spec.loader.exec_module(module)
    return module


class ServerExecutionFilterTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = load_server_module()

    def test_execution_filters_are_exposed_by_every_search_tool(self):
        required = {
            "execution_user",
            "execution_status",
            "execution_start_at_gte",
            "execution_start_at_lt",
            "execution_end_at_gte",
            "execution_end_at_lt",
            "duration_ms_gte",
            "duration_ms_lt",
        }
        for name in (
            "search_passports",
            "semantic_search_passports",
            "hybrid_search_passports",
            "find_similar_passports",
        ):
            with self.subTest(tool=name):
                parameters = set(inspect.signature(getattr(self.server, name)).parameters)
                self.assertTrue(required.issubset(parameters))

    def test_server_builder_forwards_exact_and_range_values(self):
        filters = self.server._filters(
            execution_user="example_execution_user",
            execution_status="success",
            execution_start_at_gte="2026-08-25T05:00:00Z",
            execution_end_at_lt="2026-08-25T05:30:00Z",
            duration_ms_gte=1_000,
            duration_ms_lt=1_800_000,
        )
        self.assertEqual(
            filters,
            {
                "execution_user": "example_execution_user",
                "execution_status": "success",
                "execution_start_at_gte": "2026-08-25T05:00:00Z",
                "execution_end_at_lt": "2026-08-25T05:30:00Z",
                "duration_ms_gte": 1_000,
                "duration_ms_lt": 1_800_000,
            },
        )


if __name__ == "__main__":
    unittest.main()
