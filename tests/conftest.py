# © 2026 M.X. — Built by M.X. & the Agent GhOsT77 Team.
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def pytest_addoption(parser):
    parser.addoption("--live", action="store_true", help="run read-only live Base Sepolia RPC tests")


def pytest_collection_modifyitems(config, items):
    import pytest
    if config.getoption("--live"):
        return
    skip = pytest.mark.skip(reason="needs --live (read-only Base Sepolia RPC)")
    for it in items:
        if "live" in it.keywords:
            it.add_marker(skip)


def pytest_configure(config):
    config.addinivalue_line("markers", "live: read-only Base Sepolia RPC test")
