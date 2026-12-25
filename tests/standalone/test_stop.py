"""What a firegex that was stopped leaves on the host."""

import pytest

from helpers.host import as_root
from standalone.conftest import run_py

pytestmark = pytest.mark.instance


def ours() -> list[str]:
    tables = as_root("nft", "list", "tables")
    if tables is None:
        pytest.skip("reading the ruleset needs root")
    return [table for table in tables.splitlines()
            if table.split()[-1] in ("fgex", "fgex_filter", "fgex_mangle")]


def test_a_stopped_instance_leaves_nothing_in_the_kernel(restart):
    """The services' table stayed: its chains went on being walked by every packet of a
    host firegex was no longer running on."""
    restart(allowed_ips="")
    if not ours():
        pytest.skip("the instance's rules are not in this host's kernel")
    run_py("stop")
    assert ours() == []
