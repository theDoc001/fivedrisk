"""Score recorded tool calls against a policy. Nothing runs.

From the root of a source checkout:

    "$PYTHON_BIN" examples/replay_calls.py CALLS.jsonl --policy POLICY.yaml [--json]

This calls `fivedrisk.replay`, the same code as `fivedrisk replay`. See docs/replay.md.
"""

import sys

from fivedrisk.cli import main

sys.argv[1:1] = ["replay"]
main()
