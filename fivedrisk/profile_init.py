"""`fivedrisk init`: write a starting policy from a profile and a list of your tools.

The file holds `preset: <profile>` and a `tool_defaults` entry for each tool you name. A `read`
tool gets the baseline of the `Read` tool and runs. A `write` tool runs and is logged. An `ask` tool
is held for approval. Nothing else is
written, so the file stays short and `fivedrisk validate` reads it without a warning.
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path
from typing import Dict, List, Optional

import yaml

from .policy import Policy, list_presets, load_policy

#: Profile name, then what the agent does. The order is the number in the question.
PROFILES: tuple[tuple[str, str], ...] = (
    ("customer_operations", "Support or operations: looks up orders and contacts, writes tickets, "
                            "sends messages, may refund."),
    ("data_sql", "Runs SQL on a database through a query tool."),
    ("gateway_platform", "Calls HTTP endpoints, MCP servers and a code sandbox through a gateway."),
    ("coding_workstation", "Writes code and runs shell commands on your own machine."),
    ("coding_ci", "Writes code and runs shell commands in a CI job, with no person at a keyboard."),
    ("observe", "Any agent: log what would be held, hold nothing. RED calls still block."),
)

#: A `write` tool runs and is logged. It scores tool_privilege 1 and reversibility 1, the
#: baseline of the `Edit` tool. A content word adds at most one to a dimension, so no ordinary
#: write call reaches ORANGE. The profiles set `bands: yellow_score: 0.3`, so the call is YELLOW
#: where YELLOW is on, and runs where it is off.
WRITE_DIMENSIONS = {"tool_privilege": 1, "reversibility": 1, "external_impact": 0}
#: An `ask` tool is held: tool_privilege 3 reaches the ORANGE spike threshold. Reversibility stays
#: at 2, so a content word that adds one to reversibility (such as "refund") does not reach RED.
ASK_DIMENSIONS = {"tool_privilege": 3, "reversibility": 2, "external_impact": 0}
KINDS = ("read", "write", "ask")
_TOOL_NAME = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.\-]{0,127}\Z")
DEFAULT_OUT = "fivedrisk-policy.yaml"


class InitError(Exception):
    """A usage error. `run` prints it and exits with code 2."""


def profile_names() -> List[str]:
    packaged = set(list_presets())
    return [name for name, _ in PROFILES if name in packaged]


def _profile_list() -> str:
    packaged = set(list_presets())
    width = max(len(name) for name, _ in PROFILES)
    lines = [f"  {i}. {name.ljust(width)}  {text}"
             for i, (name, text) in enumerate(PROFILES, 1) if name in packaged]
    return "\n".join(lines)


def parse_tool(spec: str) -> tuple[str, str]:
    """`NAME:read`, `NAME:write` or `NAME:ask` into (name, kind)."""
    name, sep, kind = spec.rpartition(":")
    if not sep or kind not in KINDS:
        raise InitError(f"--tool {spec!r}: write NAME:read, NAME:write or NAME:ask")
    if not _TOOL_NAME.match(name):
        raise InitError(f"--tool {spec!r}: a tool name uses letters, digits, _ . - and no blanks")
    return name, kind


def tool_entry(kind: str) -> Dict[str, int]:
    if kind == "read":
        return {k: int(v) for k, v in Policy().tool_defaults["Read"].items()}
    return dict(ASK_DIMENSIONS if kind == "ask" else WRITE_DIMENSIONS)


def render(profile: str, tools: List[tuple[str, str]]) -> str:
    """The text of the policy file."""
    head = [f"# fivedrisk policy, written by `fivedrisk init --profile {profile}`.",
            f"# The profile is the packaged preset `{profile}`. Keys below are merged over it.",
            "# A `read` tool runs. A `write` tool runs and is logged. An `ask` tool is held for approval.",
            "# A profile stop can still hold a call to a `read` or `write` tool.",
            "# Check it with `fivedrisk validate` and try it on recorded calls with "
            "`fivedrisk replay`.",
            "", yaml.safe_dump({"preset": profile}, sort_keys=False).rstrip()]
    if tools:
        entries = {name: tool_entry(kind) for name, kind in tools}
        head += ["", yaml.safe_dump({"tool_defaults": entries}, sort_keys=False,
                                    default_flow_style=None).rstrip()]
    return "\n".join(head) + "\n"


def _ask(prompt: str) -> str:
    sys.stdout.write(prompt)
    sys.stdout.flush()
    line = sys.stdin.readline()
    if line == "":
        raise InitError("input ended before the questions were answered")
    return line.strip()


def _ask_profile() -> str:
    print("What does the agent do?\n" + _profile_list())
    names = profile_names()
    while True:
        answer = _ask(f"Number 1 to {len(names)}: ")
        if answer.isdigit() and 1 <= int(answer) <= len(PROFILES):
            name = PROFILES[int(answer) - 1][0]
            if name in names:
                return name
        print("Type one number from the list.")


_GROUPS = (
    ("read", "Which tools only look things up and change nothing? These run."),
    ("write", "Which tools change something, and are safe to run without asking? "
              "These run and are logged."),
    ("ask", "Which tools must wait for a person to say yes every time? These are held."),
)


def _ask_group(kind: str, question: str, taken: set) -> List[tuple[str, str]]:
    while True:
        answer = _ask(f"{question}\nTool names, separated by commas, or an empty line for none: ")
        names = [n for n in re.split(r"[,\s]+", answer) if n]
        bad = [n for n in names if not _TOOL_NAME.match(n)]
        again = [n for n in names if n in taken or names.count(n) > 1]
        if bad:
            print(f"Not a tool name: {bad[0]}. A tool name uses letters, digits, _ . - and no blanks.")
        elif again:
            print(f"{again[0]} is named twice. Name each tool in one group only.")
        else:
            taken.update(names)
            return [(n, kind) for n in names]


def _ask_tools() -> List[tuple[str, str]]:
    print("Now name the tools the agent can call. A tool you leave out is held.")
    tools: List[tuple[str, str]] = []
    taken: set = set()
    for kind, question in _GROUPS:
        tools += _ask_group(kind, question, taken)
    return tools


def _check_tools(specs: List[str]) -> List[tuple[str, str]]:
    tools = [parse_tool(s) for s in specs]
    seen: set[str] = set()
    for name, _ in tools:
        if name in seen:
            raise InitError(f"--tool names {name!r} twice")
        seen.add(name)
    return tools


class _WriteError(InitError):
    """The policy file cannot be written. Not a usage error, so no usage text follows."""


def _write_new(path: Path, text: str) -> None:
    try:
        with open(path, "x", encoding="utf-8") as handle:
            handle.write(text)
    except FileExistsError:
        raise InitError(f"{path} exists. Pass another --out; init does not overwrite a file.") from None
    except OSError as err:
        reason = "no such directory" if isinstance(err, FileNotFoundError) else err.strerror
        raise _WriteError(f"cannot write {path}: {reason}.") from None


def init(profile: Optional[str], tool_specs: List[str], out: str, interactive: bool) -> str:
    """Write the file and return the profile used. Raises InitError on a usage error."""
    tools = _check_tools(tool_specs)
    if profile is None:
        if not interactive:
            raise InitError("no profile given and no terminal to ask.")
        profile = _ask_profile()
        if not tools:
            tools = _ask_tools()
    elif profile not in profile_names():
        raise InitError(f"unknown profile {profile!r}.")
    text = render(profile, tools)
    load_policy_text(text)
    _write_new(Path(out), text)
    return profile


def load_policy_text(text: str) -> None:
    """Fail before writing if the text does not load as a policy."""
    import os
    import tempfile
    with tempfile.TemporaryDirectory() as tmp:
        probe = os.path.join(tmp, "policy.yaml")
        Path(probe).write_text(text, encoding="utf-8")
        load_policy(probe)


def add_parser(sub: argparse._SubParsersAction) -> argparse.ArgumentParser:
    p = sub.add_parser("init", help="Write a starting policy from a profile and your tool names")
    p.add_argument("--profile", help="One of: " + ", ".join(profile_names()))
    p.add_argument("--tool", action="append", default=[], metavar="NAME:read|write|ask",
                   help="A tool the agent can call. Repeat for each tool.")
    p.add_argument("--out", default=DEFAULT_OUT, help=f"Policy file to write (default {DEFAULT_OUT})")
    p.set_defaults(func=run)
    return p


def run(args: argparse.Namespace) -> None:
    interactive = sys.stdin.isatty()
    try:
        profile = init(args.profile, list(args.tool), args.out, interactive)
    except _WriteError as err:
        print(f"fivedrisk init: {err}", file=sys.stderr)
        raise SystemExit(2) from None
    except InitError as err:
        print(f"fivedrisk init: {err}", file=sys.stderr)
        print("Profiles:\n" + _profile_list())
        print("Example: fivedrisk init --profile customer_operations "
              "--tool lookup_order:read --tool issue_refund:write", file=sys.stderr)
        raise SystemExit(2) from None
    print(f"Wrote {args.out}")
    print(f"Next: fivedrisk validate {args.out}")
    if load_policy(profile).unlisted_tool == "hold":
        print("A tool you did not list is held. Add it under tool_defaults, or run init again.")
