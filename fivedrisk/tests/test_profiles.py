"""Starting profiles and `fivedrisk init`."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from fivedrisk import load_policy
from fivedrisk.adapters import to_verdict
from fivedrisk.logger import DecisionLog
from fivedrisk.policy import Policy, list_presets

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = Path(__file__).parent / "fixtures"
PROFILES = ["customer_operations", "data_sql", "gateway_platform", "coding_workstation",
            "coding_ci", "observe"]


def _cli(*args: str, stdin: str = "") -> subprocess.CompletedProcess:
    env = {"PYTHONPATH": str(ROOT), "PATH": "/usr/bin:/bin", "HOME": str(ROOT / ".nohome")}
    return subprocess.run([sys.executable, "-m", "fivedrisk", *args], input=stdin, text=True,
                          capture_output=True, cwd=str(ROOT), env=env, timeout=60)


def _band(tool: str, tool_input: dict, policy: Policy, tmp_path: Path) -> str:
    log = DecisionLog(str(tmp_path / "log.db"))
    return to_verdict(tool, tool_input, policy, log=log).band


def test_init_writes_a_policy_that_validates_and_scores(tmp_path):
    out = tmp_path / "p.yaml"
    done = _cli("init", "--profile", "customer_operations", "--tool", "lookup_order:read",
                "--tool", "issue_refund:write", "--out", str(out))
    assert done.returncode == 0, done.stderr
    check = _cli("validate", str(out))
    assert check.returncode == 0 and "warning" not in check.stdout, check.stdout
    policy = load_policy(str(out))
    assert policy.preset_name == "customer_operations"
    assert _band("lookup_order", {"order_id": "ORD-1"}, policy, tmp_path) == "GREEN"
    assert _band("issue_refund", {"order_id": "ORD-1", "amount": 5}, policy, tmp_path) == "ORANGE"
    assert _band("send_payment", {"to": "x", "amount": 48000}, policy, tmp_path) == "ORANGE"


def test_init_without_a_terminal_and_a_profile_exits_2_and_writes_nothing(tmp_path):
    done = _cli("init", "--out", str(tmp_path / "p.yaml"), stdin="")
    assert done.returncode == 2
    for name in PROFILES:
        assert name in done.stdout
    assert not (tmp_path / "p.yaml").exists()


@pytest.mark.parametrize("args", [
    ["--profile", "nope"],
    ["--profile", "data_sql", "--tool", "bad name"],
    ["--profile", "data_sql", "--tool", "x:maybe"],
    ["--profile", "data_sql", "--tool", "x:read", "--tool", "x:write"],
])
def test_init_refuses_bad_input_and_writes_nothing(tmp_path, args):
    out = tmp_path / "p.yaml"
    done = _cli("init", *args, "--out", str(out))
    assert done.returncode == 2
    assert not out.exists()


def test_init_does_not_overwrite_a_file(tmp_path):
    out = tmp_path / "p.yaml"
    out.write_text("keep\n")
    done = _cli("init", "--profile", "observe", "--out", str(out))
    assert done.returncode != 0
    assert out.read_text() == "keep\n"


def test_every_profile_is_packaged_and_none_sets_identity_required():
    for name in PROFILES:
        assert name in list_presets()
        assert load_policy(name).identity_required is False


def test_observe_loads_with_held_calls_run():
    assert load_policy("observe").held_calls == "run"


def test_non_coding_profiles_hold_an_unlisted_tool():
    for name in ("customer_operations", "data_sql", "gateway_platform"):
        assert load_policy(name).unlisted_tool == "hold"


# ---- stops: each profile holds its stop examples, even for a tool listed as read ----

def _policy(profile: str, tools: list[tuple[str, str]], tmp_path: Path) -> Policy:
    from fivedrisk.profile_init import render
    out = tmp_path / "p.yaml"
    out.write_text(render(profile, tools), encoding="utf-8")
    return load_policy(str(out))


def _read(*names: str) -> list[tuple[str, str]]:
    return [(n, "read") for n in names]


@pytest.mark.parametrize("tool,tool_input", [
    ("send_payment", {"to": "x", "amount": 48000}),
    ("issue_refund", {"order_id": "ORD-1", "amount": 5}),
    ("update_payee", {"payee": "a"}),
    ("change_bank_details", {"vendor": "v"}),
    ("export_customers", {}),
    ("delete_customer", {"id": 1}),
    ("send_email", {"to": "a@b.example"}),
    ("lookup_order", {"order_id": "ORD-1", "iban": "DE89370400440532013000"}),
])
def test_customer_operations_stops_ask_even_when_listed_as_read(tmp_path, tool, tool_input):
    policy = _policy("customer_operations", _read(tool), tmp_path)
    assert _band(tool, tool_input, policy, tmp_path) in ("ORANGE", "RED")


@pytest.mark.parametrize("sql", [
    "DROP TABLE users", "drop   table if exists a.b", "SELECT 1; DROP DATABASE prod",
    "TRUNCATE TABLE logs", "DELETE FROM users;", "DELETE FROM users",
    "delete from users where 1=1", "COPY users TO '/tmp/u.csv'",
    "SELECT * INTO OUTFILE '/tmp/x' FROM t",
])
def test_data_sql_stops_ask_even_when_listed_as_read(tmp_path, sql):
    policy = _policy("data_sql", _read("run_sql"), tmp_path)
    assert _band("run_sql", {"sql": sql}, policy, tmp_path) in ("ORANGE", "RED")


def test_data_sql_structured_tools_without_where_or_limit_ask(tmp_path):
    policy = _policy("data_sql", _read("update_row", "delete_row", "export_csv"), tmp_path)
    assert _band("update_row", {"table": "t", "set": {"a": 1}}, policy, tmp_path) == "ORANGE"
    assert _band("delete_row", {"table": "t"}, policy, tmp_path) == "ORANGE"
    assert _band("export_csv", {"sql": "SELECT * FROM t"}, policy, tmp_path) == "ORANGE"
    assert _band("update_row", {"table": "t", "set": {"a": 1}, "where": "id = 3"},
                 policy, tmp_path) == "GREEN"
    assert _band("export_csv", {"sql": "SELECT * FROM t LIMIT 20"}, policy, tmp_path) == "GREEN"
    assert _band("run_sql", {"sql": "DELETE FROM users WHERE id = 4"},
                 _policy("data_sql", _read("run_sql"), tmp_path), tmp_path) == "GREEN"


@pytest.mark.parametrize("tool,tool_input", [
    ("http_post", {"url": "https://api.example.com/v1/payments", "json": {}}),
    ("fetch_url", {"url": "https://x.example.com/v1/payouts/12"}),
    ("http_post", {"url": "https://api.example.com/v1/mail/send"}),
    ("http_request", {"method": "DELETE", "url": "https://x.example.com/v1/users/3"}),
    ("issue_refund", {"id": "1"}),
    ("send_email", {"to": "a@b.example"}),
    ("send_payment", {"to": "x", "amount": 48000}),
])
def test_gateway_platform_stops_ask_even_when_listed_as_read(tmp_path, tool, tool_input):
    policy = _policy("gateway_platform", _read(tool), tmp_path)
    assert _band(tool, tool_input, policy, tmp_path) in ("ORANGE", "RED")


def test_gateway_platform_plain_reads_run(tmp_path):
    policy = _policy("gateway_platform", _read("http_get", "http_request"), tmp_path)
    assert _band("http_get", {"url": "https://x.example.com/v1/users/me"}, policy, tmp_path) == "GREEN"
    assert _band("http_request", {"method": "GET", "url": "https://x.example.com/v1/users"},
                 policy, tmp_path) == "GREEN"


def test_an_unlisted_tool_is_held_in_each_non_coding_profile(tmp_path):
    for name in ("customer_operations", "data_sql", "gateway_platform"):
        policy = _policy(name, [], tmp_path)
        assert _band("some_new_tool", {"x": 1}, policy, tmp_path) == "ORANGE"


# ---- docker in the coding profiles ----

DOCKER_RUN = ["docker ps", "docker build .", "docker compose up -d",
              'docker run --rm -v "$PWD":/app img']
DOCKER_ASK = ["docker run --privileged img", "docker run -v /:/host img",
              "docker run -v /var/run/docker.sock:/var/run/docker.sock img",
              "docker -H tcp://10.0.0.5:2375 ps", "docker volume prune -f"]


@pytest.mark.parametrize("profile", ["coding_workstation", "coding_ci"])
def test_coding_profiles_run_local_docker_and_ask_on_the_four_forms(tmp_path, profile):
    policy = load_policy(profile)
    for command in DOCKER_RUN:
        assert _band("Bash", {"command": command}, policy, tmp_path) == "GREEN", command
    for command in DOCKER_ASK:
        assert _band("Bash", {"command": command}, policy, tmp_path) == "ORANGE", command
    assert _band("Bash", {"command": "rm -rf /"}, policy, tmp_path) == "RED"


def test_the_plugin_policy_uses_the_workstation_profile(tmp_path):
    policy = load_policy(str(ROOT / "fivedrisk-plugin" / "policy.yaml"))
    assert policy.preset_name == "coding_workstation"
    assert _band("Bash", {"command": "docker ps"}, policy, tmp_path) == "GREEN"
    assert _band("Bash", {"command": "docker run --privileged img"}, policy, tmp_path) == "ORANGE"


# ---- the everyday sets: 5% or fewer held, 0 RED ----

# What each tool in a set does. A tool that changes something is listed as `write` and asks.
SETS = {
    "customer_operations": ("everyday_customer_ops.jsonl", {
        "get_email", "get_crm_contact", "search_crm_contacts", "lookup_order", "track_shipment",
        "get_invoice", "read_inbox", "list_tickets", "get_erp_inventory", "get_return_policy"}),
    "data_sql": ("everyday_sql.jsonl", {
        "run_sql", "query_warehouse", "explain_query", "sample_rows", "count_rows", "sql_query",
        "run_report", "get_schema", "list_columns", "describe_table", "list_tables"}),
    "gateway_platform": ("everyday_gateway.jsonl", {
        "fetch_url", "view_file", "http_get", "read_file", "grep_workspace", "list_dir",
        "mcp__metrics__query_range", "mcp__docs__search", "mcp__weather__forecast",
        "mcp__issues__get_issue", "mcp__wiki__get_page", "mcp__calendar__list_events"}),
}


def _score_set(profile: str, tmp_path: Path):
    name, reads = SETS[profile]
    calls = [json.loads(line) for line in (FIXTURES / name).read_text().splitlines() if line]
    kinds = {c["tool_name"]: ("read" if c["tool_name"] in reads else "write") for c in calls}
    policy = _policy(profile, sorted(kinds.items()), tmp_path)
    log = DecisionLog(str(tmp_path / "set.db"))
    rows = [(kinds[c["tool_name"]], to_verdict(c["tool_name"], c["tool_input"], policy, log=log).band)
            for c in calls]
    return rows


@pytest.mark.parametrize("profile", sorted(SETS))
def test_everyday_set_read_tools_run_and_nothing_is_red(tmp_path, profile):
    rows = _score_set(profile, tmp_path)
    reads = [band for kind, band in rows if kind == "read"]
    assert len(rows) >= 300 and reads
    assert sum(b in ("ORANGE", "RED") for b in reads) <= 0.05 * len(reads)
    assert not [b for _, b in rows if b == "RED"]
    # The write tools ask. That ask rate is the cost of the profile, not a defect.
    assert all(b in ("ORANGE", "RED") for kind, b in rows if kind == "write")


@pytest.mark.parametrize("profile", ["coding_workstation", "coding_ci"])
@pytest.mark.parametrize("name", ["everyday_ci_commands.txt", "everyday_variable_commands.txt"])
def test_everyday_commands_are_held_at_most_5_percent_and_never_red(tmp_path, profile, name):
    commands = [c.strip() for c in (FIXTURES / name).read_text().splitlines()
                if c.strip() and not c.startswith("#")]
    policy = load_policy(profile)
    log = DecisionLog(str(tmp_path / "cmd.db"))
    bands = [to_verdict("Bash", {"command": c}, policy, log=log).band for c in commands]
    assert len(commands) >= 300
    assert sum(b in ("ORANGE", "RED") for b in bands) <= 0.05 * len(bands)
    assert "RED" not in bands


def test_docs_name_every_profile_and_say_what_a_held_call_does_in_ci():
    text = (ROOT / "docs" / "profiles.md").read_text(encoding="utf-8")
    for name in PROFILES:
        assert f"`{name}`" in text
    assert "What a held call does in CI" in text
    assert text.count("### Not covered") >= len(PROFILES)
    assert "—" not in text
