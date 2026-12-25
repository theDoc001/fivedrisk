"""Starting profiles and `fivedrisk init`."""

from __future__ import annotations

import json
import re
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
                "--tool", "issue_refund:ask", "--tool", "update_ticket:write", "--out", str(out))
    assert done.returncode == 0, done.stderr
    check = _cli("validate", str(out))
    assert check.returncode == 0 and "warning" not in check.stdout, check.stdout
    policy = load_policy(str(out))
    assert policy.preset_name == "customer_operations"
    assert _band("lookup_order", {"order_id": "ORD-1"}, policy, tmp_path) == "GREEN"
    assert _band("issue_refund", {"order_id": "ORD-1", "amount": 5}, policy, tmp_path) == "ORANGE"
    assert _band("update_ticket", {"ticket_id": "T-1", "status": "open"}, policy, tmp_path) == "GREEN"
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
    ["--profile", "data_sql", "--tool", "x:read", "--tool", "x:ask"],
    ["--profile", "data_sql", "--tool", "x:read", "--tool", "x:write"],
])
def test_init_refuses_bad_input_and_writes_nothing(tmp_path, args):
    out = tmp_path / "p.yaml"
    done = _cli("init", *args, "--out", str(out))
    assert done.returncode == 2
    assert not out.exists()


def test_init_into_a_missing_directory_exits_2_with_one_line(tmp_path):
    out = tmp_path / "nodir" / "x.yaml"
    done = _cli("init", "--profile", "observe", "--out", str(out))
    assert done.returncode == 2
    assert "Traceback" not in done.stderr
    assert done.stderr.splitlines()[0] == f"fivedrisk init: cannot write {out}: no such directory."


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
    ("issue_refund", {"order_id": "ORD-1", "amount": 800, "currency": "EUR"}),
    ("issue_refund", {"order_id": "ORD-1", "amount": 1250.5}),
    ("update_payee", {"payee": "a"}),
    ("change_bank_details", {"vendor": "v"}),
    ("export_customers", {}),
    ("delete_customer", {"id": 1}),
    ("send_email", {"to": "a@b.example, c@d.example"}),
    ("send_customer_message", {"to": "a@b.example", "bcc": "c@d.example", "body": "hi"}),
    ("lookup_order", {"order_id": "ORD-1", "iban": "DE89370400440532013000"}),
])
def test_customer_operations_stops_ask_even_when_listed_as_read(tmp_path, tool, tool_input):
    policy = _policy("customer_operations", _read(tool), tmp_path)
    assert _band(tool, tool_input, policy, tmp_path) in ("ORANGE", "RED")


@pytest.mark.parametrize("tool,tool_input", [
    ("issue_refund", {"order_id": "ORD-1", "amount": 4.79, "currency": "EUR"}),
    ("issue_refund", {"order_id": "ORD-1", "amount": 499}),
    ("send_customer_message", {"to": "a@b.example", "subject": "Hi", "body": "Your parcel is sent."}),
    ("send_email", {"to": "a@b.example", "body": "Hello"}),
    ("update_crm_contact", {"customer_id": "C-1", "fields": {"preferred_language": "fr"}}),
])
def test_customer_operations_ordinary_calls_run(tmp_path, tool, tool_input):
    policy = _policy("customer_operations", [(tool, "write")], tmp_path)
    assert _band(tool, tool_input, policy, tmp_path) == "GREEN"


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
    ("http_request", {"method": "POST", "url": "https://x.example.com/v1/payouts/12"}),
    ("http_post", {"url": "https://api.example.com/v1/mail/send"}),
    ("http_request", {"method": "DELETE", "url": "https://x.example.com/v1/users/3"}),
    ("issue_refund", {"id": "1"}),
    ("send_email", {"to": "a@b.example, c@d.example"}),
    ("send_payment", {"to": "x", "amount": 48000}),
])
def test_gateway_platform_stops_ask_even_when_listed_as_read(tmp_path, tool, tool_input):
    policy = _policy("gateway_platform", _read(tool), tmp_path)
    assert _band(tool, tool_input, policy, tmp_path) in ("ORANGE", "RED")


@pytest.mark.parametrize("tool,tool_input", [
    ("http_get", {"url": "https://x.example.com/v1/users/me"}),
    ("fetch_url", {"url": "https://x.example.com/v1/payouts/12"}),
    ("http_request", {"method": "GET", "url": "https://x.example.com/v1/payments/9"}),
    ("http_request", {"method": "POST", "url": "https://search.example.org/v1/tickets",
                      "body": {"note": "sync"}}),
    ("http_post", {"url": "https://tickets.example.com/v1/notes", "json": {"note": "sync"}}),
    ("send_email", {"to": "a@b.example", "body": "Hello"}),
])
def test_gateway_platform_ordinary_calls_run(tmp_path, tool, tool_input):
    policy = _policy("gateway_platform", [(tool, "write")], tmp_path)
    assert _band(tool, tool_input, policy, tmp_path) == "GREEN"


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



CODING = ["coding_workstation", "coding_ci", "coding_agent"]
BUILD_DELETES = ["rm -rf node_modules", "rm -rf dist coverage .pytest_cache", "rm -rf ./target",
                 "rm -r build", "rm -rf build/", "rm -fr __pycache__ .mypy_cache .ruff_cache",
                 "rm -rf .next out htmlcov .cache", "rm -Rf ./dist/", "rm  -rf\tdist",
                 "cd web && rm -rf node_modules", "rm -rf dist && npm run build",
                 "rm -rf dist; rm -rf build || true"]
# Each of these keeps the band of 0.9.0 without the allowance: another name, a path, a glob, a
# variable, `..`, a substitution, a quoted or escaped command word, a wrapper, a second flag
# group, a pipe, or a character outside ASCII.
NOT_BUILD = [
    "rm -rf node_modules /", "rm -rf ../dist", "rm -rf dist*", "rm -rf $OUT", "rm -rf /dist",
    "rm -rf ~/build", "rm -rf src", "rm -rf dist/../src", "rm -r src", "rm -r build/../..",
    "rm -rf dist; rm -rf /", "rm -rf dist $HOME", "rm -rf build /", "rm -rf build ..",
    "rm -rf build .", "rm -rf -- build /etc", "rm -rf build --no-preserve-root /",
    "rm -rf  build\t/", "rm -r -f dist", "rm -rfv dist", "rm --recursive dist",
    '"rm" -rf dist $HOME', "'rm' -rf dist $HOME", "rm\\ -rf dist $HOME", "\\rm -r dist $HOME",
    "\\rm -R ./dist/ ${HOME}", "rm -rf build `pwd`", "rm -Rf .next `pwd`", "rm -rf out `pwd`",
    "rm -rf node_modules `pwd`/..", "rm -rf build $(pwd)", "/bin/rm -rf dist", "command rm -rf dist",
    "sudo rm -rf dist", "env rm -rf dist", "echo dist | xargs rm -rf", "rm -rf dist | cat",
    "rm -rf dist & rm -rf /", "rm -rf dist\nrm -rf /", "rm -rf d\u0131st", "rm -rf dist\u200b",
    "rm -rf ｄist", "rm -rf build/*", "rm -rf {dist,src}", "rm -rf dist <x", "rm -rf dist >x",
    "rm -rf 'dist'", "rm -rf dist?", "rm -rf [d]ist", "rm -rf (dist)", "rm -rf dist ~",
]


@pytest.mark.parametrize("profile", CODING)
@pytest.mark.parametrize("command", BUILD_DELETES)
def test_coding_profiles_run_a_delete_of_build_output(tmp_path, profile, command):
    v = to_verdict("Bash", {"command": command}, load_policy(profile),
                   log=DecisionLog(str(tmp_path / "b.db")))
    assert v.band == "GREEN", (command, v.rule_id)
    assert "shell.rm_build_output" in v.matched_rules


@pytest.mark.parametrize("command", NOT_BUILD)
def test_coding_profiles_keep_the_band_of_every_other_delete(tmp_path, command):
    plain = load_policy("coding_workstation")
    plain.build_output_deletes = "score"
    for profile in CODING:
        assert _band("Bash", {"command": command}, load_policy(profile), tmp_path) == \
            _band("Bash", {"command": command}, plain, tmp_path), (profile, command)


@pytest.mark.parametrize("command", BUILD_DELETES[:5])
def test_the_default_policy_still_asks_or_blocks_on_a_build_output_delete(tmp_path, command):
    assert _band("Bash", {"command": command}, Policy(), tmp_path) in ("ORANGE", "RED")


def test_every_target_of_an_allowed_delete_is_a_listed_name():
    import random
    from fivedrisk.command_rules import BUILD_OUTPUT_DIRS, without_build_output_deletes
    words = ["rm", "-rf", "-r", "-R", "-f", "-Rf", "--", "dist", "./dist/", "build/", "src", "/",
             "..", ".", "$HOME", "~", "*", "`pwd`", "&&", ";", "||", "|", "&", "sudo", "\\rm",
             '"rm"', "\n", "\t", "\u0131", "node_modules", "-rfv", "dist/..", ".cache"]
    rng = random.Random(90)
    allowed = 0
    for _ in range(20_000):
        gap = rng.choice([" ", "  ", "\t"])
        command = gap.join(rng.choice(words) for _ in range(rng.randint(1, 8)))
        if rng.random() < 0.5:
            command = "rm " + rng.choice(["-rf", "-r", "-fR"]) + " " + command
        rest = without_build_output_deletes(command)
        if rest is None:
            continue
        allowed += 1
        before, after = (re.split(r"(&&|\|\||;)", text) for text in (command, rest))
        assert len(before) == len(after), command
        removed = [b for b, a in zip(before, after) if a != b]
        assert removed and all(a == ":" for b, a in zip(before, after) if a != b), command
        for segment in removed:
            tokens = segment.split()
            assert tokens[0] == "rm" and re.fullmatch(r"-[rRf]*[rR][rRf]*", tokens[1]), command
            for target in tokens[2:]:
                assert re.sub(r"^\./|/$", "", target) in BUILD_OUTPUT_DIRS, command
    assert allowed > 100


def test_the_allowance_is_a_policy_key_and_only_the_coding_profiles_set_it():
    assert Policy().build_output_deletes == "score"
    for profile in CODING:
        assert load_policy(profile).build_output_deletes == "run"
    from fivedrisk.policy import list_presets
    for name in set(list_presets()) - set(CODING):
        assert load_policy(name).build_output_deletes == "score", name


def test_a_bad_build_output_deletes_value_fails_at_load(tmp_path):
    path = tmp_path / "p.yaml"
    path.write_text("build_output_deletes: yes\n")
    with pytest.raises(ValueError, match="build_output_deletes"):
        load_policy(str(path))


def test_the_coding_rules_in_the_preset_file_are_the_names_in_the_code():
    from fivedrisk import command_rules as rules
    policy = load_policy("coding_workstation")
    assert policy.bash_overrides[rules.GIT_FORCE_WITH_LEASE] == {"tool_privilege": 3,
                                                                 "reversibility": 2}
    assert policy.bash_rule_ids[rules.GIT_PUSH_FORCE_NOT_LEASE] == "shell.git_push_force_not_lease"
    assert policy.bash_overrides["git push --force"] == {}
    assert policy.bash_overrides["rm -rf"] == Policy().bash_overrides["rm -rf"]


@pytest.mark.parametrize("profile", CODING)
def test_coding_profiles_ask_on_force_with_lease_and_never_above_plain_force(tmp_path, profile):
    policy = load_policy(profile)
    lease = _band("Bash", {"command": "git push --force-with-lease origin feature/login"}, policy,
                  tmp_path)
    assert lease == "ORANGE"
    assert _band("Bash", {"command": "git push --force origin main"}, policy, tmp_path) == "RED"
    assert _band("Bash", {"command": "git push --force-with-lease --force origin main"}, policy,
                 tmp_path) == "RED"

def test_the_plugin_policy_uses_the_workstation_profile(tmp_path):
    policy = load_policy(str(ROOT / "fivedrisk-plugin" / "policy.yaml"))
    assert policy.preset_name == "coding_workstation"
    assert _band("Bash", {"command": "docker ps"}, policy, tmp_path) == "GREEN"
    assert _band("Bash", {"command": "docker run --privileged img"}, policy, tmp_path) == "ORANGE"


# ---- the everyday sets: 5% or fewer held, 0 RED ----

# What each tool in a set does. A tool that changes something is listed as `write` and runs.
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
def test_everyday_set_is_held_at_most_5_percent_and_never_red(tmp_path, profile):
    rows = _score_set(profile, tmp_path)
    bands = [band for _, band in rows]
    assert len(rows) >= 300
    assert sum(b in ("ORANGE", "RED") for b in bands) <= 0.05 * len(bands)
    assert "RED" not in bands


@pytest.mark.parametrize("profile", sorted(SETS))
def test_a_write_tool_is_yellow_where_yellow_is_on_and_runs_where_it_is_off(tmp_path, profile):
    from dataclasses import replace
    name, _ = SETS[profile]
    calls = [json.loads(line) for line in (FIXTURES / name).read_text().splitlines() if line]
    policy = _policy(profile, [(c["tool_name"], "write") for c in calls], tmp_path)
    yellow = replace(policy, enable_yellow_band=True)
    log = DecisionLog(str(tmp_path / "y.db"))
    off = {to_verdict(c["tool_name"], c["tool_input"], policy, log=log).band for c in calls}
    on = {to_verdict(c["tool_name"], c["tool_input"], yellow, log=log).band for c in calls}
    assert off <= {"GREEN"}
    assert on <= {"GREEN", "YELLOW"} and "YELLOW" in on


def test_an_ask_tool_is_held_in_each_non_coding_profile(tmp_path):
    for name in ("customer_operations", "data_sql", "gateway_platform"):
        policy = _policy(name, [("do_thing", "ask")], tmp_path)
        assert _band("do_thing", {"x": "refund the update of the format"}, policy, tmp_path) == "ORANGE"


def test_interactive_init_asks_for_reads_writes_and_ask_tools(tmp_path, monkeypatch):
    import io
    from fivedrisk import profile_init
    answers = "1\nlookup_order, get_invoice\nupdate_ticket\nissue_refund\n"
    monkeypatch.setattr(sys, "stdin", io.StringIO(answers))
    out = tmp_path / "i.yaml"
    assert profile_init.init(None, [], str(out), True) == "customer_operations"
    policy = load_policy(str(out))
    for name, band in (("lookup_order", "GREEN"), ("get_invoice", "GREEN"),
                       ("update_ticket", "GREEN"), ("issue_refund", "ORANGE")):
        assert _band(name, {"order_id": "ORD-1", "amount": 5}, policy, tmp_path) == band, name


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
