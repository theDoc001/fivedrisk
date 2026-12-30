"""Docs-currency guard (OSS-DOC-GUARD-001).

Machine-checkable documentation claims are asserted against the code, so
drift shows up as a red test instead of a stale doc.

The capability-map checks skip on checkouts that don't have the map
(CAPABILITY_MAP.md is a local planning file above the repo root, not part
of the package).
"""
import json
import re
import subprocess
from pathlib import Path

import pytest

PKG_DIR = Path(__file__).resolve().parents[1]        # fivedrisk/
DEV_DIR = PKG_DIR.parent                             # repo root
MAP_PATH = DEV_DIR.parent / "CAPABILITY_MAP.md"      # absent on public clones

PRIVATE = {"__init__", "__main__"}


def _map_text():
    if not MAP_PATH.exists():
        pytest.skip("CAPABILITY_MAP.md not present (public clone) — local-only check")
    return MAP_PATH.read_text(encoding="utf-8")


def test_capability_map_names_every_module():
    """Every shipped module must appear in the capability map — the
    anti-duplication core: fails when a module ships undocumented or the
    map names a module that no longer exists."""
    text = _map_text()
    modules = {p.stem for p in PKG_DIR.glob("*.py")} - PRIVATE
    missing = sorted(m for m in modules if f"{m}.py" not in text)
    assert not missing, f"modules shipped but absent from CAPABILITY_MAP.md: {missing}"
    named = set(re.findall(r"`(\w+)\.py`", text))
    ghosts = sorted(
        n for n in named
        if n not in modules and next(DEV_DIR.rglob(f"{n}.py"), None) is None
    )
    assert not ghosts, f"CAPABILITY_MAP.md names modules that do not exist: {ghosts}"


def test_public_package_versions_match_pyproject():
    pyproject = (DEV_DIR / "pyproject.toml").read_text(encoding="utf-8")
    real = re.search(r'^version\s*=\s*"([^"]+)"', pyproject, re.M).group(1)
    assert not (PKG_DIR / "ARCHITECTURE.md").exists()

    plugin_manifest = json.loads(
        (DEV_DIR / "fivedrisk-plugin" / ".claude-plugin" / "plugin.json").read_text()
    )
    assert plugin_manifest["version"] == real

    ts_package = json.loads(
        (DEV_DIR / "clients" / "typescript" / "package.json").read_text()
    )
    ts_lock = json.loads(
        (DEV_DIR / "clients" / "typescript" / "package-lock.json").read_text()
    )
    assert ts_package["version"] == real
    assert ts_lock["version"] == real
    assert ts_lock["packages"][""]["version"] == real

    text = _map_text()
    claimed = re.search(r"package v(\d+\.\d+\.\d+)", text)
    assert claimed is not None, "CAPABILITY_MAP.md header must state 'package vX.Y.Z'"
    assert claimed.group(1) == real, (
        f"CAPABILITY_MAP.md claims v{claimed.group(1)}, pyproject.toml says v{real}"
    )


def _live_test_count():
    return sum(
        len(re.findall(r"^\s*def test_", p.read_text(encoding="utf-8"), re.M))
        for p in (PKG_DIR / "tests").glob("test_*.py")
    )


def test_public_docs_test_count_claims():
    """Any 'N tests' claim in the public README must match the live def-test count.

    M19: xfail removed 2026-07-11 after reconciliation — count drift is now a hard
    failure (the standing docs-currency gate, OSS-DOC-GUARD-001). Scoped to
    README.md, the current-state doc. CHANGELOG.md is an append-only historical
    ledger whose per-release 'Test count: N' entries are correct for their version
    and must NOT be rewritten to the current number.
    """
    live = _live_test_count()
    doc = DEV_DIR / "README.md"
    text = doc.read_text(encoding="utf-8")
    install = (DEV_DIR / "docs" / "install.md").read_text(encoding="utf-8")
    architecture = (DEV_DIR / "docs" / "architecture.md").read_text(encoding="utf-8")
    assert "latest main" not in text + install
    assert "git+https://github.com/theDoc001/fivedrisk.git\n" not in text + install
    assert "@<FULL_COMMIT>" in install
    assert "only after the user approves both the repository URL" in install
    assert "The arrows show the shipped default dispositions" in architecture
    assert "A band is severity; a deployment may remap its disposition" in architecture
    assert "fivedrisk._bootstrap.gateway" not in text
    for m in re.finditer(r"(\d{3,})(?:\+)?\s+(?:passing\s+)?tests|[Tt]est count:\s*(\d+)", text):
        n = int(m.group(1) or m.group(2))
        assert n == live, f"{doc.name} claims {n} tests; live def-test count is {live}"
    assert not re.search(r"\b\d{3,}\s+tests\b", text)

    instruction_files = [DEV_DIR / "README.md"]
    instruction_files.append(DEV_DIR / "clients" / "typescript" / "README.md")
    instruction_files.extend((DEV_DIR / "docs").rglob("*.md"))
    instruction_files.extend((DEV_DIR / "examples").glob("*.md"))
    instruction_files.extend((DEV_DIR / "examples").glob("*.py"))
    instruction_files.extend((DEV_DIR / "fivedrisk-plugin").rglob("*.md"))
    bare_command = re.compile(
        r"(?m)^\s*(?:pip\s+install\b|python(?:3)?\s+(?:-m\s+|examples/|benchmarks/|-c\s+))"
    )
    unbounded_install = re.compile(
        r"-m\s+pip\s+install\s+[\"']?fivedrisk(?:\[[^\]]+\])?[\"']?(?=\s|$)"
    )
    offenders = {
        path.relative_to(DEV_DIR).as_posix(): "unsafe Python/package command"
        for path in instruction_files
        if (
            bare_command.search(path.read_text())
            or unbounded_install.search(path.read_text())
        )
    }
    assert not offenders, f"public run instructions bypass interpreter/version bounds: {offenders}"


def test_python_wheel_contract_is_runtime_only():
    text = (DEV_DIR / "pyproject.toml").read_text(encoding="utf-8")
    finder = text.split("[tool.setuptools.packages.find]", 1)[1].split(
        "[tool.setuptools.package-data]", 1
    )[0]
    assert 'include = ["fivedrisk", "fivedrisk.*"]' in finder
    assert 'exclude = ["fivedrisk.tests", "fivedrisk.tests.*"]' in finder
    assert "namespaces = false" in finder
    package_data = text.split("[tool.setuptools.package-data]", 1)[1]
    assert "tests/" not in package_data


def test_repository_plugin_bundle_is_complete():
    plugin = DEV_DIR / "fivedrisk-plugin"
    required = [
        plugin / ".claude-plugin" / "plugin.json",
        plugin / "hooks" / "hooks.json",
        plugin / "scripts" / "run_hook.py",
        plugin / "scripts" / "run_hook.sh",
        plugin / "skills" / "fivedrisk-setup" / "SKILL.md",
        plugin / "skills" / "fivedrisk-setup" / "references" / "adapters.md",
        plugin / "skills" / "fivedrisk-setup" / "references" / "configuration-and-recovery.md",
        plugin / "skills" / "fivedrisk-setup" / "references" / "deployment-intake.md",
        plugin / "skills" / "fivedrisk-setup" / "references" / "deployment-profile-template.yaml",
        plugin / "skills" / "fivedrisk-setup" / "references" / "observer-options.md",
        plugin / "skills" / "fivedrisk-setup" / "references" / "examples" / "goals-description-profile.yaml",
        plugin / "skills" / "fivedrisk-setup" / "references" / "examples" / "redacted-prompt-profile.yaml",
        plugin / "skills" / "fivedrisk-setup" / "scripts" / "verify-install.sh",
    ]
    assert all(path.is_file() for path in required)

def test_readme_rm_rf_example_matches_runtime_red_result():
    from fivedrisk import Band, classify_tool_call, load_policy, score

    policy = load_policy(str(DEV_DIR / "policy.yaml"))
    result = score(
        classify_tool_call("Bash", {"command": "rm -rf /tmp/cache"}, policy),
        policy,
    )
    page = (DEV_DIR / "docs" / "install.md").read_text(encoding="utf-8")
    assert result.band is Band.RED
    assert result.rationale.startswith("RED — Bash:")
    assert "print(result.band)                      # Band.RED" in page
    assert "RED is still denied by the gate" in page


def test_plugin_policy_ownership_and_hook_files_are_truthful():
    plugin = DEV_DIR / "fivedrisk-plugin"
    hooks = json.loads((plugin / "hooks" / "hooks.json").read_text(encoding="utf-8"))
    manifest = json.loads(
        (plugin / ".claude-plugin" / "plugin.json").read_text(encoding="utf-8")
    )
    readme = (plugin / "manual" / "README.md").read_text(encoding="utf-8")
    template = (plugin / "policy.yaml").read_text(encoding="utf-8")
    assert set(hooks["hooks"]) == {"PreToolUse", "PostToolUse"}
    assert all(hooks["hooks"][phase][0]["matcher"] == "*" for phase in hooks["hooks"])
    assert "FIVEDRISK_PYTHON" in manifest["description"]
    assert "FIVEDRISK_POLICY_PATH" in manifest["description"]
    assert "structured ask" in manifest["description"]
    assert "starter template" in readme
    assert "does not load it\nautomatically" in readme
    assert "FIVEDRISK_POLICY_PATH" in readme
    assert "never falls back to `python`, `python3`, or PATH" in readme
    assert 'claude --plugin-dir "$PLUGIN_ROOT"' in readme
    assert "all-tool matcher" in readme
    assert "structured `ask`" in readme
    assert "Starter template only" in template


def test_public_markdown_relative_links_resolve_and_new_reference_is_releasable():
    if (DEV_DIR / ".git").is_dir():
        listed = subprocess.run(
            ["git", "ls-files", "*.md"], cwd=DEV_DIR,
            check=True, capture_output=True, text=True,
        ).stdout.splitlines()
        markdown = [DEV_DIR / relative for relative in listed if (DEV_DIR / relative).is_file()]
    else:
        markdown = [DEV_DIR / "README.md", DEV_DIR / "SECURITY.md"]
        markdown.extend((DEV_DIR / "docs").rglob("*.md"))
        markdown.extend((DEV_DIR / "examples").glob("*.md"))
        markdown.extend((DEV_DIR / "fivedrisk-plugin").rglob("*.md"))
    new_reference = (
        DEV_DIR / "fivedrisk-plugin" / "skills" / "fivedrisk-setup"
        / "references" / "configuration-and-recovery.md"
    )
    if new_reference not in markdown:
        markdown.append(new_reference)
    missing = []
    link_pattern = re.compile(r"\[[^\]]*\]\(([^)]+)\)")
    for document in markdown:
        for raw in link_pattern.findall(document.read_text(encoding="utf-8")):
            target = raw.strip().split("#", 1)[0]
            if not target or re.match(r"^[a-z][a-z0-9+.-]*:", target, re.I):
                continue
            if target.startswith("<") and target.endswith(">"):
                target = target[1:-1]
            if not (document.parent / target).resolve().exists():
                missing.append((document.relative_to(DEV_DIR).as_posix(), raw))
    assert not missing, f"unresolved public relative links: {missing}"

    reference = new_reference
    assert reference.is_file()
    if (DEV_DIR / ".git").is_dir():
        ignored = subprocess.run(
            ["git", "check-ignore", "-q", reference.relative_to(DEV_DIR).as_posix()],
            cwd=DEV_DIR, capture_output=True, text=True,
        )
        assert ignored.returncode != 0, "configuration-and-recovery.md is ignored and cannot ship"


def test_public_docs_make_no_compositional_attack_claim():
    """Session drift is a high-water mark; no measurement backs a sequence-attack claim."""
    docs = [DEV_DIR / "README.md",
            *sorted((DEV_DIR / "docs").rglob("*.md"))]
    hits = [str(p.relative_to(DEV_DIR)) for p in docs
            if "compositional attacks" in p.read_text(encoding="utf-8")]
    assert hits == []


def test_readme_drift_values_match_the_default_table():
    """The README says one action at data sensitivity 3 holds the session at ORANGE or above."""
    from fivedrisk.markov import (compute_absorption_probabilities,
                                  make_default_transition_matrix, state_to_index)
    probs = compute_absorption_probabilities(make_default_transition_matrix())
    assert probs[state_to_index(3, 0)] >= 0.3   # data tier 3, GREEN
    assert probs[state_to_index(2, 1)] >= 0.3   # data tier 2, YELLOW
    for page in (DEV_DIR / "README.md", DEV_DIR / "docs" / "session-drift.md"):
        text = page.read_text(encoding="utf-8")
        assert "No detection rate for sequence attacks is measured or claimed." in text
    assert "# Session drift" in (DEV_DIR / "docs" / "session-drift.md").read_text(encoding="utf-8")


def test_coverage_documents_make_no_drift_or_pattern_count_claim():
    """CTO ruling 2026-11-29: the coverage pages state what drift does, and give no pattern count."""
    pages = ("owasp-llm-top10-coverage.md", "owasp-agentic-top10-coverage.md",
             "mitre-atlas-coverage.md")
    hits = [f"{name}: {phrase}" for name in pages
            for phrase in ("compositional", "24 patterns", "24 regex")
            if phrase in (DEV_DIR / name).read_text(encoding="utf-8").lower()]
    assert hits == []


COVERAGE_PAGES = ("owasp-llm-top10-coverage.md", "owasp-agentic-top10-coverage.md",
                  "mitre-atlas-coverage.md")


@pytest.mark.parametrize("name", COVERAGE_PAGES)
def test_coverage_pages_follow_the_rating_rule(name):
    """No row is rated Strong; every Partial row states its limit; no stale roadmap."""
    text = (DEV_DIR / name).read_text(encoding="utf-8")
    for phrase in ("Strong", "v0.6.0", "forthcoming"):
        assert phrase.lower() not in text.lower(), phrase
    partial = [line for line in text.splitlines() if line.startswith("|")
               and "Partial" in [cell.strip() for cell in line.split("|")]]
    assert partial, "the page rates rows"
    assert [line for line in partial if "Limit:" not in line] == []
    assert "**Measured**" in text and "**Mechanism only**" in text


READMES = ["README.md"]   # one page serves GitHub and PyPI


@pytest.mark.parametrize("readme", READMES)
def test_readme_makes_no_absorption_or_compliance_mode_claim(readme):
    text = (DEV_DIR / readme).read_text(encoding="utf-8")
    for phrase in ("absorption probability", "16-state Markov chain", "compliance mode",
                   "sequence so far",
                   "HITL approval", "append-only", "post-OSS", "ORANGE ─► HITL"):
        assert phrase not in text, phrase


def test_public_pages_state_the_ruled_wording():
    """The ruled sentences live in the docs files that took over the old README sections."""
    def page(name):
        return (DEV_DIR / name).read_text(encoding="utf-8")
    ruled = {
        "docs/architecture.md": ("the session's drift state, stored in the audit log",
                                 "ORANGE ─► held (Claude Code: ask; others: block)",
                                 "hash-chained"),
        "docs/policy.md": ("**Held, per integration.**",),
        "docs/default-command-rules.md": ("# Default command rules",),
        "README.md": ("The file is not write-protected",),
    }
    for name, phrases in ruled.items():
        for phrase in phrases:
            assert phrase in page(name), (name, phrase)


def _command_rules_tool():
    import importlib.util
    path = DEV_DIR / "tools" / "command_rules_table.py"
    if not path.exists():
        pytest.skip("repository checkout only")
    spec = importlib.util.spec_from_file_location("command_rules_table", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_command_rules_table_is_generated_from_the_code():
    """The table is rendered from DEFAULT_BASH_OVERRIDES and each band is scored on Policy()."""
    from fivedrisk.policy import DEFAULT_BASH_OVERRIDES
    tool = _command_rules_tool()
    assert set(tool.EXAMPLES) == set(DEFAULT_BASH_OVERRIDES)
    page = (DEV_DIR / "docs" / "default-command-rules.md").read_text(encoding="utf-8")
    assert tool.render() in page, "run python -I tools/command_rules_table.py --write"
    for command in tool.NOT_RAISED:
        assert f"| `{command}` | {tool.band(command)} |" in page


F7_SENTENCE = ("a call that is newly held earlier in a session can change which drift rule fires. "
               "A later call can then be held for approval where 0.7.2 refused it outright. "
               "It is never allowed.")


def test_upgrade_texts_name_the_session_effects_and_the_benchmark_gate():
    changelog = " ".join((DEV_DIR / "CHANGELOG.md").read_text(encoding="utf-8").split())
    page = " ".join((DEV_DIR / "docs" / "input-normalization.md").read_text(
        encoding="utf-8").split())
    assert F7_SENTENCE in changelog and F7_SENTENCE in page
    assert "the slow tail with collection on is printed, not gated" in changelog
    assert "prints which clause failed" in changelog
    assert "a later `cat .env` in the same session is RED" in changelog


DRIFT_PROSE = ("two high-water marks read through a fixed table computed from a hand-set "
               "16-state Markov model, plus counters")
STORED = ("The state is stored in the audit log, so it builds up on every surface with a "
          "session id, the Claude Code plugin included. Reusing a session id continues the "
          "session.")


def _flat(path) -> str:
    return " ".join(path.read_text(encoding="utf-8").split())


def test_no_public_page_says_drift_stays_in_one_process():
    pages = [DEV_DIR / n for n in (*READMES, *COVERAGE_PAGES)] + sorted(
        (DEV_DIR / "docs").rglob("*.md"))
    for page in pages:
        text = _flat(page)
        for phrase in ("keeps no state across processes", "drift does not build up there",
                       "keeps state across processes"):
            assert phrase not in text, (page.name, phrase)


def test_session_drift_page_describes_session_state_and_the_refusal_hold():
    text = _flat(DEV_DIR / "docs" / "session-drift.md")
    for phrase in (DRIFT_PROSE, STORED, "## Refusal hold", "refusal_hold: null",
                   "rewriting the tail with fresh hashes", "higher of the table result"):
        assert phrase in text, phrase


def test_the_audit_trail_page_and_the_upgrade_note_name_session_state():
    trail, changelog = _flat(DEV_DIR / "docs" / "audit-trail.md"), _flat(DEV_DIR / "CHANGELOG.md")
    assert "session_state" in trail and "BEGIN IMMEDIATE" in trail
    assert "forked before 0.8.0" in trail
    for phrase in ("`drift_memory: session`", "ten calls in the session",
                   "the Agent SDK hook now returns a block", "refusal_hold: 2"):
        assert phrase in changelog, phrase


def test_session_drift_page_describes_the_principal_scope_and_its_limits():
    text = _flat(DEV_DIR / "docs" / "session-drift.md")
    for phrase in ("refusal_hold: {count: 3, scope: principal, last_calls: 50}",
                   "Only `@gate` supplies an identity", "is not attested",
                   "changes its principal string starts a fresh count"):
        assert phrase in text, phrase


UPGRADE_NOTE = (
    "Session drift now keeps its state in the audit log. On `@gate`, the gateway, the Agent SDK "
    "hook, `to_verdict` and `fivedrisk claude-hook`, a session id continues across processes and restarts, and a "
    "reused id continues its session. The Claude Code plugin runs `fivedrisk claude-hook` once "
    "per call, and that command starts each call with empty drift state when the policy does "
    "not set `drift_memory`, as in 0.7.2. A default plugin install passes no policy, so it gets "
    "this. To keep drift across plugin calls, pass a policy that sets `drift_memory: session` in "
    "`FIVEDRISK_POLICY_PATH`. The drift rules are not yet tuned for that. In our tests one "
    "`docker` command made most later calls in a coding session ask, and a second one was "
    "denied. If the audit log cannot be opened, calls with a session id are held. "
    "`refusal_hold` is new and off by default.")


@pytest.mark.parametrize("doc", ["docs/session-drift.md", "CHANGELOG.md"])
def test_docs_say_how_the_plugin_gets_call_memory(doc):
    text = _flat(DEV_DIR / doc)
    for phrase in ("ships with `drift_memory: call`", "shipped policy sets"):
        assert phrase not in text, phrase
    assert "A default plugin install passes no policy" in text
    assert "FIVEDRISK_POLICY_PATH" in text


def test_session_drift_page_states_drift_memory_and_the_session_limits():
    text = _flat(DEV_DIR / "docs" / "session-drift.md")
    assert "within one process" not in text
    assert "and the session's drift state, stored in the audit log" in _flat(
        DEV_DIR / "docs" / "architecture.md")
    for phrase in ("## Drift memory", "starter template", "Editing the `session_id` of",
                   "`require_session_id`", "written before 0.7.0", "`code_execution` preset",
                   "suits investigation", "reset it by changing the string"):
        assert phrase in text, phrase


def test_the_changelog_carries_the_ruled_upgrade_note():
    assert UPGRADE_NOTE in _flat(DEV_DIR / "CHANGELOG.md")


# ─── One README for GitHub and PyPI ──────────────────────────────────────────

README_PATH = DEV_DIR / "README.md"
BLOB_PREFIX = "https://github.com/theDoc001/fivedrisk/blob/main/"
MD_LINK = re.compile(r"\[[^\]]*\]\(([^)\s]+)\)")


def _readme() -> str:
    return README_PATH.read_text(encoding="utf-8")


def _readme_headings() -> list[str]:
    headings, fence = [], False
    for line in _readme().splitlines():
        if line.startswith("```"):
            fence = not fence
        elif not fence and re.match(r"^#+ ", line):
            headings.append(line)
    return headings


def _fenced_blocks(text: str, language: str) -> list[str]:
    """Return the bodies of fenced blocks with this info string ("" for a bare fence)."""
    blocks, current, info = [], None, None
    for line in text.splitlines(keepends=True):
        if line.startswith("```"):
            if current is None:
                current, info = [], line[3:].strip()
            else:
                if info == language:
                    blocks.append("".join(current))
                current = None
        elif current is not None:
            current.append(line)
    return blocks


def _run_against_source(code: str, cwd: Path) -> subprocess.CompletedProcess:
    """Run code in an isolated interpreter that imports fivedrisk from this source tree."""
    import sys
    wrapper = f"import sys\nsys.path.insert(0, {str(DEV_DIR)!r})\n" + code
    return subprocess.run([sys.executable, "-I", "-c", wrapper], cwd=cwd,
                          capture_output=True, text=True, timeout=60)


def test_readme_has_one_quickstart_and_no_install_heading():
    headings = _readme_headings()
    assert len([h for h in headings if re.search(r"quick ?start", h, re.I)]) == 1, headings
    assert not [h for h in headings if re.match(r"^#+ install", h, re.I)], headings


def test_readme_is_400_lines_or_fewer():
    assert len(_readme().splitlines()) <= 400


def _tracked_files() -> set[str] | None:
    if not (DEV_DIR / ".git").exists():
        return None
    out = subprocess.run(["git", "ls-files"], cwd=DEV_DIR, check=True,
                         capture_output=True, text=True).stdout
    return set(out.splitlines())


def test_readme_links_into_this_repository_resolve_to_tracked_files():
    tracked = _tracked_files()
    unresolved = []
    for target in MD_LINK.findall(_readme()):
        if not target.startswith(BLOB_PREFIX):
            assert not target.startswith(("./", "../", "docs/")), f"relative link: {target}"
            continue
        path = target[len(BLOB_PREFIX):].split("#", 1)[0]
        if tracked is None:
            ok = (DEV_DIR / path).exists()
        else:
            ok = path in tracked or any(name.startswith(path.rstrip("/") + "/") for name in tracked)
        if not ok:
            unresolved.append(target)
    assert not unresolved, unresolved


def test_relative_links_in_docs_files_resolve():
    missing = []
    for page in sorted((DEV_DIR / "docs").glob("*.md")):
        for target in MD_LINK.findall(page.read_text(encoding="utf-8")):
            path = target.split("#", 1)[0]
            if not path or re.match(r"^[a-z][a-z0-9+.-]*:", path, re.I):
                continue
            if not (page.parent / path).resolve().exists():
                missing.append((page.name, target))
    assert not missing, missing


def test_readme_quickstart_code_runs_and_blocks_two_calls(tmp_path):
    text = _readme()
    after = re.split(r"^#+ Quickstart\s*$", text, maxsplit=1, flags=re.MULTILINE)[1]
    code = _fenced_blocks(after, "python")[0]
    done = _run_against_source(code, tmp_path)
    assert done.returncode == 0, done.stderr
    lines = done.stdout.splitlines()
    assert lines[0].startswith("would run:"), lines
    assert lines[1].startswith("ApprovalRequired") and lines[2].startswith("BandBlockError"), lines
    assert not [line for line in lines[:3] if line.startswith("would run:")][1:]


def _readme_example_output() -> str:
    blocks = [b for b in _fenced_blocks(_readme(), "") if "function bodies that executed" in b]
    assert len(blocks) == 1
    return blocks[0]


def test_payment_policy_example_prints_the_readme_output(tmp_path):
    script = DEV_DIR / "examples" / "payment_policy" / "run.py"
    code = f"import runpy\nrunpy.run_path({str(script)!r}, run_name='__main__')\n"
    done = _run_against_source(code, tmp_path)
    assert done.returncode == 0, done.stderr
    assert done.stdout == _readme_example_output()


def test_readme_status_sentence_appears_exactly_once():
    sentence = "fivedrisk is a personal project, not a product or service."
    assert _readme().count(sentence) == 1


def test_readme_policy_block_equals_the_example_policy_file():
    blocks = [b for b in _fenced_blocks(_readme(), "yaml") if "five-figure-payment" in b]
    assert len(blocks) == 1
    example = (DEV_DIR / "examples" / "payment_policy" / "policy.yaml").read_text(encoding="utf-8")
    assert blocks[0] == example


REFUND_OUTPUT = """1. lookup_order -> order A-1001: 2 items, paid 89.90 EUR
2. issue_refund -> held: ApprovalRequired
3. approved by support-lead
4. resume -> refunded 89.90 EUR on order A-1001
5. resume again -> blocked: BandBlockError
function bodies that executed: ['lookup_order', 'issue_refund']
"""


def test_refund_approval_example_holds_approves_and_runs_once(tmp_path):
    script = DEV_DIR / "examples" / "refund_approval" / "run.py"
    code = f"import runpy\nrunpy.run_path({str(script)!r}, run_name='__main__')\n"
    done = _run_against_source(code, tmp_path)
    assert done.returncode == 0, done.stderr
    assert done.stdout == REFUND_OUTPUT
    assert REFUND_OUTPUT in (DEV_DIR / "docs" / "approvals.md").read_text(encoding="utf-8")


def test_readme_quickstart_output_block_equals_the_run(tmp_path):
    after = re.split(r"^#+ Quickstart\s*$", _readme(), maxsplit=1, flags=re.MULTILINE)[1]
    code = _fenced_blocks(after, "python")[0]
    done = _run_against_source(code, tmp_path)
    assert done.returncode == 0, done.stderr
    blocks = [b for b in _fenced_blocks(after, "") if b.startswith("would run: pip install")]
    assert len(blocks) == 1
    assert done.stdout == blocks[0]


# Tracker labels a reader cannot look up. A comment keeps its reason and drops the label.
TRACKER_LABEL = re.compile(r"\bLow-\d+\b|\bM14:|\bM2:|\(M4\)|\(QA-1\)|\bB9:|\(F1\)|\bC1:|check L1:")


def test_package_source_carries_no_tracker_labels():
    found = []
    for path in sorted((DEV_DIR / "fivedrisk").glob("*.py")):
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            if TRACKER_LABEL.search(line):
                found.append(f"{path.name}:{number}")
    assert not found, found
