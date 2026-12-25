"""config_hash is a compatibility surface: a field added after 0.7 must not change the hash of a
policy that does not use it. The pinned digests were computed by the 0.7.3 tree (26b08ab) and
changed on purpose in 0.9.0, when the default command rules gained the docker, self-approval,
build-output and lease rules: a default rule is policy content."""

from __future__ import annotations

from fivedrisk.policy import Policy, load_policy

VALUE_MATCH_POLICY = (
    "floor:\n"
    "  - id: acct\n"
    "    band: RED\n"
    "    value_match: {field: account, kind: regex, values: [\"^99\"]}\n"
    "  - tool_name: Bash\n"
    "    command_contains: deploy\n"
    "    band: ORANGE\n"
)


def test_the_default_policy_hash_is_unchanged():
    assert Policy().content_hash() == "fea7bc4c08fea0a2"


def test_a_value_match_policy_hash_is_unchanged(tmp_path):
    path = tmp_path / "p.yaml"
    path.write_text(VALUE_MATCH_POLICY)
    assert load_policy(str(path)).content_hash() == "b258083a1ee52631"


def test_a_field_set_away_from_its_default_does_change_the_hash(tmp_path):
    path = tmp_path / "p.yaml"
    path.write_text(VALUE_MATCH_POLICY.replace("kind: regex, values: [\"^99\"]",
                                               "kind: in_context, values: [request]"))
    in_context = load_policy(str(path)).content_hash()
    path.write_text(VALUE_MATCH_POLICY.replace(
        "kind: regex, values: [\"^99\"]", "kind: in_context, values: [request], normalize: [case]"))
    assert load_policy(str(path)).content_hash() != in_context
