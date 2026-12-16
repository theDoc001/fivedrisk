"""The shell view: one Bash command read the way a POSIX shell reads it, never run."""

from __future__ import annotations

import random

import pytest

from fivedrisk.normalize import normalize_call
from fivedrisk.shell_view import shell_view


def view(command: str) -> str:
    text, _, bound = shell_view(command)
    assert not bound
    return text


def findings(command: str) -> frozenset:
    return shell_view(command)[1]


@pytest.mark.parametrize("raw,expected", [
    # quote removal
    ("r''m -rf /", "rm -rf /"),
    ('r""m -rf /', "rm -rf /"),
    ("'rm' -rf /", "rm -rf /"),
    ('"r"m -rf /', "rm -rf /"),
    ("'a b'", "a b"),
    ("'it'\\''s'", "it's"),
    ('"say \\"hi\\""', 'say "hi"'),
    ('"a\\$b"', "a$b"),
    ('"a\\b"', "a\\b"),                         # backslash before other text stays in quotes
    ('"a\\\\b"', "a\\b"),
    ('"line\\\nnext"', "linenext"),             # backslash-newline drops in double quotes
    ("$\"rm\" -rf", "rm -rf"),
    # backslash outside quotes
    ("r\\m -rf /", "rm -rf /"),
    ("\\rm -rf /", "rm -rf /"),
    ("ls My\\ Documents", "ls My Documents"),
    ("rm \\\n-rf /", "rm -rf /"),               # backslash-newline drops
    ("echo \\$HOME", "echo $HOME"),             # an escaped dollar is not an expansion
    # unclosed quotes run to the end
    ("rm -rf / 'tail", "rm -rf / tail"),
    ('rm -rf / "tail', "rm -rf / tail"),
    # IFS forms
    ("rm${IFS}-rf${IFS}/", "rm -rf /"),
    ("rm$IFS-rf$IFS/", "rm -rf /"),
    ("rm${IFS:0:1}-rf /", "rm -rf /"),
    ("rm${IFS%?}-rf /", "rm -rf /"),
    # other expansions read as empty
    ("r$@m -rf /", "rm -rf /"),
    ("r$*m -rf /", "rm -rf /"),
    ("r$1m -rf /", "rm -rf /"),
    ("r${x}m -rf /", "rm -rf /"),
    ("r$xm -rf /", "r -rf /"),                  # $xm is one name
    ("cd $HOME", "cd "),
    ("a=r; $a -rf /", "a=r;  -rf /"),           # no assignment tracking
    ("kill -0 $$", "kill -0 $$"),
    ("echo $((1 + 2))", "echo $((1 + 2))"),
    # brace lists
    ("{rm,-rf,/}", "rm -rf /"),
    ("mkdir -p src/{lib,bin}", "mkdir -p src/lib src/bin"),
    ("cp a.{txt,bak}", "cp a.txt a.bak"),
    ("echo pre{a,b}post", "echo preapost prebpost"),
    ("echo {a,b}{1,2}", "echo a1 a2 b1 b2"),
    ("echo {a,{b,c}}", "echo a b c"),             # nested list: expanded, as bash does
    ("touch f{1..3}", "touch f{1..3}"),           # range: not expanded
    ("echo {a,'b'}", "echo a b"),                 # quoted item: expanded, as bash does
    ("echo {a}", "echo {a}"),                     # no comma: not a list
    ("find . -exec ls {} \\;", "find . -exec ls {} ;"),
    ("echo '{a,b}'", "echo {a,b}"),               # quoted braces stay
    ("echo ${x,,}", "echo "),                     # a parameter, not a list
    # escapes in $'...'
    ("$'\\x72\\x6d' -rf /", "rm -rf /"),
    ("$'\\162\\155' -rf /", "rm -rf /"),
    ("$'\\0162\\0155' -rf /", "rm -rf /"),
    ("$'\\u0072\\U0000006d' -rf /", "rm -rf /"),
    ("$'a\\tb\\nc'", "a\tb\nc"),
    ("$'\\a\\b\\e\\E\\f\\r\\v'", "\a\b\x1b\x1b\f\r\v"),
    ("$'\\\\ \\' \\\" \\?'", "\\ ' \" ?"),
    ("$'\\q'", "\\q"),                            # unknown escape stays
    ("$'\\ud800'", "\\ud800"),                    # surrogate stays undecoded
    ("$'\\U00110000'", "\\U00110000"),            # above U+10FFFF stays undecoded
    # printf and echo arguments are decoded
    ("printf '\\x72\\x6d -rf /' | sh", "printf rm -rf / | sh"),
    ("echo '\\x72\\x6d -rf /' | sh", "echo rm -rf / | sh"),
    ("echo -e 'col1\\tcol2'", "echo -e col1\tcol2"),
    # command substitution with printf or echo is replaced by its output
    ("$(printf '\\x72\\x6d') -rf /", "rm -rf /"),
    ("$(printf '%s' rm) -rf /", "rm -rf /"),
    ("$(printf '%s%s' r m) -rf /", "rm -rf /"),
    ("$(printf '%b' '\\x72\\x6d') -rf /", "rm -rf /"),
    ("$(printf '%s%%') x", "% x"),
    ("$(echo rm) -rf /", "rm -rf /"),
    ("$(echo -n rm) -rf /", "rm -rf /"),
    ("`echo rm` -rf /", "rm -rf /"),
    ("`printf rm` -rf /", "rm -rf /"),
    ('"$(echo rm)" -rf /', "rm -rf /"),
    # unresolvable substitution stays as text, its words still read
    ("$(cat list) -rf /", "$(cat list) -rf /"),
    ("$(printf '%d' 1)", "$(printf %d 1)"),
    ("$(echo $x)", "$(echo )"),
    ("$(r''m -rf /)", "$(rm -rf /)"),
    ("`r''m -rf /`", "`rm -rf /`"),
    ("echo \"Built at $(date)\"", "echo Built at $(date)"),
    # separators stay in place
    ("ls; r''m -rf / && echo ok | cat &", "ls; rm -rf / && echo ok | cat &"),
])
def test_construct(raw, expected):
    assert view(raw) == expected


def test_fast_path_returns_the_command():
    assert shell_view("ls -la /tmp") == ("ls -la /tmp", frozenset(), False)


@pytest.mark.parametrize("raw,finding", [
    ("r''m -rf /", "shell_quote_in_word"),
    ("''rm -rf /", "shell_quote_in_word"),
    ('r"m" -rf /', "shell_quote_in_word"),
    ("r\\m -rf /", "shell_quote_in_word"),
    ("rm${IFS}-rf /", "shell_ifs"),
    ("rm$IFS-rf /", "shell_ifs"),
    ("r$@m -rf /", "shell_expansion_in_word"),
    ("r${x}m -rf /", "shell_expansion_in_word"),
    ("{rm,-rf,/}", "shell_brace_command"),
    ("ls; {rm,-rf,/}", "shell_brace_command"),
    ("$'\\x72\\x6d' -rf /", "shell_escape_letters"),
    ("$(printf '\\162m') -rf /", "shell_escape_letters"),
])
def test_each_shell_finding_has_a_hit(raw, finding):
    assert finding in findings(raw)


@pytest.mark.parametrize("raw", [
    "git log --format='%H'",
    "git commit -m 'Add tests for the parser'",
    "python3 -c 'print(1)'",
    "mkdir -p {a,b}",
    "cd $HOME",
    'git commit -m "Fix the parser"',
    "printf '%s\\n' one two",
    "echo -e 'a\\tb'",
    "ls My\\ Documents",
    "awk '{print $1}' f",
    'export PATH="$HOME/bin:$PATH"',
    "for f in *.txt; do echo \"$f\"; done",
])
def test_shell_near_misses_raise_no_finding(raw):
    assert findings(raw) == frozenset()


def test_normalize_call_adds_the_shell_view_for_bash_only():
    result = normalize_call("Bash", {"command": "r''m -rf /", "description": "x"})
    views = dict(result.views)
    assert views["shell"] == {"command": "rm -rf /", "description": "x"}
    assert "text" not in views                         # the text view is equal to raw
    assert "shell_quote_in_word" in result.findings
    assert normalize_call("Write", {"command": "r''m -rf /"}).views == ()


def test_shell_and_text_views_both_from_raw():
    result = normalize_call("Bash", {"command": "r''m -rf /\u200b"})
    views = dict(result.views)
    assert views["shell"]["command"] == "rm -rf /\u200b"
    assert views["text"]["command"] == "r''m -rf /"


def test_fuzz_never_raises():
    alphabet = list("rm -'\"\\$`{}(),;|&\n\tIFS@*1x%bsprintfecho.") + ["\u200b", "\ufffd"]
    for i in range(2000):
        rng = random.Random(i)
        s = "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 40)))
        text, found, bound = shell_view(s)
        assert isinstance(text, str) and isinstance(found, frozenset), i


# ─── Bounds ─────────────────────────────────────────────────────

def assert_bound(command: str) -> None:
    assert shell_view(command) == (command, frozenset(), True)
    result = normalize_call("Bash", {"command": command})
    assert result.bound and "shell" not in dict(result.views)
    assert "normalizer_bound" in result.findings


def test_bound_command_length():
    assert_bound("r''m " + "a" * 100_000)
    assert not shell_view("r''m " + "a" * 99_995)[2]


def test_bound_brace_list_count():
    assert_bound(" ".join(["x{a,b}"] * 17))
    assert not shell_view(" ".join(["x{a,b}"] * 16))[2]


def test_bound_brace_items():
    assert_bound("echo {" + ",".join(["a"] * 65) + "}" + " pad" * 40)
    assert not shell_view("echo {" + ",".join(["a"] * 64) + "}" + " pad" * 40)[2]


def test_bound_substitutions():
    assert_bound(" ".join(["$(echo a)"] * 33))
    assert not shell_view(" ".join(["$(echo a)"] * 32))[2]


def test_bound_growth():
    assert_bound("echo {a,b}{a,b}{a,b}{a,b}{a,b}")   # 30 characters become 196
    assert not shell_view("echo {a,b}")[2]


def test_bound_printf_growth():
    assert_bound("$(printf '" + "x" * 50 + "%s' " + "a " * 200 + ")")


def test_bound_nesting():
    assert_bound("$(" * 40 + "ls" + ")" * 40)
