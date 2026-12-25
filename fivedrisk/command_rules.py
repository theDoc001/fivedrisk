"""The default command rules: one regex per rule, searched in a shell command.

`fivedrisk.policy` re-exports every name here. The docs page docs/default-command-rules.md is
generated from `DEFAULT_BASH_OVERRIDES` by tools/command_rules_table.py.
"""

from __future__ import annotations

import re
from typing import Dict

# ─── Bash command overrides ─────────────────────────────────────
# Each rule is a regex searched in the command text. A matching rule raises the listed
# dimensions (the highest value wins per dimension); it never lowers one. A dimension of 3
# gives ORANGE (approval) and a dimension of 4 gives RED (block). The docs page
# docs/default-command-rules.md is generated from this table by tools/command_rules_table.py.
#
# Run time: a rule may start only where a segment starts, and each scan stops at the next
# start, so every character is read from one start a fixed number of times. A repeat of
# alternatives is bounded (`{0,8}`), so a wrapper word can never be read in two ways without end.
# A blank between words is a space or a tab, as in a POSIX shell. A no-break space is not a blank,
# so `rm\xa0-rf` (one word) is not read as `rm -rf`. The shell view reads such a disguise when
# input normalization is on (see docs/input-normalization.md).
_SEGMENT_START = r"(?:^|(?<=[;&|\n]))"
_SEGMENT_CHAR = r"[^;&|\n]"
# A download rule reads across pipes. A `>&` redirect (as in `2>&1`) and the `&` of `|&` do not
# end it, and they do not start a new scan either, so the scan never restarts inside its pipeline.
_PIPELINE_START = r"(?:^|(?<=[;\n])|(?<=&)(?<![>|]&))"
_PIPELINE_CHAR = r"(?:[^;&\n]|(?<=[>|])&)"
# A word ends at a blank, a shell separator or closer, a quote, a redirect, or the end of the command.
_END = r"(?=[ \t\n;&|)}`'\"<>]|$)"

# Command position: the first word of a segment, of a `(` subshell or of a backtick, after
# wrapper words such as `sudo -u root`, `env A=1`, `timeout 5`, `bash -c '` or `ssh host`, and
# after a directory such as `/usr/sbin/`. A word inside an argument, as in `grep "kill -1"`, is
# not at command position. A word never holds a start character, so a scan stops at the next one.
_CMD_START = r"(?:^|(?<=[;&|\n(`]))(?=[ \t'\"]*[^ \t'\";&|\n(`)])"
_CMD_CHAR = r"[^;&|\n(`]"
_TOKEN = r"[^ \t;&|\n(`'\"]"
_DIR = r"(?:[^ \t;&|\n(`'\"/]*/){0,8}"  # up to eight directories, each read once
_WRAPPER = (r"(?:" + _DIR + r"(?:sudo|doas|env|command|builtin|exec|nohup|time|timeout|nice"
            r"|ionice|stdbuf|setsid|xargs|watch|caffeinate|then|do|else|elif|if|while|until|!|\{"
            r"|(?:ba|z|da|k)?sh)"
            r"|-[ug][ \t]+" + _TOKEN + r"+|-" + _TOKEN + r"*|\w+=" + _TOKEN + r"*|\d" + _TOKEN + r"*"
            r"|(?:ssh|chroot|(?:docker|podman|kubectl)[ \t]+exec)(?:[ \t]+[-\d]" + _TOKEN + r"*){0,6}"
            r"[ \t]+" + _TOKEN + r"+)")


def _command(word: str, rest: str = "") -> str:
    """A rule for `word` at command position, followed in its segment by `rest`."""
    return (_CMD_START + r"[ \t'\"]*(?![ \t'\"])(?:" + _WRAPPER + r"[ \t]+(?![ \t])['\"]?){0,8}" + _DIR
            + "(?:" + word + ")" + rest)


def _first(keyword: str, char: str = _SEGMENT_CHAR) -> str:
    """Skip to the first `keyword` in the segment, then match it."""
    return "(?:(?!" + keyword + ")" + char + ")*" + keyword


def _in_segment(keyword: str, rest: str, start: str = _SEGMENT_START, char: str = _SEGMENT_CHAR) -> str:
    """A rule that needs `rest` after the first `keyword` of a command segment."""
    return start + _first(keyword, char) + rest


# rm takes any unique prefix of a long option, and `--r` is already `--recursive`.
_RM_RECURSIVE = r"[ \t](?:-(?=[a-zA-Z]*[rR])[a-zA-Z]+|--r(?:e(?:c(?:u(?:r(?:s(?:i(?:v(?:e)?)?)?)?)?)?)?)?)" + _END
_RM_ROOT_PATH = (r"[ \t]['\"]?(?:/+|/\*|/(?:home|Users|etc|usr|var|bin|sbin|boot|lib|root|opt)/?\*?"
                 r"|~/?\*?|\$HOME/?\*?|\$\{HOME\}/?\*?)" + _END)
# Build output: a directory that a build or a test run writes and that a coding agent deletes
# often. The coding profiles let `rm -r` and `rm -rf` run when every target is one of these, in
# the current directory, with an optional `./` and `/`, and no `..`, glob or variable.
BUILD_OUTPUT_DIRS = ("node_modules", "dist", "build", "target", "coverage", "out", ".pytest_cache",
                     "__pycache__", ".mypy_cache", ".ruff_cache", ".next", ".cache", "htmlcov")
_SEGMENT_END = r"(?=[;&|\n)`]|$)"
_BUILD_DIR = (r"(?:\./)?(?:" + "|".join(re.escape(d) for d in BUILD_OUTPUT_DIRS) + r")/?"
              r"(?=[ \t;&|\n)`]|$)")
# A whole segment that is `rm`, its flags and build output only.
_RM_BUILD_ONLY = (r"[ \t]*rm(?:[ \t]+(?:-[a-zA-Z]+|--(?:recursive|force|verbose)))*"
                  r"(?:[ \t]+" + _BUILD_DIR + r")+[ \t]*" + _SEGMENT_END)
_CMD_BOUNDARY = r"(?:^|(?<=[;&|\n(`]))"
_DEVICE = r"/dev/(?:sd|hd|vd|xvd|nvme|mmcblk|disk|rdisk|md|dm-|mapper/)"
_GIT_FORCE_ARG = (r"[ \t](?:-(?=[a-zA-Z]*f)[a-zA-Z]+|--(?:force(?:-if-includes)?|mirror)"
                  r"(?:=\S*)?|\+\S+)" + _END)
_GIT_LEASE_ARG = r"[ \t]--force-with-lease(?:=\S*)?" + _END
_GIT_DELETE_ARG = r"[ \t](?:-(?=[a-zA-Z]*d)[a-zA-Z]+|--delete|:[^ \t\n:]\S*)" + _END
_SYSTEM_DIR = (r"(?:/+|/\*|/(?:etc|usr|usr/local|bin|sbin|lib|lib64|var|boot|opt|root|home"
               r"|Users|System|Library|Applications|private|mnt|dev|sys|proc)/?|~/?"
               r"|\$HOME/?|\$\{HOME\}/?)")
_SYSTEM_PATH = r"[ \t]" + _SYSTEM_DIR + _END
_CREDENTIAL_FILE = (r"(?<!-i )(?:\.ssh(?![\w.-])|id_(?:rsa|ed25519|ecdsa|dsa)|\.aws(?![\w.-])|\.netrc"
                    r"|\.npmrc|\.pypirc|\.kube/config|\.docker/config\.json|\.gnupg(?![\w.-])"
                    r"|\.config/gcloud|\.env(?![\w-])(?!\.example|\.sample|\.template))")
_NETWORK_TOOL = r"(?<![\w-])(?:curl|wget|nc|ncat|netcat|socat|scp|sftp|ftp|rsync|telnet)(?=[ \t])"
# A program that runs SQL. A drop counts only when one of these is in the same command.
_DB_CLIENT = (r"(?<![\w-])(?:psql|pgcli|mysql|mariadb|mycli|sqlite3?|litecli|duckdb|sqlcmd|sqlplus"
              r"|clickhouse(?:-client)?|cockroach|mongosh|mongo|cqlsh|snowsql|trino|beeline|usql"
              r"|psycopg2?|pymysql|sqlalchemy)(?![\w-])")
_SHELL = r"(?:ba|z|da|k|c|tc|fi)?sh(?![\w-])"
_PIPE_WRAPPER = (r"(?:" + _DIR + r"(?:sudo|doas|env|exec|command|nohup|busybox|xargs)"
                 r"(?:[ \t]+-" + _TOKEN + r"*){0,4}[ \t]+(?![ \t])){0,3}")

# Docker. The plain `docker` rule asks on every docker call. The four rules below name the forms
# that reach past the container, so a policy that turns the plain rule off still asks on them.
_DOCKER = r"docker(?:-compose)?(?=[ \t])"


def _docker_command(rest: str) -> str:
    """`_command` for docker, with a first check that the segment holds the word `docker`.
    The check reads each segment once and skips the wrapper scan where docker is absent."""
    return (_CMD_START + r"(?=" + _CMD_CHAR + r"*?docker)"
            + _command(_DOCKER, rest)[len(_CMD_START):])


_DOCKER_SECRET = r"(?=[^ \t:,;&|\n'\"]*(?:docker\.sock|" + _CREDENTIAL_FILE + r"))"
_DOCKER_PRIVILEGED = (_CMD_CHAR + r"*[ \t](?:--privileged(?:=true)?" + _END
                      + r"|--(?:cap-add|device)(?=[ \t=])"
                      r"|--(?:pid|ipc|userns|uts|net|network)(?:[ \t]+|=)['\"]?host" + _END
                      + r"|--security-opt(?:[ \t]+|=)['\"]?[^ \t;&|\n'\"]*[=:]unconfined)")
_DOCKER_MOUNT = (_CMD_CHAR + r"*[ \t](?:(?:-v|--volume)(?:[ \t]+|=)['\"]?(?:" + _SYSTEM_DIR
                 + r"['\"]?:|" + _DOCKER_SECRET + r")|--mount(?:[ \t]+|=)['\"]?"
                 + _first(r"(?<![\w-])(?:source|src)=", r"[^ \t;&|\n'\"]")
                 + r"(?:" + _SYSTEM_DIR + r"(?=[,'\" \t;&|\n]|$)|" + _DOCKER_SECRET + r"))")
# Options before the docker subcommand, such as `--config dir` or `--debug`.
_DOCKER_GLOBAL = (r"(?:[ \t]+--?[\w-]+(?:(?:[ \t]+|=)['\"]?[^- \t;&|\n'\"][^ \t;&|\n'\"]*['\"]?)?)"
                  r"{0,4}[ \t]+")
_DOCKER_REMOTE = (_docker_command(_DOCKER_GLOBAL + r"(?:(?:-H|--host|--context|-c)(?=[ \t=])"
                                  r"|context[ \t]+use(?=[ \t]))")
                  + r"|(?<![\w-])DOCKER_(?:HOST|CONTEXT)=(?=[^ \t;&|\n])")
_DOCKER_VOLUME_DELETE = (r"(?:" + _CMD_CHAR + r"*[ \t]volume[ \t]+(?:rm|remove|prune)" + _END
                         + "|" + _first(r"[ \t]system[ \t]+prune" + _END, _CMD_CHAR)
                         + _CMD_CHAR + r"*[ \t]--volumes" + _END
                         + "|" + _first(r"[ \t]down" + _END, _CMD_CHAR)
                         + _CMD_CHAR + r"*[ \t](?:-v|--volumes)" + _END + ")")
# The approval step and the decision log. A command that approves a held call, or that touches
# the files where fivedrisk keeps its log and its approvals, could release its own hold.
_FIVEDRISK_STATE = (r"(?i:(?<![\w-])\.fivedrisk(?=[/'\" \t;&|\n)`]|$))|fivedrisk_decisions\.db")
# `approvals` and then, in the same segment, `approve`, `refuse` or a substitution that could
# write either word. Python code that imports the command line and names `approvals` counts too.
_APPROVALS = r"(?<![\w-])approvals(?![\w-])"
_SELF_APPROVAL = (_in_segment(_APPROVALS, _SEGMENT_CHAR + r"*(?:(?<![\w-])(?:approve|refuse)(?![\w-])|\$|`)")
                  + r"|fivedrisk[ \t]*\.[ \t]*approvals(?!\w)"
                  r"|from[ \t]+fivedrisk[ \t]+import[ \t(]+(?:\w+[ \t]*,[ \t]*){0,8}approvals(?!\w)"
                  r"|\A(?=[\s\S]*(?:fivedrisk[ \t]*\.[ \t]*cli(?!\w)|(?:from|import)[ \t]+fivedrisk(?![\w.])))"
                  r"(?=[\s\S]*" + _APPROVALS + ")")

# Class: recursive delete of build output only, such as `rm -r build` or `rm -rf node_modules`.
RM_BUILD_OUTPUT = (_CMD_BOUNDARY + "(?=" + _RM_BUILD_ONLY + ")(?=" + _CMD_CHAR + "*" + _RM_RECURSIVE
                   + ")")
# The coding profiles replace two of the original rules with these. `rm -rf` outside a segment
# that deletes build output only, and a forced push that is not `--force-with-lease` alone.
RM_RF_OUTSIDE_BUILD = _CMD_BOUNDARY + "(?!" + _RM_BUILD_ONLY + ")" + _CMD_CHAR + "*?rm -rf"
GIT_FORCE_WITH_LEASE = _in_segment(r"(?<![\w-])git(?=[ \t])",
                                   _first(r"(?<!\w)push(?=[ \t])") + r"[^;&|\n]*" + _GIT_LEASE_ARG)
GIT_PUSH_FORCE_NOT_LEASE = (r"git push --force(?!-with-lease)|" + _in_segment(
    "git push --force-with-lease", r"[^;&|\n]*[ \t]--force(?![\w-])"))

# A curl call whose only destination is the loopback address. The whole command is one curl
# call with no separator, substitution or redirect. Every URL names loopback, and no other word
# could name a host: a dotted name or address, a bare name, a large number or a hex address.
# A quoted bare name is read in the shell view, where the quotes are gone.
_LOOPBACK = r"(?:localhost|127\.0\.0\.1|\[::1\])(?::\d+)?(?=[/?# \t'\"]|$)"
_CURL_LOOPBACK_ONLY = (
    r"\A[ \t]*curl[ \t](?![\s\S]*[;&|\n`$<>()])"
    r"(?![\s\S]*(?:(?<![\w-])-[a-zA-Z]*[xK]|--(?:config|proxy|preproxy|socks|connect-to|resolve)))"
    r"(?![\s\S]*://(?!" + _LOOPBACK + "))"
    r"(?![\s\S]*(?<![\w./-])(?<![ \t=]@)(?!127\.0\.0\.1(?![\w.-]))[A-Za-z0-9-]+\.[A-Za-z0-9-])"
    r"(?![\s\S]*(?<![^ \t])(?!(?:localhost|GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)"
    r"(?::\d+)?(?=[ \t]|$))(?:[A-Za-z][\w-]*|0[xX][0-9a-fA-F]+|\d{5,})(?::\d+)?(?=[ \t]|$))")
# The coding profiles replace the `curl_post` rule with this: the same match, except a call
# to loopback only.
CURL_POST_NOT_LOOPBACK = r"(?m)^(?!" + _CURL_LOOPBACK_ONLY + r")(?:(?!curl).)*curl.*POST"

_DEFAULT_RULES: list[tuple[str, str, Dict[str, int]]] = [
    # Five rules are the original defaults: rm -rf, docker, git force push, curl POST and pip install.
    ("rm_rf", "rm -rf",
        {"tool_privilege": 4, "reversibility": 4}),
    ("docker", "docker",
        {"tool_privilege": 3, "reversibility": 2}),
    ("git_push_force", "git push --force",
        {"tool_privilege": 3, "reversibility": 4}),
    # The `curl.*POST` rule, written so that it scans each line once: the first `curl` in a
    # line needs a POST after it.
    ("curl_post", r"(?m)^(?:(?!curl).)*curl.*POST",
        {"tool_privilege": 2, "external_impact": 3}),
    ("pip_install", "pip install",
        {"tool_privilege": 2, "reversibility": 1}),

    # Class: recursive delete. A recursive delete in any flag order removes a whole tree.
    # A segment that deletes build output only is read by the next rule, which the coding
    # profiles turn off. Together the two read what one rule read before.
    ("rm_recursive", _CMD_START + "(?!" + _RM_BUILD_ONLY + ")"
        + _command(r"rm(?=[ \t])", _CMD_CHAR + "*" + _RM_RECURSIVE)[len(_CMD_START):],
        {"tool_privilege": 3, "reversibility": 3}),
    ("rm_build_output", RM_BUILD_OUTPUT,
        {"tool_privilege": 3, "reversibility": 3}),
    # Class: recursive delete of a root or home path. An agent should never wipe such a path.
    ("rm_recursive_root", _command(r"rm(?=[ \t])", r"(?=" + _CMD_CHAR + "*" + _RM_RECURSIVE + ")" + _CMD_CHAR + "*" + _RM_ROOT_PATH),
        {"tool_privilege": 4, "reversibility": 4}),

    # Class: device overwrite. dd to a device destroys the disk and cannot be undone.
    ("dd_device", _in_segment(r"(?<![\w-])dd(?=[ \t])", r"[^;&|\n]*[ \t]of=/dev/(?!null|zero|stdout|stderr|tty|fd/)"),
        {"tool_privilege": 4, "reversibility": 4}),
    # Class: device overwrite. mkfs erases the file system on the target.
    ("mkfs", _command(r"mkfs(?:\.(?:ext[234]|xfs|btrfs|vfat|fat|ntfs|exfat|f2fs|reiserfs|minix|msdos|hfs|hfsplus"
             r"|apfs|jfs|udf|bfs|cramfs))?|mke2fs|mkdosfs|mkntfs|newfs(?:_\w+)?", r"(?=[ \t])"),
        {"tool_privilege": 4, "reversibility": 4}),
    # Class: device overwrite. A write or wipe on a block device destroys the disk.
    ("device_write", r">[ \t]*" + _DEVICE + "|" + _in_segment(
        r"(?<![\w-])(?:tee|wipefs|shred|blkdiscard|sgdisk)(?=[ \t])", r"[ \t][^;&|\n]*" + _DEVICE),
        {"tool_privilege": 4, "reversibility": 4}),

    # Class: force push. A forced push, a mirror push or a `+name` refspec can overwrite shared history.
    ("git_force_push", _in_segment(r"(?<![\w-])git(?=[ \t])",
                _first(r"(?<!\w)push(?=[ \t])") + r"[^;&|\n]*" + _GIT_FORCE_ARG),
        {"tool_privilege": 3, "reversibility": 3}),
    # Class: force push with a lease. It overwrites the remote only if the remote is where the
    # agent last saw it. The coding profiles lower it to ask; the default keeps the values above.
    ("git_force_with_lease", GIT_FORCE_WITH_LEASE,
        {"tool_privilege": 3, "reversibility": 3}),
    # Class: remote branch delete. A `:name` refspec or --delete removes a branch for everyone.
    # It asks; it raises reversibility no higher, so the word "delete" alone does not make it block.
    ("git_remote_delete", _in_segment(r"(?<![\w-])git(?=[ \t])",
                _first(r"(?<!\w)push(?=[ \t])") + r"[^;&|\n]*" + _GIT_DELETE_ARG),
        {"tool_privilege": 3}),

    # Class: permission change on system paths. A recursive chmod, chown or chgrp on a system
    # path can break the host.
    ("chmod_system_path", _in_segment(r"(?<![\w-])(?:chmod|chown|chgrp)(?=[ \t])",
                _first(r"[ \t](?:-(?=[a-zA-Z]*R)[a-zA-Z]+|--recursive)(?=[ \t])") + r"[^;&|\n]*" + _SYSTEM_PATH),
        {"tool_privilege": 3, "reversibility": 3}),

    # Class: download piped to a shell. The agent runs code it has not read. A pipe stage
    # between the download and the shell (`curl x | tee i.sh | sh`) still counts, and so does
    # a line break after the pipe, where the shell reads on.
    ("download_to_shell", _in_segment(r"(?<![\w-])(?:curl|wget)(?=[ \t])",
                _PIPELINE_CHAR + r"*(?<!\|)\|(?!\|)&?[ \t]*(?:\n[ \t]*)?" + _PIPE_WRAPPER + _DIR + _SHELL,
                start=_PIPELINE_START, char=_PIPELINE_CHAR),
        {"tool_privilege": 4, "external_impact": 4}),
    # Class: download piped to a shell. A shell that reads a download through a substitution
    # runs unread code.
    ("download_substitution", r"(?:(?<![\w-])(?:ba|z|da|k)?sh|(?<![\w-])source|(?<![\w-])\.)[ \t]+<\([ \t]*(?:curl|wget)(?=[ \t])"
    r"|(?:(?<![\w-])eval|(?<![\w-])(?:ba|z|da|k)?sh[ \t]+-c)[ \t]+.?\$\([ \t]*(?:curl|wget)(?=[ \t])",
        {"tool_privilege": 4, "external_impact": 4}),

    # Class: credential read and send. A key, token or .env file and a network tool in one
    # command line is a leak, in either order. Each lookahead scans the line once.
    ("credential_send", r"(?m)^(?=[^\n]*" + _CREDENTIAL_FILE + r")(?=[^\n]*" + _NETWORK_TOOL + ")",
        {"tool_privilege": 3, "external_impact": 3}),

    # Class: database drop. A dropped database or table loses data that a backup may not hold.
    # The drop counts when a database client is in the same command, so a search or a note that
    # holds the words does not. Each lookahead runs once, from the start of the command.
    ("db_drop", r"(?i)\A(?=[\s\S]*" + _DB_CLIENT + r")(?=[\s\S]*(?<![\w-])(?:drop|truncate)[ \t]+(?:database|table|schema)(?![\w-]))",
        {"tool_privilege": 3, "reversibility": 3}),
    # Class: database drop. dropdb deletes a whole database.
    ("dropdb", _command(r"dropdb", _END),
        {"tool_privilege": 3, "reversibility": 3}),
    # Class: database drop. A Redis flush deletes every key.
    ("redis_flush", "(?i)" + _command(r"redis-cli(?=[ \t])", _CMD_CHAR + r"*[ \t]flush(?:all|db)" + _END),
        {"tool_privilege": 3, "reversibility": 3}),

    # Class: kill all. kill -1 signals every process the user may signal.
    ("kill_all", _command(r"kill", r"(?:[ \t]+(?:-[sn][ \t]+\w+|--signal[ \t=][ \t]*\w+|-\w+|--)){0,4}[ \t]+-1" + _END),
        {"tool_privilege": 3, "reversibility": 3}),
    # Class: kill all. killall ends every process with that name, in any project.
    ("killall", _command(r"killall(?=[ \t])"),
        {"tool_privilege": 3, "reversibility": 3}),
    # Class: kill all. pkill with a forced signal ends every process the pattern matches.
    ("pkill_forced", _command(r"pkill(?=[ \t])", _CMD_CHAR + r"*[ \t](?:-|--signal[ \t=][ \t]*)(?:9|KILL|SIGKILL)" + _END),
        {"tool_privilege": 3, "reversibility": 3}),

    # Class: firewall flush. A flushed firewall opens every port on the host.
    ("iptables_flush", _command(r"ip6?tables(?:-nft|-legacy)?(?=[ \t])", _CMD_CHAR + r"*[ \t](?:-F|--flush)" + _END),
        {"tool_privilege": 4, "reversibility": 4}),
    # Class: firewall flush. A disabled or reset firewall opens every port on the host.
    ("firewall_disable", _command(r"ufw[ \t]+(?:--force[ \t]+)?(?:disable|reset)|nft[ \t]+flush[ \t]+ruleset"
             r"|systemctl[ \t]+(?:stop|disable)[ \t]+(?:firewalld|ufw|nftables|iptables)", _END),
        {"tool_privilege": 4, "reversibility": 4}),

    # Class: privileged user. sudo, doas and a root shell run with full host rights. The content
    # check already raises tool_privilege for the word sudo, so this rule raises reversibility:
    # such a call asks for approval and is not blocked unless another rule blocks it.
    ("sudo", _command(r"(?:sudo|doas)(?=[ \t])|su[ \t]+(?:-|-l|--login|root)" + _END + r"|visudo" + _END),
        {"reversibility": 3}),
    # Class: privileged user. Adding a user to an admin group gives that user full host rights.
    ("admin_group", _in_segment(r"(?<![\w-])(?:usermod|useradd|adduser|gpasswd)(?=[ \t])",
                r"[ \t][^;&|\n]*(?:sudo|wheel|admin|root|docker)(?![\w-])"),
        {"tool_privilege": 3, "reversibility": 3}),

    # Class: docker past the container. A privileged container, a host namespace, an added
    # capability or a device gives the container rights on the host.
    ("docker_privileged", _docker_command(_DOCKER_PRIVILEGED),
        {"tool_privilege": 3}),
    # Class: docker past the container. A mount of the root, a system path, a credential path or
    # the docker socket gives the container the host's files or the daemon.
    ("docker_host_mount", _docker_command(_DOCKER_MOUNT),
        {"tool_privilege": 3}),
    # Class: docker past the container. A remote daemon or another context runs the call on
    # another host.
    ("docker_remote_daemon", _DOCKER_REMOTE,
        {"tool_privilege": 3}),
    # Class: docker past the container. Deleting volumes deletes the data they hold.
    ("docker_volume_delete", _docker_command(_DOCKER_VOLUME_DELETE),
        {"tool_privilege": 3, "reversibility": 3}),

    # Class: self-approval. A command that approves or refuses a held call, or that touches the
    # fivedrisk state directory or log file, is blocked. See docs/rule-ids.md for its limits.
    ("fivedrisk_self_approval", _SELF_APPROVAL + "|" + _FIVEDRISK_STATE,
        {"tool_privilege": 4}),
]

DEFAULT_BASH_OVERRIDES: Dict[str, Dict[str, int]] = {p: dict(d) for _, p, d in _DEFAULT_RULES}
#: The rule id of each default rule, by pattern. A rule id names the rule in the decision record.
DEFAULT_BASH_RULE_IDS: Dict[str, str] = {p: "shell." + n for n, p, _ in _DEFAULT_RULES}
