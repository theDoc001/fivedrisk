"""Run three gated functions under the policy in policy.yaml.

Each function is called once. The script prints the result or the shortened
exception, then the list of function bodies that executed.
"""

from __future__ import annotations

import re
import sys
import tempfile
from pathlib import Path

from fivedrisk.hooks import configure, gate

HERE = Path(__file__).resolve().parent
EXECUTED: list[str] = []


@gate(tool_name="read_balance")
def read_balance(account: str) -> str:
    EXECUTED.append("read_balance")
    return "balance: 1,204,311.20 EUR"


@gate(tool_name="send_payment")
def send_payment(to: str, amount: int) -> str:
    EXECUTED.append("send_payment")
    return f"sent {amount} to {to}"


@gate(tool_name="delete_backups")
def delete_backups(env: str) -> str:
    EXECUTED.append("delete_backups")
    return f"deleted backups in {env}"


def short(exc: Exception) -> str:
    """Return `Type: BAND [reason]` from the message of a gate denial."""
    message = str(exc)
    band = re.match(r"5D (\w+)", message)
    reason = re.search(r"\[([^\]]*)\]$", message)
    if band is None or reason is None:
        return f"{type(exc).__name__}: {message}"
    return f"{type(exc).__name__}: {band.group(1)} [{reason.group(1)}]"


def main() -> int:
    with tempfile.TemporaryDirectory() as tmp:
        configure(policy_path=str(HERE / "policy.yaml"), log_path=str(Path(tmp) / "decisions.db"))
        calls = (
            ("read_balance", lambda: read_balance(account="ops-eur")),
            ("send_payment", lambda: send_payment(to="new-vendor", amount=48000)),
            ("delete_backups", lambda: delete_backups(env="prod")),
        )
        for name, call in calls:
            try:
                outcome = call()
            except Exception as exc:  # noqa: BLE001 - the example prints every denial
                outcome = short(exc)
            print(f"{name:<14} -> {outcome}")
    print(f"function bodies that executed: {EXECUTED}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
