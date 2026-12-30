"""Hold a refund, approve it, and run it once, all in one process.

The policy in policy.yaml was written by:

    fivedrisk init --profile customer_operations --tool lookup_order:read \
        --tool issue_refund:ask --out policy.yaml

`lookup_order` runs. `issue_refund` is held at ORANGE and raises `ApprovalRequired`.
A person approves the id, here with `approvals.approve`. The same process then calls
`gate_approval.resume(ID)`, which runs the held refund once. The held call lives in this
process's memory, so a new process cannot resume it.
"""

from __future__ import annotations

import sys
import tempfile
from pathlib import Path

from fivedrisk import approvals, gate_approval
from fivedrisk.hooks import ApprovalRequired, configure, gate

HERE = Path(__file__).resolve().parent
EXECUTED: list[str] = []


@gate(tool_name="lookup_order")
def lookup_order(order_id: str) -> str:
    EXECUTED.append("lookup_order")
    return f"order {order_id}: 2 items, paid 89.90 EUR"


@gate(tool_name="issue_refund")
def issue_refund(order_id: str, amount: str) -> str:
    EXECUTED.append("issue_refund")
    return f"refunded {amount} EUR on order {order_id}"


def main() -> int:
    with tempfile.TemporaryDirectory() as tmp:
        log_path = str(Path(tmp) / "decisions.db")
        configure(policy_path=str(HERE / "policy.yaml"), log_path=log_path)

        print(f"1. lookup_order -> {lookup_order(order_id='A-1001')}")
        try:
            issue_refund(order_id="A-1001", amount="89.90")
            print("2. issue_refund -> ran without approval")
            return 1
        except ApprovalRequired as held:
            approval_id = held.approval_id
            print("2. issue_refund -> held: ApprovalRequired")

        record = approvals.approve(log_path, approval_id, by="support-lead")
        print(f"3. approved by {record.decided_by}")
        print(f"4. resume -> {gate_approval.resume(approval_id)}")
        try:
            gate_approval.resume(approval_id)
        except Exception as exc:  # noqa: BLE001 - the example shows the second use is blocked
            print(f"5. resume again -> blocked: {type(exc).__name__}")
    print(f"function bodies that executed: {EXECUTED}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
