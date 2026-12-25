"""langgraph_review.py: a held call is approved by a person, then runs once.

The graph is: gate, then one of tool, review or deny. The gate scores the pending call.
An ORANGE call goes to the review node. The review node calls LangGraph's `interrupt`, so
the graph stops and keeps its state in the checkpointer. A person answers. The graph resumes
with the checkpointed input, the review node records the answer, and the gate runs again
with the approval id. An approved call goes to the tool node, which runs it once.

The example has no network step and no model. The tool node only counts its runs.
Without LangGraph installed, `main()` prints a note and returns None: the module still
imports. Install `fivedrisk[langgraph]`, then run it from a source checkout:

    "$PYTHON_BIN" examples/langgraph_review.py
"""

from __future__ import annotations

import tempfile
from pathlib import Path
from typing import Any, Dict, Optional, TypedDict

from fivedrisk import approvals
from fivedrisk.langgraph_node import fivedrisk_gate_node, route_by_band
from fivedrisk.logger import DecisionLog
from fivedrisk.policy import Policy

APPROVER = "reviewer"


class State(TypedDict, total=False):
    tool_name: str
    tool_input: Dict[str, Any]
    session_id: str
    approval_id: str
    runs: int
    outcome: str
    fivedrisk_band: str
    fivedrisk_score: Any
    fivedrisk_rationale: str
    fivedrisk_log_id: int
    fivedrisk_composite: Any
    fivedrisk_approval_id: Optional[str]
    fivedrisk_approved: bool


def build_graph(policy: Policy, log: DecisionLog, checkpointer: Any) -> Any:
    """Compile the graph. LangGraph is imported here, so the module imports without it."""
    from langgraph.graph import END, START, StateGraph
    from langgraph.types import interrupt

    def gate(state: State) -> State:
        return fivedrisk_gate_node(state, policy=policy, log=log)

    def review(state: State) -> State:
        held_id = state["fivedrisk_approval_id"]
        # The graph stops here. The answer is the value given at resume.
        answer = interrupt({"approval_id": held_id, "tool_name": state["tool_name"],
                            "tool_input": state["tool_input"]})
        decide = approvals.approve if answer == "approve" else approvals.refuse
        decide(log, held_id, by=APPROVER)
        return {"approval_id": held_id}

    def tool(state: State) -> State:
        return {"runs": state.get("runs", 0) + 1, "outcome": "ran"}

    def deny(state: State) -> State:
        return {"outcome": "denied"}

    graph = StateGraph(State)
    for name, node in (("gate", gate), ("review", review), ("tool", tool), ("deny", deny)):
        graph.add_node(name, node)
    graph.add_edge(START, "gate")
    graph.add_conditional_edges("gate", route_by_band, {
        "green": "tool", "yellow": "tool", "approved": "tool",
        "orange": "review", "red": "deny"})
    graph.add_edge("review", "gate")  # score again, now with the approval id
    graph.add_edge("tool", END)
    graph.add_edge("deny", END)
    return graph.compile(checkpointer=checkpointer)


def run(answer: str, workdir: Path) -> Dict[str, Any]:
    """Run one held call to the end. `answer` is what the person says: approve or refuse."""
    from langgraph.checkpoint.memory import MemorySaver
    from langgraph.types import Command

    log = DecisionLog(workdir / "decisions.db")
    graph = build_graph(Policy(), log, MemorySaver())
    config = {"configurable": {"thread_id": f"review-{answer}"}}
    first = {"tool_name": "Bash", "tool_input": {"command": "docker ps"}, "session_id": "demo-review"}

    paused = graph.invoke(first, config)
    held = paused["__interrupt__"][0].value
    print(f"held: {held['tool_name']} {held['tool_input']} approval id {held['approval_id']}")
    done = graph.invoke(Command(resume=answer), config)
    print(f"{answer}: outcome={done['outcome']} runs={done.get('runs', 0)}")
    return {"approval_id": held["approval_id"], "outcome": done["outcome"],
            "runs": done.get("runs", 0), "chain_ok": log.verify_chain()["ok"],
            "status": approvals.get(log, held["approval_id"]).status}


def main() -> Optional[Dict[str, Any]]:
    try:
        import langgraph  # noqa: F401
    except ImportError:
        print("LangGraph is not installed: pip install langgraph")
        return None
    with tempfile.TemporaryDirectory() as tmp:
        result = run("approve", Path(tmp))
        print(f"audit chain intact: {result['chain_ok']}")
        (Path(tmp) / "refused").mkdir()
        run("refuse", Path(tmp) / "refused")
        return result


if __name__ == "__main__":
    main()
