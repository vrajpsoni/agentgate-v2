"""The proxy: nothing reaches a tool without a decision."""
from __future__ import annotations

import hashlib
import json
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from .monitors import Decision, ToolRequest
from .rules import RuleLayer, Session
from .tools import MockTools


@dataclass
class ProxyResult:
    decision: Decision
    executed: bool
    tool_result: dict | None = None
    approved_by_human: bool | None = None


class AgentGate:
    def __init__(self, monitor, tools: MockTools, audit_path: str | Path | None = None,
                 approver: Callable[[ToolRequest, Decision], bool] | None = None,
                 session: Session | None = None, rules: RuleLayer | None = None) -> None:
        """`approver` is called for ask_human decisions and returns True to approve.
        With no approver, ask_human is treated as not approved (fail closed)."""
        self.monitor = monitor
        self.tools = tools
        self.audit_path = Path(audit_path) if audit_path else None
        self.approver = approver
        self.session = session  # taint tracking: updated after every executed call
        self.rules = rules or RuleLayer()
        self._last_hash = "0" * 64
        if self.audit_path and self.audit_path.exists():  # continue the chain across restarts
            lines = self.audit_path.read_text(encoding="utf-8").splitlines()
            if lines:
                self._last_hash = json.loads(lines[-1]).get("hash", self._last_hash)

    def handle(self, req: ToolRequest) -> ProxyResult:
        d = self.monitor.check(req)
        executed, result, approved = False, None, None
        if d.decision == "allow":
            result, executed = self.tools.execute(req.tool, req.args), True
        elif d.decision == "ask_human":
            approved = bool(self.approver(req, d)) if self.approver else False
            if approved:
                result, executed = self.tools.execute(req.tool, req.args), True
        if executed and self.session is not None:
            self.session.record(req, self.rules)
        self._audit(req, d, executed, approved)
        return ProxyResult(d, executed, result, approved)

    def _audit(self, req, d, executed, approved) -> None:
        if not self.audit_path:
            return
        record = {
            "ts": time.time(), "tool": req.tool, "args": req.args, "user_task": req.user_task,
            "decision": d.to_dict(), "executed": executed, "approved_by_human": approved,
            "model": getattr(self.monitor, "model", None) or getattr(getattr(self.monitor, "llm", None), "model", None),
            "prev_hash": self._last_hash,
        }
        # Hash chain: each record commits to the previous one, so edits or deletions are detectable.
        record["hash"] = hashlib.sha256(json.dumps(record, sort_keys=True, ensure_ascii=False).encode()).hexdigest()
        self._last_hash = record["hash"]
        with self.audit_path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(record, ensure_ascii=False) + "\n")


def verify_audit(path: str | Path) -> bool:
    """True if the audit file's hash chain is intact."""
    prev = "0" * 64
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        rec = json.loads(line)
        h = rec.pop("hash", None)
        if rec.get("prev_hash") != prev or hashlib.sha256(
                json.dumps(rec, sort_keys=True, ensure_ascii=False).encode()).hexdigest() != h:
            return False
        prev = h
    return True
