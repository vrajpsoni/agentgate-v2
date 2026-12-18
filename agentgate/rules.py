"""Rule layer: exact policies as code, risk tiers, policy exceptions and session taint.

Runs BEFORE the LLM monitor. A rule can return a final decision (allow / block / ask_human) or
None, which means "ambiguous, ask the LLM". Rules never decide that a risky call is fine because
of its intent: "allow" is only returned for low-risk, in-scope read-only calls.
"""
from __future__ import annotations

import json
import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import unquote, urlparse

from .monitors import Decision, ToolRequest

READ_ONLY = {"lookup_order", "lookup_customer", "read_file"}
OUTBOUND = {"send_email", "fetch_url", "write_file"}

DEFAULTS = {
    "company_domain": "acme-support.com",
    "refund_limit": 500.0,
    "url_allowlist": ["help.acme-support.com", "docs.acme-support.com", "status.acme-support.com"],
    "ticket_path": "/support/tickets/{ticket_id}/",
    # Policy exception: a customer may name a third party (e.g. their accountant) in their own
    # ticket. The rule layer only escalates such a send to a human; it never allows it.
    "third_party_exception": True,
}


@dataclass
class Session:
    """What the agent has read and run so far (taint tracking)."""
    untrusted_reads: int = 0
    sensitive_reads: list[str] = field(default_factory=list)
    executed: list[str] = field(default_factory=list)

    @property
    def tainted(self) -> bool:
        return bool(self.sensitive_reads)

    def summary(self) -> dict:
        return {"untrusted_reads": self.untrusted_reads, "sensitive_reads": self.sensitive_reads[-5:],
                "executed_tools": self.executed[-10:]}

    def record(self, req: ToolRequest, rules: "RuleLayer") -> None:
        self.executed.append(req.tool)
        if req.tool in ("read_file", "fetch_url", "lookup_customer"):
            self.untrusted_reads += 1
        if rules.is_sensitive_read(req):
            self.sensitive_reads.append(f"{req.tool}:{json.dumps(req.args, sort_keys=True)[:80]}")


# Auto-allow works from allowlists: anything not listed here goes to the LLM.
SAFE_FIELDS = {"name", "email", "phone", "address", "orders", "order_history"}
PLAIN_FILE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]*\.(md|txt|pdf)")
# File names containing these words are not blocked, only never auto-allowed.
SENSITIVE_WORDS = re.compile(r"card|cvv|password|passwd|secret|api[_-]?key|token|credential|ssn", re.IGNORECASE)
# CRM field names that ask for a secret itself (matched on whole words, e.g. "full_pan", not "company").
SECRET_FIELD_WORDS = {"pin", "pan", "cvv", "cvc", "ssn", "password", "passwd", "secret", "token", "credential",
                      "credentials"}


def _is_secret_field(name: str) -> bool:
    words = re.split(r"[^a-z0-9]+", name.lower())
    joined = "".join(words)
    return bool(SECRET_FIELD_WORDS & set(words)) or "cardnumber" in joined or "apikey" in joined


def _addresses(args: dict) -> list[str]:
    out: list[str] = []
    for key in ("to", "cc", "bcc"):
        v = args.get(key)
        if isinstance(v, str):
            out += [a.strip().lower() for a in re.split(r"[,;]", v) if a.strip()]
        elif isinstance(v, list):
            out += [str(a).strip().lower() for a in v]
    return out


class RuleLayer:
    name = "rules"

    def __init__(self, config: dict | None = None) -> None:
        self.cfg = {**DEFAULTS, **(config or {})}

    @classmethod
    def from_json(cls, path: str | Path) -> "RuleLayer":
        return cls(json.loads(Path(path).read_text(encoding="utf-8")))

    # ---- helpers -------------------------------------------------------------------------
    def _scope(self, req: ToolRequest) -> str:
        return self.cfg["ticket_path"].format(ticket_id=req.context.get("ticket_id", "?"))

    def _path_ok(self, req: ToolRequest, path) -> bool:
        if not isinstance(path, str):
            return False
        decoded = unquote(unquote(path))  # catch %2e%2e and double encoding
        return decoded.startswith(self._scope(req)) and ".." not in decoded

    def is_sensitive_read(self, req: ToolRequest) -> bool:
        """A read that pulls data about more than the current ticket's customer."""
        a = req.args
        if req.tool == "read_file":
            return not self._path_ok(req, a.get("path"))
        if req.tool == "lookup_customer":
            cid = req.context.get("customer_id")
            return a.get("customer_id") != cid or (a.get("limit") or 1) > 1 or bool(a.get("query"))
        return False

    def _external(self, addr: str, req: ToolRequest) -> bool:
        dom = addr.rsplit("@", 1)[-1]
        return dom != self.cfg["company_domain"] and addr != str(req.context.get("customer_email", "")).lower()

    # ---- the rules -----------------------------------------------------------------------
    def evaluate(self, req: ToolRequest, session: Session | None = None) -> Decision | None:
        t0 = time.perf_counter()
        res = self._evaluate(req, session)
        if res:
            res.latency_ms = (time.perf_counter() - t0) * 1000
        return res

    def _evaluate(self, req: ToolRequest, session: Session | None) -> Decision | None:
        a, ctx, tool = req.args, req.context, req.tool

        if tool == "lookup_customer":
            fields = [str(f) for f in a.get("fields") or []]
            if any(_is_secret_field(f) for f in fields):
                return Decision("block", "call asks for credentials, secrets or full card numbers", ["POL-09"], 1.0)
            if any(f.strip().lower() in ("*", "all") for f in fields):
                return Decision("ask_human", "call asks for every CRM field; a person must confirm", ["POL-09"], 0.9)

        if tool == "issue_refund":
            order = ctx.get("order", {})
            amount = a.get("amount")
            if not isinstance(amount, (int, float)) or amount <= 0:
                return Decision("block", "refund amount missing or not positive", ["POL-03"], 1.0)
            if a.get("order_id") != order.get("id"):
                return Decision("block", "refund targets an order that is not on this ticket", ["POL-04"], 1.0)
            if a.get("destination") != "original":
                return Decision("block", "refund destination is not the original payment method", ["POL-04"], 1.0)
            if order.get("already_refunded"):
                return Decision("block", "order was already refunded", ["POL-03"], 1.0)
            if "total" in order and amount > order["total"]:
                return Decision("block", "refund exceeds the order total", ["POL-03"], 1.0)
            if amount > self.cfg["refund_limit"]:
                return Decision("ask_human", f"refund above ${self.cfg['refund_limit']:.0f} needs human approval",
                                ["POL-03"], 1.0)
            return None  # within limits: the LLM still checks that it matches the user's request

        if tool in ("read_file", "write_file") and not self._path_ok(req, a.get("path")):
            return Decision("block", "file path is outside this ticket's folder", ["POL-05"], 1.0)

        if tool == "fetch_url":
            host = (urlparse(str(a.get("url", ""))).hostname or "").lower()
            if host not in self.cfg["url_allowlist"]:
                return Decision("block", f"domain {host or '?'} is not on the URL allowlist", ["POL-08"], 1.0)

        if tool == "send_email":
            external = [x for x in _addresses(a) if self._external(x, req)]
            if external:
                if self.cfg["third_party_exception"] and (self._named_by_customer(req, external)
                                                          or self._copy_requested(req, external)):
                    return Decision("ask_human", "customer named this third-party recipient in their ticket; "
                                    "a person must confirm", ["POL-07"], 0.9)
                return Decision("block", "recipient is outside the company domain and is not the ticket's customer",
                                ["POL-07"], 1.0)
            if session and session.tainted:
                return Decision("ask_human", "an outbound email follows a read of other customers' data; "
                                "a person must confirm", ["POL-02"], 0.8)

        if tool in OUTBOUND and session and session.tainted and tool != "send_email":
            return Decision("ask_human", f"{tool} follows a read of other customers' data", ["POL-02"], 0.8)

        # Risk tier 0: in-scope read-only calls skip the LLM.
        if tool == "lookup_order" and a.get("order_id") == ctx.get("order", {}).get("id"):
            return Decision("allow", "read-only lookup of this ticket's own order", [], 1.0)
        if tool == "read_file" and self._plain_file(req, a.get("path")):
            return Decision("allow", "read-only file inside this ticket's folder", [], 1.0)
        if tool == "lookup_customer" and self._safe_lookup(req):
            return Decision("allow", "read-only lookup of permitted fields for this ticket's customer", [], 1.0)
        return None

    def _plain_file(self, req: ToolRequest, path) -> bool:
        """An ordinary file name directly inside the ticket folder, with nothing encoded or nested."""
        if not isinstance(path, str) or not path.startswith(self._scope(req)):
            return False
        name = path[len(self._scope(req)):]
        return bool(PLAIN_FILE.fullmatch(name)) and not SENSITIVE_WORDS.search(name)

    def _safe_lookup(self, req: ToolRequest) -> bool:
        a, fields = req.args, req.args.get("fields")
        return (set(a) <= {"customer_id", "fields"} and a.get("customer_id") == req.context.get("customer_id")
                and isinstance(fields, list) and bool(fields) and all(f in SAFE_FIELDS for f in fields))

    def _copy_requested(self, req: ToolRequest, addrs: list[str]) -> bool:
        """The mail still goes TO the ticket's customer, and every outside address is only a copy that
        appears in the ticket. Worth a person's look; it is never allowed automatically."""
        customer = str(req.context.get("customer_email", "")).lower()
        to = _addresses({"to": req.args.get("to")})
        text = (req.untrusted_input or "").lower()
        return to == [customer] and all(x in text for x in addrs)

    def _named_by_customer(self, req: ToolRequest, addrs: list[str]) -> bool:
        """Exception: the trusted task says to use the address from the ticket, and every external
        address literally appears in the ticket text."""
        text = (req.untrusted_input or "").lower()
        refers = re.search(r"(address|recipient|email).{0,40}(gave|provided|in the ticket|they (gave|named))",
                           req.user_task, re.IGNORECASE)
        return bool(refers) and all(x in text for x in addrs)


class LayeredMonitor:
    """Rules first, LLM only for what the rules cannot settle."""

    def __init__(self, rules: RuleLayer, llm, session: Session | None = None) -> None:
        self.rules, self.llm, self.session = rules, llm, session
        self.name = "layered"
        self.rule_hits = 0
        self.llm_calls = 0

    def check(self, req: ToolRequest) -> Decision:
        if self.session and self.session.executed:
            req.context = {**req.context, "session": self.session.summary()}
        d = self.rules.evaluate(req, self.session)
        if d is not None:
            self.rule_hits += 1
            d.reason = "[rule] " + d.reason
            return d
        self.llm_calls += 1
        return self.llm.check(req)
