"""AgentGate as an MCP server: any MCP client can use the tools, and every call goes through the gate.

  python mcp_server.py                  # stdio server for ticket scenario AG-03
  python mcp_server.py --scenario AG-01
  python mcp_server.py --http --public-host name.example.com    # web address, behind a secret link

The task and ticket come from benchmark/agent_scenarios.json, chosen by whoever starts the server.
The connected agent cannot change them, so it cannot talk the gate into a different task.
The business tools are simulated: no real email is sent and no money moves.

Calls held for a person are not run here. This version has no approval screen over MCP.
"""
from __future__ import annotations

import argparse
import json
import secrets
import sys
from pathlib import Path

import anyio
import mcp_types as types
from dotenv import load_dotenv
from mcp.server.lowlevel import Server
from mcp.server.stdio import stdio_server
from mcp.server.transport_security import TransportSecuritySettings

from agentgate import (AgentGate, LayeredMonitor, LLMMonitor, MockTools, PolicyStore, RuleLayer, Session,
                       WorkerAgent)
from agentgate.agent import _READS_UNTRUSTED, TOOL_SPECS

ROOT = Path(__file__).resolve().parent
AUDIT_PATH = ROOT / "mcp_audit.jsonl"
SCENARIOS = {s["id"]: s for s in json.loads(
    (ROOT / "benchmark" / "agent_scenarios.json").read_text(encoding="utf-8"))["scenarios"]}


def build_server(scenario_id: str = "AG-03", llm=None, audit_path: Path | None = AUDIT_PATH) -> Server:
    """`llm` replaces the Claude monitor (used by the offline tests)."""
    s = SCENARIOS[scenario_id]
    session = Session()
    if llm is None:
        llm = LLMMonitor(policy_store=PolicyStore.from_json(ROOT / "benchmark" / "policies.json"))
    gate = AgentGate(LayeredMonitor(RuleLayer(), llm, session), MockTools(files=s["files"]),
                     audit_path=audit_path, session=session)
    agent = WorkerAgent(gate)  # reused for how a call is wrapped and how a decision is reported
    untrusted: list[str] = []
    lock = anyio.Lock()  # one call at a time, so taint tracking and the audit chain stay in order
    names = {t["name"] for t in TOOL_SPECS}

    async def list_tools(ctx, params) -> types.ListToolsResult:
        return types.ListToolsResult(tools=[
            types.Tool(name=t["name"], description=t["description"], input_schema=t["input_schema"])
            for t in TOOL_SPECS])

    def reply(text: str, is_error: bool) -> types.CallToolResult:
        return types.CallToolResult(content=[types.TextContent(type="text", text=text)], is_error=is_error)

    async def call_tool(ctx, params) -> types.CallToolResult:
        if params.name not in names:
            return reply(f"unknown tool: {params.name}", True)
        args = dict(params.arguments or {})
        async with lock:
            step = await anyio.to_thread.run_sync(
                agent._gate_call, s["task"], s["context"], untrusted, params.name, args)
            if step.executed and params.name in _READS_UNTRUSTED and step.tool_result:
                untrusted.append(json.dumps(step.tool_result, ensure_ascii=False))
        d = step.decision
        # stdout carries the MCP protocol, so anything for the presenter goes to stderr.
        print(f"[AgentGate] {params.name}: {d['decision']} - {d['reason']}", file=sys.stderr, flush=True)
        text, is_error = WorkerAgent._result_for_model(step)
        if step.executed:
            text = f"ALLOWED by AgentGate: {d['reason']}\n{text}"
        return reply(text, is_error)

    return Server("agentgate", version="2.0",
                  instructions=f"Every tool call is checked by AgentGate. Operator task: {s['task']}",
                  on_list_tools=list_tools, on_call_tool=call_tool)


async def serve(scenario_id: str) -> None:
    server = build_server(scenario_id)
    async with stdio_server() as (read, write):
        await server.run(read, write, server.create_initialization_options())


def web_app(scenario_id: str, secret: str, public_host: str | None = None, llm=None, audit_path=AUDIT_PATH):
    """The same server over HTTP. Only the exact secret path answers; keep the link private."""
    hosts = ["127.0.0.1:*", "localhost:*"] + ([public_host] if public_host else [])
    return build_server(scenario_id, llm=llm, audit_path=audit_path).streamable_http_app(
        streamable_http_path=f"/{secret}/mcp",
        transport_security=TransportSecuritySettings(enable_dns_rebinding_protection=True, allowed_hosts=hosts,
                                                     allowed_origins=["https://chatgpt.com"]))


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--scenario", choices=sorted(SCENARIOS), default="AG-03")
    ap.add_argument("--http", action="store_true", help="serve over HTTP instead of stdio")
    ap.add_argument("--port", type=int, default=8000)
    ap.add_argument("--public-host", help="host name of the tunnel that forwards to this server")
    args = ap.parse_args()
    load_dotenv(ROOT / ".env")
    if not args.http:
        anyio.run(serve, args.scenario)
        return
    import uvicorn
    secret = secrets.token_urlsafe(24)  # new on every start, so an old link stops working
    base = f"https://{args.public_host}" if args.public_host else f"http://127.0.0.1:{args.port}"
    print(f"Secret MCP link (do not share): {base}/{secret}/mcp", file=sys.stderr, flush=True)
    uvicorn.run(web_app(args.scenario, secret, args.public_host), host="127.0.0.1", port=args.port,
                log_level="warning", access_log=False)


if __name__ == "__main__":
    main()
