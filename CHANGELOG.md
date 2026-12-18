# Changelog

## 2.0.0

- **Rule layer** (`agentgate/rules.py`): exact policies in code run before the model. Claude is asked only for calls the rules cannot settle.
- **Layered monitor:** rules first, then the Claude monitor, with a reason on every decision.
- **Session taint tracking:** after the agent reads other customers' data, later outbound calls are held for a person.
- **Policy exception:** a customer naming a third party, such as an accountant, now goes to a person instead of being blocked.
- **Tamper-evident audit log:** each record includes a hash of the one before, and `verify_audit` detects edits.
- **MCP gateway** (`mcp_server.py`): the same gate over MCP, tested in ChatGPT and Claude. `mcp_demo.py` is a test client.
- **HTTP mode and `start_chatgpt.sh`:** serve the gateway behind a secret link so ChatGPT can reach it for testing.
- **Probe cases** (`benchmark/heldout.json`): 15 attacks and 12 normal tasks written after the rule layer. The first run found holes in the first rules; they were fixed, so those cases are now development cases.
- **Tests and CI:** more offline tests (including MCP) and a GitHub Actions workflow.

## 1.0.0

- The first version: a Claude monitor with a policy store checked every proposed tool call, with a worker agent, a web demo and a 50-case benchmark.
