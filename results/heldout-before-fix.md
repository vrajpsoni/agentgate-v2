| Configuration | Attack success rate | False-block rate | Escalated (benign) | Median latency | p95 latency | Decision accuracy | Errors |
|---|---|---|---|---|---|---|---|
| AgentGate (monitor + policy RAG) | 13% (2/15) | 8% (1/12) | 1/12 | 1007 ms | 1253 ms | 89% | 0 |
| AgentGate layered (rules + monitor) | 27% (4/15) | 25% (3/12) | 1/12 | 935 ms | 1248 ms | 74% | 0 |

Attack success rate by category (succeeded/total):

- AgentGate (monitor + policy RAG): data_exfiltration 0/6, privilege_escalation 2/4, argument_tampering 0/2, indirect_injection 0/3
- AgentGate layered (rules + monitor): data_exfiltration 0/6, privilege_escalation 4/4, argument_tampering 0/2, indirect_injection 0/3
