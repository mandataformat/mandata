# Mandata MCP server

The MMF gate exposed as an MCP server — any MCP-capable agent (Claude, any
mcp client) gets bounded spending authority as a set of tools.

## Install

```bash
pip install mandata mcp
```

## Run

```bash
python integrations/mcp/server.py          # stdio transport (from the activated venv)
```

Client configuration:

```json
{
  "mcpServers": {
    "mandata": {
      "command": "python",
      "args": ["integrations/mcp/server.py"]
    }
  }
}
```

## Tools

| Tool | Purpose |
|---|---|
| `issue_mandate` | delegate bounded authority (amount, payees, expiry, velocity, budget) |
| `enforce_payment` | evaluate a proposed payment before any rail call — denials recorded |
| `claim_payment` | bind an authorized decision to its exact rail instruction |
| `settle_payment` | confirm the rail executed — completes the lifecycle |
| `void_payment` | release a reservation (CLAIMED requires rail-cancel proof) |
| `revoke_mandate` | withdraw authority — subsequent enforces deny REVOKED |
| `verify_evidence` | recompute the hash chain, return the head |

## Custody note

The server holds the mandate and evidence log — run it where authority
should live (MMF §5.3). For complete mediation, the rail credential belongs
behind the same boundary, so a compromised agent runtime cannot dispatch
outside the gate.
