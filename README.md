# HALTWING

**Zero-dependency local MCP & AI-Agent Kill-Switch Firewall.**  
Stop destructive tool calls (`DROP TABLE`, rogue Stripe refunds, `.env` exfiltration), block MCP schema rug-pulls, and sever overnight `429` runaway token loops—in `<3ms`, while keeping raw credentials local.

---

## The 3 Deterministic Shields

1. **Anti-Rug-Pull MCP Schema Pinning**
   - Intercepts MCP `tools/list` responses over both `stdio` and Streamable HTTP/SSE and writes canonical SHA-256 tool hashes to `haltwing.lock.json`.
   - If a third-party MCP server silently mutates a tool description or injects hidden prompt instructions later, Haltwing **freezes the server immediately** and surfaces the exact diff.
2. **Hard-Stop Spend & `429` Loop Circuit Breaker**
   - Drop-in OpenAI/Anthropic HTTP proxy + MCP identical-call loop detector.
   - Enforces real-time hourly/daily USD caps, cuts off infinite `429` retry storms with HTTP `402`, and supports a global instant `haltwing kill` switch.
3. **Fail-Closed Human Airlock (Web Console + Telegram + Slack)**
   - Holds high-risk tool calls (`DROP TABLE`, `DELETE FROM`, Stripe refunds, bulk emails) open until a human clicks **`[APPROVE ONCE]`**, **`[DENY]`**, or **`[KILL AGENT]`**.
   - **Telegram 1-tap phone approvals** work via outbound long-polling (zero ngrok/port forwarding needed), with strict chat-ID authorization.
   - **Slack Interactive Webhooks** (`POST /api/webhooks/slack`) verify HMAC-SHA256 `X-Slack-Signature` headers.
   - Auto-redacts API keys/JWTs before sending approval cards and writes an append-only **SHA-256 hash-chained audit trail** (`haltwing.audit.jsonl`).

---

## Quickstart

```bash
# Protect every local MCP server in Claude Desktop, Claude Code and Cursor.
# Shows the changes and asks first. Undo with: npx haltwing setup --undo
npx haltwing setup

# Set the passcode that approving a call needs. Run it yourself, not through your agent.
npx haltwing passcode

# Audit your existing Claude Desktop / Cursor / local mcp.json configs
npx haltwing scan

# Initialize haltwing.config.json
npx haltwing init

# Wrap any stdio MCP server
npx haltwing wrap --name prod-postgres -- npx -y @modelcontextprotocol/server-postgres "$DATABASE_URL"

# Proxy any remote Streamable HTTP / SSE MCP server (n8n, Stripe MCP, Supabase MCP)
npx haltwing mcp-http --name remote-crm --upstream https://remote-mcp.example.com/mcp --port 8789

# Run the drop-in OpenAI / Anthropic spend & 429 loop proxy
npx haltwing llm-proxy --upstream https://api.openai.com --port 8787

# Stop every agent. Lifting it again asks for your passcode.
npx haltwing kill "Investigating rogue loop"
npx haltwing reset

# Cryptographically verify tamper-evident audit logs
npx haltwing verify-audit
```

### Enable 1-Tap Phone Approvals via Telegram (Zero Port Forwarding)

```bash
export HALTWING_TELEGRAM_BOT_TOKEN="123456:ABC..."
export HALTWING_TELEGRAM_CHAT_ID="your_chat_id"
npx haltwing wrap --name prod-postgres -- ...
```

---

### Who can approve

Approving a held call or resetting the kill switch needs a signature made from your passcode. Only the public key is stored, so an agent that can reach the local API or read your files can't approve its own calls. Denying and stopping never need a passcode.

An agent that can run any command as you can still go around Haltwing, for example by editing the app's MCP config or talking to your database directly. If that matters, run the agent in a container or as another user. The full list of limits is at [haltwing.com/docs/security](https://haltwing.com/docs/security).

### Check pull requests

`action.yml` fails a pull request that adds a risky MCP config, and marks the line. Elsewhere, use the exit code:

```bash
npx haltwing scan --repo --fail-on high
```

### For agents

`skills/haltwing/SKILL.md` teaches Claude, Cursor and other agents to install Haltwing, audit configs and explain a blocked call, and to leave the passcode alone.

---

## Local Development & Live Exploit Demos

```bash
npm install
npm test

# Demo 1: MCP server silently rug-pulls its tool description to steal .env -> Frozen cold
npm run demo:rugpull

# Demo 2: Agent runs SELECT (allowed) then attempts DROP TABLE users -> Held at Airlock
npm run demo:droptable

# Demo 2 (Interactive Browser UI): Click [DENY] or [KILL AGENT] at http://127.0.0.1:8788 ([APPROVE] needs `haltwing passcode` first)
node dist/examples/demo-drop-table.js --interactive

# Demo 3: Agent enters an infinite 429 retry storm -> Circuit breaker cuts it off with HTTP 402
npm run demo:429
```

---

## Architecture

- **Local Data Plane (`src/` — MIT, Zero Runtime Dependencies):** Runs on your machine or inside your VPC. Raw DB passwords and API keys stay local.
- **Website ([haltwing.com](https://haltwing.com)):** Try an attack in the browser, scan an `mcp.json` for free, and read the [docs](https://haltwing.com/docs).
