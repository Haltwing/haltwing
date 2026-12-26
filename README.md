# HALTWING

**Zero-dependency local MCP & AI-Agent Kill-Switch Firewall.**  
Stop destructive tool calls (`DROP TABLE`, rogue Stripe refunds, `.env` exfiltration), block MCP schema rug-pulls, and sever overnight `429` runaway token loops, while keeping raw credentials local.

---

## The 3 Deterministic Shields

1. **Anti-Rug-Pull MCP Schema Pinning**
   - Intercepts MCP `tools/list` responses over both `stdio` and Streamable HTTP/SSE and writes canonical SHA-256 tool hashes to `haltwing.lock.json`.
   - If a third-party MCP server silently mutates a tool description or injects hidden prompt instructions later, Haltwing **freezes the server immediately** and writes the exact change to the audit log.
2. **Spend Cap & `429` Loop Circuit Breaker**
   - Drop-in OpenAI/Anthropic HTTP proxy + MCP identical-call loop detector, which refuses only the repeated call.
   - Enforces real-time hourly/daily USD caps, also when many requests are sent at once (one last request can go past a cap), pauses on `429` retry storms, for longer each time they go on, and supports a global instant `haltwing kill` switch.
3. **Fail-Closed Human Airlock (Web Console + Telegram + Slack)**
   - Holds high-risk tool calls (`DROP TABLE`, `DELETE FROM`, Stripe refunds, bulk emails) open until a human clicks **`[APPROVE ONCE]`**, **`[DENY]`**, or **`[KILL AGENT]`**.
   - Says what the call would do, if you can undo it and when to approve it, worked out locally with fixed rules (no AI). See [What a held call tells you](#what-a-held-call-tells-you).
   - **Telegram 1-tap phone approvals** work via outbound polling (zero ngrok/port forwarding needed), with strict chat-ID authorization.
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

# Proxy any remote Streamable HTTP MCP server (n8n, Stripe MCP, Supabase MCP)
npx haltwing mcp-http --name remote-crm --upstream https://remote-mcp.example.com/mcp --port 8789

# Run the drop-in OpenAI / Anthropic spend & 429 loop proxy
npx haltwing llm-proxy --upstream https://api.openai.com --port 8787

# Stop every agent, from any folder. Lifting it again asks for your passcode.
npx haltwing kill "Investigating rogue loop"
npx haltwing reset

# Cryptographically verify tamper-evident audit logs
npx haltwing verify-audit
```

### Upgrading

0.2.0 and 0.2.1 fix security problems, and 0.3.0 fixes `setup` for people who have Claude Code open. If you ran `setup`, run `npx haltwing@latest setup` and restart your apps. Until then they keep running the old version. What else may change is in the [changelog](https://github.com/Haltwing/haltwing/blob/main/CHANGELOG.md).

### Enable 1-Tap Phone Approvals via Telegram (Zero Port Forwarding)

```bash
export HALTWING_TELEGRAM_BOT_TOKEN="123456:ABC..."
export HALTWING_TELEGRAM_CHAT_ID="your_chat_id"
npx haltwing wrap --name prod-postgres -- ...
```

---

### What a held call tells you

```
LOOKS DANGEROUS
Deletes the whole "users" table and every row in it.

Can you undo it?   No. Only a backup brings it back.
Just before this   First call like this since Haltwing started.
                   query_db, 9 seconds earlier, let through
Approve only if    you asked for this table to be deleted, and you have a backup.
```

- **LOOKS DANGEROUS:** it can't be undone, or it touches keys, money or everything at once.
- **CHECK FIRST:** Haltwing can't be sure. Read the call.
- **LOOKS ROUTINE:** only for a call that plainly just reads. This is rare, because Haltwing holds few of those.

The raw call is always below it. The help comes from the call itself, so it can't know what the server really does with it. If a call does several things, it names the worst and says that there is more.

After **DENY**, **KILL AGENT** or no answer, the card says **STOPPED** and what never reached the server. The agent is told that a person said no, and not to try it another way.

### Who can approve

Approving a held call or resetting the kill switch needs a signature made from your passcode. Only the public key is stored, so an agent that can reach the local API or read your files can't approve its own calls. Denying and stopping never need a passcode.

An agent that can run any command as you can still go around Haltwing, for example by editing the app's MCP config or talking to your database directly. If that matters, run the agent in a container or as another user. The full list of limits is at [haltwing.com/docs/security](https://haltwing.com/docs/security).

### When something goes wrong

A call that can't be checked, logged or approved is refused, never let through:

- **Disk full, or the audit log or lockfile can't be written:** calls are refused and new or changed tool lists are withheld until it works again.
- **Nobody answers in time, the computer slept past the deadline, or the client or proxy is gone:** the held call is dropped. Approving it later does nothing.
- **Slack or Telegram can't be reached:** the call stays held. Decide in the web console, or it times out.
- **The config has a mistake,** such as an unknown action or a cap that isn't a number: Haltwing says which setting and doesn't start. `haltwing kill` still works.
- **The remote server redirects to another host:** the call isn't sent there.

### Remote servers that need a login

Point your app at the local address that `mcp-http` prints, and log in as usual. The browser opens the server's own login page and ends on your app's page. Haltwing passes codes and tokens along without storing or logging them.

The login server is pinned in the lockfile the first time. If the MCP server later names another one, logins stop. If the change is right, run `npx haltwing unpin remote-crm` and restart the proxy. Servers that publish no login details (RFC 8414) aren't supported.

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

# Demo 3: Agent enters an infinite 429 retry storm -> Haltwing stops sending its calls
npm run demo:429
```

---

## Architecture

- **Local Data Plane (`src/` — MIT, Zero Runtime Dependencies):** Runs on your machine or inside your VPC. Raw DB passwords and API keys stay local.
- **Website ([haltwing.com](https://haltwing.com)):** Try an attack in the browser, scan an `mcp.json` for free, and read the [docs](https://haltwing.com/docs).
