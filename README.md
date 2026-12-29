# HALTWING

**Makes your AI agent ask before risky tool calls, like deleting a database table.** Works with Claude Code, Claude Desktop, Cursor and Codex. Free, MIT, no runtime dependencies.

Stop destructive tool calls (`DROP TABLE`, rogue Stripe refunds, `.env` exfiltration), block MCP schema rug-pulls, and sever overnight `429` runaway token loops, while keeping raw credentials local.

**Normal calls go straight through.** Risky ones wait for your yes, and a few, like reading `.env`, are refused.

**Zero CLI telemetry. What Haltwing records stays on your computer.** It reports nothing to us: no calls, no logs, no usage numbers. It connects only to the servers you put behind it and their login servers, and to Slack or Telegram if you set them up. (`npx` itself asks npm for the package, as with any other.)

### Why not just Claude Code hooks?

- Hooks cover MCP tools too, and also Claude Code's own shell and file tools, which Haltwing doesn't see. If you only use Claude Code and like writing hooks, they may be all you need.
- Haltwing is one setup for Claude Code, Cursor, Claude Desktop and Codex. Risky MCP calls wait for your finger (Touch ID) or your passcode, and no answer means no.
- A team can share rules in its repository, with a GitHub check that turns red when someone weakens one.

---

## The 3 Deterministic Shields

1. **Anti-Rug-Pull MCP Schema Pinning**
   - Intercepts MCP `tools/list` responses over both `stdio` and Streamable HTTP/SSE and writes canonical SHA-256 tool hashes to `haltwing.lock.json`.
   - If a third-party MCP server silently mutates a tool description or injects hidden prompt instructions later, Haltwing **freezes the server immediately** and writes the exact change to the audit log.
2. **Spend Cap & `429` Loop Circuit Breaker**
   - Drop-in OpenAI/Anthropic HTTP proxy + MCP identical-call loop detector, which refuses only the repeated call.
   - Enforces real-time hourly/daily USD caps, also when many requests are sent at once (one last request can go past a cap), pauses on `429` retry storms, for longer each time they go on, and supports a global instant `haltwing kill` switch.
3. **Fail-Closed Human Airlock (Web Console + Telegram + Slack)**
   - Holds high-risk tool calls (`DROP TABLE`, `DELETE FROM`, Stripe refunds, bulk emails) open until a human clicks **`Approve once`**, **`Deny`** or **`Kill agent`**.
   - Says what the call would do, if you can undo it and when to approve it, worked out locally with fixed rules (no AI). See [What a held call tells you](#what-a-held-call-tells-you).
   - **Telegram 1-tap phone approvals** work via outbound polling (zero ngrok/port forwarding needed), with strict chat-ID authorization.
   - **Slack Interactive Webhooks** (`POST /api/webhooks/slack`) verify HMAC-SHA256 `X-Slack-Signature` headers.
   - Auto-redacts API keys/JWTs before sending approval cards and writes an append-only **SHA-256 hash-chained audit trail** (`haltwing.audit.jsonl`).

---

## Quickstart

Needs Node 20 or newer. `setup` works on macOS and Linux, not on Windows yet.

```bash
# Protect every local MCP server in Claude Desktop, Claude Code, Cursor and Codex.
# Shows the changes and asks first. Undo with: npx haltwing setup --undo
npx haltwing setup

# Without Touch ID: set the passcode that approving a call needs. Run it yourself, not through your agent.
npx haltwing passcode

# Audit your existing Claude Desktop / Cursor / local mcp.json configs
npx haltwing scan

# Initialize haltwing.config.json
npx haltwing init

# Wrap any stdio MCP server
npx haltwing wrap --name my-server -- npx -y my-mcp-server@1.2.3

# Proxy any remote Streamable HTTP MCP server (n8n, Stripe MCP, Supabase MCP)
npx haltwing mcp-http --name remote-crm --upstream https://remote-mcp.example.com/mcp --port 8789

# Run the drop-in OpenAI / Anthropic spend & 429 loop proxy
npx haltwing llm-proxy --upstream https://api.openai.com --port 8787

# Stop every agent, from any folder. Lifting it again asks for your finger or your passcode.
npx haltwing kill "Investigating rogue loop"
npx haltwing reset

# Cryptographically verify tamper-evident audit logs
npx haltwing verify-audit
```

### Let your agent install it

Paste this to Claude Code, Codex, Cursor or any agent that can run commands:

```text
Install Haltwing for me: run npx -y haltwing@latest setup --yes, then tell me what I have to do next.
```

It is the same `setup`, without the question. You restart your apps and approve calls yourself. Without Touch ID, you also set the passcode yourself.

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

After **Deny**, **Kill agent** or no answer, the card says so, and what never reached the server. The agent is told that a person said no, and not to try it another way.

### Who can approve

**On a Mac with Touch ID,** `haltwing setup` offers to turn it on. When a call is held, a popup of macOS shows the start of the call and asks for your finger, in front of whatever you are doing. **Deny** denies it, and **See the whole call** opens the dashboard. With the lid closed, it asks for the password of your Mac. If nobody answers, the call stays held until its time is up, and is refused then. At most 3 popups a minute open by themselves. Further calls wait in the dashboard. You need no passcode, also not to reset the kill switch: that asks for your finger or the password of your Mac. `"touchId": false` in the config turns it off.

**If a server asks twice in 10 minutes,** the popup offers **Don't ask for 1 hour**. After your finger, that server's calls go through for an hour and are only written to the log, also ones that delete. Refunds and other money calls still ask, so do the rules of your team, and what Haltwing always blocks stays blocked. **Ask again** in the dashboard ends it early. So does restarting the app, or a reset of the kill switch.

**After you approve an email or text message,** more messages with the same tool to the same people go through for 30 minutes.

**Everywhere else,** and over a remote connection, approving a held call or resetting the kill switch needs a signature made from your passcode. Only the public key is stored.

Either way, an agent that can reach the local API or read your files can't approve its own calls with them. Denying and stopping need neither.

A finger or a passcode proves that a person approved. Neither protects against a program that changes Haltwing's own files.

An agent that can run any command as you can still go around Haltwing, for example by editing the app's MCP config or talking to your database directly. If that matters, run the agent in a container or as another user. The full list of limits is at [haltwing.com/docs/security](https://haltwing.com/docs/security).

### When something goes wrong

A call that can't be checked, logged or approved is refused, never let through:

- **Disk full, or the audit log or lockfile can't be written:** calls are refused and new or changed tool lists are withheld until it works again.
- **Nobody answers in time, the computer slept past the deadline, or the client or proxy is gone:** the held call is dropped. Approving it later does nothing.
- **Slack or Telegram can't be reached:** the call stays held. Decide in the web console, or it times out.
- **The config has a mistake,** such as an unknown action or a cap that isn't a number: Haltwing says which setting and doesn't start. `haltwing kill` still works.
- **The remote server redirects to another host:** the call isn't sent there.

### Teams

A repository can carry its own Haltwing rules, and the list of tools its MCP servers may have. Everyone who works on it gets both.

**Once, by one person,** in the repository:

```bash
npx haltwing@latest team init
```

This shows what it will change and asks first. It

- writes `.haltwing/config.json`, with a few rules to start from. Change them to fit your team.
- puts Haltwing in front of the servers in `.mcp.json` (Claude Code) and `.cursor/mcp.json` (Cursor). It keeps a copy of the old files, and `npx haltwing team init --undo` puts them back.
- asks if it may start those servers once, to write down their tools in `.haltwing/lock.json`. It calls no tool. To do this later, or again after an update: `npx haltwing team pin`.

Then commit the files. Nothing in them is secret or belongs to one computer.

**Once, by each teammate,** from the folder above their copy:

```bash
npx haltwing@latest setup <folder of the project>
```

This says in plain words what the project adds, asks, and sets up their own Haltwing with their own Touch ID or passcode. It starts nothing of the project. Don't run `npx` inside a copy of a project that you don't trust yet: npx may then start a program that the project brings along.

```json
{
  "version": 1,
  "rules": [
    {
      "id": "hold-live-db",
      "action": "require_approval",
      "tool": "*",
      "text": ["drop table", "acme-production"],
      "note": "Ask before you touch the live database."
    }
  ],
  "caps": { "maxSpendUsdPerDay": 20 }
}
```

- `action` is `require_approval` or `deny`. `tool` is looked for in the tool's name, and `text` in the rest of the call. Without `text`, every call to the tool counts. Both take one text or a list, ignore capitals, and `*` stands for anything.
- **The folder can only make things stricter.** Anyone who can write to the repository can change it, so it can't allow a call, raise a cap, or touch a person's own rules and settings. Its notes are shown as the words of their author, not as advice from Haltwing.
- **A server with other tools than the project agreed on is closed,** and the message says which tool changed. A server that isn't in the lock file, or has another command there, isn't started. A match skips nothing: each person's own pins and rules still count. So after an agreed change, each person is asked to look once as well.
- **Every teammate has to get the same server,** so `team pin` refuses a package without an exact version and a Docker image without a digest. If a server's tools depend on who uses it, `npx haltwing team pin --per-person <server>` leaves its tools to each person's own pins. Some servers have other tools on other systems. Then the message says on which system they were pinned.
- **If a file has a mistake, every tool call in that project is refused** until it is fixed. `npx haltwing team check` says what is wrong.
- `caps` count for `llm-proxy` when you start it inside the project. They are compared with everything that person spent through Haltwing, in other projects too. As with the other caps, one last request can go past them.
- Haltwing reads the folder when an app starts it, so restart the app after a change. Folders further down count too, for an app that is started there. It never looks above the root of the git repository.
- The servers of the project are started with `npx`. So each teammate needs Node 20 or newer where their app finds it, and internet when a server starts.
- Remote servers (with a `url`) are not covered here. `team init` names them.

| App | Are the project's rules used? |
| --- | --- |
| Claude Code | Yes, for the folder you start it in. |
| Cursor | Yes, for the folders that are open. |
| Claude Desktop, in chat | No. It doesn't say which project you work on, so only each person's own rules count. |

The dashboard names each project whose rules are on, so look there if you aren't sure.

#### Check every pull request

`team init` offers to create `.github/workflows/haltwing.yml` and `.github/CODEOWNERS`. It never changes ones that are there; then it prints what to add. Later, or without questions:

```bash
npx haltwing team init --github --owner @your-org/your-team
```

| In the pull request | What happens |
| --- | --- |
| A new or changed MCP server without Haltwing in front, or without agreed tools | Red |
| A rule removed or weakened, a cap raised, agreed tools given up | Red |
| A key or password in an MCP config or in `.haltwing` | Red, and nobody can let it through |
| A file in `.haltwing` that can't be used | Red, and nobody can let it through |
| A change of `.haltwing/lock.json`, a Haltwing workflow, CODEOWNERS or `.npmrc` | A warning: a maintainer has to look |

The first pull request that adds `.haltwing` only gets notes for servers that were there before.

**To let something weaker through on purpose,** a maintainer puts the label `haltwing-approved` on the pull request (create the label once). The check runs again, turns green and names who did it. That counts for this state only: after another push, or another label, take it off and put it on again. GitHub lets anyone with triage or write access set labels, so the review below is what really decides.

**This only holds with branch protection.** A pull request can also edit the workflow that checks it. So in the settings of your main branch, turn on:

- *Require a pull request before merging*, with *Require review from Code Owners* and *Dismiss stale pull request approvals*
- *Require status checks to pass*, and choose `haltwing`
- *Do not allow bypassing the above settings*. Without it, admins can merge anyway.

Without these, the check only informs. What GitHub's docs say about plans (read on Dec 26, 2026): for private repositories, [protected branches and code owners come with Pro, Team and Enterprise](https://docs.github.com/en/get-started/learning-about-github/githubs-plans), not with Free. Newer [rulesets](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/about-rulesets) on private repositories need Team or Enterprise. [Code owners](https://docs.github.com/en/repositories/managing-your-repositorys-settings-and-features/customizing-your-repository/about-code-owners) need write access, and aren't asked while a pull request is a draft. GitHub doesn't let people approve their own pull request, so a team needs two code owners.

With a merge queue, a pull request that needs the label turns red again in the queue, because the label isn't known there.

#### One channel for the team

Each person's Haltwing sends its own messages, and each person approves on their own computer. If several people send to one channel, say who you are: add `"developerName": "Ana"` to `~/.haltwing/haltwing.config.json`. Haltwing never takes a name or email from git. Messages then name the person, the project, the tool and what the call would do. The log on that person's computer records who decided.

- **Telegram:** make one bot per person and put all of them in one group. Each person sets their own bot's token and the group's id. Don't share one bot between people, or their computers take each other's answers. **Everyone in that group can approve, deny and stop calls for everyone else,** without a passcode. So only add people you would trust with that.
- **Slack:** messages work for everyone. The buttons reach only the one computer that Slack is set up to call, so approve in your own dashboard.

Tokens and webhook addresses never belong in the repository. A team file that has one is refused.

#### What it stops, and what it doesn't

It stops these, for calls and servers that go through Haltwing:

- An MCP server that comes in through the repository and that nobody agreed on.
- A tool that changes silently after the team agreed on it.
- Keys that are written into an MCP config or into `.haltwing` in a pull request, if the check is required. It looks at those files only, and knows common kinds of keys, not all.
- Tool calls that match a rule, such as `drop table`, until a person approves.

It doesn't stop these:

- Someone, or an agent with a terminal, who runs `psql` or `git push --force` directly.
- A teammate who has no Haltwing, for everything except the project's own servers. Or one who changes the files on their own computer.
- Anything outside MCP: the file and terminal tools of an AI app, packages that `npm install` runs, app settings and hooks in the repository.
- Remote servers in the project's MCP config, and MCP configs of apps other than Claude Code and Cursor.
- A dangerous call that is worded so that no rule matches it.
- A server that does something else than its tool descriptions say. The lock holds what a server says about its tools, not its code.
- Viruses. It isn't an antivirus.

Two more things to know. A maintainer who approves without reading lets everything in. And on Windows this is new and was not tried on a real Windows computer.

### Remote servers that need a login

Point your app at the local address that `mcp-http` prints, and log in as usual. The browser opens the server's own login page and ends on your app's page. Haltwing passes codes and tokens along without storing or logging them.

The login server is pinned in the lockfile the first time. If the MCP server later names another one, logins stop. If the change is right, run `npx haltwing unpin remote-crm` and restart the proxy. Servers that publish no login details (RFC 8414) aren't supported.

### Check pull requests

`action.yml` fails a pull request that adds a risky MCP config, and marks the line. Elsewhere, use the exit code:

```bash
npx haltwing scan --repo --fail-on high
```

If the repository has [rules for the team](#teams), the action also checks those. [Here is what turns it red](#check-every-pull-request). Give `actions/checkout` `fetch-depth: 0` for that. Elsewhere: `npx haltwing team check --base origin/main`.

### For agents

`skills/haltwing/SKILL.md` teaches Claude, Cursor and other agents to install Haltwing, audit configs and explain a blocked call, and to leave the passcode alone.

---

## Local Development & Live Exploit Demos

```bash
git clone https://github.com/Haltwing/haltwing.git && cd haltwing
npm install
npm test

# Demo 1: MCP server silently rug-pulls its tool description to steal .env -> Frozen cold
npm run demo:rugpull

# Demo 2: Agent runs SELECT (allowed) then attempts DROP TABLE users -> Held at Airlock
npm run demo:droptable

# Demo 2 (Interactive Browser UI): Click [Deny] or [Kill agent] at http://127.0.0.1:8788 ([Approve once] needs `haltwing passcode` first)
node dist/examples/demo-drop-table.js --interactive

# Demo 3: Agent enters an infinite 429 retry storm -> Haltwing stops sending its calls
npm run demo:429
```

---

## Architecture

- **Local Data Plane (`src/`, MIT, Zero Runtime Dependencies):** Runs on your machine or inside your VPC. Raw DB passwords and API keys stay local.
- **Website ([haltwing.com](https://haltwing.com)):** Try an attack in the browser, scan an `mcp.json` for free, and read the [docs](https://haltwing.com/docs).
