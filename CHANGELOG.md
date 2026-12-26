# Changelog

## 0.2.1

This release fixes ways in which ordinary mistakes, such as a double-click or a kill typed in the wrong folder, had the wrong effect. Upgrade if you use 0.2.0.

### How to upgrade

- **If you ran `haltwing setup`:** run `npx haltwing@latest setup`, then restart your AI apps. This also repairs servers that stopped working after a Node update.
- **Otherwise:** use `haltwing@0.2.1` where you start it, and restart it.
- **If your config has its own `rules`** (the file from `haltwing init` does): they stay as they are. To get the improved rules, take `rules` out of the file, or copy them from `haltwing.config.example.json`.

Your config, passcode, pinned tools and audit log carry over.

### Fixed

- **The dashboard can no longer decide the wrong call.** A second click of a double-click, or a click on a card that just moved, does nothing. A decided card stays in its place for a few seconds.
- **The kill button only ever stops, and always works,** also when you click it fast. Before, a second click, or a second person clicking, turned the kill switch off again. Reset is now a button of its own that asks first, and the dashboard says why everything was stopped.
- **Approval cards start with what the rule matched,** in the dashboard, Slack and Telegram, however long the call is. Hidden and right-to-left characters are written out, and a cut text says how much is missing. If a match is hidden because it looks like a secret, the card says in how many places. **SHOW WHOLE CALL** in the dashboard shows all of a long call, without the secrets.
- **`haltwing kill` stops every proxy of yours, from any folder.** If proxies of an older version are running that it can't reach, it names them and exits with 1. The dashboard's kill button and KILL AGENT on a card, in Slack and in Telegram do the same, and the dashboard says so if it couldn't stop some of them. A kill is also noticed while nothing is running.
- **`haltwing reset` lifts it everywhere, with your passcode,** and says what happens next: if a cap is still used up, until when, and which setting to raise. If you changed the passcode while an app was open, it names the servers that still expect the old one.
- **An approval that failed stays failed.** If the proxy that holds a call hangs, you are told that nothing was approved, and the call no longer runs once it wakes up.
- **Ordinary work no longer stops everything.** Repeating a call too often refuses only that call for a minute. A server that keeps failing is paused on its own. "Method not found" and similar answers don't count. A used-up spending cap still stops everything. So does a storm of `429` or `5xx` errors, but only if it goes on after a pause of a minute.
- **Spending caps hold when many requests are sent at once,** also through several proxies. Each request sets aside what it could cost at most. See "How the caps work now" below.
- **`llm-proxy` uses the settings from `setup`,** in any folder that has no `haltwing.config.json` of its own, and prints which file it uses. Before, it ignored the caps you set there, and a cap that tripped didn't stop the servers from `setup`.
- **Interrupted answers count.** A stream that breaks off counts for at least what was streamed. If you give up on an answer before it arrives, it counts for at least 4,096 tokens, or its token limit if that is lower. Before, it was often 1 token.
- **Work that is done later counts right away.** A Claude message batch counts with the most all its requests can cost, at the full price, and is refused if that is more than a cap. An OpenAI answer with `background: true` counts with its token limit.
- **Model prices are up to date** (Dec 25, 2026, from the providers' pages), including long prompts, cached input and faster service. Some Claude models were counted at three times their price, others at less than half. Google's own answer format is counted too.
- `scan` finds a key written inside `command`, or in `args` given as one string, and no longer calls a pinned package there unpinned. It also reads the servers of your projects in `~/.claude.json`, and gives no grade if it found no server.
- **`setup` says plainly what it couldn't do.** It names each file it can't read and exits with 1, refuses options it doesn't know, such as `--undu`, and changes no app if Haltwing can't start there.
- **An old Node is named as the problem.** Below Node 20, commands stop with a message and change nothing. `kill` and `setup --undo` still work.
- **A Node update no longer breaks servers that `setup` protected.**
- **Text such as `process.env` and files such as `.env.example` are no longer refused.** Real `.env` files still are. Other text that mentions a `.env` file, or a name such as `app.env` that could be one, waits for your approval.
- **The rules catch more:** `TRUNCATE` without the word `TABLE` in tools that run SQL, `DROP/**/TABLE`, `rm -fr '/'`, `rm -rf` on your home folder, and every private key in `.ssh`. The word "truncate" in ordinary text is fine.
- `kill --help` and `unpin --help` only print the help. `unpin` with a name it does not know says so and lists the ones it has, and `unpin --config <file> <name>` no longer unpins every server.
- `verify-audit` fails if the log is missing or empty.
- **The same server in two apps or two projects gets its own pinned tools in each,** so a difference between them no longer freezes one. `setup` also sorts this out for servers that 0.2.0 protected. It gives them names of their own, such as `github@cursor`, and copies the pinned tools. The first time such a server starts, a changed tool or a suspicious new one still freezes it. Other new or missing tools are accepted once, and written to the log.

### Changed

- Messages about a stopped agent or server name the command to run next.
- A config whose rules replace all the built-in ones gives a warning.
- `llm-proxy` counts a model it has no price for as an expensive one: $15 per million input tokens and $75 per million output tokens, or $30 and $180 for a "pro" model. The audit log marks these with `priceNotListed`. If you use a local or custom model, raise the caps to match.
- `haltwing --version` prints the version.

### How the caps work now

Before a request is sent, `llm-proxy` works out what it could cost at most: its prompt, plus an answer as long as its token limit, or as long as the model can write if it gives none.

- It is sent if that fits in what is left of both caps, counting requests that are still running.
- If it doesn't fit, it may still go when no other request is running and less than 90% of the cap is spent. So expensive requests take turns.
- Otherwise it waits up to 30 seconds for the others. After that it gets HTTP `429`, and Claude Code and the official SDKs try again by themselves. If waiting can't help, it gets `402`.

**The worst case:** spending can pass a cap by the cost of one request at most, however many you send at once. With a cap of $10, that request starts while less than $9 is spent. Prompts are counted at about 4 characters per token, so a prompt that is mostly code or not in English can cost somewhat more than expected. OpenAI's and Google's batch jobs aren't counted in full: the request that starts one doesn't say what it will cost, or `llm-proxy` doesn't read it.

If you run several agents on expensive models at once, raise the cap, or set lower token limits.

## 0.2.0

**This is a security release. If you use 0.1.0, upgrade.** In 0.1.0, some calls that should have been held, blocked or refused could still go through, mostly when something else went wrong at the same time.

### How to upgrade

- **If you ran `haltwing setup`:** run `npx haltwing@latest setup`, then restart your AI apps. Without this they keep running 0.1.0, because `setup` installs its own copy.
- **If you wrote `haltwing wrap`, `mcp-http` or `llm-proxy` yourself:** use the new version there (`haltwing@0.2.0` if you pin it) and restart it.
- **If it is in a `package.json`:** `npm install haltwing@latest`. A range like `^0.1.0` doesn't include 0.2.0.
- **If you use the GitHub Action:** point it at the new version.

Restart everything that shares a config, so that no proxy is left on 0.1.0. Your passcode, pinned tools, audit log and kill switch carry over.

### What may stop working

- **A config with a mistake is no longer accepted.** An unknown action, a cap that isn't a number, a pattern that isn't valid, a misspelled setting under `circuitBreaker`, or a `--config` file that doesn't exist now stops Haltwing from starting. The message names the setting. Correct it and start again. Other settings it doesn't know are ignored with a warning.
- **More calls match your rules.** Rules now read the arguments as plain text as well, so a call that used to slip past one may be held or denied. If a rule catches too much, make its pattern narrower.
- **Calls are refused while the audit log or lockfile can't be written.** Free some disk space or fix the folder's permissions.
- **`mcp-http` and `llm-proxy` no longer follow a redirect to another host, or from `http` to `https`.** Put the final address in `--upstream`.
- **`llm-proxy`: caps are now shared** by all proxies with the same config, and streamed answers are counted in full. You may reach a cap sooner. Raise it if it was set too low.
- **A wrapped server no longer sees Haltwing's own Slack and Telegram secrets** in its environment. If your server needs one of them, give it the value under another name.

### Fixed

- A server that changes its tools stays blocked when the audit log or lockfile can't be written, and in every form the changed list can arrive in. Titles, annotations and output schemas are now pinned too. They are added to your lockfile the next time the tools are seen.
- An approval only counts while the call is still waiting. It does nothing after the deadline, after the computer slept past it, or once the app that asked is gone.
- API keys and request bodies are never sent on to another host by a redirect.
- More kinds of passwords, tokens and keys are hidden from approval cards, the log, Slack and Telegram.
- A kill switch that can't be checked counts as on.
- A full disk, a dropped connection or a broken message no longer crashes a proxy.
- Kill and Deny in Slack reach calls that another proxy is holding.
- Large numbers and unusual line separators in messages arrive unchanged.
- `setup` moves servers from an older version to the one you run, and checks the shared config before it changes anything.

### Added

- `mcp-http` works with remote servers that need a login. Log in from your app as usual. The login server is pinned the first time.
- Streamed answers arrive as they are sent, instead of all at the end.
- Approvals that time out are in the audit log.

## 0.1.0

First release.
