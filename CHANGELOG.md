# Changelog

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
