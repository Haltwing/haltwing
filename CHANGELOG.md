# Changelog

## 0.6.3

Asks before messages, sharing, publishing and database branches in more tools. If your config has its own `rules`, they stay as they are, so copy the new ones from `haltwing.config.example.json` if you want them.

- **The dashboard and the Touch ID popup look like the website:** black, white wings, and one color for calls that wait for you.
- **Turning on row level security goes through:** `ALTER TABLE notes ENABLE ROW LEVEL SECURITY`, which most Supabase migrations do for every new table. Turning it off is still held.
- **More tools ask, by what they do and not only by one spelling of their name:**
  - Messages to an email address or a phone number, replies to an email and forwarding one, such as Gmail's `send_message`, `reply` and `forward`. A post in a chat channel, a draft and a label don't ask.
  - Sharing a file (`share_file`), and publishing a site, theme, video or post for everyone.
  - Deleting, resetting or merging a copy of a database (`delete_branch` with a `branch_id`), and pausing a project. A git branch doesn't ask.
  - GraphQL changes that delete, cancel, refund or take money, such as `productDelete` or `refundCreate` in Shopify. Other changes don't ask.

## 0.6.2

Asks less often, needs a passcode less often, and catches two mistakes that are easy to miss. If your config has its own `rules`, they stay as they are.

- **Don't ask for 1 hour.** If a server asks twice in 10 minutes, the Touch ID popup offers this. After your finger, that server's calls go through for an hour and are only written to the log, **also ones that delete**. Money calls and your team's rules still ask, and what is always blocked stays blocked. **Ask again** in the dashboard ends it. So does restarting the app, or a reset of the kill switch.
- **No passcode with the lid closed.** The popup then asks for the password of your Mac.
- **One yes covers a conversation.** After you approve an email or text message, more messages with the same tool to the same people go through for 30 minutes. A new recipient or attachment asks again.
- **Writing a migration goes through.** A file that contains `DROP TABLE` drops nothing. Running it is still held.
- **Looking at money goes through** with names like `get_invoice` too. `get_refund` still asks, because it can mean "make one".
- **A message, note or document may mention `.env`.** Any other tool that does still asks. Reading the file itself is still refused.
- **Adding to a table goes through:** `ALTER TABLE users ADD COLUMN age int`. Anything else an `ALTER TABLE` does is still held.
- **Listing money goes through,** such as `list_invoices` or `list_refunds`. Moving it is still held.
- **Text for people goes through:** a pull request, issue or comment may say `DROP TABLE` or `.env`, and a file may mention `.env`. The file `.env` itself stays closed.
- **`cp .env.example .env` asks now** instead of being refused.
- **Deleting whatever a text search finds is held:** `DELETE FROM users WHERE email LIKE '%test%'` also deletes a customer called Testa. Deleting by id, date or status goes through.
- **An `UPDATE` without a `WHERE` is held,** because it changes every row.
- `setup` no longer ends with the command that removes Haltwing. It's in `npx haltwing --help` and the README.
- **Slack and Telegram settings from the environment work next to a config made by `init`.** `init` writes those settings empty, and an empty one used to switch off `HALTWING_TELEGRAM_BOT_TOKEN` and the others without a word.
- The interactive demo prints the address of its own dashboard, also when port 8788 is taken.

## 0.6.1

Makes it harder to remove Haltwing by accident, after that happened in the first real install by an agent. What gets held, blocked or allowed has not changed.

- **`setup` no longer hands the removal command to an agent.** It used to be the last thing it printed, so the agent passed it on, and it looked like the next step.
- **`setup --undo` says what it does,** and pressing Enter now means no. `--yes` still skips the question.
- **It names the apps to restart,** and says that Codex also runs inside the ChatGPT app.

## 0.6.0

`haltwing setup` now protects the MCP servers in Codex too, and your agent can do the whole setup for you. What gets held, blocked or allowed has not changed.

### How to upgrade

- **If you ran `haltwing setup`:** run `npx haltwing@latest setup`, then restart your AI apps.
- **Otherwise:** use `haltwing@0.6.0` where you start it, and restart it.

Your config, passcode, pinned tools and audit log carry over.

### New

- **`setup` covers Codex,** in `~/.codex/config.toml` or where `CODEX_HOME` says. It changes only the command of each local server, and leaves your comments and everything else as they were. `setup --undo` puts it back. Servers that the ChatGPT app brings itself are left alone.
- **It gives you time to answer.** Codex gives up on a call after a minute, and a held call waits up to 110 seconds. So `setup` sets `tool_timeout_sec = 120` for those servers, unless you already have a longer one.
- **One line for your agent.** Paste this to Claude Code, Codex, Cursor or any agent that can run commands: `Install Haltwing for me: run npx -y haltwing@latest setup --yes, then tell me what I have to do next.` Restarting your apps and approving calls stay with you.
- The skill for agents no longer asks again if you already told your agent to install Haltwing.

## 0.5.0

On a Mac with Touch ID you can approve a held call with your finger, without a passcode. What gets held, blocked or allowed has not changed.

### How to upgrade

- **If you ran `haltwing setup`:** run `npx haltwing@latest setup`, say yes to Touch ID, then restart your AI apps.
- **Otherwise:** use `haltwing@0.5.0` where you start it, and restart it. To turn on Touch ID, run `npx haltwing@latest setup` as well.

Your config, passcode, pinned tools and audit log carry over. A passcode you already have keeps working next to Touch ID.

### New

- **When a call is held, a popup of macOS asks for your finger,** in front of whatever you are doing. It shows the start of the real call, and says if there is more. Your finger approves that one call. **Deny** denies it. **See the whole call** opens the dashboard.
- **No answer is never a yes.** If the popup is closed, crashes or can't open, the call stays held for the dashboard, Slack or Telegram until its time is up.
- **`haltwing setup` turns it on, after asking.** It makes a small app in `~/.haltwing/touch-id`, on your Mac, with the tools that come with macOS. Nothing is downloaded. `setup --undo` removes it, and `"touchId": false` in the config turns it off.
- **You need no passcode then,** also not to lift the kill switch: `haltwing reset` and the button in the dashboard ask for your finger or the password of your Mac. Setting a first passcode asks for that too, so an agent can't set one and approve with it.
- **One popup at a time,** also when many servers run. At most 3 a minute open by themselves. Later calls wait in the dashboard, where **Approve with Touch ID** asks for one.
- **You choose how often the dashboard asks for your passcode:** every time, or after 10 minutes, 30 minutes or 1 hour without an approval. The choice is next to the passcode. **It is 30 minutes unless you change it, and was 10 before.** Time that your computer sleeps counts now too. Every held call still needs its own click.
- **Without Touch ID, approving works as before.** On Linux, on Windows, over a remote connection or with the lid closed, the passcode works as before. The dashboard says why Touch ID can't be used.
- The audit log says `operator:touch-id` for calls answered in the popup. `GET /api/state` has a new field `touchId`, and there is a new endpoint `POST /api/approvals/:id/touch-id`.

A finger proves that a person approved. It doesn't protect against a program that can change Haltwing's own files, and neither does the passcode.

## 0.4.0

A team can now share rules, and the tools of its MCP servers, by committing them to its repository. In a project without a `.haltwing` folder, what gets held, blocked or allowed has not changed.

### How to upgrade

- **If you ran `haltwing setup`:** run `npx haltwing@latest setup`, then restart your AI apps.
- **Otherwise:** use `haltwing@0.4.0` where you start it, and restart it.

Your config, passcode, pinned tools and audit log carry over. Older versions ignore the `.haltwing` folder of a project.

### New

- **`.haltwing/config.json` adds rules for everyone who works on a repository.** Haltwing reads it when Claude Code or Cursor starts it for that project. Claude Desktop chat doesn't say which project you work on, so it isn't used there.
- **`.haltwing/lock.json` holds the tools the project agreed on.** A server that shows other tools is closed, with the names of the ones that changed. A server the project hasn't agreed on isn't started. Your own pins and rules still count as well.
- **Both can only make things stricter.** They can't allow a call, or change anyone's own rules and settings. If one has a mistake, every tool call in that project is refused, and the message says how to fix it.
- **`haltwing team init`** writes the folder and puts Haltwing in front of the servers in `.mcp.json` and `.cursor/mcp.json`. It shows the changes, asks, and `--undo` takes them back.
- **`haltwing team pin`** starts those servers once, after asking, and writes down their tools.
- **`haltwing setup <folder>`** says what a cloned project adds, asks, and sets up this computer. It starts nothing of the project.
- **`haltwing team check`** says if the folder can be used. With `--base <git ref>` it fails if something is weaker than it was there: a rule, a cap, or a server without Haltwing or without agreed tools.
- **The GitHub action does that check on pull requests,** and warns when a maintainer has to look at a changed lock file or workflow. The label `haltwing-approved` lets a weaker state through on purpose. `team init --github --owner @your-org/your-team` adds the workflow and CODEOWNERS.
- **Messages in a shared channel can say whose computer it is.** Set `developerName` yourself. They also name the project, and the log records both next to who decided.
- **You can see that it is on:** in the log when a proxy starts, in the dashboard, and in the name of the rule on a held call, which starts with `team:`. `GET /api/state` has a new field `team`.
- **On Windows, Haltwing can start servers that use `npx`.** Checked with a stand-in, not on a real Windows computer.

### In the dashboard

- **A held call waits 110 seconds for an answer, not 60.** If your config sets `approvalTimeoutMs`, your own time stays.
- **You see what became of a call.** After Approve once, Deny, Kill agent or no answer, the card turns into its result, and then moves into the audit trail as its own line. If your computer is set to less motion, it only fades.
- **After an approval it says that the call was let through to its server.** It doesn't say that the call worked, because Haltwing doesn't look at the answer.
- **"You missed 1 call" stays until you press Got it,** if nobody answered in time while the page was open.
- **Keys meant for another window press nothing.** Tab, Enter and Space do nothing for 1.5 seconds after you come to the page. Before, Tab and then Enter could stop all agents. The passcode box works at once. And **Stop all agents** only listens to the keyboard once it has had its ring for 0.8 seconds. A click still works at once.
- **A button that moves under a mouse that is still can't be pressed for 2 seconds,** or until you move the mouse.

### Fixed

- `haltwing scan` printed a file name with a line break as it was, so a pull request could write lines of its own into a CI log.
- `haltwing scan` took a database URL with a variable as its password, like `postgres://app:${DB_PASS}@host`, for a leaked password.
- A Telegram user without a username is recorded with their number, because anyone can choose any first name.

It covers only calls that go through Haltwing. Each person still approves their own calls, on their own computer.

## 0.3.1

The local dashboard has a new look, and it is harder to miss a call that waits for you. What gets held, blocked or allowed has not changed.

### How to upgrade

- **If you ran `haltwing setup`:** run `npx haltwing@latest setup`, then restart your AI apps.
- **Otherwise:** use `haltwing@0.3.1` where you start it, and restart it.

Your config, passcode, pinned tools and audit log carry over.

### New

- **The dashboard looks like the console on haltwing.com.** The audit trail says what happened in plain words, in your local time. Click an entry for its details.
- **A held call has a large countdown.** The title and icon of the browser tab show it too, so you can see it from another tab.
- **It is clear when the page is locked.** The passcode box is next to the held call, and **Unlock to approve** takes you there. Deny and Kill agent work without the passcode, as before.
- **"Wrong passcode." stays until you try again.** It used to go away after 10 seconds.
- Deny is red, and Kill agent has a red outline.

The page still loads nothing from the internet. It includes the Host Grotesk font (SIL Open Font License, see `LICENSE-HostGrotesk.txt`).

## 0.3.0

A held call now tells you what it would do, so you can decide. This release also fixes what people ran into first in 0.2.1: `setup` stopping while Claude Code is open, and wrong totals in the dashboard.

### How to upgrade

- **If you ran `haltwing setup`:** run `npx haltwing@latest setup`, then restart your AI apps.
- **Otherwise:** use `haltwing@0.3.0` where you start it, and restart it.
- **If your config has its own `rules`:** they stay as they are. To get the new ones, take `rules` out of the file, or copy them from `haltwing.config.example.json`.

Your config, passcode, pinned tools and audit log carry over.

### New

- **Every held call comes with help to decide.** Above the call, the card says how dangerous it looks (**LOOKS DANGEROUS**, **CHECK FIRST** or **LOOKS ROUTINE**), what it would do and to what, if you can undo it, what the agent did just before, and when to approve it. For example: *Deletes the whole "users" table and every row in it. No. Only a backup brings it back.* The raw call is still there, and approving still needs your passcode.
  - The help is worked out on your computer with fixed rules. No AI and no network are involved. If a call does several things, the card names the worst one and says that there is more. If Haltwing can't tell, it says so.
  - It is a help, not a promise: Haltwing sees the call, not what the server does with it.
  - Slack and Telegram show a short version.
- **A refused call says STOPPED, large, and what never happened:** *DROP TABLE users never reached prod-postgres. Nothing was changed by this call.* It stays for 12 seconds. You also see it when nobody answered in time and after KILL AGENT, but only if the call really wasn't sent.
- **The agent is told that a person said no,** that nothing was sent, and not to try the same thing in another way. Before, it only read that the call was not approved.
- `/api/state` has two new fields for held calls: `help`, and `stopped` after a refusal. Nothing else in it changed.

### Fixed

- **`setup` works while Claude Code or another app is open.** These apps write to their settings file all the time, and `setup` used to stop when that happened. Now it reads the file again right before it writes, and keeps what the app wrote. If the servers in it are no longer the ones you said yes to, it asks again. If a file can't be updated, `setup` names it at the end and exits with 1, instead of telling you to restart that app.
- **The dashboard's totals count each call once, by how it ended.** Before, a call that was held counted as allowed, even if you denied it. Calls that were denied, timed out, refused by a rule, frozen or killed now count as blocked.
- **A browser agent can look at its page as often as it needs to.** A repeated call, such as `browser_snapshot`, starts from zero when the agent does something new in between. Repeating it with nothing new in between is still refused after 5 times a minute, and so are two calls that only take turns.
- **A long outage at your model provider no longer stops everything.** Errors that go on after a pause make the next pause longer: 1, 2, 4 and then 5 minutes. Nobody has to enter a passcode, and requests go through again once the provider works. A used-up spending cap still stops everything.
- **`ssh -i <key>` and `ssh-keygen -f <key>` wait for your approval.** They used to be refused, with no way to allow them. Reading or copying a private key is still refused. If the command comes as a list of separate arguments, it is refused as before.
- **Tools whose name says they delete something important wait for your approval,** such as `delete_user`, `deactivate_application`, `d1_database_delete` or `deleteRepository`. Everyday ones, such as `delete_file`, `delete_comment` and `remove_label`, go through as before. The new rule is `approve-destructive-tool`.
- **Rules read `camelCase` names too.** A rule for `send_email` now also covers `sendEmail`. That goes for your own rules as well.
- **`setup` says how many remote servers it doesn't cover,** and gives a `haltwing mcp-http` command for each. Parts of an address that could be a key are not shown.
- **More calls wait for your approval:** `rm -r ~`, `rm -rf ~//`, `find / -delete`, copying the whole `.ssh` folder, `DELETE … WHERE 1=1`, and `DROP VIEW`, `DROP USER` and `DROP ROLE` in tools that run SQL.
- A comment of more than 500 characters no longer keeps `DROP … TABLE` from being held, and a long secret in a call no longer keeps the approval card from saying that another match is hidden.
- **`setup --undo` puts back the exact text of a file,** with its layout, if nothing else in it changed since. Before, short lists were spread over several lines, and servers without `args` got an empty list.
- If Haltwing takes too long to start during `setup`, it says so instead of `spawnSync … ETIMEDOUT`.
- The dashboard fits on a phone screen.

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
