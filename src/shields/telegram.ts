import type { PendingApproval } from "../types.js";
import { cutText, showHidden } from "./policy.js";

export interface TelegramBridgeOptions {
  botToken: string;
  chatId: string;
  /** Return "unknown" if another proxy may hold the call, or "refused" (or false) if nothing changed. */
  onDecision: (approvalId: string, decision: "approved" | "denied" | "killed", decidedBy: string) => unknown;
  /** What to add once a call was refused. */
  stoppedText?: (approvalId: string) => string | undefined;
  apiBaseUrl?: string;
}

interface TelegramUpdate {
  update_id: number;
  callback_query?: {
    id: string;
    from?: { username?: string; first_name?: string; id?: number };
    message?: { chat?: { id?: number | string }; message_id?: number; text?: string };
    data?: string;
  };
}

const POLL_MS = 1000;
const TIMEOUT_MS = 10_000;
/** How long an answer for another proxy stays in the shared inbox before anyone may clear it. */
const FOREIGN_MS = 30_000;

/** One message holds 4096 characters, and Telegram refuses a longer one. The rest is for the answer that is added later. */
const MAX_TEXT = 3700;
const short = (text: string) => showHidden(cutText(text, 250));
const pause = (ms: number) => new Promise<void>((r) => setTimeout(r, ms).unref());
const warn = (msg: string) => void process.stderr.write(`[haltwing] ${msg}\n`);

/**
 * Every proxy on a config polls the same bot, and Telegram hands each answer out until someone
 * confirms it. So each proxy handles its own calls, and leaves the rest for the others to see.
 */
export class TelegramApprovalBridge {
  private readonly botToken: string;
  private readonly chatId: string;
  private readonly onDecision: TelegramBridgeOptions["onDecision"];
  private readonly stoppedText: NonNullable<TelegramBridgeOptions["stoppedText"]>;
  private readonly apiBase: string;
  private polling = false;
  private offset = 0;
  private stopRequested = false;
  private readonly handled = new Set<number>();
  /** When each answer for another proxy was first seen here. */
  private readonly foreign = new Map<number, number>();

  constructor(options: TelegramBridgeOptions) {
    this.botToken = options.botToken;
    this.chatId = String(options.chatId);
    this.onDecision = options.onDecision;
    this.stoppedText = options.stoppedText ?? (() => undefined);
    this.apiBase = (options.apiBaseUrl ?? "https://api.telegram.org").replace(/\/+$/, "");
  }

  private endpoint(method: string): string {
    return `${this.apiBase}/bot${this.botToken}/${method}`;
  }

  public async sendApprovalCard(approval: PendingApproval): Promise<void> {
    this.ensurePolling();
    const { help } = approval;
    const head = [
      `HALTWING AIRLOCK [${approval.severity.toUpperCase()}]`,
      ...(help
        ? ["", help.verdict, `${short(help.does)}${help.more ? ` ${short(help.more)}` : ""}`, `Can you undo it? ${short(help.undo)}`, `Approve only if ${short(help.approveIf)}`, ""]
        : []),
      ...(approval.developer ? [`Developer: ${short(approval.developer)}`] : []),
      ...(approval.project ? [`Project: ${short(approval.project)}`] : []),
      `Agent: ${short(approval.agentId)}`,
      `Server: ${short(approval.serverId)}`,
      `Tool: ${short(approval.toolName)}`,
      `Rule: ${short(approval.ruleDescription)}`,
      "",
      "",
    ].join("\n");
    const text = head + cutText(approval.redactedArgs, Math.min(2500, Math.max(500, MAX_TEXT - 50 - head.length)));

    try {
      const res = await fetch(this.endpoint("sendMessage"), {
        method: "POST",
        signal: AbortSignal.timeout(TIMEOUT_MS),
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          chat_id: this.chatId,
          text,
          reply_markup: {
            inline_keyboard: [
              [
                { text: "Approve Once", callback_data: `approved:${approval.id}` },
                { text: "Deny", callback_data: `denied:${approval.id}` },
              ],
              [{ text: "KILL AGENT", callback_data: `killed:${approval.id}` }],
            ],
          },
        }),
      });
      if (!res.ok) warn(`Telegram did not take the alert for ${approval.id} (HTTP ${res.status}). Decide it in the console.`);
    } catch (err) {
      // The call stays held. The URL holds the bot token, so it isn't printed.
      warn(`Telegram could not be reached for ${approval.id} (${(err as Error).name}). Decide it in the console.`);
    }
  }

  public ensurePolling(): void {
    if (this.polling) return;
    this.stopRequested = false;
    this.polling = true;
    void this.pollLoop();
  }

  public stop(): void {
    this.stopRequested = true;
    this.polling = false;
  }

  private async pollLoop(): Promise<void> {
    while (!this.stopRequested) {
      let wait = POLL_MS;
      try {
        // Short polls: Telegram cancels one long poll as soon as another proxy starts its own.
        const res = await fetch(this.endpoint(`getUpdates?timeout=0&offset=${this.offset}&allowed_updates=["callback_query"]`), {
          signal: AbortSignal.timeout(TIMEOUT_MS),
        });
        if (res.ok) await this.handleUpdates(((await res.json()) as { result?: TelegramUpdate[] }).result ?? []);
        else wait = 2000;
      } catch {
        wait = 2000;
      }
      // Uneven, so that proxies started together don't keep polling at the same moment.
      await pause(wait * (0.75 + Math.random() / 2));
    }
    this.polling = false;
  }

  private async handleUpdates(updates: TelegramUpdate[]): Promise<void> {
    const now = performance.now();
    for (const update of updates) {
      const id = update.update_id;
      if (this.handled.has(id) || this.foreign.has(id)) continue;
      if ((await this.handle(update)) === "unknown") this.foreign.set(id, now);
      else this.handled.add(id);
    }
    // Confirm everything up to the first answer that another proxy may still need.
    for (const { update_id: id } of updates) {
      const since = this.foreign.get(id);
      if (since !== undefined && now - since < FOREIGN_MS) break;
      this.offset = id + 1;
      this.foreign.delete(id);
      this.handled.delete(id);
    }
  }

  /** Whether the update was a valid button press from the configured chat. */
  public async handleCallback(update: TelegramUpdate): Promise<boolean> {
    return (await this.handle(update)) !== "ignored";
  }

  private async handle(update: TelegramUpdate): Promise<"decided" | "unknown" | "ignored"> {
    const cb = update.callback_query;
    if (!cb || !cb.data) return "ignored";

    // Strict authorization check: only accept button presses from the configured chat
    const incomingChatId = String(cb.message?.chat?.id ?? "");
    if (incomingChatId !== this.chatId) {
      return "ignored";
    }

    const [action, approvalId] = cb.data.split(":");
    if (
      !approvalId ||
      (action !== "approved" && action !== "denied" && action !== "killed")
    ) {
      return "ignored";
    }

    const actor = cb.from?.username
      ? `telegram:@${cb.from.username}`
      : // Anyone can take any first name, also one that looks like a username. The number can't be chosen.
        `telegram:${showHidden(cutText(cb.from?.first_name ?? "operator", 60)).replace(/^@+/, "")}${cb.from?.id === undefined ? "" : ` (id ${cb.from.id})`}`;

    const result = this.onDecision(approvalId, action, actor);
    if (result === "unknown") return "unknown";
    const applied = result !== false && result !== "refused";
    const stopped = applied ? this.stoppedText(approvalId) : undefined;
    const outcome = applied
      ? `${action.toUpperCase()} by ${actor}`
      : `NOT ${action.toUpperCase()}: already resolved, or the kill switch is on`;

    // Acknowledge Telegram spinner and update card status
    try {
      await fetch(this.endpoint("answerCallbackQuery"), {
        method: "POST",
        signal: AbortSignal.timeout(TIMEOUT_MS),
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          callback_query_id: cb.id,
          text: `Haltwing: ${outcome}`,
        }),
      });
      if (cb.message?.message_id) {
        await fetch(this.endpoint("editMessageText"), {
          method: "POST",
          signal: AbortSignal.timeout(TIMEOUT_MS),
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            chat_id: this.chatId,
            message_id: cb.message.message_id,
            text: `${cb.message.text ?? ""}\n\n[${applied ? "DECIDED: " : ""}${outcome}]${stopped ? `\n\nSTOPPED. ${stopped}` : ""}`,
          }),
        });
      }
    } catch {
      // Ignore UI update failures
    }
    return "decided";
  }
}
