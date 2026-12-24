import type { PendingApproval } from "../types.js";

export interface TelegramBridgeOptions {
  botToken: string;
  chatId: string;
  /** Return false if the decision had no effect. */
  onDecision: (approvalId: string, decision: "approved" | "denied" | "killed", decidedBy: string) => unknown;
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

export class TelegramApprovalBridge {
  private readonly botToken: string;
  private readonly chatId: string;
  private readonly onDecision: TelegramBridgeOptions["onDecision"];
  private readonly apiBase: string;
  private polling = false;
  private offset = 0;
  private stopRequested = false;

  constructor(options: TelegramBridgeOptions) {
    this.botToken = options.botToken;
    this.chatId = String(options.chatId);
    this.onDecision = options.onDecision;
    this.apiBase = (options.apiBaseUrl ?? "https://api.telegram.org").replace(/\/+$/, "");
  }

  private endpoint(method: string): string {
    return `${this.apiBase}/bot${this.botToken}/${method}`;
  }

  public async sendApprovalCard(approval: PendingApproval): Promise<void> {
    const text = [
      `HALTWING AIRLOCK [${approval.severity.toUpperCase()}]`,
      `Agent: ${approval.agentId}`,
      `Server: ${approval.serverId}`,
      `Tool: ${approval.toolName}`,
      `Rule: ${approval.ruleDescription}`,
      "",
      `Args (redacted):`,
      approval.redactedArgs.slice(0, 700),
    ].join("\n");

    try {
      await fetch(this.endpoint("sendMessage"), {
        method: "POST",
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
      this.ensurePolling();
    } catch {
      // Fail-closed: notification failure never bypasses approval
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
      try {
        const res = await fetch(
          this.endpoint(`getUpdates?timeout=15&offset=${this.offset}&allowed_updates=["callback_query"]`),
        );
        if (!res.ok) {
          await new Promise((r) => setTimeout(r, 2000));
          continue;
        }
        const json = (await res.json()) as { ok?: boolean; result?: TelegramUpdate[] };
        const updates = json.result ?? [];
        for (const u of updates) {
          this.offset = Math.max(this.offset, u.update_id + 1);
          await this.handleCallback(u);
        }
      } catch {
        await new Promise((r) => setTimeout(r, 2000));
      }
    }
    this.polling = false;
  }

  public async handleCallback(update: TelegramUpdate): Promise<boolean> {
    const cb = update.callback_query;
    if (!cb || !cb.data) return false;

    // Strict authorization check: only accept button presses from the configured chat
    const incomingChatId = String(cb.message?.chat?.id ?? "");
    if (incomingChatId !== this.chatId) {
      return false;
    }

    const [action, approvalId] = cb.data.split(":");
    if (
      !approvalId ||
      (action !== "approved" && action !== "denied" && action !== "killed")
    ) {
      return false;
    }

    const actor = cb.from?.username
      ? `telegram:@${cb.from.username}`
      : `telegram:${cb.from?.first_name ?? "operator"}`;

    const applied = this.onDecision(approvalId, action, actor) !== false;
    const outcome = applied
      ? `${action.toUpperCase()} by ${actor}`
      : `NOT ${action.toUpperCase()}: already resolved, or the kill switch is on`;

    // Acknowledge Telegram spinner and update card status
    try {
      await fetch(this.endpoint("answerCallbackQuery"), {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          callback_query_id: cb.id,
          text: `Haltwing: ${outcome}`,
        }),
      });
      if (cb.message?.message_id) {
        await fetch(this.endpoint("editMessageText"), {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            chat_id: this.chatId,
            message_id: cb.message.message_id,
            text: `${cb.message.text ?? ""}\n\n[${applied ? "DECIDED: " : ""}${outcome}]`,
          }),
        });
      }
    } catch {
      // Ignore UI update failures
    }
    return true;
  }
}
