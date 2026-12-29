import crypto from "node:crypto";
import type { ApprovalStatus, PendingApproval, RuleSeverity } from "../types.js";
import { neverReached, type DecisionHelp } from "./explain.js";
import { cutText, showHidden } from "./policy.js";
import { TelegramApprovalBridge } from "./telegram.js";
import { TouchId } from "./touch-id.js";
import { Trust } from "./trust.js";

interface Waiter {
  approval: PendingApproval;
  /** Every argument, without a cut. Kept out of the approval, because it can be long and is seldom asked for. */
  wholeCall: string;
  resolve: (status: ApprovalStatus) => void;
  timer: NodeJS.Timeout;
  expiresAtMs: number;
  /** Whether a person may turn off asking for calls like this one. */
  canPass: boolean;
}

/** Slack reads these characters as formatting, links and mentions. */
const plain = (text: string) =>
  showHidden(text).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/`/g, "\u02CB");

/** Slack refuses a card with a longer block, and escaping makes a text longer. */
export function forSlack(text: string, max: number): string {
  for (let keep = max; ; keep = Math.floor(keep / 2)) {
    const escaped = plain(cutText(text, keep));
    if (escaped.length <= max + 60) return escaped;
  }
}

/** The help in short, above the call itself. */
const helpForSlack = ({ verdict, does, more, undo, approveIf }: DecisionHelp) =>
  [
    `*${verdict}*\n${forSlack(does, 500)}${more ? ` ${forSlack(more, 100)}` : ""}`,
    `*Can you undo it?* ${forSlack(undo, 200)}`,
    `*Approve only if* ${forSlack(approveIf, 200)}`,
  ].join("\n");

const warn = (msg: string) => void process.stderr.write(`[haltwing] ${msg}\n`);

export class ApprovalAirlock {
  private readonly waiters = new Map<string, Waiter>();
  private readonly history: PendingApproval[] = [];
  private readonly timeoutMs: number;
  private readonly slackWebhookUrl?: string;
  private airlockBaseUrl: string;
  private readonly onKill: (reason: string) => void;
  private readonly isKilled: () => boolean;
  private readonly onSettled: (approval: PendingApproval) => void;
  private readonly telegram?: TelegramApprovalBridge;
  /** Asks for a finger, where that is on. */
  public readonly touchId: TouchId;
  /** What a person already said yes to. */
  public readonly trust = new Trust();
  private readonly onPass: (until: number) => void;

  constructor(options: {
    timeoutMs: number;
    slackWebhookUrl?: string;
    telegramBotToken?: string;
    telegramChatId?: string;
    airlockBaseUrl: string;
    onKill: (reason: string) => void;
    /** While this returns true, nothing can be approved through any channel. */
    isKilled?: () => boolean;
    /** Called once for every held call, however it ended. */
    onSettled?: (approval: PendingApproval) => void;
    /** Called when a person turned off asking for a while. */
    onPass?: (until: number) => void;
    touchId?: TouchId;
  }) {
    this.timeoutMs = options.timeoutMs;
    this.slackWebhookUrl = options.slackWebhookUrl;
    this.airlockBaseUrl = options.airlockBaseUrl;
    this.onKill = options.onKill;
    this.isKilled = options.isKilled ?? (() => false);
    this.onSettled = options.onSettled ?? (() => {});
    this.onPass = options.onPass ?? (() => {});
    this.touchId = options.touchId ?? new TouchId(false);
    this.touchId.onDecision = (id, decision, how) => void this.decide(id, decision, `operator:${how}`);
    this.touchId.onPass = () => this.givePass();
    this.touchId.pageUrl = () => this.airlockBaseUrl;
    this.touchId.isKilled = this.isKilled;
    if (options.telegramBotToken && options.telegramChatId) {
      this.telegram = new TelegramApprovalBridge({
        botToken: options.telegramBotToken,
        chatId: options.telegramChatId,
        onDecision: (id, decision, decidedBy) => this.decideFromChat(id, decision, decidedBy),
        stoppedText: (id) => this.stoppedText(id),
      });
    }
  }

  /** The dashboard may end up on another port than configured. */
  public setBaseUrl(url: string): void {
    this.airlockBaseUrl = url;
  }

  public get baseUrl(): string {
    return this.airlockBaseUrl;
  }

  /** Whatever is still held is refused, so nothing waits on a proxy that is going away. */
  public stop(): void {
    this.telegram?.stop();
    this.touchId.stop();
    for (const id of [...this.waiters.keys()]) this.settle(id, "denied", "system:proxy-stopped");
  }

  /** Whether this proxy holds, or recently held, the call. If not, another proxy may. */
  public knows(id: string): boolean {
    return this.waiters.has(id) || this.history.some((a) => a.id === id);
  }

  /** That a refused call never reached its server, if this proxy held it and so knows. */
  public stoppedText(id: string): string | undefined {
    return this.history.find((a) => a.id === id)?.stopped;
  }

  /** What a held call would do, with only the secrets left out. */
  public wholeCall(id: string): string | undefined {
    return this.waiters.get(id)?.wholeCall;
  }

  /** Someone pressed the button for it in the dashboard. Returns whether the call is still held here. */
  public askTouchId(id: string): boolean {
    this.expireOverdue();
    const waiter = this.waiters.get(id);
    if (waiter) this.touchId.ask(waiter.approval, waiter.wholeCall, { asked: true });
    return waiter !== undefined;
  }

  /**
   * A decision from a chat, whose sender was already checked. A kill always counts, even for a
   * call that is over or held by another proxy: whoever pressed it wants everything to stop.
   */
  public decideFromChat(id: string, decision: "approved" | "denied" | "killed", decidedBy: string): "applied" | "refused" | "unknown" {
    if (this.decide(id, decision, decidedBy)) return "applied";
    if (decision === "killed") {
      // Also if this proxy is stopped already, because a cap that tripped here didn't stop the others.
      this.kill(`Killed by ${decidedBy}`);
      return "applied";
    }
    return this.knows(id) ? "refused" : "unknown";
  }

  public async requestApproval(params: {
    workspace: string;
    project?: string;
    developer?: string;
    agentId: string;
    serverId: string;
    toolName: string;
    redactedArgs: string;
    ruleId: string;
    ruleDescription: string;
    severity: RuleSeverity;
    wholeCall?: string;
    help?: DecisionHelp;
    canPass?: boolean;
    /** This server has been asking often, so its popup offers to stop that. */
    offerPass?: boolean;
    /** Aborted when whoever made the call stops waiting for it. */
    signal?: AbortSignal;
  }): Promise<{ approval: PendingApproval; decision: ApprovalStatus }> {
    const { signal, wholeCall = params.redactedArgs, canPass = false, offerPass = false, ...call } = params;
    const id = `apr_${crypto.randomBytes(6).toString("hex")}`;
    const now = Date.now();
    const approval: PendingApproval = {
      id,
      createdAt: new Date(now).toISOString(),
      expiresAt: new Date(now + this.timeoutMs).toISOString(),
      ...call,
      status: "pending",
    };

    const decisionPromise = new Promise<ApprovalStatus>((resolve) => {
      const timer = setTimeout(() => this.expire(id), this.timeoutMs);
      this.waiters.set(id, { approval, wholeCall, resolve, timer, expiresAtMs: now + this.timeoutMs, canPass });
    });
    const onAbort = () => void this.settle(id, "denied", "system:client-gone");
    if (signal?.aborted) onAbort();
    else signal?.addEventListener("abort", onAbort, { once: true });

    if (this.slackWebhookUrl) {
      void this.notifySlack(approval);
    }
    if (this.telegram) {
      void this.telegram.sendApprovalCard(approval);
    }
    if (!signal?.aborted) this.touchId.ask(approval, wholeCall, { offerPass: offerPass && canPass });

    const decision = await decisionPromise;
    signal?.removeEventListener("abort", onAbort);
    return { approval, decision };
  }

  /**
   * Resolves a held call. Returns null, leaving any held call as it was, if the id is
   * unknown, resolved or expired, or if it is an approval while the kill switch is on.
   */
  public decide(
    id: string,
    decision: "approved" | "denied" | "killed",
    decidedBy = "operator",
  ): PendingApproval | null {
    this.expireOverdue();
    if (!this.waiters.has(id)) return null;
    if (decision === "approved" && this.isKilled()) return null;
    return this.settle(id, decision, decidedBy);
  }

  /** A person said that this server needn't ask for a while. That answers what it asks now, too. */
  private givePass(): void {
    if (this.isKilled()) return;
    this.expireOverdue();
    this.onPass(this.trust.givePass());
    for (const [id, { canPass }] of [...this.waiters]) if (canPass) this.decide(id, "approved", "operator:pass");
  }

  /** Every held call ends here, exactly once. */
  private settle(id: string, status: Exclude<ApprovalStatus, "pending">, decidedBy: string): PendingApproval | null {
    const waiter = this.waiters.get(id);
    if (!waiter) return null;
    clearTimeout(waiter.timer);
    this.waiters.delete(id);
    this.touchId.close(id);
    const { approval } = waiter;
    delete approval.touchId;
    approval.status = status;
    approval.decidedAt = new Date().toISOString();
    approval.decidedBy = decidedBy;
    approval.stopped = neverReached(approval);
    this.recordHistory(approval);
    if (status === "killed") this.kill(`Operator killed agent via Airlock approval ${id} (${approval.toolName})`);
    try {
      this.onSettled(approval);
    } catch (err) {
      warn(`Could not record the decision on ${id}: ${String(err)}`);
    }
    waiter.resolve(status);
    return approval;
  }

  /** Whoever waits for the decision must get it, even if part of the stop fails. */
  private kill(reason: string): void {
    try {
      this.onKill(reason);
    } catch (err) {
      warn(`Kill switch: ${String(err)}`);
    }
  }

  private expire(id: string): void {
    this.settle(id, "timed_out", "system:fail-closed-timeout");
  }

  /** Timers stand still while the computer sleeps, so check the clock too. */
  private expireOverdue(): void {
    for (const [id, { expiresAtMs }] of [...this.waiters]) {
      if (Date.now() >= expiresAtMs) this.expire(id);
    }
  }

  public listPending(): PendingApproval[] {
    this.expireOverdue();
    return Array.from(this.waiters.values()).map((w) => w.approval);
  }

  public listHistory(limit = 30): PendingApproval[] {
    return this.history.slice(-limit).reverse();
  }

  private recordHistory(approval: PendingApproval): void {
    this.history.push(approval);
    if (this.history.length > 200) this.history.shift();
  }

  private async notifySlack(approval: PendingApproval): Promise<void> {
    if (!this.slackWebhookUrl) return;
    try {
      const res = await fetch(this.slackWebhookUrl, {
        method: "POST",
        signal: AbortSignal.timeout(10_000),
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          text: `[HALTWING AIRLOCK] ${approval.severity.toUpperCase()}: Agent "${forSlack(approval.agentId, 200)}" ${approval.developer ? `of ${forSlack(approval.developer, 100)} ` : ""}paused on ${forSlack(approval.toolName, 200)}${approval.project ? ` in ${forSlack(approval.project, 100)}` : ""}`,
          blocks: [
            {
              type: "header",
              text: {
                type: "plain_text",
                text: `HALTWING AIRLOCK — ${approval.severity.toUpperCase()} ACTION PAUSED`,
              },
            },
            ...(approval.help ? [{ type: "section", text: { type: "mrkdwn", text: helpForSlack(approval.help) } }] : []),
            {
              type: "section",
              fields: [
                ...(approval.developer ? [{ type: "mrkdwn", text: `*Developer:*\n${forSlack(approval.developer, 100)}` }] : []),
                ...(approval.project ? [{ type: "mrkdwn", text: `*Project:*\n${forSlack(approval.project, 100)}` }] : []),
                { type: "mrkdwn", text: `*Agent:*\n\`${forSlack(approval.agentId, 200)}\`` },
                { type: "mrkdwn", text: `*Tool:*\n\`${forSlack(approval.toolName, 200)}\`` },
                { type: "mrkdwn", text: `*Rule:*\n${forSlack(approval.ruleDescription, 500)}` },
                { type: "mrkdwn", text: `*Airlock UI:*\n${this.airlockBaseUrl}${approval.developer ? `\n(only on the computer of ${forSlack(approval.developer, 100)})` : ""}` },
              ],
            },
            {
              type: "section",
              text: {
                type: "mrkdwn",
                text: `*What it wants to do:*\n\`\`\`\n${forSlack(approval.redactedArgs, 2500)}\n\`\`\``,
              },
            },
            {
              type: "actions",
              elements: [
                {
                  type: "button",
                  text: { type: "plain_text", text: "Approve Once" },
                  style: "primary",
                  action_id: "haltwing_approve",
                  value: `approved:${approval.id}`,
                },
                {
                  type: "button",
                  text: { type: "plain_text", text: "Deny" },
                  action_id: "haltwing_deny",
                  value: `denied:${approval.id}`,
                },
                {
                  type: "button",
                  text: { type: "plain_text", text: "KILL AGENT" },
                  style: "danger",
                  action_id: "haltwing_kill",
                  value: `killed:${approval.id}`,
                },
              ],
            },
          ],
        }),
      });
      if (!res.ok) warn(`Slack did not take the alert for ${approval.id} (HTTP ${res.status}). Decide it at ${this.airlockBaseUrl}`);
    } catch (err) {
      // The call stays held. The webhook URL is a secret, so it isn't printed.
      warn(`Slack could not be reached for ${approval.id} (${(err as Error).name}). Decide it at ${this.airlockBaseUrl}`);
    }
  }
}
