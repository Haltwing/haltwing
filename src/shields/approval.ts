import crypto from "node:crypto";
import type { ApprovalStatus, PendingApproval, RuleSeverity } from "../types.js";
import { TelegramApprovalBridge } from "./telegram.js";

interface Waiter {
  approval: PendingApproval;
  resolve: (status: ApprovalStatus) => void;
  timer: NodeJS.Timeout;
}

export class ApprovalAirlock {
  private readonly waiters = new Map<string, Waiter>();
  private readonly history: PendingApproval[] = [];
  private readonly timeoutMs: number;
  private readonly slackWebhookUrl?: string;
  private airlockBaseUrl: string;
  private readonly onKill: (reason: string) => void;
  private readonly isKilled: () => boolean;
  private readonly telegram?: TelegramApprovalBridge;

  constructor(options: {
    timeoutMs: number;
    slackWebhookUrl?: string;
    telegramBotToken?: string;
    telegramChatId?: string;
    airlockBaseUrl: string;
    onKill: (reason: string) => void;
    /** While this returns true, nothing can be approved through any channel. */
    isKilled?: () => boolean;
  }) {
    this.timeoutMs = options.timeoutMs;
    this.slackWebhookUrl = options.slackWebhookUrl;
    this.airlockBaseUrl = options.airlockBaseUrl;
    this.onKill = options.onKill;
    this.isKilled = options.isKilled ?? (() => false);
    if (options.telegramBotToken && options.telegramChatId) {
      this.telegram = new TelegramApprovalBridge({
        botToken: options.telegramBotToken,
        chatId: options.telegramChatId,
        onDecision: (id, decision, decidedBy) => this.decide(id, decision, decidedBy) !== null,
      });
    }
  }

  /** The dashboard may end up on another port than configured. */
  public setBaseUrl(url: string): void {
    this.airlockBaseUrl = url;
  }

  public stop(): void {
    this.telegram?.stop();
  }

  public async requestApproval(params: {
    workspace: string;
    agentId: string;
    serverId: string;
    toolName: string;
    redactedArgs: string;
    ruleId: string;
    ruleDescription: string;
    severity: RuleSeverity;
  }): Promise<{ approval: PendingApproval; decision: ApprovalStatus }> {
    const id = `apr_${crypto.randomBytes(6).toString("hex")}`;
    const now = Date.now();
    const approval: PendingApproval = {
      id,
      createdAt: new Date(now).toISOString(),
      expiresAt: new Date(now + this.timeoutMs).toISOString(),
      ...params,
      status: "pending",
    };

    const decisionPromise = new Promise<ApprovalStatus>((resolve) => {
      const timer = setTimeout(() => {
        if (!this.waiters.has(id)) return;
        this.waiters.delete(id);
        approval.status = "timed_out";
        approval.decidedAt = new Date().toISOString();
        approval.decidedBy = "system:fail-closed-timeout";
        this.recordHistory(approval);
        resolve("timed_out");
      }, this.timeoutMs);

      this.waiters.set(id, { approval, resolve, timer });
    });

    if (this.slackWebhookUrl) {
      void this.notifySlack(approval);
    }
    if (this.telegram) {
      void this.telegram.sendApprovalCard(approval);
    }

    const decision = await decisionPromise;
    return { approval, decision };
  }

  /**
   * Resolves a held call. Returns null, leaving any held call as it was, if the id is
   * unknown or already resolved, or if it is an approval while the kill switch is on.
   */
  public decide(
    id: string,
    decision: "approved" | "denied" | "killed",
    decidedBy = "operator",
  ): PendingApproval | null {
    const waiter = this.waiters.get(id);
    if (!waiter) return null;
    if (decision === "approved" && this.isKilled()) return null;

    clearTimeout(waiter.timer);
    this.waiters.delete(id);

    waiter.approval.status = decision;
    waiter.approval.decidedAt = new Date().toISOString();
    waiter.approval.decidedBy = decidedBy;
    this.recordHistory(waiter.approval);

    if (decision === "killed") {
      this.onKill(`Operator killed agent via Airlock approval ${id} (${waiter.approval.toolName})`);
    }

    waiter.resolve(decision);
    return waiter.approval;
  }

  public listPending(): PendingApproval[] {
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
      await fetch(this.slackWebhookUrl, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          text: `[HALTWING AIRLOCK] ${approval.severity.toUpperCase()}: Agent "${approval.agentId}" paused on ${approval.toolName}`,
          blocks: [
            {
              type: "header",
              text: {
                type: "plain_text",
                text: `HALTWING AIRLOCK — ${approval.severity.toUpperCase()} ACTION PAUSED`,
              },
            },
            {
              type: "section",
              fields: [
                { type: "mrkdwn", text: `*Agent:*\n\`${approval.agentId}\`` },
                { type: "mrkdwn", text: `*Tool:*\n\`${approval.toolName}\`` },
                { type: "mrkdwn", text: `*Rule:*\n${approval.ruleDescription}` },
                { type: "mrkdwn", text: `*Airlock UI:*\n${this.airlockBaseUrl}` },
              ],
            },
            {
              type: "section",
              text: {
                type: "mrkdwn",
                text: `*Redacted Arguments:*\n\`\`\`\n${approval.redactedArgs.slice(0, 600)}\n\`\`\``,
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
    } catch {
      // Fail-closed: Slack notification failure never bypasses approval
    }
  }
}
