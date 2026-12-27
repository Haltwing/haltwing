import http from "node:http";
import { AuditLogger } from "../audit/logger.js";
import { ApprovalAirlock } from "../shields/approval.js";
import { CircuitBreakerShield, RESET_HINT } from "../shields/circuit-breaker.js";
import { estimateLlmCostUsd, isListed, maxOutputOf, priceMultiplier } from "../shields/model-prices.js";
import { killByPerson } from "../shields/kill.js";
import { OperatorGate } from "../shields/operator.js";
import { signedByTrustedProxy, userKillFile } from "../shields/running.js";
import { ledgerFile, SpendLedger } from "../shields/spend-ledger.js";
import { TouchId } from "../shields/touch-id.js";
import type { HaltwingConfig } from "../types.js";
import type { Team } from "../team/rules.js";
import { stringsIn } from "../util/json.js";
import { SseReader } from "../util/sse.js";
import { startAirlockServer, type AirlockServerHandle } from "./airlock-ui.js";
import { closeServer, listenOnPort, readRequest, rejectForeignOrigin, safely, sendJson } from "./local-http.js";
import { peerDirectory, PeerRegistry } from "./peers.js";
import { hangUpSignal, readAll, requestUpstream, write } from "./upstream.js";

export interface LlmProxyHandle {
  server: http.Server;
  url: string;
  uiUrl?: string;
  circuit: CircuitBreakerShield;
  audit: AuditLogger;
  close: () => Promise<void>;
}

/** Answer headers that no longer fit after decompressing, or that are meant for a browser. */
const DROPPED_HEADERS = /^(connection|keep-alive|transfer-encoding|content-length|content-encoding|set-cookie|access-control-.*|strict-transport-security|alt-svc)$/;

interface Usage {
  prompt_tokens?: number;
  input_tokens?: number;
  cache_creation_input_tokens?: number;
  cache_read_input_tokens?: number;
  cache_creation?: { ephemeral_1h_input_tokens?: number };
  input_tokens_details?: CacheWrites;
  prompt_tokens_details?: CacheWrites;
  completion_tokens?: number;
  output_tokens?: number;
}

/** OpenAI's. These tokens are part of the input tokens. */
interface CacheWrites {
  cache_write_tokens?: number;
  cache_write_tokens_details?: { ttl_12h_tokens?: number };
}

/** Google's. */
interface UsageMetadata {
  promptTokenCount?: number;
  toolUsePromptTokenCount?: number;
  candidatesTokenCount?: number;
  thoughtsTokenCount?: number;
}

/** Adds up the token counts in one answer, in OpenAI's, Anthropic's or Google's format, streamed or not. */
class UsageMeter {
  public model?: string;
  /** How fast it was in the end, for example after a project-wide setting. */
  public tier?: string;
  /** Weighted: writing to a cache counts for more than reading from it. */
  public inputTokens?: number;
  /** Not weighted. Some prices depend on how long the prompt is. */
  public promptTokens?: number;
  public outputTokens?: number;
  /** Whether a stream came to its end, so that the count is the final one. */
  public finished = false;
  private streamedEvents = 0;
  private streamedChars = 0;

  /** One event of a stream. */
  public readEvent(data: string): void {
    this.streamedEvents++;
    if (data.trim() === "[DONE]") this.finished = true;
    let value: unknown;
    try {
      value = JSON.parse(data);
    } catch {
      return; // "[DONE]", or a ping
    }
    this.read(value);
    type Event = { type?: unknown; delta?: unknown; choices?: unknown; candidates?: unknown } | null;
    const { type, delta, choices, candidates } = (value as Event) ?? {};
    this.finished ||= /^(message_stop|response\.(completed|incomplete|failed))$/.test(String(type));
    this.finished ||= Array.isArray(candidates) && candidates.some((c: { finishReason?: unknown } | null) => Boolean(c?.finishReason));
    for (const text of stringsIn([delta, choices, candidates])) this.streamedChars += text.length;
  }

  /** What was written before a stream broke off: about 4 characters a token, but at least one an event. */
  public get streamedTokens(): number {
    return Math.max(this.streamedEvents, Math.ceil(this.streamedChars / 4));
  }

  public read(value: unknown): void {
    type Part = { model?: unknown; usage?: Usage | null; usageMetadata?: UsageMetadata | null; service_tier?: unknown } | null | undefined;
    // Google sends a list if it streams without events.
    if (Array.isArray(value)) return value.forEach((item) => this.read(item));
    const top = value as (Part & { message?: Part; response?: Part }) | null;
    if (typeof top !== "object" || top === null) return;
    for (const part of [top, top.message, top.response]) {
      if (typeof part !== "object" || part === null) continue;
      if (typeof part.model === "string") this.model = part.model;
      if (typeof part.service_tier === "string") this.tier = part.service_tier;
      const g = part.usageMetadata;
      if (typeof g === "object" && g !== null) {
        const prompt = num(g.promptTokenCount) + num(g.toolUsePromptTokenCount);
        this.count(prompt, prompt, num(g.candidatesTokenCount) + num(g.thoughtsTokenCount));
      }
      const u = part.usage;
      if (typeof u !== "object" || u === null) continue;
      // Anthropic leaves cached input out of input_tokens. Writing to the cache costs 1.25x, or 2x to keep
      // it for an hour. Reading costs 0.1x at most.
      const written = num(u.cache_creation_input_tokens);
      const read = num(u.cache_read_input_tokens);
      const cached = 1.25 * written + 0.75 * num(u.cache_creation?.ephemeral_1h_input_tokens) + 0.1 * read;
      // OpenAI includes it, and charges 1.25x for writing, or 2.5x to keep it for 12 hours.
      const writes = u.input_tokens_details ?? u.prompt_tokens_details;
      const extra = 0.25 * num(writes?.cache_write_tokens) + 1.25 * num(writes?.cache_write_tokens_details?.ttl_12h_tokens);
      const base = num(u.prompt_tokens ?? u.input_tokens);
      const anthropic = u.prompt_tokens === undefined;
      const output = u.completion_tokens ?? u.output_tokens;
      this.count(base + extra + (anthropic ? cached : 0), base + (anthropic ? written + read : 0), output === undefined ? undefined : num(output));
    }
  }

  /** A stream repeats its running totals, so the largest is the final one. */
  private count(input: number, prompt: number, output?: number): void {
    if (input > 0) this.inputTokens = Math.max(this.inputTokens ?? 0, Math.ceil(input));
    if (prompt > 0) this.promptTokens = Math.max(this.promptTokens ?? 0, prompt);
    if (output !== undefined) this.outputTokens = Math.max(this.outputTokens ?? 0, output);
  }
}

/** These are matched against the path alone, because the rest of an address can say anything. */
const COUNTS_TOKENS = /\/(count_tokens|input_tokens)$|:countTokens$/;
const WRITES_NO_TEXT = /\/(embeddings|moderations|rerank|files|uploads)$|:(batch)?embedContents?$/i;

/** Anthropic charges more for a prompt that it is told to keep. The dearest rate a request asks for is used for all of it. */
function cacheWriteFactor(body: Buffer): number {
  if (!body.includes('"cache_control"')) return 1;
  return /"ttl"\s*:\s*"1h"/.test(body.toString("latin1")) ? 2 : 1.25;
}

/** What all requests in a batch can cost together, or null if this isn't one that lists them. */
function costOfBatch(route: string, body: Record<string, unknown>): number | null {
  if (!/\/messages\/batches$/.test(route) || !Array.isArray(body.requests)) return null;
  let usd = 0;
  for (const request of body.requests as Array<{ params?: unknown } | null>) {
    const params = { ...(request?.params as object) } as Record<string, unknown>;
    const model = typeof params.model === "string" ? params.model : "unknown-model";
    const text = JSON.stringify(params);
    const inputTokens = roughTokens(text);
    const limit = num(params.max_tokens) || maxOutputOf(model);
    usd += estimateLlmCostUsd(model, inputTokens * cacheWriteFactor(Buffer.from(text)), limit, { promptTokens: inputTokens, multiplier: priceMultiplier(params) });
  }
  return usd;
}

/** What the request lets an answer grow to, or 0 if it doesn't say. Counts only under the name this API reads. */
function ownOutputLimit(route: string, body: Record<string, unknown>): number {
  const gemini = (body.generationConfig ?? {}) as Record<string, unknown>;
  const limit =
    /\/responses/.test(route) ? num(body.max_output_tokens)
    : /\/messages/.test(route) ? num(body.max_tokens)
    : /generateContent/i.test(route) ? num(gemini.maxOutputTokens)
    : Math.max(num(body.max_tokens), num(body.max_completion_tokens));
  return limit;
}

/**
 * How much of an answer nobody waited for to pay for. Some providers stop writing when the client hangs up
 * and some don't, and none says how far it got. So: as much as a fast model writes in that time, at least an
 * answer of ordinary length, and never more than the request allowed.
 */
const unseenTokens = (sinceMs: number, limit: number) => Math.min(limit, Math.max(4096, Math.ceil((performance.now() - sinceMs) / 2)));

/** Without an own count, thinking that isn't shown goes on at about this speed. */
const HIDDEN_TOKENS_PER_SECOND = 50;

/** About 4 characters a token. A picture is far cheaper than its base64 text looks. */
function roughTokens(text: string): number {
  let chars = text.length;
  for (const [run] of text.matchAll(/[A-Za-z0-9+/=_-]+/g)) {
    if (run.length < 2000 || !/[a-z]/.test(run) || !/[A-Z]/.test(run) || !/\d/.test(run)) continue;
    chars -= Math.max(0, run.length - Math.max(6400, run.length / 10));
  }
  return Math.ceil(chars / 4);
}

const num = (value: unknown) => (typeof value === "number" && Number.isFinite(value) && value > 0 ? value : 0);

export async function startLlmHttpProxy(options: {
  port: number;
  upstreamBaseUrl: string;
  config: HaltwingConfig;
  /** Serve the Airlock API too, so the console can show spend and stop this proxy. */
  enableAirlockUi?: boolean;
  /** Only its caps matter here, because model requests have no tools to hold. */
  team?: Team | null;
}): Promise<LlmProxyHandle> {
  const { port, upstreamBaseUrl, config, enableAirlockUi, team } = options;
  const normalizedUpstream = upstreamBaseUrl.replace(/\/+$/, "");
  const touchId = new TouchId(config.touchId, (msg) => void process.stderr.write(`[haltwing] ${msg}\n`));
  const operator = new OperatorGate(config.operatorFile, touchId.wasOn, signedByTrustedProxy);
  const audit = new AuditLogger(config.auditLogPath, config.workspace, config.agentId);
  const circuit = new CircuitBreakerShield(
    config.circuitBreaker, config.killSwitchFile, operator, (since) => audit.spendSince(since),
    { alsoWatch: userKillFile(), ledger: new SpendLedger(ledgerFile(config.auditLogPath)), teamCaps: team?.caps },
  );

  const handle = async (req: http.IncomingMessage, res: http.ServerResponse): Promise<void> => {
    if (rejectForeignOrigin(req, res)) return;
    const hungUp = hangUpSignal(res);
    const rawBody = await readRequest(req, res);
    if (!rawBody) return;
    const path = req.url ?? "/";
    // What the model API will see: without "#…", and with "/../" worked out.
    const address = `http://localhost${path}`;
    if (!path.startsWith("/") || !URL.canParse(address)) return sendJson(res, 400, { error: { type: "haltwing_refused", message: "HALTWING BLOCKED: Not a path" } });

    const route = new URL(address).pathname.replace(/\/+$/, "");

    let parsedBody: Record<string, unknown> = {};
    try {
      const value = JSON.parse(rawBody.toString("utf8")) as unknown;
      if (typeof value === "object" && value !== null) parsedBody = value as Record<string, unknown>;
    } catch {
      // Empty or non-JSON body
    }

    // Google names the model in the path, and that is the one it uses, whatever the body says.
    const model = /\/models\/([^/:]+)/.exec(route)?.[1] ?? (typeof parsedBody.model === "string" ? parsedBody.model : "unknown-model");
    const roughInputTokens = roughTokens(rawBody.toString("latin1"));
    // Reading something, such as the list of models, costs nothing and may well be repeated.
    const isRead = req.method === "GET" || req.method === "HEAD";
    const isFree = isRead || COUNTS_TOKENS.test(route);
    const multiplier = priceMultiplier(parsedBody);
    let projectedCost = isFree ? 0 : estimateLlmCostUsd(model, roughInputTokens, 256, { multiplier });
    // The answers to a batch come hours later, in requests that cost nothing, so all of it counts now, at the full price.
    const batchCost = isRead ? null : costOfBatch(route, parsedBody);
    let possibleCost = projectedCost;
    let outputLimit = 0;
    if (!isFree && !WRITES_NO_TEXT.test(route)) {
      const google = { ...(parsedBody.generation_config as object), ...(parsedBody.generationConfig as object) } as Record<string, unknown>;
      const prompts = Array.isArray(parsedBody.prompt) && typeof parsedBody.prompt[0] !== "number" ? parsedBody.prompt.length : 1;
      const answers = prompts * Math.max(1, num(parsedBody.n), num(parsedBody.best_of), num(google.candidateCount), num(google.candidate_count)) || 1;
      outputLimit = answers * (ownOutputLimit(route, parsedBody) || maxOutputOf(model));
      possibleCost = estimateLlmCostUsd(model, roughInputTokens * cacheWriteFactor(rawBody), outputLimit, { promptTokens: roughInputTokens, multiplier });
    }

    if (batchCost !== null) projectedCost = possibleCost = batchCost;

    // Spend that can't be written down can't be capped either.
    audit.ensureWritable();
    const check = await circuit.checkWhenRoom(`llm:${path}`, parsedBody, projectedCost, !isRead, Math.max(projectedCost, possibleCost), hungUp);
    if (hungUp.aborted) {
      // Nobody waits for it any more, and nothing was sent.
      check.release?.();
      return;
    }
    circuit.countOutcome(check.allowed);
    if (!check.allowed) {
      const { code, reason, roomLater, retryAfterSeconds } = check;
      const stats = circuit.getStats();
      audit.tryLog("LLM_REQUEST_BLOCKED", "BLOCK", { path, model, code, reason, stats });
      const message = `HALTWING BLOCKED: ${reason}${stats.killed ? `. ${RESET_HINT}` : ""}`;
      // Clients try again by themselves after a 429 or 503, and give up after a 402.
      if (retryAfterSeconds) {
        res.setHeader("Retry-After", String(retryAfterSeconds));
        res.setHeader("x-should-retry", "true");
      }
      return sendJson(res, code === "SERVER_PAUSED" ? 503 : roomLater ? 429 : 402, { error: { type: "haltwing_circuit_open", code, message, stats } });
    }

    const book = (answeredBy: string | undefined, inputTokens: number, outputTokens: number, estimated: boolean, free = false, promptTokens = inputTokens, tier?: string) => {
      // An answer can name a snapshot that isn't listed, of a model that is.
      const usedModel = answeredBy !== undefined && (isListed(answeredBy) || !isListed(model)) ? answeredBy : model;
      const cost = free ? 0 : batchCost !== null ? batchCost : estimateLlmCostUsd(usedModel, inputTokens, outputTokens, { promptTokens, multiplier: tier ? priceMultiplier({ ...parsedBody, service_tier: tier }) : multiplier });
      circuit.recordSpend(cost);
      audit.tryLog("LLM_REQUEST_ALLOWED", "ALLOW", {
        path, model: usedModel, inputTokens, outputTokens, costUsd: Number(cost.toFixed(6)), ...(estimated && { estimated }),
        ...(!free && !isListed(usedModel) && { priceNotListed: true }),
      });
    };
    let answered = false;
    const sentAt = performance.now();
    try {
      const upstream = await requestUpstream({
        url: normalizedUpstream + path,
        method: req.method ?? "POST",
        headers: req.headers,
        body: rawBody,
        signal: hungUp,
      });
      answered = true;
      const headers: http.OutgoingHttpHeaders = {};
      for (const [name, value] of Object.entries(upstream.headers)) if (!DROPPED_HEADERS.test(name)) headers[name] = value;
      headers["content-type"] ??= "application/json";

      if (upstream.status === 429 || upstream.status >= 500) {
        const code = circuit.recordError(upstream.status);
        audit.tryLog(code ? "CIRCUIT_TRIPPED" : "LLM_REQUEST_ALLOWED", code ? "BLOCK" : "ALLOW", {
          path, model, upstreamStatus: upstream.status, tripped: code !== null, ...(code && { code }),
        });
        const body = await readAll(upstream.body);
        res.writeHead(upstream.status, headers).end(body);
        return;
      }

      const usage = new UsageMeter();
      const isStream = /^text\/event-stream\b/i.test(String(headers["content-type"]));
      try {
        if (isStream) {
          const events = new SseReader(({ data }) => usage.readEvent(data));
          res.writeHead(upstream.status, headers);
          res.flushHeaders();
          for await (const chunk of upstream.body as AsyncIterable<Buffer>) {
            events.push(chunk);
            await write(res, chunk);
          }
          events.end();
          res.end();
        } else {
          const body = await readAll(upstream.body);
          usage.finished = true;
          try {
            usage.read(JSON.parse(body.toString("utf8")));
          } catch {
            // Not JSON: booked as an estimate below.
          }
          res.writeHead(upstream.status, headers).end(body);
        }
      } finally {
        // Booked even if the client hung up halfway, because the provider charges for it all the same.
        const estimated = usage.outputTokens === undefined || !usage.finished;
        const inputTokens = usage.inputTokens ?? roughInputTokens;
        let outputTokens = usage.outputTokens ?? Math.max(256, usage.streamedTokens);
        if (parsedBody.background === true && usage.outputTokens === undefined && upstream.status < 400) {
          // It is written later, and nothing tells us how long it got.
          outputTokens = outputLimit;
        } else if (isStream && (!usage.finished || usage.outputTokens === undefined)) {
          // The count so far is from the start of the stream, or there is none. Thinking may not be shown at all.
          const hidden = Math.min(outputLimit, Math.ceil((HIDDEN_TOKENS_PER_SECOND * (performance.now() - sentAt)) / 1000));
          outputTokens = Math.max(outputTokens, usage.streamedTokens, hidden);
        } else if (!usage.finished) {
          outputTokens = unseenTokens(sentAt, outputLimit);
        }
        book(usage.model, inputTokens, outputTokens, estimated, (isFree && usage.outputTokens === undefined) || upstream.status >= 400, usage.promptTokens, usage.tier);
      }
    } catch (err) {
      if (hungUp.aborted) {
        // The model may have been writing already, and whoever hangs up is still charged for that.
        if (!answered && !isFree) book(undefined, roughInputTokens, unseenTokens(sentAt, outputLimit), true);
        return;
      }
      if (circuit.recordFailure(`Can't reach ${new URL(normalizedUpstream).host}`)) {
        audit.tryLog("CIRCUIT_TRIPPED", "BLOCK", { path, model, code: "SERVER_PAUSED", reason: "Can't reach the model API" });
      }
      if (res.headersSent) return void res.destroy();
      sendJson(res, 502, { error: { type: "haltwing_upstream_error", message: err instanceof Error ? err.message : String(err) } });
    } finally {
      check.release?.();
    }
  };

  const server = http.createServer(safely(handle));
  const actualPort = await listenOnPort(server, port);

  let uiHandle: AirlockServerHandle | undefined;
  if (enableAirlockUi) {
    // LLM requests are never held, so this Airlock only serves stats, the kill switch and its peers.
    const airlock = new ApprovalAirlock({
      timeoutMs: config.approvalTimeoutMs,
      airlockBaseUrl: "",
      touchId,
      onKill: (reason) => {
        killByPerson(circuit, reason);
        audit.tryLog("KILLSWITCH_ENGAGED", "BLOCK", { reason });
      },
      isKilled: () => circuit.isKillSwitchEngaged(),
    });
    try {
      uiHandle = await startAirlockServer({
        port: config.airlockPort, airlock, circuit, audit, operator, serverId: "llm-proxy",
        peers: new PeerRegistry(peerDirectory(config)), slackSigningSecret: config.slackSigningSecret, team,
      });
    } catch (err) {
      await closeServer(server);
      throw err;
    }
  }

  const stopWatching = circuit.watch();
  return {
    server,
    url: `http://127.0.0.1:${actualPort}`,
    uiUrl: uiHandle?.url,
    circuit,
    audit,
    close: async () => {
      stopWatching();
      if (uiHandle) await uiHandle.close();
      await closeServer(server);
    },
  };
}
