/**
 * What the model APIs charge, in USD per 1M tokens, and the most a model writes in one answer.
 * Read on Dec 25, 2026 from the providers' own pages:
 *   https://platform.claude.com/docs/en/about-claude/pricing and /docs/en/models/overview
 *   https://developers.openai.com/api/docs/pricing and /api/docs/models/<model>
 *   https://aistudio.google.com/docs/pricing and /docs/models/<model> (ai.google.dev leads there)
 * When a price depends on something a request doesn't tell us, the higher one is listed.
 */
interface ModelPrice {
  input: number;
  output: number;
  /** Prices for the whole request once its prompt is longer than `over` tokens. */
  long?: { over: number; input: number; output: number };
  maxOutput: number;
}

const price = (input: number, output: number, maxOutput: number, long?: ModelPrice["long"]): ModelPrice => ({ input, output, maxOutput, long });
/** OpenAI charges 2x for input and 1.5x for output above 272,000 input tokens. */
const gptLong = (input: number, output: number) => price(input, output, 128_000, { over: 272_000, input: 2 * input, output: 1.5 * output });

const MODELS: Record<string, ModelPrice> = {
  "claude-fable-5-2": price(8, 40, 128_000),
  "claude-mythos-5-2": price(8, 40, 128_000),
  "claude-fable-5-1": price(10, 50, 128_000),
  "claude-mythos-5-1": price(10, 50, 128_000),
  "claude-fable-5": price(10, 50, 128_000),
  "claude-mythos-5": price(10, 50, 128_000),
  "claude-opus-5-6": price(4, 20, 128_000),
  "claude-opus-5-5": price(4, 20, 128_000),
  "claude-opus-5": price(5, 25, 128_000),
  "claude-opus-4-8": price(5, 25, 128_000),
  "claude-opus-4-7": price(5, 25, 128_000),
  "claude-opus-4-6": price(5, 25, 128_000),
  "claude-opus-4-5": price(5, 25, 64_000),
  "claude-opus-4-1": price(15, 75, 32_000),
  "claude-opus-4": price(15, 75, 32_000),
  "claude-sonnet-5-6": price(2, 10, 128_000),
  "claude-sonnet-5-5": price(2, 10, 128_000),
  "claude-sonnet-5": price(2, 10, 128_000),
  "claude-sonnet-4-6": price(3, 15, 128_000),
  "claude-sonnet-4-5": price(3, 15, 64_000),
  "claude-sonnet-4": price(3, 15, 64_000),
  "claude-haiku-5-5": price(0.1, 0.5, 128_000, { over: 100_000, input: 0.5, output: 2.5 }),
  "claude-haiku-4-5": price(1, 5, 64_000),

  "gpt-6.3-astra": gptLong(8, 40),
  "gpt-6.2-astra": gptLong(8, 40),
  "gpt-6-astra": gptLong(10, 50),
  "gpt-6.2-sol": gptLong(2, 10),
  "gpt-6.1-sol": gptLong(2, 10),
  "gpt-6-sol": gptLong(2, 10),
  "gpt-6.1-terra": gptLong(1, 5),
  "gpt-6-luna": gptLong(0.1, 0.5),
  "gpt-5.6-sol": gptLong(5, 30),
  "gpt-5.6-terra": gptLong(2, 12),
  "gpt-5.6-luna": gptLong(0.2, 1.2),
  "gpt-5.5": gptLong(5, 30),
  "gpt-5.5-pro": gptLong(30, 180),
  "gpt-5.4": gptLong(2.5, 15),
  "gpt-5.4-pro": gptLong(30, 180),
  "gpt-5.4-mini": price(0.75, 4.5, 128_000),
  "gpt-5.4-nano": price(0.2, 1.25, 128_000),
  "gpt-5.3-codex": price(1.75, 14, 128_000),
  "gpt-5.2": price(1.75, 14, 128_000),
  "gpt-5.2-pro": price(21, 168, 128_000),
  "gpt-5.1": price(1.25, 10, 128_000),
  "gpt-4.1": price(2, 8, 32_768),
  "gpt-4.1-mini": price(0.4, 1.6, 32_768),
  "gpt-4o": price(2.5, 10, 16_384),
  "gpt-4o-mini": price(0.15, 0.6, 16_384),
  "text-embedding-3-small": price(0.02, 0, 0),
  "text-embedding-3-large": price(0.13, 0, 0),
  "text-embedding-ada-002": price(0.1, 0, 0),

  "gemini-4-carbon": price(4, 20, 65_536),
  "gemini-4-neon": price(3, 15, 65_536),
  "gemini-4-hydrogen": price(1.5, 7.5, 65_536),
  "gemini-helium": price(1.5, 7.5, 65_536),
  // From Jan 1, 2027. Half of that until then.
  "gemini-3.8-flash": price(1.5, 7.5, 65_536),
  "gemini-3.6-flash": price(1.5, 7.5, 65_536),
  "gemini-3.5-flash-lite": price(0.3, 2.5, 65_536),
  // The input price is the one for audio. Text costs less.
  "gemini-3.1-flash-lite": price(0.5, 1.5, 65_536),
  "gemini-3-flash": price(1, 3, 65_536),
  "gemini-2.5-flash-lite": price(0.3, 0.4, 65_536),
  "gemini-3.1-pro": price(2, 12, 65_536, { over: 200_000, input: 4, output: 18 }),
  // Google answers these two with 3.8 Flash and 3.5 Flash-Lite, at those prices.
  "gemini-2.5-pro": price(1.5, 7.5, 65_536),
  "gemini-2.5-flash": price(0.3, 2.5, 65_536),
  "gemini-embedding-001": price(0.15, 0, 0),
};

/** For a model that isn't listed: as much as the dearest one that isn't a "pro", so that a cap is reached early, not late. */
const UNLISTED = price(15, 75, 128_000);
const UNLISTED_PRO = price(30, 180, 128_000, { over: 272_000, input: 60, output: 270 });

/** "anthropic/claude-opus-4.8" and "global.anthropic.claude-opus-4-8" are the same model. */
const plain = (name: string) => name.toLowerCase().replace(/[._]/g, "-");
/** A date, a version or a stage may follow the name. Anything else, such as "-pro", is another model. */
const SAME_MODEL = /^(-\d{8}|-\d{4}-\d\d-\d\d|-latest|-preview(-\d\d-\d{4}|-\d\d-\d\d)?|-stable|-customtools|-v\d+|[@:[].*)*$/;
const KNOWN = Object.entries(MODELS).map(([name, entry]) => [plain(name), entry] as const);

function lookUp(model: string): ModelPrice | undefined {
  const name = plain(model);
  return KNOWN.find(([key]) => {
    const at = name.lastIndexOf(key);
    // In front there can only be who offers it, as in "openai/" or "models/".
    return at !== -1 && (at === 0 || /[-/:]/.test(name[at - 1])) && !/ft:/.test(name) && SAME_MODEL.test(name.slice(at + key.length));
  })?.[1];
}

const priceOf = (model: string) => lookUp(model) ?? (/(^|[-/])pro($|-)/.test(plain(model)) ? UNLISTED_PRO : UNLISTED);

export const isListed = (model: string) => lookUp(model) !== undefined;
export const maxOutputOf = (model: string) => priceOf(model).maxOutput;

export function estimateLlmCostUsd(
  model: string,
  inputTokens: number,
  outputTokens: number,
  { promptTokens = inputTokens, multiplier = 1 }: { promptTokens?: number; multiplier?: number } = {},
): number {
  const listed = priceOf(model);
  const { input, output } = listed.long && promptTokens > listed.long.over ? listed.long : listed;
  return ((inputTokens * input + outputTokens * output) / 1_000_000) * multiplier;
}

/**
 * How much faster service, or keeping the data in one region, adds. The highest rate a tier has is
 * used for all models. Tiers: OpenAI's "fast" (also called "priority") costs up to 2.5x and
 * "ultrafast" 6x, Google's "priority" up to 2x, and Anthropic's fast speed 2x. US-only is 1.1x at Anthropic.
 */
export function priceMultiplier(request: Record<string, unknown>): number {
  const tier = String(request.service_tier ?? request.serviceTier ?? "").toLowerCase();
  const speed =
    tier === "ultrafast" ? 6
    : tier === "fast" || tier === "priority" ? 2.5
    : request.speed === "fast" ? 2
    : 1;
  return speed * (request.inference_geo === "us" ? 1.1 : 1);
}
