import { resetMessage, type Clearance } from "./operator.js";
import { proxyToAsk, signAsProxy, type RunningProxy } from "./running.js";
import type { TouchId } from "./touch-id.js";

/** For the audit log. macOS doesn't say which of the two it was. */
export const BY_PERSON = "touch-id or mac password";

/**
 * Lifting the kill switch where nobody needs a passcode. One proxy asks, in a popup of its own. The others can't see the
 * finger, so it signs the answer with a key that it keeps in memory. They believe the proxies that were there when they
 * started, so the oldest one asks. To forge that, a program has to be there before the others start, which is just
 * what it takes to swap the passcode file.
 *
 * This asks here, whoever wanted it. That can be any program on this computer, so nothing it says is shown.
 */
export async function askForReset(touchId: TouchId): Promise<Clearance> {
  // From before the popup, so that whatever is stopped while it is open stays stopped.
  const clearedAt = (await touchId.person("let your agents run again.\n\nThis turns the kill switch off", "Keep them stopped")).toISOString();
  return { clearedAt, ...signAsProxy(resetMessage(clearedAt)) };
}

const STILL_ON = "The kill switch is still on.";
export const stillDeaf = (deaf: RunningProxy[]) =>
  `${STILL_ON} These wouldn't take a finger for it, and would turn it back on: ${[...new Set(deaf.map((r) => r.serverId))].join(", ")}. Quit and reopen the apps that use them, then reset again.`;

/** Has the right proxy ask, or this process if none is running. Throws with the reason in words if nobody said yes. */
export async function resetByPerson(touchId: TouchId): Promise<Clearance> {
  const { asks, deaf } = proxyToAsk();
  if (deaf.length > 0) throw new Error(stillDeaf(deaf));
  try {
    if (!asks || asks.pid === process.pid) return await askForReset(touchId);
    let res: Response;
    try {
      res = await fetch(`${asks.url}/api/touch-id/reset`, {
        method: "POST", headers: { "Content-Type": "application/json" }, body: "{}", signal: AbortSignal.timeout(80_000),
      });
    } catch {
      throw new Error(`The proxy that has to ask isn't answering (${asks.serverId}). Quit and reopen the app that uses it.`);
    }
    const answer = (await res.json()) as Clearance & { error?: string };
    if (!res.ok) throw new Error(answer.error ?? "It was refused.");
    return answer;
  } catch (err) {
    throw new Error(`${err instanceof Error ? err.message : String(err)} ${STILL_ON}`);
  }
}
