// Outside-in exposure check for Bandalf: which common ports on the owner's own public address answer from the
// internet. Only the address the (agent-key authenticated) request came from is probed, never one the caller names,
// so this can't be pointed at anyone else.

import { connect } from "cloudflare:sockets";

export const DEFAULT_PORTS = [21, 22, 23, 53, 80, 443, 445, 554, 1723, 1900, 3389, 5000, 5900, 7547, 8000, 8080, 8443, 8888, 9000, 49152];
const MAX_PORTS = 30;
const TIMEOUT_MS = 3000;

export function choosePorts(body: unknown): number[] {
  const asked = (body as { ports?: unknown })?.ports;
  const list = Array.isArray(asked) ? asked : DEFAULT_PORTS;
  const ports = [...new Set(list.filter((p): p is number => Number.isInteger(p) && p > 0 && p < 65536 && p !== 25))];
  return ports.slice(0, MAX_PORTS);
}

/** Workers allow six simultaneous outbound connections; more would queue and their timers would expire unfairly. */
const CONCURRENCY = 6;

async function probe(ip: string, port: number): Promise<boolean> {
  const hostname = ip.includes(":") ? `[${ip}]` : ip;
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    const socket = connect({ hostname, port });
    // The clock starts with this attempt, not before it was scheduled.
    const timeout = new Promise<"timeout">((resolve) => { timer = setTimeout(() => resolve("timeout"), TIMEOUT_MS); });
    const result = await Promise.race([socket.opened.then(() => "open" as const), timeout]);
    socket.close().catch(() => {});
    return result === "open";
  } catch {
    return false;
  } finally {
    if (timer !== undefined) clearTimeout(timer);
  }
}

/** Runs `work` over `items` with at most `limit` in flight, keeping results in input order. */
export async function pool<T, R>(items: T[], limit: number, work: (item: T) => Promise<R>): Promise<R[]> {
  const results = new Array<R>(items.length);
  let next = 0;
  const runners = Array.from({ length: Math.min(limit, items.length) }, async () => {
    while (next < items.length) {
      const i = next++;
      results[i] = await work(items[i]);
    }
  });
  await Promise.all(runners);
  return results;
}

export async function selfScan(request: Request): Promise<Response> {
  const ip = request.headers.get("cf-connecting-ip") ?? "";
  if (!ip) return new Response(JSON.stringify({ error: "no caller address" }), { status: 400, headers: { "content-type": "application/json" } });
  const ports = choosePorts(await request.json().catch(() => ({})));
  const open = await pool(ports, CONCURRENCY, async (port) => ((await probe(ip, port)) ? port : null));
  // IPv6 has no NAT: an IPv6 caller is this Mac (or whichever device made the request), not the router.
  return new Response(JSON.stringify({ ip, family: ip.includes(":") ? 6 : 4, open: open.filter((p) => p !== null), checked: ports }), {
    headers: { "content-type": "application/json", "cache-control": "no-store" },
  });
}
