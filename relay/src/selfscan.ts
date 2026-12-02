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

async function probe(ip: string, port: number): Promise<boolean> {
  const hostname = ip.includes(":") ? `[${ip}]` : ip;
  try {
    const socket = connect({ hostname, port });
    const timeout = new Promise<"timeout">((resolve) => setTimeout(() => resolve("timeout"), TIMEOUT_MS));
    const result = await Promise.race([socket.opened.then(() => "open" as const), timeout]);
    socket.close().catch(() => {});
    return result === "open";
  } catch {
    return false;
  }
}

export async function selfScan(request: Request): Promise<Response> {
  const ip = request.headers.get("cf-connecting-ip") ?? "";
  if (!ip) return new Response(JSON.stringify({ error: "no caller address" }), { status: 400, headers: { "content-type": "application/json" } });
  const ports = choosePorts(await request.json().catch(() => ({})));
  const results = await Promise.all(ports.map(async (port) => ({ port, open: await probe(ip, port) })));
  return new Response(JSON.stringify({ ip, open: results.filter((r) => r.open).map((r) => r.port), checked: ports }), {
    headers: { "content-type": "application/json", "cache-control": "no-store" },
  });
}
