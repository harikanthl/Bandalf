#!/bin/sh
# Deploys Bandalf's relay to your own Cloudflare account (free tier is enough), then prints the connection code to
# paste into Bandalf › Settings › Remote access. Run from anywhere: relay/scripts/deploy.sh
#
# What it does:
#   1. Logs you in to Cloudflare (wrangler opens the browser) if you aren't already.
#   2. Creates the KV namespace the OAuth server needs (once).
#   3. Makes two random 32-byte secrets (agent root, bearer root) on first deploy and stores them as Worker
#      secrets. The agent root is also kept in ~/.config/bandalf/relay-agent-root (readable only by you), so
#      re-running this keeps the same pairing. Secrets never appear on a command line (where `ps` could see them).
#   4. Deploys the Worker as `bandalf-relay` and sets PUBLIC_URL to its workers.dev address.
# Nothing secret is written to the repo.
set -eu
cd "$(dirname "$0")/.."
ROOT_FILE="$HOME/.config/bandalf/relay-agent-root"
umask 077
mkdir -p "$(dirname "$ROOT_FILE")"

command -v npx >/dev/null || { echo "Needs Node.js (https://nodejs.org) for wrangler."; exit 1; }
[ -d node_modules ] || npm ci --silent

npx wrangler whoami >/dev/null 2>&1 || npx wrangler login

# KV namespace for OAuth grants (reuse if it exists).
KV_ID=$(npx wrangler kv namespace list 2>/dev/null | node -e 'let s="";process.stdin.on("data",d=>s+=d).on("end",()=>{try{const n=JSON.parse(s).find(x=>x.title==="bandalf-relay-oauth"||x.title.endsWith("bandalf-relay-oauth"));process.stdout.write(n?n.id:"")}catch{}})')
if [ -z "$KV_ID" ]; then
  KV_ID=$(npx wrangler kv namespace create bandalf-relay-oauth 2>&1 | grep -oE '[0-9a-f]{32}' | head -1)
fi
[ -n "$KV_ID" ] || { echo "Couldn't create the KV namespace."; exit 1; }

# Secrets: reuse the agent root if this Mac deployed before.
FIRST=0
if [ -s "$ROOT_FILE" ]; then
  AGENT_ROOT=$(cat "$ROOT_FILE")
else
  AGENT_ROOT=$(head -c 32 /dev/urandom | base64 | tr '+/' '-_' | tr -d '=')
  BEARER_ROOT=$(head -c 32 /dev/urandom | base64 | tr '+/' '-_' | tr -d '=')
  printf '%s' "$AGENT_ROOT" > "$ROOT_FILE"
  chmod 600 "$ROOT_FILE"
  FIRST=1
fi

CONFIG=$(mktemp -t bandalf-relay).jsonc
trap 'rm -f "$CONFIG"' EXIT
sed -e "s/\"local-oauth-kv\"/\"$KV_ID\"/" wrangler.jsonc > "$CONFIG"

echo "Deploying…"
OUT=$(npx wrangler deploy --config "$CONFIG" 2>&1) || { echo "$OUT"; exit 1; }
URL=$(printf '%s' "$OUT" | grep -oE 'https://bandalf-relay\.[a-z0-9-]+\.workers\.dev' | head -1)
[ -n "$URL" ] || { echo "$OUT"; echo "Couldn't find the workers.dev address in the output."; exit 1; }

if [ "$FIRST" = 1 ]; then
  printf '%s' "$AGENT_ROOT" | npx wrangler secret put AGENT_ROOT --config "$CONFIG" >/dev/null
  printf '%s' "$BEARER_ROOT" | npx wrangler secret put BEARER_ROOT --config "$CONFIG" >/dev/null
fi
# Again with the real public address (OAuth metadata names it).
npx wrangler deploy --config "$CONFIG" --var "PUBLIC_URL:$URL" >/dev/null

CODE=$(AGENT_ROOT="$AGENT_ROOT" node -e 'process.stdout.write("bandalf-relay:"+Buffer.from(JSON.stringify({url:process.argv[1],root:process.env.AGENT_ROOT})).toString("base64url"))' "$URL")
printf '%s' "$CODE" | pbcopy 2>/dev/null || true
echo
echo "Relay is live at $URL"
echo "Connection code (copied to the clipboard): paste it in Bandalf › Settings › Remote access."
echo "$CODE"
