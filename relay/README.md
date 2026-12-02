# Bandalf relay

This lets cloud assistants use the Bandalf app on your Mac. It works with claude.ai, ChatGPT, Grok, Gemini and anything else that takes a remote MCP URL with OAuth. Those assistants can't reach `127.0.0.1`, so they connect here instead.

The relay is a Cloudflare Worker plus a Durable Object, and it runs in **your own** Cloudflare account (the free tier is enough).

1. **The Mac connects out.** The Mac keeps one outgoing WebSocket open to the relay. Nothing on your network is opened to the internet.
2. **An assistant signs in.** You add `https://bandalf-relay.<you>.workers.dev/bandalf/mcp` as a custom connector. The assistant signs in with OAuth, and you approve it on the consent page with a one-time pairing code from **Bandalf › Settings › Remote access**.
3. **Requests reach Bandalf.** Each request goes through the socket to Bandalf, which answers it in-process.
4. **Remote assistants get read-only tools by default.** Scans and renames are available only if you turn them on, and even then each one waits for **Allow** on your Mac.

## Deploy

```sh
relay/scripts/deploy.sh
```

The script:
- logs you in to Cloudflare;
- creates the OAuth KV namespace;
- generates the two root secrets (the agent root is also kept in your login Keychain);
- deploys the Worker;
- prints a **connection code**, and copies it to the clipboard. Paste it into Bandalf.

Running it again redeploys with the same secrets.

## Privacy

TLS ends inside your Worker, so request contents can be read in your Cloudflare account. Bandalf's authors can't read them. MAC addresses are never sent.

## Development

```sh
cd relay && npm ci && npx vitest run      # 50 tests
npx wrangler dev                          # local relay on :8787 (secrets in .dev.vars, git-ignored)
```

## Protocol and licence

The wire protocol is the TopRelay protocol 1.1 ([PROTOCOL.md](PROTOCOL.md)), from the same author's TopRelay project, which this relay is derived from. Its HMAC domain strings are kept so that its test vectors still hold. Bandalf implements the agent side in Swift, in `Bandalf/Mac/Agents/RemoteAccess.swift`.
