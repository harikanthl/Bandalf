---
name: setup
description: Check that Claude Code can reach the Bandalf app on this Mac, and fix it if not. Use when Bandalf tools are missing or failing.
disable-model-invocation: true
---

Check Bandalf's connection, step by step, and tell the person in plain words what's wrong and the one thing to do.

1. Call the `router_status` tool from the `bandalf` MCP server.
   - If it answers, say Bandalf is connected, which router and plan it sees, and suggest `/bandalf:network-report`. Stop.
2. If the tool isn't available or fails, run `curl -s -o /dev/null -w "%{http_code}" http://127.0.0.1:7848/mcp`:
   - No answer (000): Bandalf isn't running or its assistant server is off. Ask them to open Bandalf and turn on **Settings > AI assistants**.
   - 401: the passcode didn't match. Run `${CLAUDE_PLUGIN_ROOT}/scripts/bandalf-auth-headers.sh >/dev/null && echo ok` (never print its output: it contains the passcode). If it fails, macOS refused Keychain access: ask them to run it in Terminal and choose **Always Allow**. If they changed the passcode in Bandalf, restart Claude Code so it reconnects.
3. After fixing, run `/mcp` to reconnect and call `router_status` again.

Never print, log or paste the passcode.
