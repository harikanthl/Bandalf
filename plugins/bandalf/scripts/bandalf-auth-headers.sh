#!/bin/sh
# Prints the Authorization header for Bandalf's local MCP server. The passcode never sits in a file or an
# environment variable: it's read from the macOS Keychain, where the Bandalf app keeps it. The first time,
# macOS may ask whether `security` may read the "Bandalf — agentServer.localToken" item: choose Always Allow.
TOKEN=$(security find-generic-password -s "com.harikanthlingutla.Bandalf.secrets" -a "agentServer.localToken" -w 2>/dev/null) || {
  echo "Bandalf's passcode isn't in the Keychain. Open Bandalf on this Mac and turn on Settings > AI assistants." >&2
  exit 1
}
printf '{"Authorization": "Bearer %s"}\n' "$TOKEN"
