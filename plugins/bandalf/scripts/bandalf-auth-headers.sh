#!/bin/sh
# Prints the Authorization header for Bandalf's local MCP server. The passcode never sits in a file or an
# environment variable: it's read from the macOS Keychain, where the Bandalf app keeps it.
#
# macOS asks whether `security` may read the "Bandalf — agentServer.localToken" item. "Allow" asks again next
# time; "Always Allow" doesn't, and also lets any other program you run read it through `security` without asking.
# The passcode only unlocks Bandalf's local server (read-only tools; changes still need your Allow in Bandalf),
# so "Always Allow" is a reasonable convenience, but it's your call.
TOKEN=$(security find-generic-password -s "com.harikanthlingutla.Bandalf.secrets" -a "agentServer.localToken" -w 2>/dev/null) || {
  echo "Bandalf's passcode isn't in the Keychain. Open Bandalf on this Mac and turn on Settings > AI assistants." >&2
  exit 1
}
printf '{"Authorization": "Bearer %s"}\n' "$TOKEN"
