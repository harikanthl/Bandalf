# Bandalf

Bandalf watches your home network from your Mac. It works with the router you already own:

- **Who's using my data:** usage per device per day, week and billing cycle, measured against your plan's cap, with a forecast and alerts before you run out.
- **Works with your router:** Bandalf recognises it on first run.
  - Per-device usage: Jio AirFiber, OpenWrt (with nlbwmon), UniFi, MikroTik.
  - Devices plus household total: FRITZ!Box, ASUS, or any router over UPnP.
  - Any other router: an AI agent (Bandalf's own, or yours over MCP) can learn it as a **router recipe**. Recipes are read-only, tested against the live router, and saved only with your approval.
- **What's on my network:** every device, identified by its maker and by what it announces about itself (Bonjour, UPnP). You get an alert when a new device joins, with Trust and Not mine buttons.
- **Is my network safe:** defensive checks built on open-source tools, each explained in plain language:
  - nuclei, with CISA's list of actively exploited vulnerabilities
  - osquery
  - a port probe
  - UPnP and IPv6 exposure checks
  - a post-quantum readiness check for SSH and TLS
- **Talk to it:** Ask Bandalf is a chat that uses your own key for Claude, OpenAI, xAI, Gemini or OpenRouter. A local MCP server lets Claude Code, Claude Desktop, Cursor and other assistants use the same tools. Anything that changes something needs your approval on the Mac.
- **The notch:** live speed and plan use, or your security status, shown around the MacBook notch. Macs without a notch get a small pill under the menu bar.

## Build

The project needs Xcode 26 and macOS 26.

```sh
open Bandalf/Bandalf.xcodeproj          # scheme: BandalfMac
cd Bandalf/Packages/BandalfKit && swift test
swift run bandalf-probe discover        # Bonjour + SSDP + maker lookup, no router login
```

## Claude Code plugin

```sh
claude plugin marketplace add harikanthl/Bandalf
claude plugin install bandalf@bandalf
```

This adds Bandalf's tools and the skills `/bandalf:setup`, `/bandalf:network-report`, `/bandalf:security-audit` and `/bandalf:quota-check`. Bandalf must be running on the same Mac, with **Settings > AI assistants** turned on. The plugin reads the assistant passcode from your Keychain, so it never sits in a config file.

## Remote access (claude.ai, ChatGPT, Grok…)

Run `relay/scripts/deploy.sh` to put a small relay in your own Cloudflare account, then paste the code it prints into **Settings › Remote access**. Assistants sign in with a one-time pairing code. They can only read unless you allow more, and every action still needs your **Allow** on the Mac. See [relay/README.md](relay/README.md).

## Licence

Bandalf is free software, licensed under the GNU General Public License v3.0 or later: see [LICENSE](LICENSE). Credits for the open-source tools and data it uses are listed in the app under Settings > Credits.
