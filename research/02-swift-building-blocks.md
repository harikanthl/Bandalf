# Swift / Apple building blocks (research agent, 2026-12-01)

Constraint: Mac = Developer ID, unsandboxed, optional SMAppService helper. iOS = App Store viewer. Own code closed-source.

## Depend on
| Piece | Repo | License | Use |
|---|---|---|---|
| UPnP IGD | miniupnp/miniupnp (miniupnpc) | BSD-3 | WAN byte counters, port-mapping audit (vendored C target) |
| Storage | groue/GRDB.swift | MIT | time-series usage on Mac |
| Reverse DNS | apple/swift-async-dns-resolver | Apache-2.0 | PTR names (optional) |
| Menu bar | orchetect/MenuBarExtraAccess | MIT | MenuBarExtra gaps |
| Prefs/shortcuts | sindresorhus/Defaults, KeyboardShortcuts | MIT | |
| Sparklines | dagronf/DSFSparkline | MIT | optional |
| Packet capture | libpcap (system) | BSD-3 | passive ARP/DHCP/mDNS in helper |
| Speed test | m-lab/ndt7-client-ios | Apache-2.0 | **M-Lab publishes results incl. client IP — disclose** |
| Mac speed/RPM | `networkQuality -c` (built-in) | — | Apple endpoint terms unverified |
| UI/code reference | exelban/stats | MIT | interface counters + nettop parsing |

## Write ourselves
- ARP table via sysctl route dump (ref: apple-oss-distributions/network_cmds arp.c, ~150 LOC)
- Ping sweep (SwiftyPing-style, MIT, stale — vendor/fork)
- SSDP / NetBIOS (UDP 137) / LLMNR (5355) probes on Network.framework; Bonjour via NWBrowser
- OUI table built from raw IEEE CSVs (avoid Wireshark manuf — GPL ambiguity); private MAC = bit 0x02 of first octet
- Device-type rules from mDNS services/TXT model=, SSDP modelName, vendor
- Interface counters via NET_RT_IFLIST2 (64-bit); per-process via nettop, NStat private framework later behind protocol
- Outage monitor (NWPathMonitor + ICMP gateway/1.1.1.1 + DNS/HTTP probes)
- Keychain wrapper (~80 LOC; KeychainAccess/keychain-swift are stale)
- CloudKit sync (Mac collects → iOS views)

## Avoid (closed-source)
arp-scan (GPL-3) · Wireshark code (GPL-2+) · nmap code AND data (NPSL forbids proprietary use w/o OEM license) · LibreSpeed (LGPL-3) · Ice (GPL-3) · dhcp0f (GPL-2) · Fingerbank DB (proprietary; free cloud API ~300 req/h)

## iOS notes
NSLocalNetworkUsageDescription + NSBonjourServices; custom multicast needs com.apple.developer.networking.multicast (request from Apple); no ARP/MAC on iOS.

## Open questions
Cloudflare/Apple speed endpoint terms · IEEE OUI redistribution terms · Fingerbank commercial license if DHCP fingerprinting wanted
