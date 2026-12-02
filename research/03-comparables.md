# Comparable apps & competitors (research agent, 2026-12-02)

See session synthesis in 00-plan.md (pending). Key takeaways:

- No product offers per-device usage vs ISP billing cycle without new hardware or single-brand router (Firewalla needs a box; eero/Deco/ASUS own gear only; ISP apps account-level only). Fingbox discontinued.
- India underserved (JioFiber/AirFiber, Airtel, TP-Link).
- iOS cannot read ARP/MAC or sniff → usage must come from router APIs; adapter layer IS the product.
- Mac (Developer ID) can be the always-on hub: ARP/MAC, pcap, Network Extension for per-app on that Mac.

## Reusable code (permissive)
nlbwmon (ISC) · WatchYourLAN (MIT) · bandwhich (MIT) · Uptime Kuma (MIT) · UnPoller (MIT) · fritzconnection (MIT) · pynetgear (MIT, stale) · MMLanScan (MIT, stale) · TikMan (MIT) · Sniffnet (Apache-2.0) · Home Assistant core (Apache-2.0) · libpcap (BSD)

## Ideas only (GPL/AGPL/LGPL)
NetAlertX, Pi.Alert, ntopng, vnStat, darkstat, tplinkrouterc6u, LuLu (GPL) · Scanopy (AGPL) · LibreSpeed (LGPL) · aioasuswrt (license unclear)

## Ideas worth lifting
1. nlbwmon accounting periods keyed by (cycle start day, period, device).
2. vnStat counter-reset handling: store last raw counter; if new < last → reset, add new value; tiered rollups 5m→h→d→m.
3. NetAlertX device lifecycle: new/known/archived/favorite + owner/type/icon/location/group; alerts on new/down/IP change/returned.
4. Firewalla data-plan UX: plan size, cycle day, threshold alert, top consumers, hourly heatmap.
5. Home Assistant-style adapter capability contract; UI hides unsupported features.
6. Uptime Kuma retry/flap logic + status timeline for outages.
7. WatchYourLAN one-screen "unknown devices" inbox.
8. Multi-signal device ID: OUI (bundled offline) + mDNS + SSDP + DHCP hostname.
9. Mac as optional per-app sensor (Sniffnet/bandwhich style).
10. LibreSpeed methodology, own implementation.

## Competitors (summary)
| Product | Per-device usage w/o extra HW? | Notes |
|---|---|---|
| Fing | No (Fingbox discontinued) | Desktop app direct-download, ARP-spoof pause |
| Firewalla | No (box $279–949) | Best data-plan UX |
| eero / Deco / ASUS | Own hardware only | Deco lacks weekly/monthly; eero Plus $99.99/yr |
| Netgear | No per-device history | Most requested feature on forums |
| GlassWire / Little Snitch / TripMode | Own host only | Little Snitch & TripMode use Network Extension |
| ISP apps (MyJio, Airtel, Xfinity) | Account-level only | |

Unverified: Netgear Armor price; Gryphon 2026 status; Xfinity unlimited-data shift in 2025 plans (may shrink US cap market — verify before US positioning).
