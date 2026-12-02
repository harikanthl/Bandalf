# Router adapter libraries (research agent, 2026-12-01)

Dev = device list, PDB = per-device bytes, WAN = total WAN bytes, Blk = block, Rb = reboot, WiFi = Wi-Fi settings. All repos verified via gh api on 2026-12-01.

## Key facts
- **Per-device byte counters are rare:** UniFi, OpenWrt (nlbwmon), MikroTik (with accounting/queues setup), maybe ASUS Merlin. **And Jio AirFiber (ours, verified).** TP-Link/Deco mostly give instantaneous rates (we can integrate rates over time). Fritz/Netgear/UPnP give WAN totals only.
- **No public Jio AirFiber or Airtel Xstream AirFiber client exists.** Our reverse-engineering is ahead of open source.
- eero and Google Nest Wifi are cloud-only.

## Best reuse candidates (permissive)
| Brand | Repo | License | Capabilities / protocol |
|---|---|---|---|
| UniFi | Kane610/aiounifi · Art-of-WiFi/UniFi-API-client · unpoller | MIT | Dev, **PDB** (tx/rx_bytes), Blk, Rb, WLAN; REST + websocket, cookie or API key |
| Fritz!Box / TR-064 | kbr/fritzconnection | MIT | TR-064 SOAP :49000/49443 digest auth; Dev, WAN, Rb, WLAN/guest, Blk via X_AVM filter; template for a generic TR-064 client |
| ASUS | Vaskivskyi/asusrouter | Apache-2.0 | appGet.cgi/applyapp.cgi, base64 login → token cookie; Dev, WAN, Rb, WiFi; PDB? (Merlin) |
| Netgear/Orbi | MatMaul/pynetgear | MIT (quiet since 2023-09) | SOAP :5000/80; Dev, WAN traffic meter, Blk, Rb, some WiFi/guest |
| TP-Link Deco | roquerodrigo/tplink-deco-api · amosyuen/ha-tplink-deco | MIT | /cgi-bin/luci RSA+AES; Dev + rates, client totals, Rb |
| TP-Link Omada | MarkGodwin/tplink-omada-api | MIT | clients, block, reboot |
| OpenWrt | jow-/nlbwmon (ISC) · openwrt/luci (Apache-2.0) · kvj/hass_openwrt (MIT) | — | ubus JSON-RPC /ubus; **PDB via nlbwmon** |
| MikroTik | tomaae/homeassistant-mikrotik_router (Apache-2.0) · RouterOS-api / go-routeros (MIT) · official v7 REST | — | Dev, iface bytes, PDB via accounting, Rb, kid-control pause |
| Linksys Velop | uvjim/linksys_velop (MIT) · wileyadvanced/meshbar (**Swift**, MIT) | — | JNAP POST /JNAP/ + X-JNAP-Action; Dev, Rb, block, guest |
| Sagemcom (BT Smart Hub 2, Bell, Optus…) | iMicknl/python-sagemcom-api | MIT | XPath JSON API; Dev, Rb, get/set |
| Vodafone Station | chemelli74/aiovodafone | Apache-2.0 | Dev, Rb |
| Airtel (Nokia G-2425G-A) | surajnai567/airtel-router-api | MIT | RSA+AES login; Dev, Blk |
| BT Hub 1/2, Sky Q, Telstra, Verizon Fios, Arris | various small MIT repos | MIT | Dev only, mostly |
| eero (cloud) | fulviofreitas/eero-api, 343max/eero-client | MIT | cloud login; Dev, Blk, Rb |
| Generic | miniupnpc (BSD-3) · async_upnp_client (Apache-2.0) · lextudio/pysnmp (BSD-2) | — | UPnP IGD WAN bytes (32-bit wraps), port maps; SNMP ifHCInOctets |

## Reference only
GPL-3: TP-Link-Archer-C6U (best TP-Link crypto reference: RSA, AES-CBC/GCM, RSA-OAEP, ECIES P-224) · homeassistant-openwrt-ubus. GPL-2: librouteros, python-ubus-rpc. LGPL-3: huawei-lte-api. Unclear license: aioasuswrt ("MIT NON-AI"), pyvelop, openwrt/rpcd, python-zte-mc801a, ha-google-wifi-foyer.

## Gaps
Jio AirFiber, Airtel Xstream AirFiber, D-Link HNAP routers, maintained ZTE, Xfinity (mostly cloud-managed).
