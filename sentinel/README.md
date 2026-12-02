# Bandalf Sentinel

An optional, always-on sensor for your home network. It runs on a Raspberry Pi (3B or newer, 64-bit OS) or any
machine with Docker, and becomes your network's DNS server. Every device's lookups then pass through it.

Stage 1 is [AdGuard Home](https://github.com/AdguardTeam/AdGuardHome) (GPL-3.0). It does two things:

- **Blocks for the whole home.** Malware, phishing and trackers are refused for every device, including TVs,
  plugs and cameras that no app can protect.
- **Reports to Bandalf.** Bandalf shows how much was blocked today, and which device tried to reach a known
  malicious site. Each such attempt becomes a security finding.

Later stages add Suricata, Zeek and CrowdSec (see `research/11-giant-tools.md`).

## Set it up

1. Install Docker on the Pi, following [Docker's guide](https://docs.docker.com/engine/install/). Then copy this
   folder to it.
2. Run `docker compose up -d` in this folder.
3. Open `http://<pi-address>:3000`. Create the admin login, and keep the DNS server on port 53.
4. In AdGuard Home, open **Settings › General settings** and turn on **Use AdGuard browsing security web
   service**. That's what catches malware and phishing; the default blocklist covers ads and trackers.
5. Point your router's DNS at the Pi. Either use **Whole-home DNS** on Bandalf's Connection page, where your
   router supports it, or set the Pi's address as the DNS server in your router's DHCP settings.
6. In Bandalf, open **Settings › Sentinel**. Enter `http://<pi-address>` and the admin login from step 3. The
   password is kept in your Mac's Keychain.

Give the Pi a fixed address in your router (a DHCP reservation), so its address never changes.

**On Ubuntu, Debian and other systemd hosts:** `systemd-resolved` already listens on port 53 (on 127.0.0.53),
and AdGuard Home can't start its DNS server next to it. Set `DNSStubListener=no` in `/etc/systemd/resolved.conf`,
then run `sudo systemctl restart systemd-resolved` before step 2. Raspberry Pi OS doesn't run it by default.

**Tested with:** AdGuard Home v1.0.0 on Docker 29.7 (x86_64), read by `bandalf-probe sentinel` and the app's client.

## Updating

The image is pinned to a release by digest. To update, change the `image:` line to the new release's tag and
digest from [Docker Hub](https://hub.docker.com/r/adguard/adguardhome/tags), then run `docker compose up -d` again.

## If the Pi goes down

Devices stop resolving names until it's back. To avoid that, set your provider's DNS or a public resolver as the
router's second DNS server. Lookups may then skip the Sentinel now and then.
