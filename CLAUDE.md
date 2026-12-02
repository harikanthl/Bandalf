# Bandalf

Before changing anything, read [docs/AGENT_GUIDE.md](docs/AGENT_GUIDE.md): the green checks, the module map, the invariants, a playbook per kind of change, and the open work.

Three rules that bite first:

- A new file under `Bandalf/Mac/` is compiled only after `Bandalf/scripts/add-source.py <path>` registers it.
- This repo is public. Tests and docs use documentation addresses (`00:00:5e:00:53:xx`, `192.0.2.x`); secrets stay in the Keychain.
- Commit and push only when the owner asks.
