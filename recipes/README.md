# Router recipes

A router recipe tells Bandalf how to read a router it has no built-in adapter for: how to sign in, which request lists the connected devices (and their byte counters, if the router has them), and where each value sits in the response. Recipes are data, not code. Bandalf runs them read-only and refuses any path that looks like it changes the router.

They are usually written by an AI agent, either Bandalf's own router learner or yours over MCP (`detect_router`, `router_probe`, `test_router_recipe`, `save_router_recipe`). The agent tests each recipe against a real router before it is saved.

## Using them

When Bandalf doesn't recognise your router, it checks this catalog. If a recipe matches, Bandalf asks whether to use it. The recipe is verified and checked again before it's used.

## Sharing one

1. In Bandalf, open **Settings › Router recipes**.
2. Click **Share** on your recipe. This opens a GitHub page with the file already filled in.
3. Open a pull request. Say which router model and firmware it was tested on.

Recipes never contain your password. The login uses placeholders such as `{{password}}`, which Bandalf fills in on your Mac.

Maintainers run `node recipes/build-index.mjs` after merging. It writes `index.json` and signs it into `index.sig` with the catalog's Ed25519 key, which is kept off GitHub. The index records each recipe's SHA-256 hash. Bandalf checks the signature and the hashes before using a recipe, and still asks you before switching to it.

## Format

The format is `RouterRecipe` in `Bandalf/Packages/BandalfKit/Sources/RouterKit/RouterRecipe.swift`.
