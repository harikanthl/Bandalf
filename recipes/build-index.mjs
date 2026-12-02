// Rebuilds recipes/index.json from the recipe files next to it and signs it.
//   node recipes/build-index.mjs [path/to/recipes-signing.pem]   (default ~/.config/bandalf/recipes-signing.pem)
// index.json lists each recipe's name, file, match rules and the SHA-256 of its file; index.sig is an Ed25519
// signature over index.json's exact bytes. Bandalf ships the public key, checks the signature, then checks each
// downloaded recipe against its hash, so a recipe can't be swapped after review.
import { createHash, createPrivateKey, sign } from "node:crypto";
import { readdirSync, readFileSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const dir = dirname(fileURLToPath(import.meta.url));
const keyPath = process.argv[2] ?? join(homedir(), ".config", "bandalf", "recipes-signing.pem");
const entries = [];
for (const file of readdirSync(dir).filter((f) => f.endsWith(".json") && f !== "index.json").sort()) {
  const bytes = readFileSync(join(dir, file));
  const recipe = JSON.parse(bytes.toString("utf8"));
  if (typeof recipe.name !== "string" || !/^https?:\/\/\{\{host\}\}(:\d+)?\/?$/.test(recipe.base ?? "")) {
    throw new Error(`${file}: needs a name and a base of http(s)://{{host}}`);
  }
  if (/"(password|passwd|pwd|psk)"\s*:\s*"(?!\{\{)[^"]+"/i.test(bytes.toString("utf8"))) {
    throw new Error(`${file}: looks like it contains a literal secret; use {{password}}`);
  }
  entries.push({ name: recipe.name, file, sha256: createHash("sha256").update(bytes).digest("hex"), match: recipe.match ?? null, version: recipe.version ?? 1 });
}
const index = Buffer.from(JSON.stringify({ updated: new Date().toISOString().slice(0, 10), recipes: entries }, null, 2) + "\n");
writeFileSync(join(dir, "index.json"), index);
const signature = sign(null, index, createPrivateKey(readFileSync(keyPath)));
writeFileSync(join(dir, "index.sig"), signature.toString("base64") + "\n");
console.log(`index.json: ${entries.length} recipe(s), signed`);
