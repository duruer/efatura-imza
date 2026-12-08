// Builds the updater manifest (latest.json) from the release's .sig files.
// usage: node scripts/latest-json.mjs <version> <sig-dir> <notes-file>  > latest.json
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";

const [version, dir, notesFile] = process.argv.slice(2);
const repo = process.env.GITHUB_REPOSITORY || "duruer/efatura-imza";
// asset "<os>-<arch>" part -> updater platform key
const keys = {
  "windows-x64": "windows-x86_64",
  "windows-x86": "windows-i686",
  "windows-arm64": "windows-aarch64",
  "linux-amd64": "linux-x86_64",
  "linux-arm64": "linux-aarch64",
  "macos-arm64": "darwin-aarch64",
  "macos-x64": "darwin-x86_64",
};
const platforms = {};
for (const sig of readdirSync(dir).filter((f) => f.endsWith(".sig"))) {
  const asset = sig.slice(0, -4);
  const m = asset.match(/^efatura-ws_[^_]+_([a-z]+-[a-z0-9]+)/);
  const key = m && keys[m[1]];
  if (!key) throw new Error(`unknown asset ${asset}`);
  platforms[key] = {
    signature: readFileSync(join(dir, sig), "utf8").trim(),
    url: `https://github.com/${repo}/releases/download/v${version}/${encodeURIComponent(asset)}`,
  };
}
const missing = Object.values(keys).filter((k) => !platforms[k]);
if (missing.length) console.error(`warning: no update for ${missing.join(", ")}`);
const notes = notesFile ? readFileSync(notesFile, "utf8").trim() : "";
process.stdout.write(JSON.stringify({ version, notes, pub_date: new Date().toISOString(), platforms }, null, 2) + "\n");
