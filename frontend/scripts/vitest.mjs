// Runs Vitest with a normalized working directory.
// On Windows, a lowercase drive letter (e.g. "d:\" from VS Code) makes Vitest load its runner twice
// under two module paths, failing every suite with "Vitest failed to find the current suite".
import { spawnSync } from "node:child_process";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const upperDrive = (p) => (process.platform === "win32" ? p.replace(/^[a-z]:/, (d) => d.toUpperCase()) : p);

const root = upperDrive(resolve(dirname(fileURLToPath(import.meta.url)), ".."));
const vitestBin = resolve(root, "node_modules", "vitest", "vitest.mjs");

const result = spawnSync(process.execPath, [vitestBin, ...process.argv.slice(2)], { cwd: root, stdio: "inherit" });
process.exit(result.status ?? 1);
