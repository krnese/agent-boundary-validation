import { realpathSync, lstatSync } from "node:fs";
import { isAbsolute, join, resolve } from "node:path";
import { parseArgs } from "node:util";

export function launchOptions(args, setup = false) {
  const { values } = parseArgs({ args, options: {
    target: { type: "string", multiple: true },
    "enable-writes": { type: "boolean" },
    "enable-user-settings": { type: "boolean" },
    ...(setup ? { print: { type: "boolean" } } : {}),
  } });
  const targets = values.target ?? (setup ? [process.cwd()] : []);
  if (!targets.length) throw new Error("Supply --target ABSOLUTE_GIT_ROOT.");
  const roots = targets.map(path => {
    if (!path.trim() || (!setup && !isAbsolute(path))) throw new Error("Expected a Git checkout path.");
    const root = realpathSync(path);
    if (!setup && root !== resolve(path)) throw new Error("Use the canonical path for each --target.");
    const git = lstatSync(join(root, ".git"), { throwIfNoEntry: false });
    if (!git?.isDirectory() && !git?.isFile()) throw new Error(`Not a Git checkout root: ${root}`);
    return root;
  });
  const writable = Boolean(values["enable-writes"]);
  const userSettings = Boolean(values["enable-user-settings"]);
  if (userSettings && !writable) throw new Error("--enable-user-settings also requires --enable-writes.");
  return { roots: [...new Set(roots)], writable, userSettings, print: Boolean(values.print) };
}
