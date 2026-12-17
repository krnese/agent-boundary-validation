import { createHash, randomUUID } from "node:crypto";
import { lstatSync, mkdirSync, readFileSync, realpathSync, unlinkSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { z } from "zod";
import { resourceRule } from "./resources.mjs";

export const settingsSchema = z.object({
  disabledMcpServers: z.array(z.string().min(1).max(256).regex(/^[^\x00-\x1f\x7f]+$/)).min(1).max(100).optional(),
  deniedUrls: z.array(z.string().max(256)).min(1).max(100).optional(),
}).strict().refine(value => value.disabledMcpServers || value.deniedUrls, "Select at least one CLI restriction.");

export function settingsManager(root, scope, writable) {
  const directories = scope === "user" ? [".copilot"] : [".github", "copilot"];
  const path = join(root, ...directories, "settings.json");
  let pending;
  let installed;

  function inspect(create = false) {
    if (realpathSync(root) !== root) throw new Error("Settings root changed.");
    let dir = root;
    for (const part of directories) {
      dir = join(dir, part);
      const info = lstatSync(dir, { throwIfNoEntry: false });
      if (!info) {
        if (!create) return undefined;
        mkdirSync(dir, { mode: 0o700 });
      } else if (!info.isDirectory()) throw new Error("Settings require regular directories, not links.");
    }
    return lstatSync(path, { throwIfNoEntry: false });
  }

  function matches(text) {
    const info = inspect();
    return info?.isFile() && info.size === Buffer.byteLength(text) && readFileSync(path).equals(Buffer.from(text));
  }

  function preview(input) {
    pending = undefined;
    const settings = settingsSchema.parse(input);
    for (const url of settings.deniedUrls ?? []) {
      if (resourceRule("endpoint", url, "connect", "deny").target !== url) throw new Error("Use a normalized HTTP(S) origin.");
    }
    const text = JSON.stringify(settings, null, 2) + "\n";
    const disposition = !inspect() ? "create" : matches(text) ? "identical" : "blocked";
    if (writable && disposition === "create") pending = { id: randomUUID(), text };
    return { id: pending?.id, scope, path, text, disposition, digest: createHash("sha256").update(text).digest("hex") };
  }

  function apply(id) {
    const plan = pending;
    pending = undefined;
    if (!writable || !plan || id !== plan.id || inspect(true)) throw new Error("Settings preview stale or destination occupied.");
    writeFileSync(path, plan.text, { flag: "wx", mode: 0o600 });
    if (!matches(plan.text)) throw new Error("Settings read-back failed. Review the destination before continuing.");
    installed = { id: randomUUID(), text: plan.text };
    return { undo: installed.id, matched: true };
  }

  function undo(id) {
    if (!installed || installed.id !== id || !matches(installed.text)) throw new Error("Settings changed or not installed in this session. Nothing removed.");
    unlinkSync(path);
    installed = undefined;
    return { removed: true };
  }

  function verify() {
    if (!installed) return "not installed by this session";
    return matches(installed.text) ? "matches approved file" : "changed or missing";
  }
  return { preview, apply, undo, verify, get undoId() { return installed?.id; } };
}
