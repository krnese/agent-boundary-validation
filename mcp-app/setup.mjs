import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { launchOptions } from "./targets.mjs";

const { roots, writable, userSettings, print } = launchOptions(process.argv.slice(2), true);
const args = [fileURLToPath(new URL("./server.mjs", import.meta.url)), ...roots.flatMap(root => ["--target", root])];
if (writable) args.push("--enable-writes");
if (userSettings) args.push("--enable-user-settings");
const config = { name: "boundary-manager", type: "stdio", command: process.execPath, args };
const uri = `vscode:mcp/install?${encodeURIComponent(JSON.stringify(config))}`;
if (print) {
  console.log(uri);
} else {
  const opener = { darwin: "open", win32: "explorer.exe", linux: "xdg-open" }[process.platform];
  if (!opener) throw new Error("Use --print to get the VS Code install link.");
  console.log(writable ? "Enabling confirmed repository additions for:" : "Preview only for:", ...roots);
  if (userSettings) console.log("Also enabling separately confirmed user settings across all repositories.");
  const result = spawnSync(opener, [uri], { stdio: "inherit" });
  if (result.error) throw result.error;
  if (result.status !== 0) throw new Error("Could not open VS Code. Use --print for the install link.");
  console.log("Review the VS Code prompt, start the server, then ask Copilot to open Boundary Manager.");
}
