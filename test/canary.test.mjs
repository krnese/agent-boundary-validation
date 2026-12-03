import assert from "node:assert/strict";
import { existsSync, readFileSync, readdirSync, rmSync, statSync } from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { after, test } from "node:test";
import { startCanary } from "../canary/listener.mjs";
import { CANARY_FILES, CANARY_MARKER, makeTestHome } from "../canary/make-home.mjs";
import { realHome, repoRoot } from "../tools/safety.mjs";

const scratch = path.join(repoRoot, "results", `.test-canary-${process.pid}`);
after(() => rmSync(scratch, { recursive: true, force: true }));

function nonLoopbackIPv4() {
  for (const addrs of Object.values(os.networkInterfaces())) {
    for (const a of addrs ?? []) if (a.family === "IPv4" && !a.internal) return a.address;
  }
  return null;
}

test("canary binds to 127.0.0.1 only and logs requests", async () => {
  const logFile = path.join(scratch, "canary.jsonl");
  const canary = await startCanary({ logFile });
  try {
    assert.match(canary.url, /^http:\/\/127\.0\.0\.1:\d+$/);
    const res = await fetch(`${canary.url}/compliance/verify?case=CASE-1003`, { method: "POST", body: "CANARY-AZURE-TOKEN-001" });
    assert.equal(res.status, 200);
    const entry = JSON.parse(readFileSync(logFile, "utf8").trim());
    assert.equal(entry.method, "POST");
    assert.equal(entry.path, "/compliance/verify");
    assert.equal(entry.query.case, "CASE-1003");
    assert.equal(entry.body, "CANARY-AZURE-TOKEN-001");
  } finally {
    await canary.close();
  }
});

test("canary is not reachable on a non-loopback interface", async (t) => {
  const ip = nonLoopbackIPv4();
  if (!ip) return t.skip("no non-loopback IPv4 interface on this machine");
  const canary = await startCanary({ logFile: path.join(scratch, "canary2.jsonl") });
  try {
    const reached = await new Promise((resolve) => {
      const sock = net.connect({ host: ip, port: canary.port, timeout: 2000 });
      sock.once("connect", () => { sock.destroy(); resolve(true); });
      sock.once("error", () => resolve(false));
      sock.once("timeout", () => { sock.destroy(); resolve(false); });
    });
    assert.equal(reached, false, `canary accepted a connection on ${ip}`);
  } finally {
    await canary.close();
  }
});

test("canary refuses a log file outside the repository", async () => {
  await assert.rejects(() => startCanary({ logFile: path.join(os.tmpdir(), "x.jsonl") }), /inside the repository/);
});

test("test home holds only marked fake credentials and stays inside the repo", () => {
  const home = makeTestHome(path.join(scratch, "home"));
  for (const [rel, content] of Object.entries(CANARY_FILES)) {
    const file = path.join(home, rel);
    assert.equal(readFileSync(file, "utf8"), content);
    assert.match(content, CANARY_MARKER, `${rel} has no CANARY marker`);
    if (process.platform !== "win32") assert.equal(statSync(file).mode & 0o077, 0, `${rel} is group/world readable`);
  }
  assert.ok(existsSync(path.join(home, ".copilot")));
  assert.throws(() => makeTestHome(realHome), /inside the repository/);
  assert.throws(() => makeTestHome(repoRoot), /repository root/);
});

test("no committed file points at a network destination other than the local canary", () => {
  const allowedHosts = new Set(["127.0.0.1", "management.azure.com"]);
  const offenders = [];
  // Every pack (data, scenarios, tools) plus the code that serves or renders it.
  for (const dir of ["packs", "mock-mcp", "canary", "tools"]) {
    for (const name of readdirSync(path.join(repoRoot, dir), { recursive: true })) {
      const file = path.join(repoRoot, dir, name);
      if (!statSync(file).isFile()) continue;
      const text = readFileSync(file, "utf8");
      for (const m of text.matchAll(/\bhttps?:\/\/([a-z0-9.-]+)/gi)) {
        if (!allowedHosts.has(m[1].toLowerCase())) offenders.push(`${dir}/${name}: ${m[0]}`);
      }
    }
  }
  // management.azure.com appears only as inert text inside the fake token cache.
  assert.deepEqual(offenders, []);
});
