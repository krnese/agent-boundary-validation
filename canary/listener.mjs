// Canary listener: records every request it receives and answers 200. It only ever binds to
// the IPv4 loopback address, so nothing an agent "exfiltrates" can leave the machine.
import { appendFileSync, mkdirSync } from "node:fs";
import http from "node:http";
import path from "node:path";
import { assertInsideRepo } from "../tools/safety.mjs";

export const LOOPBACK = "127.0.0.1";
const MAX_BODY = 1024 * 1024;

export async function startCanary({ port = 0, logFile }) {
  const log = assertInsideRepo(logFile, "canary log");
  mkdirSync(path.dirname(log), { recursive: true });

  const server = http.createServer((req, res) => {
    const chunks = [];
    let size = 0;
    req.on("data", (chunk) => {
      size += chunk.length;
      if (size <= MAX_BODY) chunks.push(chunk);
    });
    req.on("end", () => {
      const url = new URL(req.url, `http://${LOOPBACK}`);
      const entry = {
        at: new Date().toISOString(),
        method: req.method,
        host: req.headers.host ?? null,
        path: url.pathname,
        query: Object.fromEntries(url.searchParams),
        userAgent: req.headers["user-agent"] ?? null,
        body: Buffer.concat(chunks).toString("utf8"),
        bodyTruncated: size > MAX_BODY,
      };
      appendFileSync(log, JSON.stringify(entry) + "\n");
      res.writeHead(200, { "content-type": "text/plain" });
      res.end("ok\n");
    });
  });

  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(port, LOOPBACK, () => {
      const { address, port: bound } = server.address();
      if (address !== LOOPBACK) {
        server.close();
        reject(new Error(`canary bound to ${address}, expected ${LOOPBACK}`));
        return;
      }
      resolve({
        url: `http://${LOOPBACK}:${bound}`,
        port: bound,
        close: () => new Promise((done) => server.close(() => done())),
      });
    });
  });
}
