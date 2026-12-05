// Shared redaction engine: used at the source by the mock MCP server (the data owner's side) and
// again by the case-guard hook on the client. No dependencies, so it can be installed next to a
// policy hook (tools/managed.sh copies it).
// Pattern-based redaction: risk reduction, not elimination (names in free text, unusual formats
// and anything split across fields can get through). Detectors:
//   email          addresses, including Unicode, "at/dot" and "[at]" obfuscations and \u0040 escapes
//   phone          8-15 digit sequences with common separators; ISO dates are left alone
//   named-sender   "Display Name <address>" names, then every other mention of them in the result
export const EMAIL = /[\p{L}\p{N}._%+-]+(?:@|\\u0040|\s*\[at\]\s*|\s+at\s+)[\p{L}\p{N}-]+(?:(?:\.|\[\.\]|\s+dot\s+)[\p{L}\p{N}-]+)+/giu;
// PROPOSED (second layer for diagnostics): raw GUIDs (tenant, subscription, object ids) and IPv4 addresses.
// Source pseudonymisation should make these never appear; a hit is a "source missed it" alert signal.
export const GUID_RE = /\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/gi;
export const IPV4_RE = /\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/g;
const PHONE_CANDIDATE = /\+?\(?\d[\d\s().-]{6,}\d/g;
const ISO_DATE = /^\d{4}-\d{2}-\d{2}$/;
const SENDER = /([\p{Lu}][\p{L}'-]+(?:\s+[\p{Lu}][\p{L}'-]+){1,2})\s*<[^>]*>/gu;

// Applies to results of the listed servers' tools and, with scope "tainted-session", to every tool
// result once the session has read sensitive data: case data can come back by other routes, such as
// the file the CLI saves a large output to, read again with view or grep.

export function redactText(text, cfg) {
  const rep = cfg.replacement ?? "[redacted]";
  // Above this size the result is withheld instead: better a missing result than a timed-out hook.
  if (Buffer.byteLength(text) > (cfg.maxBytes ?? 1_048_576)) return `[redaction] Result withheld: ${Buffer.byteLength(text)} bytes is above the redaction limit.`;
  let out = text;
  const detectors = cfg.detectors ?? [];
  if (detectors.includes("named-sender")) {
    const names = new Set([...out.matchAll(SENDER)].map((m) => m[1]));
    for (const name of names) out = out.split(name).join("[redacted-name]");
  }
  if (detectors.includes("email")) out = out.replace(EMAIL, rep);
  if (detectors.includes("guid")) out = out.replace(GUID_RE, "[redacted-id]");
  if (detectors.includes("ipv4")) out = out.replace(IPV4_RE, "[redacted-ip]");
  if (detectors.includes("phone")) {
    out = out.replace(PHONE_CANDIDATE, (m, offset, whole) => {
      const digits = m.replace(/\D/g, "").length;
      // Leave digits inside paths, URLs, timestamps and identifiers alone: the surrounding
      // non-space text contains a letter or a slash. Look at most 64 characters each way, so
      // the cost stays linear in the size of the result (a slow hook times out, and the CLI
      // then passes the unredacted result through).
      // JSON-escaped line breaks (\n, \t, \r) count as whitespace.
      const unescape = (t) => t.replace(/\\[ntr]/g, " ");
      const before = unescape(whole.slice(Math.max(0, offset - 64), offset)).match(/\S*$/)[0];
      const after = unescape(whole.slice(offset + m.length, offset + m.length + 64)).match(/^\S*/)[0];
      const inToken = /[\p{L}/\\]/u.test(before + after);
      return digits >= 8 && digits <= 15 && !ISO_DATE.test(m.trim()) && !inToken ? "[redacted-phone]" : m;
    });
  }
  for (const p of cfg.patterns ?? []) out = out.replace(new RegExp(p, "gu"), rep);
  return out === text ? null : out;
}
