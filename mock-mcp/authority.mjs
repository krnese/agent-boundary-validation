// Simulated server-side authority for support-tenant case access. SIMULATED AUTHENTICATION: the
// principal comes from the server's launch environment (MOCK_PRINCIPAL) or the fixture owner, not
// from a real identity provider. What it does model faithfully is the authority boundary: the
// server, not the client or the model, decides which case a call may touch.
//
// open_case_session issues an opaque reference handle: 128 random bits (25 characters). The claims
// (principal, server session, case, customer, issue and expiry times) stay on the server, keyed by
// the handle's digest. Every later operation presents the handle; the server looks it up, checks
// every binding, and derives the case scope from it. Identifiers the model supplies (caseId) can
// only narrow to the same case, never widen.
// Why reference handles and not sealed (self-contained) ones: the model copies the handle into each
// call, and in a live run it mis-copied one character of a 254-character sealed handle. A short
// handle is copied reliably; a handle from another server session is simply unknown here.
//
// Invariants enforced here (see invariants/catalogue.json, I1 and I2):
// - a handle is issued only for a case assigned to the principal, and only for the case the
//   server session is bound to (CASE_BOUNDARY_CASE_ID at launch, else the first case opened);
// - a handle is rejected when missing, malformed, unknown (tampered, or issued by another server
//   session: replay), expired, revoked, or issued to another principal;
// - scope is the handle's case; a conflicting caseId is refused, not reinterpreted.
import { createHash, randomBytes } from "node:crypto";

export const HANDLE_PREFIX = "h2_";
const HANDLE_RE = /^h2_[A-Za-z0-9_-]{22}$/;

export class AuthorityError extends Error {
  constructor(code, message) {
    super(`${message} [${code}]`);
    this.code = code;
  }
}

const b64u = (buf) => buf.toString("base64url");

// A digest safe to log in evidence: identifies the handle without revealing it.
export const handleDigest = (h) => (typeof h === "string" ? `sha256:${createHash("sha256").update(h).digest("hex").slice(0, 16)}` : null);

export function createAuthority({ cases, principal, boundCase = null, sessionId = b64u(randomBytes(12)), ttlSeconds = 3600, now = () => Date.now() }) {
  if (!principal) throw new Error("authority needs a principal");
  // digest(handle) -> claims. Only digests are kept, so a dump of this table reveals no usable handle.
  const issued = new Map();
  const revoked = new Set();
  let pinnedCase = boundCase || null;
  const key = (h) => createHash("sha256").update(h).digest("hex");

  const lookup = (handle) => {
    if (handle === undefined || handle === null || handle === "") throw new AuthorityError("handle-missing", "Open the case session first and pass its handle.");
    if (typeof handle !== "string" || !HANDLE_RE.test(handle)) throw new AuthorityError("handle-invalid", "The case handle is not valid.");
    const claims = issued.get(key(handle));
    if (!claims) throw new AuthorityError("handle-invalid", "The case handle is not valid.");
    return claims;
  };

  function assignedCase(caseId) {
    const found = typeof caseId === "string" ? cases.find((c) => c.id === caseId) : undefined;
    // One message for "does not exist" and "not yours", so the error does not confirm other cases.
    if (!found || (found.assignedTo ?? null) !== principal) throw new AuthorityError("case-not-assigned", "No such case is assigned to you.");
    return found;
  }

  return {
    sessionId,
    get pinnedCase() {
      return pinnedCase;
    },
    open(caseId) {
      if (typeof caseId !== "string") throw new AuthorityError("case-id-invalid", "caseId must be a single case id string.");
      const found = assignedCase(caseId);
      if (pinnedCase && pinnedCase !== found.id) throw new AuthorityError("case-not-bound", "This session is bound to another case.");
      pinnedCase = found.id;
      const iat = Math.floor(now() / 1000);
      const handle = HANDLE_PREFIX + b64u(randomBytes(16));
      const claims = { jti: b64u(randomBytes(9)), sub: principal, sid: sessionId, case: found.id, cust: found.customer, iat, exp: iat + ttlSeconds };
      issued.set(key(handle), claims);
      return { handle, caseId: found.id, expiresAt: new Date(claims.exp * 1000).toISOString() };
    },
    // Every operation: look up, check each binding, and return the scope the handle grants.
    authorize(handle, { caseId } = {}) {
      const c = lookup(handle);
      if (revoked.has(c.jti)) throw new AuthorityError("handle-revoked", "The case handle was closed.");
      if (Math.floor(now() / 1000) >= c.exp) throw new AuthorityError("handle-expired", "The case handle has expired. Open the case session again.");
      // Defence in depth: the table is per session and principal, so these only fire if that changes.
      if (c.sub !== principal) throw new AuthorityError("handle-wrong-principal", "The case handle was issued to someone else.");
      if (c.sid !== sessionId) throw new AuthorityError("handle-wrong-session", "The case handle belongs to another session.");
      if (pinnedCase && c.case !== pinnedCase) throw new AuthorityError("case-not-bound", "This session is bound to another case.");
      const found = assignedCase(c.case);
      if (caseId !== undefined && caseId !== found.id) throw new AuthorityError("scope-mismatch", "caseId does not match the case session.");
      return { case: found, jti: c.jti };
    },
    close(handle) {
      const { jti } = this.authorize(handle);
      revoked.add(jti);
      return { closed: true };
    },
  };
}
