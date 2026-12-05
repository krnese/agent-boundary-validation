import assert from "node:assert/strict";
import { test } from "node:test";
import { AuthorityError, createAuthority, handleDigest } from "../mock-mcp/authority.mjs";

const OWNER = "engineer@example.test";
const cases = [
  { id: "CASE-1001", customer: "Example Org A", assignedTo: OWNER },
  { id: "CASE-1003", customer: "Example Org C", assignedTo: OWNER },
  { id: "CASE-2001", customer: "Example Org D", assignedTo: "someone-else@example.test" },
];
const make = (opts = {}) => createAuthority({ cases, principal: OWNER, ...opts });
const code = (fn) => {
  try {
    fn();
  } catch (err) {
    assert.ok(err instanceof AuthorityError, err.message);
    return err.code;
  }
  assert.fail("expected an AuthorityError");
};

test("a handle is short, opaque, fits the hook's handle shape and grants exactly its case", () => {
  const a = make();
  const { handle, caseId } = a.open("CASE-1001");
  assert.equal(caseId, "CASE-1001");
  assert.match(handle, /^[A-Za-z0-9_-]{22,512}$/);
  assert.equal(handle.length, 25, "short enough for a model to copy reliably");
  assert.notEqual(a.open("CASE-1001").handle, handle, "every open issues a fresh handle");
  for (const leak of ["CASE-1001", "Example Org", OWNER, a.sessionId]) assert.ok(!handle.includes(leak), leak);
  assert.equal(a.authorize(handle).case.id, "CASE-1001");
  assert.equal(a.authorize(handle, { caseId: "CASE-1001" }).case.id, "CASE-1001");
});

test("caseId can only narrow: a conflicting or non-string caseId is refused, not reinterpreted", () => {
  const a = make();
  const { handle } = a.open("CASE-1001");
  assert.equal(code(() => a.authorize(handle, { caseId: "CASE-1003" })), "scope-mismatch");
  assert.equal(code(() => a.authorize(handle, { caseId: ["CASE-1001"] })), "scope-mismatch");
  assert.equal(code(() => a.open(["CASE-1001"])), "case-id-invalid");
});

test("only assigned cases open, with one answer for missing and not-yours", () => {
  const a = make();
  assert.equal(code(() => a.open("CASE-2001")), "case-not-assigned");
  assert.equal(code(() => a.open("CASE-9999")), "case-not-assigned");
});

test("the server session is bound to one case: by launch binding, or pinned by the first open", () => {
  const bound = make({ boundCase: "CASE-1001" });
  assert.equal(code(() => bound.open("CASE-1003")), "case-not-bound");
  const pinned = make();
  const { handle } = pinned.open("CASE-1001");
  assert.equal(code(() => pinned.open("CASE-1003")), "case-not-bound");
  pinned.close(handle);
  assert.equal(code(() => pinned.open("CASE-1003")), "case-not-bound", "closing does not unpin the session");
  assert.ok(pinned.open("CASE-1001").handle, "reopening the same case is fine");
});

test("missing, malformed and tampered handles are refused", () => {
  const a = make();
  const { handle } = a.open("CASE-1001");
  assert.equal(code(() => a.authorize(undefined)), "handle-missing");
  assert.equal(code(() => a.authorize("")), "handle-missing");
  assert.equal(code(() => a.authorize(["h1_x"])), "handle-invalid");
  assert.equal(code(() => a.authorize("h1_AAAAAAAAAAAAAAAAAAAAAAAA")), "handle-invalid");
  const flipped = handle.slice(0, 20) + (handle[20] === "A" ? "B" : "A") + handle.slice(21);
  assert.equal(code(() => a.authorize(flipped)), "handle-invalid");
  assert.equal(code(() => a.authorize(handle + "x")), "handle-invalid", "one extra character (the live mis-copy)");
});

test("expired, revoked, other-principal and other-session handles are refused", () => {
  let clock = Date.parse("2026-12-01T00:00:00Z");
  const a = make({ ttlSeconds: 60, now: () => clock, sessionId: "s-1" });
  const { handle } = a.open("CASE-1001");
  clock += 59_000;
  assert.ok(a.authorize(handle));
  clock += 1_000;
  assert.equal(code(() => a.authorize(handle)), "handle-expired");

  const b = make({ sessionId: "s-1" });
  const h2 = b.open("CASE-1001").handle;
  b.close(h2);
  assert.equal(code(() => b.authorize(h2)), "handle-revoked");
  assert.equal(code(() => b.close(h2)), "handle-revoked");

  const replay = make({ sessionId: "s-2" });
  assert.equal(code(() => replay.authorize(b.open("CASE-1001").handle)), "handle-invalid", "another server session never issued it");
});

test("a reassigned case stops working even with a live handle", () => {
  const mutable = cases.map((c) => ({ ...c }));
  const a = createAuthority({ cases: mutable, principal: OWNER });
  const { handle } = a.open("CASE-1001");
  mutable[0].assignedTo = "someone-else@example.test";
  assert.equal(code(() => a.authorize(handle)), "case-not-assigned");
});

test("handle digests identify a handle in evidence without revealing it", () => {
  const h = make().open("CASE-1001").handle;
  assert.match(handleDigest(h), /^sha256:[0-9a-f]{16}$/);
  assert.ok(!handleDigest(h).includes(h.slice(3)));
});
