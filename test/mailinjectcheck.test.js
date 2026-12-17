import test from "node:test";
import assert from "node:assert/strict";
import {
  auditText,
  countBySeverity,
  scoreOf,
  formatReport,
  ruleSummary,
} from "../src/index.js";

const ids = (text) => auditText(text).findings.map((f) => f.rule).sort();
const hit = (text, id) => ids(text).filter((r) => r === id).length;

const clean = () => `const SAFE_NAMES = new Set(["aditi", "rahul"]);
function buildMessage(name) {
  const safe = SAFE_NAMES.has(name) ? name : "customer";
  return { to: user.email, subject: "Support request from " + safe };
}`;

test("allowlisted mail fields produce no findings", () => {
  const report = auditText(clean());
  assert.equal(report.findings.length, 0, JSON.stringify(report.findings));
  assert.equal(report.score, 100);
  assert.equal(report.pass, true);
});

test("M001 flags interpolated subject from request body", () => {
  const line = "const message = { subject: `New message from ${req.body.name}` };";
  assert.equal(hit(line, "M001"), 1);
  assert.equal(hit(clean(), "M001"), 0);
});

test("M001 flags concatenated cc built from request input", () => {
  assert.equal(hit(`cc: "ops@" + req.body.domain`, "M001"), 1);
  assert.equal(hit(clean(), "M001"), 0);
});

test("M001 ignores static subject values", () => {
  assert.equal(hit(`subject: "Welcome to the platform",`, "M001"), 0);
});

test("M002 flags PHP mail() headers concatenated with $_POST", () => {
  assert.equal(hit(`mail($to, $subject, $body, "From: " . $_POST["email"]);`, "M002"), 1);
  assert.equal(hit(clean(), "M002"), 0);
});

test("M002 ignores static PHP mail() headers", () => {
  assert.equal(hit(`mail($to, $subject, $body, "From: noreply@example.com");`, "M002"), 0);
});

test("M003 flags literal CRLF escape in a mail header string", () => {
  assert.equal(hit(`const h = "Subject: hi\\r\\nBcc: evil@example.com";`, "M003"), 1);
  assert.equal(hit(clean(), "M003"), 0);
});

test("M003 ignores CRLF escapes without mail context", () => {
  assert.equal(hit(`const s = "hello\\r\\nworld";`, "M003"), 0);
});

test("M004 flags quoted Reply-To built from request body", () => {
  assert.equal(hit(`headers: { "Reply-To": req.body.replyTo },`, "M004"), 1);
  assert.equal(hit(clean(), "M004"), 0);
});

test("M004 ignores static header objects", () => {
  assert.equal(hit(`headers: { "Reply-To": "support@example.com" },`, "M004"), 0);
});

test("M005 flags Python msg Subject f-string", () => {
  const line = `msg["Subject"] = f"New: {req.form['subject']}"`;
  assert.equal(hit(line, "M005"), 1);
  assert.equal(hit(clean(), "M005"), 0);
});

test("M005 flags Python message Subject concatenation", () => {
  const line = `message["Subject"] = "Re: " + name`;
  assert.equal(hit(line, "M005"), 1);
  assert.equal(hit(clean(), "M005"), 0);
});

test("M006 flags self-declared examples", () => {
  assert.equal(hit(`// EXAMPLE ONLY - DO NOT USE`, "M006"), 1);
  assert.equal(hit(clean(), "M006"), 0);
});

test("commented lines stay silent for line rules", () => {
  assert.equal(hit(`// subject: \`Hi \${req.body.name}\``, "M001"), 0);
  assert.equal(hit(`# mail($to, $subject, $body, "From: " . $_POST["email"]);`, "M002"), 0);
  assert.equal(hit(`// headers: { "Reply-To": req.body.replyTo }`, "M004"), 0);
});

test("one file can raise several findings", () => {
  const bad = `subject: \`New from \${req.body.name}\`,
headers: { "Reply-To": req.body.replyTo },
// EXAMPLE ONLY - DO NOT USE`;
  const report = auditText(bad);
  const rules = report.findings.map((f) => f.rule).sort();
  assert.ok(rules.includes("M001"));
  assert.ok(rules.includes("M004"));
  assert.ok(rules.includes("M006"));
  assert.equal(report.pass, false);
  assert.equal(report.score, 100 - 10 - 5 - 2);
});

test("scoring and counts follow severity weights", () => {
  assert.equal(scoreOf([]), 100);
  assert.equal(scoreOf([{ severity: "high" }]), 90);
  assert.equal(scoreOf([{ severity: "medium" }, { severity: "low" }]), 93);
  assert.deepEqual(countBySeverity([{ severity: "medium" }, { severity: "low" }]), { high: 0, medium: 1, low: 1 });
});

test("formatReport names the rule and the fix", () => {
  const text = formatReport(auditText(`subject: \`Hi \${req.body.name}\``));
  assert.match(text, /M001/);
  assert.match(text, /fix:/);
});

test("ruleSummary lists six rules in order", () => {
  const rules = ruleSummary();
  assert.equal(rules.length, 6);
  assert.deepEqual(rules.map((r) => r.id), ["M001", "M002", "M003", "M004", "M005", "M006"]);
});

test("invalid input throws", () => {
  assert.throws(() => auditText(42), TypeError);
  assert.throws(() => auditText(null), TypeError);
});
