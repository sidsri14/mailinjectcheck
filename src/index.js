// Audit source text for email header injection shapes:
//   - mail fields (subject/cc/bcc/from/replyTo/sender) built from request input
//   - PHP mail() headers concatenated with $_GET/$_POST/$_REQUEST/$_COOKIE
//   - literal CR/LF escapes inside mail-related strings
//   - quoted header keys (Reply-To/From/Cc/Bcc/Subject) built from request input
//   - Python msg["Subject"] built with f-strings or concatenation
//   - self-declared examples/fixtures
//
// Line-scoped regexes over text — nothing runs, no email is sent, no mail
// library is loaded. A clean report means "no obvious header-injection
// shape", not "the mailer sanitizes every field".
//

const WEIGHT = { high: 10, medium: 5, low: 2 };

const linesWith = (text, re) => {
  const hits = [];
  text.split(/\r?\n/).forEach((line, i) => {
    try {
      if (re.test(line)) hits.push(i + 1);
    } catch { /* ignore */ }
  });
  return hits;
};

const lineOf = (text, n) => String(text).split(/\r?\n/)[n - 1] || "";
const commentLine = (line) =>
  /^\s*(#|\/\/|\/\*|\*)/.test(line) || /mailinjectcheck:ignore/i.test(line);
const filtered = (text, re) =>
  linesWith(text, re).filter((n) => !commentLine(lineOf(text, n)));
const fmtLines = (hits) => `line(s) ${hits.slice(0, 6).join(", ")}`;

export const RULES = [
  {
    id: "M001",
    severity: "high",
    title: "Mail field built from request input",
    test(ctx) {
      const re = /\b(?:subject|cc|bcc|from|replyTo|reply_to|sender)\s*[:=][^\n]*(?:\$\{|\+\s*(?:req\.|request\.|query\.|params\.|body\.|input\b|user\b|email\b))/i;
      const hits = filtered(ctx.text, re);
      return hits.length ? fmtLines(hits) : null;
    },
    fix: "Never interpolate request data into Subject/Cc/Bcc/From/Reply-To. Validate recipients against an allowlist and reject values containing CR, LF, or control characters.",
  },
  {
    id: "M002",
    severity: "high",
    title: "PHP mail() header concatenated with superglobal",
    test(ctx) {
      const re = /\bmail\s*\([^)]*\.\s*\$(?:_GET|_POST|_REQUEST|_COOKIE)/i;
      const hits = filtered(ctx.text, re);
      return hits.length ? fmtLines(hits) : null;
    },
    fix: "Pass only a fixed From address (or a validated value) to mail(); strip CR/LF and never build headers from $_GET/$_POST/$_REQUEST/$_COOKIE.",
  },
  {
    id: "M003",
    severity: "high",
    title: "Literal CR/LF escape in mail-related string",
    test(ctx) {
      const re = /(?:mail|smtp|header|subject|replyTo|sendmail|sendgrid|message|bcc)/i;
      const hits = linesWith(ctx.text, /\\r\\n/).filter((n) => {
        const line = lineOf(ctx.text, n);
        return !commentLine(line) && re.test(line);
      });
      return hits.length ? fmtLines(hits) : null;
    },
    fix: "Do not hand-embed line breaks in headers. Use the mail library's API fields and a single-line validator for every header value.",
  },
  {
    id: "M004",
    severity: "medium",
    title: "Quoted mail header built from request input",
    test(ctx) {
      const re = /['"](?:Reply-To|From|Cc|Bcc|Subject)['"]\s*:\s*[^,}\n]*(?:req\.|request\.|input\b|user\b|\$\{)/i;
      const hits = filtered(ctx.text, re);
      return hits.length ? fmtLines(hits) : null;
    },
    fix: "Keep quoted header values static or from configuration; if dynamic, reject CR/LF and strip control characters before passing them to the mailer.",
  },
  {
    id: "M005",
    severity: "medium",
    title: "Python message Subject built from interpolation or concatenation",
    test(ctx) {
      const re = /\b(?:msg|message)\s*\[\s*['"]Subject['"]\s*\]\s*=\s*(?:f?['"][^'"\n]*\{|[^;\n]*\+)/i;
      const hits = filtered(ctx.text, re);
      return hits.length ? fmtLines(hits) : null;
    },
    fix: "Use email.message.EmailMessage with header values passed through a validator (reject CR/LF); never put raw user input into Subject.",
  },
  {
    id: "M006",
    severity: "low",
    title: "Example marker suggests fixture, not live code",
    test(ctx) {
      if (/EXAMPLE ONLY|DO NOT USE|SAMPLE (EMAIL|MAIL|HEADERS?)|TEST ONLY|FIXTURE ONLY/i.test(ctx.text)) {
        return "file declares itself an example";
      }
      return null;
    },
    fix: "Confirm before ignoring: examples copy-pasted into apps keep live-looking header-injection holes that tests never exercise.",
  },
];

export function auditText(text, options = {}) {
  if (typeof text !== "string") throw new TypeError("text must be a string");
  const ctx = { text, files: options.files || null };
  void ctx.files;
  const findings = [];
  for (const rule of RULES) {
    let message = null;
    try {
      message = rule.test(ctx);
    } catch {
      message = null;
    }
    if (message) {
      findings.push({ rule: rule.id, severity: rule.severity, title: rule.title, message, fix: rule.fix });
    }
  }
  return {
    schema: "mailinjectcheck/report/v1",
    lines: text.split(/\r?\n/).length,
    findings,
    counts: countBySeverity(findings),
    score: scoreOf(findings),
    pass: findings.every((f) => f.severity !== "high"),
  };
}

export function countBySeverity(findings) {
  const counts = { high: 0, medium: 0, low: 0 };
  for (const f of findings) counts[f.severity] = (counts[f.severity] ?? 0) + 1;
  return counts;
}

export function scoreOf(findings) {
  const penalty = findings.reduce((sum, f) => sum + (WEIGHT[f.severity] ?? 0), 0);
  return Math.max(0, 100 - penalty);
}

export function formatReport(report) {
  const lines = [
    `mailinjectcheck ${report.schema} lines=${report.lines}`,
    `score=${report.score} high=${report.counts.high} medium=${report.counts.medium} low=${report.counts.low} pass=${report.pass}`,
  ];
  for (const f of report.findings) {
    lines.push(`${f.severity.toUpperCase()} ${f.rule} ${f.title}`);
    lines.push(`  why: ${f.message}`);
    lines.push(`  fix: ${f.fix}`);
  }
  if (report.findings.length === 0) lines.push("no findings");
  return lines.join("\n");
}

export function ruleSummary() {
  return RULES.map((r) => ({ id: r.id, severity: r.severity, title: r.title }));
}
