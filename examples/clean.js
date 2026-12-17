const SAFE_NAMES = new Set(["aditi", "rahul"]);
function buildMessage(name) {
  const safe = SAFE_NAMES.has(name) ? name : "customer";
  return { to: user.email, subject: "Support request from " + safe };
}
