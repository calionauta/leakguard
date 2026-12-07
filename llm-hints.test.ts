/**
 * llm-hints.test.ts - the guidance layer.
 *
 * These assert the property that matters: a block message must let the model
 * act in ONE retry. That means it names the pattern, points at the location,
 * and says what to do instead — and, on a repeat, that it says "stop retrying"
 * explicitly.
 */
import assert from "node:assert/strict";
import test from "node:test";

import {
  blockHeadline,
  blockMessage,
  classifyBashBlock,
  escapeHatches,
  redactionNote,
  remedyFor,
  repeatWarning,
  searchPatternFalsePositive,
  searchPatternHint,
  REPEAT_BLOCK_THRESHOLD,
} from "./llm-hints.js";

test("headline names the pattern and the location when known", () => {
  const h = blockHeadline({ pattern: "GitHub PAT", location: "line 12", tool: "write" });
  assert.match(h, /"GitHub PAT"/, "must name the pattern");
  assert.match(h, /line 12/, "must give the location");
});

test("headline degrades gracefully when the pattern is unknown", () => {
  const h = blockHeadline({ tool: "bash" });
  assert.match(h, /secret-looking material/);
  assert.doesNotMatch(h, /undefined|null/);
});

test("a block message always carries a remedy and an escape hatch", () => {
  const msg = blockMessage({ pattern: "OpenAI API Key", tool: "write", location: "line 3" });
  assert.match(msg, /"OpenAI API Key"/);
  assert.match(msg, /allow-once/, "must tell the model what the human lever actually does");
  assert.match(msg, /same block/, "must preempt cosmetic retries");
});

test("remedies are pattern-specific, not one generic sentence", () => {
  const key = remedyFor("Private Key Block");
  const pw = remedyFor("Password Assignment");
  const generic = remedyFor("GitHub PAT");
  assert.notEqual(key, pw);
  assert.notEqual(key, generic);
  assert.match(key, /by path/, "private keys should be referenced, not copied");
  assert.match(pw, /names/i, "passwords: read key names only");
});

test("a path-guard block does not tell the model to rotate a credential", () => {
  // Regression: the path guards used to reuse the credential wording, so naming
  // a shell rc file produced "stop and ask the human to rotate it". Nothing was
  // read, there is no credential, and the advice sends the model down a useless
  // path (it cannot rotate what was never exposed).
  const msg = blockMessage({
    tool: "bash",
    pattern: "sensitive file (shell rc)",
    location: "grep reads 'file'",
  });
  assert.match(msg, /Nothing was read/, "must state that no value was exposed");
  assert.doesNotMatch(msg, /rotate it/, "must not suggest rotating a credential that was never read");
  assert.match(msg, /Name the file without opening it/, "must offer the applicable alternative");
});

test("repeat vs first attempt differ, and the repeat explicitly forbids retrying", () => {
  const first = blockMessage({ pattern: "GitHub PAT", tool: "write", attempts: 1 });
  const second = blockMessage({ pattern: "GitHub PAT", tool: "write", attempts: REPEAT_BLOCK_THRESHOLD });
  assert.notEqual(first, second);
  assert.match(second, /attempt 2/i);
  assert.match(second, /Stop retrying/i);
  assert.doesNotMatch(first, /Stop retrying/i, "first attempt should not be scolding");
});

test("repeatWarning says the syntax is not the problem", () => {
  const w = repeatWarning(3, { tool: "bash" });
  assert.match(w, /attempt 3/);
  assert.match(w, /NOT change the outcome/);
});

test("escape hatches are ordered cheapest-first", () => {
  const h = escapeHatches();
  const iProceed = h.indexOf("Drop the value");
  const iNames = h.indexOf("key NAMES");
  assert.ok(iProceed >= 0 && iNames >= 0);
  assert.ok(iProceed < iNames, "cheapest option (skip the value) must come first");
});

test("a blocked tool call never advertises allow-once as the way through", () => {
  // allow-once only skips REDACTION of an already-produced tool_result. It never
  // lets a blocked tool_call run. Offering it as the escape hatch spent turns on
  // a lever that does not exist — 0 allows were recorded across 94 blocks.
  const msg = blockMessage({ tool: "write", pattern: "secret assignment (KEY=value)" });
  assert.match(msg, /does\s+NOT/);
  assert.match(msg, /mode basic/);
});

test("the recommended metadata commands are listed as allowed", () => {
  const h = escapeHatches();
  for (const cmd of ["ls -l", "stat -c", "wc -l", "test -f", "git ls-files", "grep -o '^[A-Z_]*='"]) {
    assert.ok(h.includes(cmd), `remedy must name the allowed form: ${cmd}`);
  }
});

test("classifyBashBlock maps every detector reason to a curated pattern", () => {
  const cases: Array<[string, string]> = [
    ["command references protected path: .env", "sensitive file"],
    ["command appears to read or transform sensitive files", "sensitive file"],
    ["command references sensitive environment variable names", "sensitive environment variable"],
    ["command attempts to dump environment variables", "environment dump"],
    ["command attempts to transform or smuggle secret-looking material", "secret through an encoder"],
    ["command combines network discovery/transfer with sensitive material", "exfiltration with credential"],
    ["command uses critical system utility: dd", "critical system utility"],
    ["command contains secret-looking material", "secret assignment (KEY=value)"],
    ["chmod 777 makes a file world-writable", "permission change"],
  ];
  for (const [reason, want] of cases) {
    assert.equal(classifyBashBlock(reason).pattern, want, reason);
  }
  // Every pattern must select a curated remedy, never the generic fallback.
  const FALLBACK = remedyFor(undefined);
  for (const [reason] of cases) {
    const { pattern } = classifyBashBlock(reason);
    assert.notEqual(remedyFor(pattern), FALLBACK, `no curated remedy for ${pattern}`);
  }
});

test("redaction note names the rules that fired", () => {
  const note = redactionNote(2, ["GitHub PAT", "API Key Assignment"]);
  assert.match(note, /2 secret\(s\)/);
  assert.match(note, /GitHub PAT/);
  assert.match(note, /API Key Assignment/);
  assert.match(note, /not an error/, "must not read as a failure");
});

test("redaction note deduplicates rule names", () => {
  const note = redactionNote(3, ["GitHub PAT", "GitHub PAT"]);
  assert.equal(note.match(/GitHub PAT/g)?.length, 1);
});

test("repeat redaction note tells the model re-running will not help", () => {
  const note = redactionNote(1, ["Slack Token"], true);
  assert.match(note, /will be redacted again/);
  assert.match(note, /will not reveal it/);
});

// ---------------------------------------------------------------------------
// The false positive that cost the most tokens: a sensitive token used as a
// SEARCH PATTERN, blocked as if it were a file path.
// ---------------------------------------------------------------------------

test("detects a regex search pattern containing a sensitive token", () => {
  const cmd = `grep -n "PATTERN|DOTENV|\\.env" security.ts`;
  const found = searchPatternFalsePositive(cmd, ".env");
  assert.ok(found, "should recognise this as a pattern, not a path");
  assert.match(found!, /DOTENV/);
});

test("does NOT treat a real path as a search pattern", () => {
  assert.equal(searchPatternFalsePositive("cat .env", ".env"), undefined);
  assert.equal(searchPatternFalsePositive("cat /home/u/.secrets/x.env", ".env"), undefined);
  assert.equal(searchPatternFalsePositive('cp .env /tmp/', ".env"), undefined);
});

test("does NOT fire on a quoted filename without regex metacharacters", () => {
  assert.equal(searchPatternFalsePositive(`cat ".env"`, ".env"), undefined);
  assert.equal(searchPatternFalsePositive(`grep foo ".env"`, ".env"), undefined);
});

test("search pattern hint offers a concrete workaround", () => {
  const hint = searchPatternHint("DOTENV|\\.env");
  assert.match(hint, /SEARCH PATTERN/);
  assert.match(hint, /false positive/);
  assert.match(hint, /grep -nE/);
  assert.match(hint, /DOTENV/, "workaround must be copy-pasteable");
});

/**
 * Regression: a call site that KNOWS what matched must pass `pattern` through.
 *
 * `remedyFor` switches on the pattern name. Two sites (egress-with-credential
 * and the sensitive-path guard) knew the category but forwarded only
 * `location`, so the model always got the generic fallback — including the
 * "assume it is a live value" wording on a path guard that had read nothing.
 * Same shape, wrong advice.
 */
test("a known pattern must select a curated remedy over the fallback", () => {
  const known = blockMessage({ tool: "bash", pattern: "sensitive file (Environment)" });
  const fallback = blockMessage({ tool: "bash" });
  assert.notEqual(known, fallback, "pattern must change the remedy");
  assert.match(known, /Nothing was read/, "path guards must say nothing was read");
  assert.doesNotMatch(known, /Treat the value as live/, "must not use the value fallback");
});
