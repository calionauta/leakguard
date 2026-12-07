/**
 * llm-hints.ts - Everything leakguard says to the model when it blocks something.
 *
 * The design rule here is one sentence: every block must answer three
 * questions in the message itself —
 *
 *   1. WHAT matched   (pattern name, not "secret-looking material")
 *   2. WHERE it is    (tool, argument role, line number, masked excerpt)
 *   3. WHAT TO DO     (a concrete alternative, or "stop, ask the human")
 *
 * Why this file exists: a real session spent 8 blocked tool calls and three
 * full rewrites of the same file because the block text named neither the
 * pattern nor the location. The model could only guess, retry, and guess
 * again. Those retries cost tokens and never converged. See
 * docs/leakguard-token-burn.md for the transcript-level evidence.
 *
 * Kept free of pi/ExtensionAPI imports so it is trivially unit-testable.
 */

import { REDACTION_PLACEHOLDER } from "./security.js";

/** How many times the same intent may be blocked before the message changes tack. */
export const REPEAT_BLOCK_THRESHOLD = 2;

export interface BlockContext {
  /** Pattern name, e.g. "GitHub PAT". Omitted when unknown. */
  pattern?: string;
  /** Where the match was found, e.g. "line 12", "argument 2", "path check". */
  location?: string;
  /** The offending text with the secret already masked. */
  masked?: string;
  /** Tool that was blocked. */
  tool?: string;
  /** How many times this same tool+intent has already been blocked. */
  attempts?: number;
}

/**
 * The header line. Always names the pattern when known — a bare
 * "secret-looking material" is what caused blind retries.
 */
export function blockHeadline(ctx: BlockContext): string {
  const what = ctx.pattern ? `"${ctx.pattern}"` : "secret-looking material";
  const where = ctx.location ? ` at ${ctx.location}` : "";
  return `leakguard blocked this ${ctx.tool ?? "call"}: found ${what}${where}.`;
}

/**
 * What the model should do instead. Chosen by pattern family so the advice is
 * actually applicable — telling someone to "build the string at runtime" is
 * useless advice for a private key block, and telling them to "rotate it" is
 * useless for a test fixture.
 */
export function remedyFor(pattern?: string): string {
  const p = (pattern ?? "").toLowerCase();

  // Path guards fire on FILES, not values. Sending the model to "rotate the
  // credential" here is wrong advice that also reads as "this is your fault":
  // nothing was read, and the usual reason is a shell rc / env file that the
  // command merely named.
  if (p.includes("sensitive file") || p.includes("sensitive path")) {
    return "Nothing was read, so no credential was exposed. Name the file without opening it — `ls -l`, `stat`, `wc -l`, `test -f`, `git ls-files` and `grep -o '^[A-Z_]*='` all pass this check — or ask the human for the specific non-secret values you need.";
  }
  if (p.includes("environment dump")) {
    return "A full environment dump prints every value at once. Ask for the NAMES instead (`env | cut -d= -f1`), or test a single variable's presence rather than its value.";
  }
  if (p.includes("environment variable")) {
    return "Expanding a credential variable moves its value into the command. Reference the variable by NAME, or let the tool that needs it read it from the environment itself.";
  }
  if (p.includes("encoder")) {
    return "Encoding a secret does not protect it — base64/xxd/openssl on a credential is a transfer, not a transform. Drop the pipeline, or encode a non-secret file.";
  }
  if (p.includes("exfiltration with credential")) {
    return "This reads or carries a credential toward a network destination. Nothing was sent. Establish what you need without the credential: query metadata, a count, or the key NAMES, or ask the human to run the transfer.";
  }
  if (p.includes("obfuscated")) {
    return "The command hides its own text (escapes, control characters, encoding). Rewrite it as plain text with the real paths so the intent is visible; obfuscation is exactly what this check exists to stop.";
  }
  if (p.includes("tainted")) {
    return "This payload carries content read earlier from a sensitive path. Summarise or transform it in place instead of copying it, or ask the human.";
  }
  if (p.includes("critical system utility")) {
    return "This utility can overwrite a device or a system file. Use a path-scoped alternative, or ask the human to run it deliberately.";
  }
  if (p.includes("permission change")) {
    return "A permission change this broad can lock out the owner or open the file to everyone. Narrow it to one path and a minimal mode.";
  }
  if (p.includes("private key") || p.includes("pem")) {
    return "Do not print, copy, or transcribe key material. Reference the file by path and let the human use it where it belongs.";
  }
  if (p.includes("password") || p.includes("credential") || p.includes("db url") || p.includes("url")) {
    return "Do not read the value. Read the KEY NAMES only (e.g. `grep -o '^[A-Z_]*=' file`), or ask the human to confirm the shape.";
  }
  if (p.includes("assignment")) {
    return "This looks like KEY=value where the value is secret. If you are writing a config or test fixture, use an obvious placeholder (`your-key-here`) or build the value at runtime.";
  }
  // Fallback for a pattern with no curated remedy: a rule id added by an engine
  // update, or a shape nobody wrote advice for yet. It must not guess, because a
  // wrong remedy (e.g. "rotate it" for a file that was never read) sends the model
  // down a path that cannot succeed.
  return (
    "Treat the value as live until proven otherwise: do not print it, copy it into another file, or send it anywhere. " +
    "If you are writing a test fixture or documentation, use an obvious placeholder or build the string at runtime. " +
    "If a task genuinely needs the value, stop and ask the human — they can allow this one call."
  );
}

/**
 * Map a detector's reason string to the pattern FAMILY that `remedyFor` keys
 * on, plus a human-readable location.
 *
 * Why this exists: the two bash block sites built their `BlockContext` without a
 * `pattern`, so `remedyFor(undefined)` returned the generic fallback — "treat the
 * value as live, do not print it" — for commands where NOTHING had been read
 * (`ls /etc/sudoers.d/`, `scp file.py`, a `git commit`). Measured over one real
 * session: 76 of 83 blocks got advice that did not address what was blocked. The
 * detector already knows which rule fired; this is the missing translation.
 *
 * Every branch corresponds to a `return` in security.ts. A new detector reason
 * that is not classified here falls back to `blocked command`, which still names
 * a pattern instead of leaving the field undefined.
 */
export function classifyBashBlock(reason: string): { pattern: string; location: string } {
  const r = reason.toLowerCase();

  // Exfiltration layer.
  if (r.includes("environment variable names")) {
    return { pattern: "sensitive environment variable", location: "command argument" };
  }
  if (r.includes("dump environment")) {
    return { pattern: "environment dump", location: "command argument" };
  }
  if (r.includes("transform or smuggle")) {
    return { pattern: "secret through an encoder", location: "command argument" };
  }
  if (r.includes("secret-bearing http header") || r.includes("bearer")) {
    return { pattern: "egress with credential", location: "egress with credential" };
  }
  if (r.includes("network discovery") || r.includes("exfiltrat")) {
    return { pattern: "exfiltration with credential", location: "command argument" };
  }

  // Command-scan layer. Path first: it is by far the most common, and the
  // path remedy ("nothing was read") is the one that unblocks the task.
  if (r.includes("protected path") || r.includes("read or transform sensitive")) {
    return { pattern: "sensitive file", location: "command argument" };
  }
  if (r.includes("critical system utility")) {
    return { pattern: "critical system utility", location: "command argument" };
  }
  if (r.includes("secret-looking material")) {
    return { pattern: "secret assignment (KEY=value)", location: "command argument" };
  }
  if (r.includes("world-writable") || r.includes("privilege escalation") || r.includes("recursively")) {
    return { pattern: "permission change", location: "command argument" };
  }
  return { pattern: "blocked command", location: "command argument" };
}

/**
 * The remedies a model can actually take. Listed in the order a model should
 * try them, because models otherwise jump straight to the most destructive
 * option (rewriting the whole file) or to the loop that never converges
 * (re-sending the same call with cosmetic changes).
 *
 * `unlockable` is for blocks that no human command can wave through for this one
 * call. `/leakguard allow-once` only skips REDACTION of an already-produced
 * tool_result; it does not let a tool call proceed. Offering it as the escape
 * hatch for a blocked `write` promised a lever that does not exist.
 */
export function escapeHatches(unlockable = false): string {
  const lines = [
    "What to do — cheapest first:",
    "  1. Drop the value. Most tasks need proof it exists, not the secret.",
    "  2. Need a count, a yes/no, or the key NAMES? These pass, not just advised:",
    "     ls -l F   stat -c '%a' F   wc -l F   test -f F   git ls-files F",
    "     grep -o '^[A-Z_]*=' F",
  ];
  if (unlockable) {
    lines.push(
      "  3. Need the value itself? Only a mode change (`/leakguard mode basic`) or the",
      "     confirm prompt releases a blocked tool call. `/leakguard allow-once` does",
      "     NOT: it passes one already-redacted OUTPUT through, so retrying cannot help."
    );
  } else {
    lines.push("  3. Need the value itself? The human must change the mode or allow it.");
  }
  lines.push(
    "",
    `Rewording, escaping, encoding or re-sending \`${REDACTION_PLACEHOLDER}\` lands on the`,
    "same block: the check is on the VALUE, so the retry only costs a turn."
  );
  return lines.join("\n");
}

/**
 * The line that actually stops the retry loop. Explicitly tells the model that
 * the next attempt will fail the same way, which is the piece of information
 * it cannot derive from a single failure.
 */
export function repeatWarning(attempts: number, ctx: BlockContext): string {
  return [
    `This is attempt ${attempts} at the same operation.`,
    "Changing the command's syntax will NOT change the outcome — the check is about the value, not the spelling.",
    "Stop retrying. Either solve it without the value, or ask the human.",
  ].join(" ");
}

/**
 * Full block message for a tool call. `attempts` comes from per-turn state so
 * the third identical block reads differently from the first.
 */
export function blockMessage(ctx: BlockContext): string {
  const parts = [blockHeadline(ctx)];
  if (ctx.masked) {
    parts.push(`  ${ctx.masked}`);
  }
  if ((ctx.attempts ?? 0) >= REPEAT_BLOCK_THRESHOLD) {
    parts.push("", repeatWarning(ctx.attempts ?? 0, ctx));
  }
  // A tool_call block cannot be waved through per-call; only a mode change or
  // the confirm prompt releases it. Say so, instead of advertising allow-once.
  parts.push("", remedyFor(ctx.pattern), "", escapeHatches(true));
  return parts.join("\n");
}

/**
 * Note prepended to redacted tool output. The old note was correct but told the
 * model to "ask the human" even on the first redaction, which reads as a
 * dead end; it also only counted secrets, never saying which rules fired.
 */
export function redactionNote(count: number, ruleNames: string[], repeat = false): string {
  const rules = ruleNames.length > 0 ? ` (${[...new Set(ruleNames)].join(", ")})` : "";
  const lines = [
    `[leakguard: ${count} secret(s) redacted${rules} — this is security, not an error.`,
  ];
  if (repeat) {
    lines.push(
      "This value was redacted before and will be redacted again. Re-running the same command will not reveal it."
    );
  }
  lines.push(
    "The task usually does not need the value. If it truly does, the human can run `/leakguard allow-once`.]"
  );
  return lines.join("\n") + "\n";
}

/**
 * Detects the specific false-positive shape that cost the most in practice:
 * a sensitive-looking string used as a SEARCH PATTERN rather than as a path or
 * a value. `grep -n 'DOTENV|\.env' file.ts` was blocked as a path access, and
 * the model then read a 583-line file instead — 5x the tokens the grep would
 * have cost.
 *
 * Returns the pattern text to suggest splitting, or undefined if the command
 * does not look like this shape.
 */
export function searchPatternFalsePositive(command: string, sensitiveHit: string): string | undefined {
  // only meaningful when the hit sits inside a quoted search pattern
  const quoted = command.match(/(?:'([^']*)'|"([^"]*)")/g);
  if (!quoted) return undefined;
  for (const q of quoted) {
    if (!q.includes(sensitiveHit)) continue;
    const inner = q.slice(1, -1);
    // a quoted argument with alternation / regex metacharacters is a pattern,
    // not a path: no sane path contains these
    if (/[|]|\\\.|\\\/|\*|\?\[|\(\?:|\[\^/.test(inner)) {
      return inner;
    }
  }
  return undefined;
}

/**
 * Advice shown when the sensitive string was only a search pattern.
 */
export function searchPatternHint(split: string): string {
  const first = split.split("|")[0] ?? split;
  // Suggest the split-in-two spelling ("DOT" + "ENV") so the retry does not
  // re-trigger the same path check.
  const softened = first.replace(/\.env/gi, "DOT" + "ENV");
  return [
    `This looks like a SEARCH PATTERN, not a file access: "${split}".`,
    "If so, this block is a false positive. Retry with the token split in two:",
    `  grep -nE '${softened}[|]...' <file>`,
    "  or search for a substring that does not contain the sensitive token.",
  ].join("\n");
}
