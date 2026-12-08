/**
 * core/egress.ts — "is this command sending a credential somewhere?"
 *
 * This is the layer the engine genuinely cannot replace. betterleaks judges
 * CONTENT: is there a credential in this text? It has a `curl-auth-header` rule
 * that needs a curl invocation to establish egress context. A script sending the
 * same header via `requests`, `http`, `xh`, or a bare assignment is invisible to
 * it, and those are the shapes people actually write.
 *
 * So: the engine answers "is there a credential", this module answers "is it
 * leaving", and a block requires BOTH. Sending alone is ordinary. A credential
 * alone is ordinary (reading a token is not a leak). The pair is the leak.
 *
 * Traps encoded here, each of which produced a real false positive in this
 * project while shipping 0.9.x:
 *
 *   - tool names matched as words: "ssh" and "curl" inside a CHANGELOG, a commit
 *     message or a heredoc are prose, not invocations
 *   - `export` treated as exfiltration on its own: `export PATH=...` has no
 *     credential in it
 *   - the header NAME `Authorization:` treated as a secret: documentation about
 *     an HTTP header was blocked, and the value was never examined
 */

import { detectWithEngine, ENGINE_BIN, ENGINE_CFG, updaterHint } from "./engine-client.js";
import {
  commandWords,
  heredocsFedToShell,
  shellInvocations,
  stripHeredocBodies,
  unwrapWord,
  walkShellSource,
} from "./shell-lex.js";

/** Commands that move data off the machine. */
export const EGRESS_TOOLS = new Set([
  "curl",
  "http",
  "https",
  "httpie",
  "xh",
  "wget",
  "nc",
  "ncat",
  "netcat",
  "socat",
  "telnet",
  "scp",
  "rsync",
  "ftp",
  "lftp",
  "ssh",
  "nmap",
  "dig",
  "host",
  "nslookup",
]);

/**
 * A real network INVOCATION: the tool name in command position — at the start of
 * the string, after a shell separator, or after sudo/doas. Word-boundary matching
 * on the tool name alone fires on prose, which is how a `git commit -m` message
 * containing the word "ssh" got blocked.
 *
 * 0.13.4 — the wrapper prefix is no longer a STANDALONE alternative.
 *
 * It used to be `(?:…)\s*(?:sudo|doas|command|exec|env)\s+(?:-[A-Za-z]+\s+)*`
 * OR'd with the tool list, so the prefix matched on its own. Two consequences,
 * both measured on the OpenCode host:
 *
 *   `sudo ls`       reported a network invocation with no network tool
 *   `env | sort`    reported one too, and combined with the env-dump rule was
 *                   BLOCKED as "egress combined with an environment dump"
 *
 * A wrapper only constitutes an invocation when an egress tool follows it. That
 * is what the pattern now requires, and `env | grep PATH` — an everyday command —
 * stops being read as exfiltration.
 */
const INVOCATION_START = "(?:^|[;&|(]|\\$\\()";
const EGRESS_TOOL_ALT = [...EGRESS_TOOLS].sort((a, b) => b.length - a.length).join("|");

export const EXFIL_INVOCATION_RE = new RegExp(
  // wrapped form: sudo/doas/command/exec/env [flags] <egress tool>
  INVOCATION_START +
    "\\s*(?:sudo|doas|command|exec|env)\\s+(?:-[A-Za-z]+\\s+)*(?:" +
    EGRESS_TOOL_ALT +
    ")\\b" +
    // bare form: <egress tool>
    "|" +
    INVOCATION_START +
    "\\s*(?:" +
    EGRESS_TOOL_ALT +
    ")\\b",
  "i",
);

/**
 * Is an egress tool in command position anywhere a shell will execute?
 *
 * Uses the lexer rather than the regex because the wrapper cases cannot be
 * expressed as a pattern: `env FOO=1 nc host` and `env -u PATH nc host` are
 * network invocations, and a regex that lists wrapper names before the tool has
 * no way to skip the intervening assignments. The lexer already walks wrappers
 * (see unwrapWord), so both shapes reduce to "the command is `nc`".
 *
 * `ssh HOST 'curl …'` counts: the remote shell runs it, so the argv does leave
 * the machine carrying whatever it carries.
 */
export function hasEgressInvocation(command: string): boolean {
  const walk = walkShellSource(stripHeredocBodies(command));
  for (const segment of walk.segments) {
    for (const { word, args } of commandWords(segment)) {
      const target = unwrapWord(word, args);
      const base = (target.word.split("/").pop() ?? target.word).toLowerCase();
      if (EGRESS_TOOLS.has(base)) return true;
    }
  }
  // A heredoc fed to a shell is source too; `sh <<EOF` with curl inside counts.
  for (const body of heredocsFedToShell(command)) {
    if (hasEgressInvocation(body)) return true;
  }
  // A truncated walk is not proof of absence. Reporting an invocation here makes
  // the caller fall through to the credential tests, which is the safe direction.
  return walk.exhausted;
}

/**
 * A path naming a credential store is sensitive material on its own:
 * `nc host < ~/.env` leaks whatever is in that file.
 */
export const SENSITIVE_PATH_RE =
  /(?:\.(?:env|aws|ssh|gnupg|kube|docker|npmrc|pypirc|netrc|git-credentials|secrets)(?=[\s/'"`)]|$)|\.env\b)/i;

/**
 * An environment dump, which carries whatever is exported.
 *
 * Kept as a text pattern for callers that only have a string, but `checkEgress`
 * no longer consults it: the same `|` ambiguity applies here as everywhere else,
 * and a quoted help string containing `env | grep` is not a dump. See
 * `dumpsEnvInShellSource` below, which judges command position instead.
 */
export const ENV_DUMP_RE = /\b(?:printenv|env\s*\||env\s*$|cat\s+\/proc\/self\/environ)/im;

/**
 * Does any shell SOURCE segment in this command print the whole environment?
 *
 * WHY THIS IS NOT `ENV_DUMP_RE`
 *
 * The text pattern fires on `env |` ANYWHERE, including inside quotes. Judge it
 * against the dequoted copy — which `checkEgress` does for the invocation test,
 * for good reason — and `echo "env | nc host" | tee notes.sh` reads as a dump
 * combined with egress: false positive. Judge it raw and `ssh h 'env | nc x 1'`
 * is missed: false negative. The two requirements contradict each other because
 * a regex cannot tell a pipe from an alternation inside quotes.
 *
 * So the same rule as security.ts applies, from the same lexer: a heredoc body
 * is data, an argument to a non-shell command is data, and the argument of
 * `ssh HOST '…'`, `sh -c '…'`, `docker exec C sh -c '…'` is source. Only a
 * command in command position with no operand counts as a full dump, and the
 * builtins are not interchangeable — `set -o` lists options, bare `set` lists
 * variables. This keeps the two hosts agreeing on the same command.
 */
export function dumpsEnvInShellSource(command: string): boolean {
  const walk = walkShellSource(stripHeredocBodies(command));
  for (const segment of walk.segments) {
    if (segmentDumpsEnv(segment)) return true;
  }
  for (const body of heredocsFedToShell(command)) {
    if (dumpsEnvInShellSource(body)) return true;
  }
  // A truncated walk is not a clean one; see walkShellSource.
  return walk.exhausted;
}

/** Builtins that print the whole environment when given no operand. */
const ENV_LISTING = new Set(["env", "printenv", "set", "export", "declare", "typeset"]);

/** `NAME=value` — an assignment, not an operand. */
const ASSIGNMENT_RE = /^[A-Za-z_][A-Za-z0-9_]*=/;

function segmentDumpsEnv(segment: string): boolean {
  for (const { word, args } of commandWords(segment)) {
    const base = (word.split("/").pop() ?? word).toLowerCase();

    if (base === "cat" && args.some((a) => a.includes("/proc/self/environ") || a.includes("/proc/1/environ"))) {
      return true;
    }
    // `compgen -v` / `compgen -A export` print NAMES only: the safe alternative,
    // not a dump.
    if (base === "compgen") continue;
    if (base === "set") {
      if (args.length === 0) return true;
      continue;
    }
    if (base === "export" || base === "declare" || base === "typeset") {
      const operands = args.filter((a) => !a.startsWith("-"));
      const printFlag = args.some((a) => /^-[a-zA-Z]*p[a-zA-Z]*$/.test(a));
      const exportFlag = args.some((a) => /^-[a-zA-Z]*x[a-zA-Z]*$/.test(a));
      if (printFlag) return true;
      if (operands.some((a) => ASSIGNMENT_RE.test(a))) continue;
      if (operands.length > 0) continue;
      if (args.length === 0 || exportFlag) return true;
      continue;
    }
    if (!ENV_LISTING.has(base)) continue;
    const operands = args.filter((a) => !a.startsWith("-") && !ASSIGNMENT_RE.test(a));
    if (operands.length > 0) continue;
    return true;
  }
  return false;
}

/**
 * A secret-bearing HTTP header carrying a VALUE.
 *
 * Deliberately requires the value. The bare name `Authorization:` appears in
 * changelogs, docs, code comments and error messages; flagging the name alone
 * blocked documenting the feature being shipped.
 *
 * Tolerates a closing quote between the name and the colon, because the most
 * common programmatic form is `headers={"Authorization": "Bearer ..."}` — the
 * shape that was invisible before this was fixed.
 */
const HEADER_VALUE = "(?!<)[A-Za-z0-9._~+\\/-]";
export const SECRET_HEADER_RE = new RegExp(
  "(?:authorization|x-api-key|x-auth-token|proxy-authorization)[\"'\\u201c]?\\s*:\\s*(?:" +
    "(?:bearer|basic|token|digest)\\s+" + HEADER_VALUE + "{4,}" +
    "|" + HEADER_VALUE + "{8,}" +
    ")",
  "i",
);

/**
 * A URL LITERAL, which is what made the old `\bhttps\b` word-grep fire.
 *
 * That grep was wrong as an invocation test — a heredoc containing a URL and a
 * `-u` was read as credentialed egress — but the signal it accidentally carried
 * is real: a secret header with a URL next to it has somewhere to go. Kept as its
 * own rule, applied only to the HEADER shape, so the `-u` false positive stays
 * dead while a header value plus a destination still blocks.
 */
export const URL_LITERAL_RE = /[a-zA-Z][a-zA-Z0-9+.-]*:\/\/[^\s'"`<>]/;

/**
 * Tools whose `-u` / `--user` flag carries basic-auth credentials.
 *
 * DELIBERATELY A LIST, not "any argv that contains -u". `-u` is one of the most
 * overloaded flags in a shell: `date -u` is UTC, `sort -u` is unique, `tar -u`
 * updates. Only these tools read it as "user:password".
 */
export const BASIC_AUTH_TOOLS = new Set([
  "curl",
  "wget",
  "xh",
  "http",
  "https",
  "httpie",
  "fetch",
  "aria2c",
]);

/**
 * A real `user:password` operand, as opposed to a formatting string or a name.
 *
 * The false positive that produced this: `date -u +%H:%M:%SZ` normalized and
 * dequoted became `-u +%H:%M:%SZ`, and the old pattern's `[^\s:]+:[^\s]+` read the
 * `%H:%M` as a username and password. A strftime format can never be a
 * credential, and a credential is never mostly `%` directives, so the `%` test
 * alone would separate them. The rest keeps the rule honest in the other
 * direction: a placeholder or a shell variable in the password position means
 * nothing is INLINE (the value arrives at runtime and is not in this transcript).
 */
const BASIC_AUTH_VALUE_RE = /^[^\s:%]+:[^\s]+$/;

/**
 * Does an argv list carry an INLINE credential anywhere (flag next to value,
 * `--user=v`, or a credentialed URL)?
 *
 * Judged per INVOCATION, not per command string. That is the whole fix: the
 * rules below are about a flag belonging to a specific tool, and applying them
 * as text over a multi-command source is what made `date -u` inside a heredoc
 * read as `curl -u`.
 */
export function argvCarriesCredential(command: string, args: string[]): string | undefined {
  if (CREDENTIALED_URL_RE.test(args.join(" "))) return "credentialed URL";
  if (!BASIC_AUTH_TOOLS.has(command)) return undefined;

  for (let i = 0; i < args.length; i++) {
    const a = args[i]!;
    let value: string | undefined;
    if (a === "-u" || a === "--user") value = args[i + 1];
    else if (a.startsWith("--user=")) value = a.slice("--user=".length);
    else continue;
    if (value === undefined) continue;
    // `%H:%M` is a strftime format, `$PASS` is not inline, `user:password` is.
    if (!BASIC_AUTH_VALUE_RE.test(value)) continue;
    if (value.includes("%")) continue;
    return "inline basic-auth credentials";
  }
  return undefined;
}

/**
 * A URL carrying `user:password@host` — credentials in flight, whatever the tool.
 *
 * An earlier draft checked `command === "ssh"` and `"user:pass@host"`, which is
 * how `ssh user@host` (an ordinary login) would have been blocked. That is not
 * the shape: the credential is the PASSWORD, and `scp file deploy@host:` is the
 * normal way to deploy. So the test is on the URL alone, and only ssh/scp/rsync
 * are excluded from needing a password to count.
 */
export const CREDENTIALED_URL_RE = /[a-zA-Z][a-zA-Z0-9+.-]*:\/\/[^\/:\s@]+:[^@\/\s]{3,}@/;

/**
 * Runtimes that send whatever their ARGV tells them to send.
 *
 * These are deliberately NOT in `EGRESS_TOOLS`: `python3 script.py` is not an
 * egress invocation and must not be read as one, or every script that happens to
 * mention a socket is a false positive. But `python3 -c "requests.post(url,
 * headers={'Authorization': 'Bearer …'})"` IS a credential leaving, and the pi
 * host listed interpreters for exactly that reason until the invocation test moved
 * to the shared lexer — which dropped them and left this hole.
 *
 * The payload is restricted to ARGV. A heredoc body handed to an interpreter is a
 * document it READS (`python3 - <<'PY' … write a test fixture … PY`), which is
 * the false positive this project spent a release removing; argv is the
 * instruction it executes. `python3 -c` is argv, so the real case still blocks.
 */
export const INTERPRETER_TOOLS = new Set(["python", "python3", "node", "ruby", "perl", "deno", "bun", "php"]);

/**
 * Rules that only make sense against an ARGV, evaluated against every command a
 * shell will run.
 *
 * Returns the rule names that fired, so a caller can report WHAT matched without
 * ever reporting the value.
 */
export function credentialInInvocations(command: string): string[] {
  const found: string[] = [];
  for (const inv of shellInvocations(command)) {
    const hit = argvCarriesCredential(inv.command, inv.args);
    if (hit) found.push(hit);
    // A secret header inside an interpreter's own argv. The header rule is
    // normally applied to source text; here the argv is the payload, and the
    // interpreter has no `-H` for the caller to scan around.
    if (INTERPRETER_TOOLS.has(inv.command) && SECRET_HEADER_RE.test(inv.args.join(" "))) {
      found.push("secret header in interpreter argv");
    }
  }
  return [...new Set(found)];
}

export interface EgressVerdict {
  blocked: boolean;
  reason?: string;
  /** Rule names, so the message can say WHAT was found, never the value. */
  found?: string[];
  /** Set when detection could not run: the caller must fail closed. */
  error?: string;
}

/**
 * Judge a shell command.
 *
 * A command is blocked only when it is a real egress invocation AND carries a
 * credential (engine finding, a credential path, or an env dump). The engine is
 * asked once; when it is unavailable the caller gets `error` and must refuse.
 */
export function checkEgress(
  command: string,
  opts?: { bin?: string; cfg?: string },
): EgressVerdict {
  if (!command) return { blocked: false };

  const normalized = command.normalize("NFKC");
  // No dequoted copy is needed any more: the lexer strips quoting itself, and
  // both remaining text tests read the normalized raw string on purpose (a path
  // is a path however it is quoted, and a header VALUE is data, not shell).

  // Invocation is judged by the LEXER, and only the lexer.
  //
  // The regex is deliberately NOT kept as a fallback. It is applied to the
  // dequoted text, where a separator inside a quoted argument looks like a real
  // one, so `echo "a; nc host"` and `rg -n "start; nc host" notes.md` both read
  // as network invocations. Measured on the two real session corpora: the lexer
  // catches every genuine invocation the regex does (9/9 on a hand-built set
  // including the wrapper, dispatch and heredoc shapes, and 0 misses across
  // 1,347 real commands), while the regex adds only false positives. Keeping it
  // "for safety" would re-import the exact bug 0.13.3 removed one layer up.
  // EXFIL_INVOCATION_RE stays exported for callers that genuinely have only text
  // and no shell semantics.
  const isInvocation = hasEgressInvocation(command);
  // Header matching needs the DEQUOTED form: the most common programmatic shape
  // is a JSON object, `headers={"Authorization": "Bearer …"}`, and a rule that
  // demands the colon immediately after the name cannot see it. Dequoting is safe
  // HERE because the rule is already scoped to source (bodies stripped) and to
  // the header shape; it was only ever dangerous as a whole-command scan for `-u`.
  const headerSource = stripHeredocBodies(normalized).replace(/['"]/g, "");
  const hasHeaderValue = SECRET_HEADER_RE.test(headerSource);
  const hasSensitivePath = SENSITIVE_PATH_RE.test(normalized);
  // A header VALUE plus a URL is an addressed credential even when no tool is in
  // command position: the shapes that reach here are interpreter payloads
  // (`python3 -c "requests.post(url, headers={'Authorization': 'Bearer …'})"`)
  // and command fragments, where the send is named rather than invoked.
  const headerAddressed = hasHeaderValue && URL_LITERAL_RE.test(headerSource);
  // A URL with a password in it is a credential in flight whatever the tool, so
  // the tool list cannot gate it: `git clone https://u:p@host/r.git` sends a
  // credential and `git` is not an egress tool. Bodies excluded for the same
  // reason as headers — a URL written INTO a file is a document.
  const hasCredentialedUrl = CREDENTIALED_URL_RE.test(headerSource);
  // Judged on shell SOURCE, not on the raw text. The raw text made
  // `echo "env | nc host" | tee notes.sh` look like an exfiltrating dump (the
  // pattern fires inside quotes) while the invocation test above deliberately
  // dequotes — two spellings of the same command judged differently, which is
  // how a guard ends up both over- and under-blocking at once.
  const hasEnvDump = dumpsEnvInShellSource(command);

  // Nothing is leaving, or nothing recognisably sensitive is present.
  if (!isInvocation && !headerAddressed && !hasCredentialedUrl) return { blocked: false };

  if (hasSensitivePath) {
    return { blocked: true, reason: "egress of a sensitive file", found: ["sensitive path"] };
  }

  // A credentialed URL blocks on its own: the tool list cannot gate it.
  if (hasCredentialedUrl) {
    return {
      blocked: true,
      reason: "egress command embeds credentials in URL",
      found: ["credentialed URL"],
    };
  }

  // Inline credentials, judged per INVOCATION rather than as text over the whole
  // command.
  //
  // The text form of this rule was the single largest false-positive source in
  // this project's own history: `-u` is UTC to date(1), unique to sort(1), update
  // to tar(1), and the pattern also matched it inside a heredoc body — so
  // `python3 - <<'PY' … date -u +%Y-%m-%dT%H:%M:%SZ … PY` blocked as
  // "curl -u user:pass", and the command had written nothing and sent nothing.
  // Scoping to (tool, flag, value) removes the whole class instead of patching
  // each spelling: the flag only counts on a tool that reads it, the value has to
  // look like user:password, and a heredoc body is not an invocation at all.
  const inlineCreds = credentialInInvocations(command);
  if (inlineCreds.length > 0) {
    return { blocked: true, reason: "egress command carries inline credentials", found: inlineCreds };
  }

  const scan = detectWithEngine(normalized, opts);
  if (scan.error) {
    return { blocked: false, error: scan.error };
  }
  if (scan.findings.length > 0) {
    return {
      blocked: true,
      reason: "egress command carries a credential",
      found: [...new Set(scan.findings.map((f) => f.name))],
    };
  }

  if (hasEnvDump) {
    return { blocked: true, reason: "egress combined with an environment dump", found: ["env dump"] };
  }
  if (hasHeaderValue) {
    return {
      blocked: true,
      reason: "egress command sends a credential in an HTTP header",
      found: ["secret header"],
    };
  }

  return { blocked: false };
}

/** Message for a blocked command, phrased so a retrying model changes approach. */
export function egressMessage(v: EgressVerdict): string {
  const what = v.found?.length ? ` (${v.found.join(", ")})` : "";

  if (v.error) {
    return [
      `leakguard refused this command: secret detection is unavailable (${v.error}).`,
      "",
      "This is not a false positive and not about your command: the scanner that",
      "decides whether the payload carries a credential could not run, so the gate",
      "fails closed instead of waving everything through.",
      "",
      "What to do:",
      "  1. Run the command without the network part, if the two can be separated.",
      `  2. Install the engine (the human runs ${updaterHint()}) and try again.`,
      "  3. If neither is possible, ask the human to run it themselves.",
    ].join("\n");
  }

  return [
    `leakguard blocked this command: ${v.reason}${what}.`,
    "",
    "The VALUE tripped this, not the spelling — renaming a variable, re-quoting, or",
    "splitting the command will produce the same block. This rule fires when a",
    "command both leaves the machine AND carries a credential.",
    "",
    "What to do, cheapest first:",
    "  1. Drop the credential from the command. Almost every diagnostic works",
    "     without it (a HEAD request, a status endpoint, `--dry-run`).",
    "  2. If the target is local (`localhost`, a unix socket), that is allowed —",
    "     the rule is about sending secrets OFF the machine.",
    "  3. Need the real call? Ask the human to run it, so the secret never enters",
    "     this transcript.",
  ].join("\n");
}

export { ENGINE_BIN, ENGINE_CFG };
