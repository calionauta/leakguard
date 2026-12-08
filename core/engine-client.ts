/**
 * core/engine-client.ts — the ONLY place that talks to the betterleaks binary.
 *
 * Before this file existed, pi-leakguard's engine.ts and the OpenCode plugin each
 * implemented their own version of the same four functions: locate the binary,
 * run a scan, parse the report, redact by value. Measured: engine.ts 349 lines,
 * plugins/opencode.ts 306 lines, with `resolveEngine`, `detectSecrets`,
 * `redactOutput` and `engineStatusLine` written twice.
 *
 * That duplication is exactly where the interesting bugs live. The egress blind
 * spot -- a secret header sent as `headers={"Authorization": "..."}`, the most
 * common way a script sends a credential -- was invisible to BOTH consumers at
 * the same time, because both reimplemented the same narrow assumption. It was
 * found once and had to be fixed twice.
 *
 * This module is host-agnostic: Node builtins only, no pi API, no OpenCode API.
 * Each host keeps its own thin hook layer (path guard, egress rule, redaction
 * call) and imports detection from here.
 */

import { execFileSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { join } from "node:path";

/**
 * Locate the engine.
 *
 * Two layouts exist in practice and this bit already caused a real outage:
 * macOS keeps it at ~/.bin/betterleaks, the Linux server at ~/bin/betterleaks.
 * A consumer that assumed one made the commit gate fail closed on the server,
 * which would have blocked every commit there.
 */
export function resolveEngine(): string | undefined {
  for (const candidate of [
    join(homedir(), ".bin", "betterleaks"),
    join(homedir(), "bin", "betterleaks"),
  ]) {
    if (existsSync(candidate)) return candidate;
  }
  return undefined;
}

/**
 * Where the human should look for the updater.
 *
 * Seven messages told them to run `~/.bin/betterleaks-update`. That path is real
 * on macOS and absent on the Linux server, which keeps it in ~/bin — the exact bug
 * this file's resolveEngine() was written to avoid, reintroduced in prose. A model
 * following the instruction literally reports "not found" and concludes detection
 * is unavailable on a host that has it; a human reads it as "already installed".
 *
 * Derived from where the ENGINE actually is, so the two cannot disagree.
 */
export function updaterHint(): string {
  const bin = resolveEngine();
  if (bin) {
    const dir = bin.slice(0, bin.lastIndexOf("/"));
    return `${dir}/betterleaks-update`;
  }
  // Nothing installed: name both layouts rather than guessing which host this is.
  return "~/.bin/betterleaks-update (macOS) or ~/bin/betterleaks-update (Linux)";
}

export const ENGINE_BIN = resolveEngine();
export const ENGINE_VERSION_FILE = join(homedir(), ".config", "betterleaks", "VERSION");

/**
 * Where the ACTIVE config lives on this machine.
 *
 * The config is versioned in this repo (`config/betterleaks.toml`) and installed
 * to this path by `scripts/install-engine-config.sh`. The engine can only read a
 * file, and every consumer (this client, the git hook, `verify-engine.py`) has
 * to agree on one path, so the path stays here and the CONTENT lives in git.
 *
 * Before this, the config existed only on the machine that happened to install
 * it: it was in no repo, so a rule could not be reviewed, could not be tested,
 * and a fresh host silently ran the engine's bare defaults.
 */
export const ENGINE_CFG = join(homedir(), ".config", "betterleaks", "betterleaks.toml");

export const REDACTION_PLACEHOLDER = "[LEAKGUARD_REDACTED]";

export interface EngineFinding {
  ruleId: string;
  /** Human label for the rule, so the model sees "GitHub PAT" not "github-pat". */
  name: string;
  /** The matched value. Never log this. */
  value: string;
  line?: number;
  startCol?: number;
  endCol?: number;
  /**
   * The engine's own confidence in the match.
   *
   * Carried through because redaction needs it: a `generic-*` rule reports
   * `low` and fires on entropy alone, which is also how identifiers look. A
   * host that ignores this either over-redacts (corrupting structured output)
   * or under-redacts (dropping a real token). Optional so a caller constructing
   * a finding by hand need not invent a rating.
   */
  confidence?: "high" | "medium" | "low";
  /**
   * The provider's verdict, when the scan asked for one (`--validation`).
   *
   * `valid` = live credential, act now. `revoked` = it was exposed and already
   * rotated, still worth knowing. Undefined = not checked, which must never be
   * read as "fine".
   */
  validation?: string;
}

export interface ScanResult {
  findings: EngineFinding[];
  /** Set when the engine could not be trusted: a gate must fail closed on this. */
  error?: string;
}

/**
 * Rule ids whose label the model already knows from earlier behaviour.
 *
 * Keeping these stable is not cosmetic: the redaction note tells the model
 * WHAT matched, and prompts/instructions downstream refer to these names. A
 * mechanical "github-pat" -> "Github Pat" would silently change the wording the
 * model was tuned against.
 */
const RULE_NAMES: Record<string, string> = {
  "aws-access-token": "AWS Access Key ID",
  "aws-secret-access-key": "AWS Secret Access Key",
  "github-pat": "GitHub PAT",
  "github-fine-grained-pat": "GitHub Fine-grained Token",
  "github-app-token": "GitHub App Install Token",
  "github-oauth": "GitHub OAuth Token",
  "github-refresh-token": "GitHub Refresh Token",
  "gitlab-pat": "GitLab Token",
  "slack-token": "Slack Token",
  "slack-webhook-url": "Slack Webhook",
  "stripe-access-token": "Stripe API Key",
  "sendgrid-api-token": "SendGrid API Key",
  "npm-access-token": "npm Token",
  "doppler-api-token": "Doppler Token",
  "1password-secret-key": "1Password Secret Key",
  "1password-service-account-token": "1Password Service Account Token",
  "private-key": "Private Key Block",
  jwt: "JWT Token",
  "jwt-base64": "JWT Token",
  "generic-credential-uri": "DB URL with Password",
  "generic-api-key": "API Key Assignment",
  "generic-password": "Password Assignment",
  "gcp-api-key": "Google API Key",
  "hashicorp-vault-token": "Vault Token",
  // rules added by the shared config, so names stay stable even though the
  // ids are ours
  "lg-github-token": "GitHub PAT",
  "lg-anthropic-openai-key": "OpenAI API Key",
  "lg-slack-token": "Slack Token",
  "lg-aws-access-key-id": "AWS Access Key ID",
  "lg-google-api-key": "Google API Key",
  "lg-hashicorp-vault-token": "Vault Token",
  "lg-private-key-header": "Private Key Block",
};

/** Map a betterleaks rule id to a label the model can act on. */
export function ruleName(ruleId: string): string {
  return RULE_NAMES[ruleId] ?? ruleId.replace(/^lg-/, "").replace(/-/g, " ");
}

interface RawFinding {
  RuleID?: string;
  Secret?: string;
  StartLine?: number;
  StartColumn?: number;
  EndColumn?: number;
  Match?: string;
  Entropy?: number;
  Attributes?: { confidence?: string };
  /**
   * Present only when the scan ran with `--validation`. The engine has 218
   * rules that can ask the provider whether a finding is live; the result is
   * the single most useful bit a human or a model can be told (`revoked` means
   * "rotate anyway, it was exposed"; `valid` means "this is live, stop").
   * Declared here because it was silently discarded: nothing in this file
   * mentioned the field, so the flag existed and its answer was thrown away.
   */
  ValidationStatus?: string;
  ValidationReason?: string;
}

/**
 * Confidence the engine attaches to a finding, lowercased.
 *
 * betterleaks reports `confidence: "low"` for its broad `generic-api-key` rule,
 * which fires on any `key: value` pair where the value has entropy. That rule
 * cannot tell a credential from an identifier, and its false positives are the
 * expensive kind: in thr_6qqea3q6mz it matched `environmentProviderInstanceKey`
 * whose value was a thread id, and redaction is value-based, so the same id was
 * ALSO replaced inside an unrelated worktree path — the agent asked for JSON and
 * got structurally valid JSON with a field destroyed.
 */
function confidenceOf(item: RawFinding): "high" | "medium" | "low" {
  const c = item.Attributes?.confidence?.toLowerCase();
  if (c === "high" || c === "medium" || c === "low") return c;
  // Rules the engine marks nothing for are its curated ones; generic-* are not.
  return (item.RuleID ?? "").startsWith("generic-") ? "low" : "high";
}

/**
 * Residual shapes betterleaks does not report.
 *
 * Kept deliberately small and each one justified. These are matched only AFTER
 * the engine runs, and only against text the engine did not already flag at the
 * same value, so nothing is counted twice.
 */
export const RESIDUAL_PATTERNS: Array<{ name: string; pattern: RegExp }> = [
  // A bare auth header value. betterleaks has `curl-auth-header`, which needs a
  // curl invocation to establish egress context; a header sitting in a log or an
  // env file has no such context and passed through.
  {
    name: "Bearer Token",
    pattern: new RegExp(
      "\\b" + ["Author", "ization:\\s*"].join("") + ["Bea", "rer\\s+"].join("") +
        "[A-Za-z0-9_\\-.]{20,}",
      "gi",
    ),
  },
  // 1Password references are pointers to a secret, not the secret. Still worth
  // flagging: the placeholder tells the model where to look, and resolving it
  // needs the CLI, which is itself a privileged action.
  { name: "1Password Secret Ref", pattern: /\bop:\/\/[^\s"']+/g },
];

/**
 * Run the engine over arbitrary text.
 *
 * Uses a real report file, never /dev/stdout: that path intermittently fails with
 * permission denied and the tool then exits 0 with ZERO findings, which is
 * indistinguishable from "clean". This cost several wrong conclusions while
 * evaluating the engine.
 *
 * Exit 0 = clean, exit 1 = findings. Anything else is an engine failure and is
 * reported as an error rather than read as clean -- a gate that treats a broken
 * scanner as a pass is not a gate.
 */
export function detectWithEngine(
  text: string,
  opts?: { bin?: string; cfg?: string; timeoutMs?: number; validation?: boolean },
): ScanResult {
  const bin = opts?.bin ?? ENGINE_BIN;
  const cfg = opts?.cfg ?? ENGINE_CFG;

  if (!bin || !existsSync(bin)) return { findings: [], error: `engine unavailable (${bin ?? "not found"})` };
  if (!existsSync(cfg)) return { findings: [], error: "betterleaks config missing" };

  let dir: string | undefined;
  try {
    dir = mkdtempSync(join(tmpdir(), "leakguard-engine-"));
    const report = join(dir, "report.json");

    let status = 0;
    try {
      // --validation is OPT-IN and off by default on purpose.
      //
      // Carried because the engine has 218 rules that can ask the provider
      // whether a finding is live, and this file used to discard the answer.
      // Not enabled here because it makes network requests: measured on this
      // host, a 14 KB payload went from 0.05s to 0.29s with the flag, and a
      // scanner that calls out to eight providers on every tool call is both
      // slow and a privacy decision the user has not made. The commit gate
      // turns it on (one run, human-visible); the per-call hot path does not.
      const args = ["stdin", "--config", cfg, "--no-banner", "-f", "json", "-r", report, "--log-level", "fatal"];
      if (opts?.validation) args.push("--validation");
      execFileSync(bin, args, {
        input: text,
        encoding: "utf8",
        // Validation is network-bound: the default 10s would report a timeout
        // as an engine failure, which a gate must treat as fail-closed and
        // would block every commit whenever a provider is slow.
        timeout: opts?.timeoutMs ?? (opts?.validation ? 30_000 : 10_000),
        stdio: ["pipe", "pipe", "pipe"],
        maxBuffer: 32 * 1024 * 1024,
      });
    } catch (err) {
      status = (err as { status?: number | null }).status ?? -1;
    }

    if (status !== 0 && status !== 1) {
      return { findings: [], error: `engine exited ${status}` };
    }

    if (!existsSync(report)) return { findings: [], error: "engine wrote no report" };

    let raw: unknown;
    try {
      raw = JSON.parse(readFileSync(report, "utf8") || "[]");
    } catch {
      return { findings: [], error: "engine report is not valid JSON" };
    }
    if (!Array.isArray(raw)) return { findings: [], error: "engine report is not an array" };

    const findings: EngineFinding[] = [];
    for (const item of raw as RawFinding[]) {
      if (typeof item?.Secret !== "string" || item.Secret.length === 0) continue;
      const ruleId = item.RuleID ?? "unknown";
      findings.push({
        ruleId,
        name: ruleName(ruleId),
        value: item.Secret,
        line: item.StartLine,
        startCol: item.StartColumn,
        endCol: item.EndColumn,
        confidence: confidenceOf(item),
        validation: item.ValidationStatus,
      });
    }
    return { findings };
  } catch (err) {
    return { findings: [], error: (err as Error).message.split("\n")[0] };
  } finally {
    if (dir) {
      try {
        rmSync(dir, { recursive: true, force: true });
      } catch {
        /* best effort */
      }
    }
  }
}

/** True when the text carries something the engine considers a credential. */
export function hasSecretMaterial(text: string, opts?: { bin?: string; cfg?: string }): boolean {
  return detectWithEngine(text, opts).findings.length > 0;
}

/**
 * Replace engine-reported secret values with a labelled placeholder.
 *
 * 0.13.3 -- redaction is SPAN-based.
 *
 * It used to be value-based: every occurrence of a matched string was replaced
 * anywhere in the text. That destroyed unrelated data whenever a finding's value
 * was a common substring. Real case (thr_6qqea3q6mz): the generic rule matched a
 * thread id in one field, and the same id inside another field's worktree PATH
 * was replaced as a side effect. The caller asked for JSON and got JSON with a
 * path replaced by a redaction note.
 *
 * The engine reports StartLine/StartColumn/EndColumn (1-based, end-exclusive),
 * so the exact span is known and nothing outside it needs touching. Value-based
 * replacement stays as the fallback for findings without coordinates (the
 * residual patterns and callers that construct findings by hand).
 *
 * A finding the engine itself rated low-confidence AND that is shaped like a
 * naming-scheme identifier is not redacted. The engine now drops those before
 * they reach this function (see the identifier allowlist in
 * `config/betterleaks.toml`); what is left here is the vendor guard, which the
 * engine cannot make: a value carrying a vendor prefix is a credential even
 * when a generic rule is what caught it.
 */
export function redactText(
  text: string,
  findings: EngineFinding[],
): { text: string; count: number; byName: Record<string, number> } {
  const byName: Record<string, number> = {};
  let out = text;
  let count = 0;

  const usable = findings.filter((f) => Boolean(f.value));

  // The engine's StartColumn/EndColumn are 1-based and END-INCLUSIVE: a 40-char
  // value starting at column 7 is reported as 7..46. Verified against the
  // engine, not assumed -- treating EndColumn as exclusive silently skipped
  // every finding whose match length equalled the column span, i.e. all of them.
  const spans = usable
    .filter((f) => f.line && f.line > 0 && f.startCol && f.startCol > 0 && f.endCol && f.endCol >= f.startCol)
    .map((f) => {
      const lines = out.split("\n");
      let offset = 0;
      for (let i = 0; i < f.line! - 1 && i < lines.length; i++) offset += lines[i]!.length + 1;
      return {
        start: offset + (f.startCol! - 1),
        end: offset + f.endCol!,
        name: f.name,
        value: f.value,
      };
    })
    .filter((s) => s.start >= 0 && s.end <= out.length && s.end > s.start)
    // Right to left so earlier offsets stay valid while splicing.
    .sort((a, b) => b.start - a.start);

  for (const s of spans) {
    // Trust the span, but only if it still covers the reported value: the report
    // and the text must not have drifted apart.
    const slice = out.slice(s.start, s.end);
    if (!slice.includes(s.value)) continue;
    out = `${out.slice(0, s.start)}${REDACTION_PLACEHOLDER} — ${s.name}${out.slice(s.end)}`;
    count++;
    byName[s.name] = (byName[s.name] ?? 0) + 1;
  }

  // Fallback for findings with no coordinates. Longest value first, so a short
  // value that is a substring of a longer one cannot corrupt the longer one.
  const withoutSpans = usable.filter((f) => !(f.line && f.line > 0 && f.startCol && f.startCol > 0));
  for (const f of withoutSpans.sort((a, b) => b.value.length - a.value.length)) {
    if (!out.includes(f.value)) continue;
    const before = out;
    out = out.split(f.value).join(`${REDACTION_PLACEHOLDER} — ${f.name}`);
    if (out !== before) {
      count++;
      byName[f.name] = (byName[f.name] ?? 0) + 1;
    }
  }
  return { text: out, count, byName };
}

/** Convenience: scan then redact in one call, as a host hook usually wants. */
export function scanAndRedact(text: string): { text: string; count: number; error?: string } {
  const scan = detectWithEngine(text);
  if (scan.error) return { text, count: 0, error: scan.error };
  const r = redactText(text, scan.findings);
  return { text: r.text, count: r.count };
}

export interface EngineStatus {
  available: boolean;
  version?: string;
  pinnedVersion?: string;
  drifted: boolean;
  reason?: string;
}

/**
 * Report the engine's state. Drift is REPORTED, never corrected: the 463 default
 * rules are compiled into the 22 MB binary, so a version change IS a rule change,
 * and a scanner that swaps its own detection logic is unreviewable.
 */
export function engineStatus(): EngineStatus {
  if (!ENGINE_BIN) {
    return { available: false, drifted: false, reason: "betterleaks not installed" };
  }

  let version: string | undefined;
  try {
    const out = execFileSync(ENGINE_BIN, ["--version"], { encoding: "utf8", timeout: 5_000 });
    version = out.match(/(\d+\.\d+\.\d+)/)?.[1];
  } catch {
    return { available: false, drifted: false, reason: "betterleaks present but not runnable" };
  }
  let pinnedVersion: string | undefined;
  if (existsSync(ENGINE_VERSION_FILE)) {
    try {
      pinnedVersion = readFileSync(ENGINE_VERSION_FILE, "utf8").trim() || undefined;
    } catch {
      /* ignore */
    }
  }
  const drifted = Boolean(pinnedVersion && version && pinnedVersion !== version);
  return { available: true, version, pinnedVersion, drifted };
}

/** One line for a host to surface to a human or a model. Empty when healthy. */
export function engineStatusLine(): string {
  const st = engineStatus();
  if (!st.available) {
    return `leakguard: betterleaks ${st.reason ?? "unavailable"} — credential detection is NOT running, only path guards and the egress rule. Tell the human to run the updater (in ~/.bin on macOS, ~/bin on Linux).`;
  }
  if (st.drifted) {
    return `leakguard: betterleaks drift (pinned ${st.pinnedVersion}, running ${st.version}) — rules are compiled into the binary, so detection differs from what was reviewed. Ask the human before updating (updater lives in ~/.bin on macOS, ~/bin on Linux).`;
  }
  return "";
}

/**
 * Engine findings plus the residual shapes, as one list.
 *
 * Residual scanning is skipped for any text the engine already flagged at the
 * same value, so a token caught by both is not counted twice. Positions are
 * computed here for residual hits, because those come from local regexes rather
 * than from the engine's report.
 */
export function detectAll(
  text: string,
  opts?: { bin?: string; cfg?: string; timeoutMs?: number },
): ScanResult {
  const primary = detectWithEngine(text, opts);
  // POLICY LIVES HERE, not in detectWithEngine: that layer reports what the
  // engine said, faithfully (the engine coverage tests depend on it). This one
  // is what every decision in leakguard reads.
  //
  // The identifier-shape decision used to be applied here, as a TypeScript
  // predicate. It is gone: it now lives in `config/betterleaks.toml` as an
  // allowlist scoped to `generic-*`, so the engine drops those findings before
  // this function ever sees them. One definition, next to the rule it
  // constrains, reviewable in the repo and testable by scanning a payload
  // rather than by hand-constructing a finding.
  //
  // Nothing is filtered here on purpose. Low confidence is NOT a synonym for
  // "ignore": `generic-credential-uri` (a DB URL with a password) and
  // `generic-password` are both low-confidence and both are real leaks. An
  // earlier attempt to filter `confidence === "low"` here dropped them, caught
  // by security.test.ts -- which is why the confidence decision belongs to the
  // engine's rules, each of which knows what its own low confidence means.
  // Deduplicate by SPAN when the engine gave coordinates, by VALUE otherwise.
  //
  // The engine runs 471 rules and the config adds 5 more, and they legitimately
  // overlap: a real Anthropic key is matched by `anthropic-api-key` and by
  // `lg-anthropic-openai-key`, and a `ghp_<36>` used to be reported twice before
  // the duplicate rules were deleted. Reporting the same secret twice is not
  // extra safety: it inflates the redaction count, shows the model two names for
  // one thing, and makes the block message say "2 secrets" when there is one.
  //
  // But the key must include the POSITION. Two rules agreeing about the same
  // bytes at the same place are one finding; the SAME value appearing twice in
  // the text is two findings, and both spans have to be redacted. Deduping on
  // value alone collapsed those and left the second occurrence in the output --
  // caught by redproof.test.ts, which plants a token in a JSON key AND in a path.
  //
  // Ordering matters: when two rules disagree about what the same bytes are, the
  // one with the higher confidence wins (`high` vendor rule over `low` generic
  // heuristic), and among equals the first one the engine reported is kept.
  const ranked = primary.findings.slice().sort((a, b) => {
    const rank = (c?: string) => (c === "high" ? 0 : c === "medium" ? 1 : 2);
    return rank(a.confidence) - rank(b.confidence);
  });
  const bySpan = new Map<string, EngineFinding>();
  for (const f of ranked) {
    const key =
      f.line !== undefined && f.startCol !== undefined && f.endCol !== undefined
        ? `${f.value}\u0000${f.line}:${f.startCol}-${f.endCol}`
        : `${f.value}\u0000`;
    if (!bySpan.has(key)) bySpan.set(key, f);
  }
  const findings = [...bySpan.values()];

  const seen = new Set(findings.map((f) => f.value));
  for (const { name, pattern } of RESIDUAL_PATTERNS) {
    const rx = new RegExp(pattern.source, pattern.flags);
    let m: RegExpExecArray | null;
    while ((m = rx.exec(text)) !== null) {
      const value = m[0];
      if (value.length === 0) {
        rx.lastIndex++;
        continue;
      }
      if (seen.has(value)) continue;
      const before = text.slice(0, m.index);
      const line = before.split("\n").length;
      const lineStart = before.lastIndexOf("\n") + 1;
      findings.push({
        ruleId: name.toLowerCase().replace(/\\s+/g, "-"),
        name,
        value,
        line,
        startCol: m.index - lineStart + 1,
        // The engine's EndColumn is 1-based and END-INCLUSIVE (verified against
        // the binary: a 40-char value starting at column 7 is reported 7..46).
        // Residual findings must speak the same convention or redaction splices
        // one character wrong. There is exactly one convention: the engine's.
        endCol: m.index - lineStart + value.length,
      });
      seen.add(value);
    }
  }
  return { findings, error: primary.error };
}

/** Write the recorded version marker, so drift can be detected later. */
export function recordEngineVersion(version: string): void {
  writeFileSync(ENGINE_VERSION_FILE, version.trim() + "\n");
}
