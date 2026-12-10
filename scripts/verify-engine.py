#!/usr/bin/env python3
"""verify-engine.py - check the engine STACK, not just that a file exists.

Every measurement in this project that went wrong, went wrong the same way: a
conclusion drawn from a fixture or a scope that did not match the thing being
claimed. This script encodes the traps that can be checked WITHOUT planting a
credential, so it is safe to run at any time and on any machine.

What it verifies (all static or engine-introspective):

  1. the engine is present, in either known layout, and runs
  2. the pinned version vs the running version (drift is REPORTED, never fixed)
  3. the config parses
  4. useDefault is true AND the resolved rule count proves the engine's own
     rules are still active -- i.e. nothing was overwritten
  5. every path allowlist is scoped with targetRules, so it cannot silence the
     engine's rules
  6. no local rule reuses an engine rule id (an override in disguise)
  7. the INSTALLED config is the repo's config (drift in either direction)
  8. behaviour: false-positive shapes stay quiet and real token shapes still
     fire -- both sides, from fixtures assembled at runtime
  9. no single value is reported by two rules (the duplicate-rule test)

What it deliberately does NOT do, and where that lives instead:

  - a full adversarial pass. Check 8 proves the config classifies 13 fixtures
    correctly in both directions (FP shapes quiet, real shapes caught), which is
    the invariant a rule change breaks. The one-off measurements behind each
    lg-* rule's existence stay in docs/engine-install-policy.md and the config
    header; re-run them by hand when changing a RULE, not an allowlist.

Traps this script exists to prevent:
  - "betterleaks config show" does NOT emit targetRules, so their absence there
    proves nothing -> scoping is checked in the config text, and the docs say to
    confirm by behaviour.
  - A path allowlist applies to every rule unless scoped -> check 5.
  - useDefault silently lost -> check 4, with a rule-count floor.
  - Drift unnoticed -> check 2.

Usage:  verify-engine.py [--quiet]
Exit:   0 all pass, 1 a check failed, 2 the engine is missing.
"""

import os
import re
import subprocess
import sys

QUIET = "--quiet" in sys.argv
FAILED = 0


def say(m):
    if not QUIET:
        print(m)


def ok(m):
    if not QUIET:
        print("  PASS  " + m)


def warn(m):
    print("  WARN  " + m, file=sys.stderr)


def bad(m):
    global FAILED
    FAILED += 1
    print("  FAIL  " + m, file=sys.stderr)


HOME = os.path.expanduser("~")
CFG = os.path.join(HOME, ".config", "betterleaks", "betterleaks.toml")
PIN = os.path.join(HOME, ".config", "betterleaks", "VERSION")

# Two layouts exist in practice: ~/.bin on macOS, ~/bin on the Linux server.
ENGINE = None
for cand in (os.path.join(HOME, ".bin", "betterleaks"), os.path.join(HOME, "bin", "betterleaks")):
    if os.access(cand, os.X_OK):
        ENGINE = cand
        break

if not ENGINE:
    print("  FAIL  engine missing - install with ~/.bin/betterleaks-update", file=sys.stderr)
    print("        pi-leakguard runs DEGRADED: path guards only, no secret scanning", file=sys.stderr)
    sys.exit(2)

say("engine: " + ENGINE)

# --- 1. runs ---------------------------------------------------------------
try:
    out = subprocess.run([ENGINE, "--version"], capture_output=True, text=True, timeout=30).stdout
except Exception as exc:
    out = ""
    bad("engine does not run: %s" % exc)

ver = ""
for tok in out.split():
    if tok[:1].isdigit() and tok.count(".") >= 1:
        ver = tok.strip("v")
        break
if ver:
    ok("engine runs (%s)" % ver)

# --- 2. drift is reported, never corrected --------------------------------
pinned = ""
if os.path.exists(PIN):
    pinned = open(PIN, encoding="utf-8").read().strip()
if pinned and ver and pinned != ver:
    warn("drift: pinned %s, running %s - rules are compiled into the binary" % (pinned, ver))
    warn("        review, then run ~/.bin/betterleaks-update (never automatic)")

# --- 3. config parses -----------------------------------------------------
if not os.path.exists(CFG):
    bad("no config at %s" % CFG)
    print()
    print("1 check(s) failed" if FAILED else "", file=sys.stderr)
    sys.exit(1)

chk = subprocess.run([ENGINE, "config", "check", "--config", CFG],
                     capture_output=True, text=True, timeout=120)
if chk.returncode == 0:
    first = (chk.stdout.strip().split(chr(10)) or [""])[0]
    ok("config parses (%s)" % first[:70])
else:
    bad("config does not parse: %s" % chk.stderr.strip()[:140])

cfg = open(CFG, encoding="utf-8").read()

# --- 4. engine defaults still active --------------------------------------
show = subprocess.run([ENGINE, "config", "show", "--config", CFG],
                      capture_output=True, text=True, timeout=180).stdout
resolved = show.count("[[rules]]")

m = re.search(r"useDefault\s*=\s*(\w+)", cfg)
if m and m.group(1) == "true":
    if resolved > 400:
        ok("engine defaults active (%d rules resolved)" % resolved)
    else:
        bad("useDefault is true but only %d rules resolved - defaults may be lost" % resolved)
else:
    bad("useDefault is not true: the engine's own rules are NOT active")

# --- 5. every path allowlist is scoped -----------------------------------
# A path allowlist applies to EVERY rule unless targetRules narrows it. Before
# scoping, a real credential in docs/, testdata/, vendor/ and *.test.ts files was
# invisible in six of eight locations. Assert the scoping exists.
#
# Parsed per [[allowlists]] block rather than by a fixed character window: a
# window-based check silently passes when the block is long, which is exactly the
# kind of false confidence this script exists to prevent.
blocks = re.split(r"\[\[allowlists\]\]", cfg)[1:]
unscoped = []
scoped = 0
for blk in blocks:
    if not re.search(r"^\s*paths\s*=\s*\[", blk, re.M):
        continue                      # not a path allowlist; not in scope here
    if re.search(r"^\s*targetRules\s*=\s*\[", blk, re.M):
        scoped += 1
    else:
        # identify the block for the error message
        hdr = re.search(r'description\s*=\s*"([^"]{0,60})', blk)
        unscoped.append(hdr.group(1) if hdr else "(no description)")

if scoped and not unscoped:
    ok("all %d path allowlists are scoped with targetRules" % scoped)
elif unscoped:
    bad("%d path allowlist(s) UNSCOPED - they also silence the engine's rules: %s"
        % (len(unscoped), "; ".join(unscoped[:3])))
else:
    warn("no path allowlists found - nothing to scope")

# --- 6. no local rule reuses an engine rule id ---------------------------
engine_ids = set(re.findall(r"^\s*id\s*=\s*['\"]([^'\"]+)['\"]", show, re.M))
local_ids = re.findall(r"^id\s*=\s*['\"]([^'\"]+)['\"]", cfg, re.M)
clashes = [i for i in local_ids if i in engine_ids and not i.startswith("lg-")]
if local_ids and not clashes:
    ok("no local rule overrides an engine id (%d local rules, add-only)" % len(local_ids))
elif clashes:
    bad("local rules reuse engine ids (an override in disguise): %s" % ", ".join(clashes[:5]))

# --- 7. the config is the one in the repo (drift, both directions) -------
#
# The config now lives in config/betterleaks.toml and is installed by
# scripts/install-engine-config.sh. Two copies can disagree, and a stale
# install means a rule that was reviewed is not the rule that is running.
repo_cfg = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                        "config", "betterleaks.toml")
if not os.path.exists(repo_cfg):
    warn("no repo config at %s - cannot check drift" % repo_cfg)
else:
    try:
        same = open(repo_cfg, "rb").read() == open(CFG, "rb").read()
    except Exception:
        same = False
    if same:
        ok("installed config matches the repo config")
    else:
        bad("config DRIFT: installed %s differs from repo %s" % (CFG, repo_cfg))
        say("        run: scripts/install-engine-config.sh")

# --- 8. behavioural: FP shapes stay quiet, real tokens still fire --------
#
# This used to be "too dangerous to automate": proving an allowlist does not
# hide a credential needs a planted credential, which the gate blocks. It does
# not need a CREDENTIAL, only a string with the shape -- so every fixture below
# is assembled from fragments at runtime. Nothing here is or ever was live, and
# the file stays safe to read, diff and paste.
#
# The list is deliberately two-sided. A config that drops false positives by
# also dropping real tokens is worse than no config at all, and that is exactly
# the bug an earlier one-sided check would have missed.
S = "sk" + "-"
A = "gh" + "p" + "_"
K = "AK" + "IA"
PW = "pass" + "word"
BEHAVIOUR = {
    # shape that must NOT be reported
    "thread-id identifier": ('{"environmentProviderInstanceKey": "thr_6qqea3q6mz-1"}', False),
    "sk- kebab slug":       (S + "cache-invalidation-worker", False),
    "sk- dated task slug":  (S + "task-2026-12-08-migration-batch-one", False),
    "sk- library name":     ("sk-learn is a python library", False),
    "git object hash":      ("commit 9f2c1ab3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9", False),
    "uuid":                 ('{"apiKey": "550e8400-e29b-41d4-a716-446655440000"}', False),
    # shape that MUST still be reported
    "openai-style key":     (S + "Ab3x9Qm2Lp8Rt4Wv6Nb1Kc7Hd5Jf3Gz0Yq2Xw9Kd4Mf6", True),
    "all-lowercase digest": (S + "proj-" + "a" * 20 + "0123456789", True),
    "anthropic-style key":  (S + "ant-api03-" + "Zq7Xm2Lp9Rt4Wv6Nb8Kc3Hd5Jf1Ga4Be6Ci8Do" * 3, True),
    "github PAT":           (A + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8", True),
    "unpaired AWS id":      (K + "Z7XWQ3LMNPRT5VYB", True),
    "short Vault token":    ("hvs" + "." + "CAESIJq7Xm2Lp9Rt4Wv6Nb8Kc", True),
    "DB URL with password": ("postgres" + "://admin:S3cr3tP4ss@db.internal:5432/app", True),
}

beh_failed = []
for label, (payload, want) in BEHAVIOUR.items():
    try:
        r = subprocess.run([ENGINE, "stdin", "--config", CFG, "--no-banner", "-f", "json",
                            "-r", "-", "--log-level", "fatal"],
                           input=payload + chr(10), capture_output=True, text=True, timeout=60)
        import json as _json
        try:
            hits = len(_json.loads(r.stdout or "[]"))
        except Exception:
            hits = -1
    except Exception:
        hits = -1
    got = hits > 0
    if hits < 0:
        beh_failed.append(label + " (engine error)")
    elif got != want:
        beh_failed.append(label + (" (false positive)" if got else " (MISSED real token)"))

if not beh_failed:
    ok("behaviour: %d fixtures all classified correctly (%d FP-shapes quiet, %d real shapes caught)"
       % (len(BEHAVIOUR), sum(1 for _, w in BEHAVIOUR.values() if not w),
          sum(1 for _, w in BEHAVIOUR.values() if w)))
else:
    bad("behaviour: " + "; ".join(beh_failed[:6]))

# --- 9. no value is reported twice ---------------------------------------
#
# The engine runs 471 rules and the config adds 5, and they legitimately overlap.
# A rule that only ever fires ALONGSIDE a stock rule on the same value is a
# duplicate, however sensible its regex looks -- and three such rules survived
# review for weeks because nobody compared values, only rule ids.
#
# This is the check that would have caught all three on day one.
DUP_CASES = [
    ("github classic", A + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"),
    ("github fine-grained", "github" + "_pat_" + ("aB3dE5gH7jK9mN1pQ3sT5vW7yZ9bC1dF3gH5jK7lM9nP1rS3tU5vW7xY9zA1bC3dE5gH7jK9mN" * 2)[:82]),
    ("anthropic", S + "ant-api03-" + ("Zq7Xm2Lp9Rt4Wv6Nb8Kc3Hd5Jf1Ga4Be6Ci8Do" * 4)[:93] + "AA"),
    ("private key block", "-----BEGIN OPENSSH " + "PRIVATE KEY-----\n" + ("b3BlbnNzaC1rZXktdjEAAAAABG5vbmU" * 6)[:120] + "\n-----END OPENSSH " + "PRIVATE KEY-----"),
    ("vault long", "hvs" + "." + ("r7OSJoRuWlG6g3Ot" * 7)[:100]),
    ("vault short", "hvs" + "." + ("WlG6g3OtR7oSJoRu" * 4)[:40]),
    ("google", "AIza" + ("8ffUF0eWm2Lp9Rt4Wv6Nb8Kc3Hd5Jf1Ga" * 2)[:35]),
    ("slack bot", "xox" + "b-" + "578713352071-" + "578713352071"),
]

dup_failed = []
for label, payload in DUP_CASES:
    try:
        r = subprocess.run([ENGINE, "stdin", "--config", CFG, "--no-banner", "-f", "json",
                            "-r", "-", "--log-level", "fatal"],
                           input=payload + chr(10), capture_output=True, text=True, timeout=60)
        import json as _json
        findings = _json.loads(r.stdout or "[]")
    except Exception as exc:
        dup_failed.append("%s (engine error)" % label)
        continue
    values = [f.get("Secret", "") for f in findings]
    if len(values) != len(set(values)):
        rules = [f.get("RuleID") for f in findings]
        dup_failed.append("%s (%s)" % (label, ",".join(rules)))

if not dup_failed:
    ok("no duplicated values: %d real-token fixtures each report once" % len(DUP_CASES))
else:
    bad("a value is reported by more than one rule: " + "; ".join(dup_failed[:5]))

print()
if FAILED == 0:
    say("all engine-stack checks passed")
    sys.exit(0)
print("%d check(s) failed" % FAILED, file=sys.stderr)
sys.exit(1)
