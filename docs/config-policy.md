# Config policy — where detection decisions live

The engine binary ships 471 rules. `config/betterleaks.toml` is the layer on top
of it: four `lg-*` rules for shapes the engine requires a marker for, plus the
allowlists that keep the engine's own `generic-*` rules from crying wolf.

This file is versioned **here** and installed to
`~/.config/betterleaks/betterleaks.toml` by `scripts/install-engine-config.sh`.

That was not always true. Until 2026-12-08 the config existed only at the
install path: in no repo, on one machine. The consequences were not theoretical:

- a rule could not be diffed, reviewed, or blamed (`git blame` on the file that
  decides what is a secret returned nothing)
- a second host ran the engine's bare defaults and nobody could tell
- nothing recorded *why* a rule existed, so "do we still need this?" was
  unanswerable — which is exactly how the custom-rule count grew to eight while
  the engine already covered half of them

## The two-sided test is the contract

`scripts/verify-engine.py` check 8 scans thirteen fixtures and requires both
halves to hold:

| direction | what it proves | why it matters |
|---|---|---|
| false-positive shapes stay quiet | the allowlists work | noise is what makes a gate get ignored |
| real token shapes still fire | the allowlists are not too broad | a silent gate is worse than a noisy one |

A one-sided test would have passed the bug that this work fixed twice: a filter
that dropped `sk-`-shaped identifiers also dropped real all-lowercase digest
keys, and a "low confidence is noise" filter dropped `generic-credential-uri`
(a DB URL with a password). Both were caught by the repo's own suite because
the suite asserts redaction, not just absence of matches.

The fixtures are **assembled from fragments at runtime**. They are not
credentials and never were, and no scan of this repo can trip on them — which is
what makes it safe to keep the test in a file that the gate scans.

## The rules, and the measurement behind each

Every surviving `lg-*` covers a gap that was measured against engine 1.9.0.
A rule without a measurement is a guess and does not belong here.

| rule | gap it closes | engine-only behaviour |
|---|---|---|
| `lg-anthropic-openai-key` | `sk-…` with no `T3BlbkFJ` marker | `openai-api-key` requires the marker |
| `lg-aws-access-key-id` | the access key ID alone | `aws-access-token` declares a `components` companion, so an unpaired `AKIA…` matches nothing |
| `lg-private-key-header` | the `BEGIN` header alone | `private-key` needs a full block with a ≥64-char body |
| `lg-hashicorp-vault-token` | `hvs.` tokens of 20–89 chars | `vault-service-token` needs 90–120 |
| `lg-slack-token` | the legacy `xoxs` prefix | stock covers b/a/p at real length plus legacy `r` |

### Deleted: three rules that only ever double-reported

All three were measured **value-level** — the question is not "does the rule
fire" but "does it report a value the engine already reported". Each was a
SECOND finding on the same bytes, never a first one.

| rule | why it went |
|---|---|
| `lg-stripe-key` | `stripe-access-token` covers `[sr]k_(test\|live\|prod)_…`; the `lg` rule was a strict subset (live only) |
| `lg-github-token` | stock covers `ghp_`/`gho_`/`ghu_`/`ghs_`/`ghr_` **and** `github_pat_<82>`. The only thing it added was `ghp_<20..35>`, a length the vendor does not issue |
| `lg-google-api-key` | stock is `AIza[\w-]{35}`. This project claimed for weeks that `\w` was narrower than `[0-9A-Za-z_-]`; it is not, the sets are identical. The rule was a character-for-character copy that only added `AIza<36>` |

Deleting them exposed a second problem worth recording: **their loose bounds were
what made the test suite pass.** `engine.test.ts` used `github_pat_` + 36 chars
(real fine-grained PATs are 82) and a Slack token with one numeric group (real
ones have two), and `security.test.ts` used `"a".repeat(36)`, which the engine
allowlists as a non-credential. Each fixture was caught only by the duplicate
rule being deleted here. The fixtures now use the length the provider issues, so
they test the engine instead of testing a redundancy.

### Measurement trap

Use a **random** body when probing a rule. An early sweep reported
`lg-hashicorp-vault-token` as dead because the probes
used literal alphabet strings (`abcdefghijklmnopqrstuvwxyz…`), and the engine
allowlists those globally. The rules were fine; the fixture was the problem.
This is the same class of error the whole script exists to prevent — a
conclusion drawn from a fixture that did not match the claim.

## Scoping allowlists is deliberate, in both directions

Path allowlists carry `targetRules`. This is not tidiness, it is a correctness
requirement in both directions:

- **No `targetRules` at all** → the allowlist can silence *every* rule. An early
  version silenced a GitHub PAT inside `docs/`, and `vendor/` would have had the
  same problem. A credential in a doc is still a credential.
- **`targetRules` scoped to `lg-*`** → a test-file allowlist does not reach the
  engine's `generic-*` rules, which is exactly where test-fixture noise lands
  (measured before 1.0.0: the repo's own scan reported seven `generic-*` findings
  in `security.test.ts`).

So the scoping is per allowlist, decided by what the allowlist is FOR, and
`verify-engine.py` check 5 enforces that no path allowlist is unscoped.

## What moved out of TypeScript, and what could not

`isIdentifierNotSecret` used to live in `core/engine-client.ts`. It decided that
an opaque identifier in a naming scheme (`thr_6qqea3q6mz-1`, a UUID, a git
hash) is not a credential. It is now an `[[allowlists]]` entry in this config,
scoped to `generic-*`.

Why it moved: the engine already expresses this (`filter`, `allowlists`) and its
own `generic-api-key` carries a ~2000-entry stopword filter of the same kind.
Two lists in two languages drift, and only one of them was in the repo. The
TypeScript version also had to be tested by hand-constructing a finding; the
config version is tested by scanning a payload, which is what actually happens
in production.

Why it could not all move: `generic-*` is not a synonym for "ignore". Both
`generic-password` and `generic-credential-uri` are low-confidence rules that
catch real leaks, so a blanket `confidence !== "low"` filter dropped them — the
suite caught it. The decision therefore belongs to the engine's rules, each of
which knows what its own low confidence means, not to a caller filtering on it.

## Validation: on at commit, off per call

The engine has 218 rules that can ask the provider whether a finding is live
(`ValidationStatus`: `valid`, `revoked`, …). The answer is the most actionable
thing you can be told — "revoked" means it was exposed and already rotated,
"valid" means act now. The field is read straight from the engine's JSON report.

It is enabled **only in `hooks/pre-commit`**, because it makes network requests.
Measured on this host: a 14 KB payload went 0.05s → 0.29s with `--validation`.
A scanner that ran on every tool call should not contact eight third parties each
time; a commit is one run, in front of a human, where that cost buys a verdict.
Since 1.0.0 the commit is the only run there is.

The hook bounds the call at 20s and falls back to the same scan **without**
validation if it times out. Losing the verdict is acceptable; losing the gate,
or hanging a commit, is not.

## Changing this file

1. Edit `config/betterleaks.toml` **in the repo**. The installed copy is
   disposable and is overwritten.
2. `scripts/install-engine-config.sh` — validates with the engine before it
   reports success.
3. `python3 scripts/verify-engine.py` — includes config drift (check 7) and the
   two-sided behaviour test (check 8).
4. `npm test` — the TypeScript suite asserts redaction end to end.
5. Bumping the engine version is a rules change: re-measure every `lg-*` before
   keeping it. A rule that the new engine covers is a rule to delete.
