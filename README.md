# leakguard

**A detection policy and a commit gate.** Two things that change an outcome, and
nothing that judges an agent while it works.

| | what it is | where it runs |
|---|---|---|
| **Policy** | `config/betterleaks.toml` — 4 rules and 5 scoped allowlists on top of the engine's 467 | the scanner, and the gate |
| **Gate** | `hooks/pre-commit` — fail-closed, scans the staged diff | `~/.git-hooks/pre-commit` via `core.hooksPath` |

Detection is delegated to [**betterleaks**](https://github.com/betterleaks/betterleaks),
a single static binary with 467 rules. This project adds the variants those rules
decline to match, and the allowlists that stop them crying wolf — nothing more.

## What this is not

It is not a runtime extension. Until 1.0.0 it hooked every `bash`/`read`/`write`/
`edit` call, blocked them, and redacted secrets from tool output. That layer was
removed after measuring one real session: 182 blocked calls, 37 of them printing
only a name, a shape or a permission bit; 158 followed by another command on the
same topic; 10 turned into a helper script, two of which read a credential through
a path assembled with `chr()` at runtime. The full measurement, including four
one-line evasions that passed unblocked, is in the [CHANGELOG](./CHANGELOG.md#100---2026-12-10).

**Nothing here protects an agent session.** If an agent reads a credential, it
reads it, and the only thing that follows is the gate refusing to commit it. Do
not put this in the path of a threat model that expects a sandbox — for untrusted
code use a real one.

## Install

```sh
# 1. the engine (checksum-verified, rules compiled in)
~/.bin/betterleaks-update          # ~/bin/betterleaks-update on the Linux server

# 2. the policy
scripts/install-engine-config.sh   # config/betterleaks.toml -> ~/.config/betterleaks/

# 3. the gate
mkdir -p ~/.git-hooks
cp hooks/pre-commit ~/.git-hooks/pre-commit && chmod +x ~/.git-hooks/pre-commit
git config --global core.hooksPath ~/.git-hooks
```

Install the engine on **every host you commit from**. The gate is fail-closed: with
no engine it exits 1, so a host without it cannot commit at all — installing on one
machine does not leave another "less protected", it leaves that one blocked.

## Verify, rather than assume

```sh
python3 scripts/verify-engine.py   # 9 checks: engine runs, defaults active, all
                                   # allowlists scoped, no id override, policy in
                                   # sync, 13 behaviour fixtures, no value twice
scripts/check-installs.sh          # hook + engine + policy, this machine
scripts/check-installs.sh --remote # ... and the server over ssh
```

`verify-engine.py` is two-sided on purpose. A policy that suppresses false
positives by also suppressing real tokens is worse than no policy, so six fixtures
must stay quiet and seven must still fire — including an unpaired `AKIA…`, a
`hvs.` token shorter than the engine's floor, and `sk-ant-api03-…` without the
93-character `AA` suffix.

## The policy

`docs/config-policy.md` records why each rule exists and the measurement behind
it. The short version — the four `lg-*` rules cover, and only cover, inputs the
engine declines to match:

| rule | gap |
|---|---|
| `lg-anthropic-openai-key` | `sk-…` with no `T3BlbkFJ` marker; `sk-ant-…` without the 93-char `AA` suffix; `sk-proj-…` |
| `lg-aws-access-key-id` | the ID alone — the engine's rule wants a paired `components` secret, so an unpaired `AKIA…` matches nothing |
| `lg-hashicorp-vault-token` | `hvs.` tokens of 20–89 chars; the engine's floor is 90 |
| `lg-slack-token` | the legacy `xoxs` prefix only |

Allowlists are scoped with `targetRules` so they silence only these thin rules. A
path allowlist applies to every rule unless scoped, and before scoping a real
credential in `docs/`, `testdata/`, `vendor/` or a `*.test.ts` file was invisible.

**Do not add a rule to fix a false positive.** Every false positive that used to be
answered with a new pattern is now answered by not scanning for it: `.pub` is
public, `chmod 600` tightens, `.example` is a template, `--exclude` subtracts.
Three rules were deleted in 0.13.9 and a fourth in 1.0.0 for the same reason —
each was a second finding on a value the engine had already reported.

## The gate

`hooks/README.md` has the details and a throwaway-repo recipe for proving it
blocks. Three checks live in the hook rather than in the policy, each because the
engine cannot express it: a `.env` file with no credential still gets refused, a
missing engine fails closed, and a global `core.hooksPath` would otherwise shadow
every repo's own hooks.

## Mirrored elsewhere

`server-blueprint` owns the supply-chain side — the pinned `betterleaks-VERSION`,
the platform-detecting updater, and the skill/docs that install it on both hosts.
The policy deliberately is not mirrored there: this repository is its source, and
`install-engine-config.sh --check` reports drift in either direction.

> An independent continuation of `@raquezha/noleaks`' ideas, not an official fork.
> MIT licence, attribution kept.
