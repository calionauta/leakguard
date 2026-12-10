# betterleaks engine — installation and update policy

The git commit gate — and, since 1.0.0, only the gate — delegates detection to
the **same** betterleaks binary. Without it, only path guards and the judgement
layers work; credential detection is off.

So the engine must always be present, and the install must say so before it
happens rather than blocking a commit later.

## The one rule

**Consent to install, notification to update.**

| situation | behaviour |
|---|---|
| engine missing | ask once, explicitly, then install on yes |
| engine present, a newer release exists | report it; never install |
| engine present, at the pinned version | say nothing |

The asymmetry is deliberate and it is not laziness. Installing a missing
dependency is a *new capability* — you say yes once, you know what you agreed
to. Silently upgrading a **secret scanner** is a change to the thing doing the
judging: its rules are compiled into the binary, so a version bump *is* a rules
change, and a scanner that swaps its own detection logic is unreviewable.

## Why not auto-update, when everyone else does

Endpoint antivirus auto-updates signatures because a signature is a *fact about
malware*, and being a day late is strictly worse. A scanner's rules are also
facts — but its **false positives** are not. Every false positive in this
project's history came from a rule change, not from a rule that was too old:

- a bare hex digest matched npm `integrity` fields and provenance files
- `Authorization:` matched the header *name* in documentation
- `ssh` and `export` matched ordinary prose in a heredoc

An auto-updating scanner delivers those to you unreviewed, mid-session, with no
record of what changed. Pinning and reporting inverts that: you find out, you
decide, and a regression is attributable to a version you chose.

The industry consensus points the same way — TruffleHog made its version check
opt-in after users objected to opt-out telemetry; CI guidance for security
scanners is to pin exact versions and explain rescans, because silent rule
updates make two runs of the same commit disagree.

## How the human finds out

Nothing depends on the model, because there is no model-side surface left: the
runtime hosts that used to report a degraded engine at `session_start` and inject
a line at `before_agent_start` were removed in 1.0.0.

| surface | when | what |
|---|---|---|
| git hook | every commit | fail-closed — no engine, no commit |
| `scripts/check-installs.sh` | when run | hook, engine and policy, per host |
| `scripts/verify-engine.py` | when run | nine checks, including drift and behaviour |

The consequence to internalise: a missing engine is no longer a quietly weaker
guard, it is a wall on the next commit. That is louder than a warning and it
arrives later, which is why `check-installs.sh --remote` belongs in the routine
after any host is rebuilt.

## Concretely

```sh
~/.bin/betterleaks-update --check   # installed vs latest; changes nothing
~/.bin/betterleaks-update           # install or update, checksum-verified
~/.bin/betterleaks-update --version 1.9.0   # pin or roll back
```

The installed version is recorded in `~/.config/betterleaks/VERSION`. Drift is
computed from that file, so it survives a shell restart and is visible to every
consumer independently.

Checksums come from the release's `checksums.txt`; a mismatch refuses the
install. The new binary is smoke-tested (`--version`) *before* replacing the
working one, so a broken download cannot take the git hook down with it.

## Where the install is offered

- **`scripts/ensure-engine.sh`** (npm `ensure-engine`) — checks for the engine
  and, in an interactive terminal, asks whether to install it. In CI (`CI` set, or
  no TTY) it never prompts and never downloads; it prints the command and exits 0,
  so an install in a pipeline cannot hang. It is a one-time offer, not a runtime
  monitor.
- **Nowhere else.** There is no session-start hook to notice the engine is gone
  mid-task, by design: the gate stops the commit, and that is the whole signal.
