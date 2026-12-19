// opencode 2.x's plugin for a run without a listening session, which
// ends when the agent's turn does: no later turn would tell the model how
// a background command ended (`agent::OPENCODE_FOREGROUND_FILE`).
//
// 2.6.4's shell tool moves a foreground command to the background once
// its timeout passes (2 minutes by default, 10 at most), and takes
// `background: true` (packages/core/src/tool/plugin/shell.ts); neither
// has a setting. A final timeout of 0 makes the call wait until the
// command exits, and a call that asks for the background fails with what
// to do instead.
//
// That timeout cannot stop the command instead: for a call that may move
// to the background, the tool gives the shell service a timeout of 0
// after this hook (`$e.timeout = le ? 0 : He` in 2.6.4's bundle). So the
// command's shell runs under coreutils' timeout, which signals it at the
// run's foreground limit; the call then returns, in the foreground, with
// timeout's status, and its result starts with a line saying why (a
// process the shell started that ignores SIGTERM outlives the shell). The
// hook swaps the shell for a wrapper of the same name, which takes the
// same arguments, rather than changing the command, which opencode checks
// against its permission rules after the hook.

import { chmodSync, mkdirSync, renameSync, writeFileSync } from "node:fs";
import { basename, join } from "node:path";
import { fileURLToPath } from "node:url";

// The limit in seconds, zero for none: `agent::opencode_foreground_limit`
// writes the run's `limits.foreground-minutes` here.
const LIMIT_SECONDS = 2400;

// The shells a wrapper stands in for: those opencode runs with `-c`.
const POSIX_SHELLS = ["sh", "bash", "dash", "ksh", "zsh"];

// Where a wrapper finds the shell it stands in for.
const SHELL_VAR = "AGENTIC_JOB_FOREGROUND_SHELL";

// Grace before timeout's SIGKILL follows its SIGTERM.
const KILL_AFTER_SECONDS = 10;

const minutes = `${LIMIT_SECONDS / 60} minute${LIMIT_SECONDS === 60 ? "" : "s"}`;

// The wrapper becomes timeout, which so stays in the process group the
// shell starts in, as its leader where opencode starts it `detached`: the
// group that opencode signals to stop a call, and timeout at the limit.
// Without a timeout the command runs as it would have.
const WRAPPER = `#!/bin/sh
shell=$${SHELL_VAR}
unset ${SHELL_VAR}
command -v timeout >/dev/null 2>&1 || exec "$shell" "$@"
exec timeout -k ${KILL_AFTER_SECONDS} ${LIMIT_SECONDS} "$shell" "$@"
`;

// timeout's status when it stopped the command, and when it had to kill
// it; a command's own is told from them by how long it ran. GNU's kills
// its whole group, timeout too, which ends the call with a signal instead.
const STOPPED = [124, 137];

const STOPPED_MESSAGE =
  `agentic-job stopped this command at the run's foreground limit of ${minutes}; ` +
  "it was not moved to the background. Make it finish sooner, for example in smaller steps, " +
  "and run it again.";

// The wrappers, by the name of the shell each stands in for, written
// beside this file, each renamed into place so that no command runs one
// half written; none where they cannot be, so that commands still run in
// the foreground, without the limit.
function wrappers() {
  if (LIMIT_SECONDS <= 0) {
    return new Map();
  }
  try {
    const dir = fileURLToPath(new URL("shells/", import.meta.url));
    mkdirSync(dir, { recursive: true });
    return new Map(
      POSIX_SHELLS.map((name) => {
        const path = join(dir, name);
        const part = `${path}.${process.pid}`;
        writeFileSync(part, WRAPPER);
        chmodSync(part, 0o755);
        renameSync(part, path);
        return [name, path];
      }),
    );
  } catch (error) {
    console.error(`agentic-job: no foreground limit for shell commands: ${error}`);
    return new Map();
  }
}

export default {
  id: "agentic-job-foreground",
  setup: async (ctx) => {
    const shells = wrappers();
    await ctx.tool.hook("execute.before", (event) => {
      if (event.tool === "shell" && event.input?.background === true) {
        throw new Error(
          "Background commands are off: this run ends with your turn, and no later turn would " +
            "report how they ended. Run the command in the foreground and wait for it. " +
            "Start a server that must outlive the call yourself (nohup COMMAND >LOG 2>&1 &).",
        );
      }
    });
    await ctx.tool.hook("execute.after", (event) => {
      const output = event.status === "completed" ? event.result.output : undefined;
      if (
        event.tool === "shell" &&
        shells.size > 0 &&
        (STOPPED.includes(output?.exitCode) || typeof output?.signal === "string") &&
        output?.wallTimeSeconds >= LIMIT_SECONDS
      ) {
        event.result = {
          ...event.result,
          content: [{ type: "text", text: STOPPED_MESSAGE }, ...(event.result.content ?? [])],
        };
      }
    });
    await ctx.shell.hook("create.before", (event) => {
      event.timeout = 0;
      const wrapper = event.shell && shells.get(basename(event.shell));
      if (wrapper) {
        event.env[SHELL_VAR] = event.shell;
        event.shell = wrapper;
      }
    });
  },
};
