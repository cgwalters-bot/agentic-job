// opencode 2.x's plugin for a run without a listening session, which
// ends when the agent's turn does: no later turn would tell the model how
// a background command ended (`agent::OPENCODE_FOREGROUND_FILE`).
//
// 2.6.4's shell tool moves a foreground command to the background once
// its timeout passes (2 minutes by default, 10 at most), and takes
// `background: true` (packages/core/src/tool/plugin/shell.ts); neither
// has a setting. A final timeout of 0 makes the call wait until the
// command exits, or the run's own timeout ends it, and a call that asks
// for the background fails with what to do instead.
export default {
  id: "agentic-job-foreground",
  setup: async (ctx) => {
    await ctx.tool.hook("execute.before", (event) => {
      if (event.tool === "shell" && event.input?.background === true) {
        throw new Error(
          "Background commands are off: this run ends with your turn, and no later turn would " +
            "report how they ended. Run the command in the foreground and wait for it; it has no " +
            "timeout but the run's. Start a server that must outlive the call yourself " +
            "(nohup COMMAND >LOG 2>&1 &).",
        );
      }
    });
    await ctx.shell.hook("create.before", (event) => {
      event.timeout = 0;
    });
  },
};
