# Start with [README.md](README.md)

Follow the [contributor guide](docs/contributing.md) for design constraints,
security boundaries and check prerequisites. Run the narrow check first, then
**`just fmt` and `just check`** before hand-back. The [Justfile](Justfile) has
the commands. Never run destructive host setup or privileged host tests in an
existing sandbox. Keep status in issues, not documentation.

## Hand-back

Leave the working tree uncommitted and request forge writes through
[safe outputs](docs/safe-outputs.md#what-the-agent-does). Follow the run brief's
protected paths and output limits. Record exact check commands, exit statuses
and what was not verified.
