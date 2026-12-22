"""Run the production upload steps on the CLI test's outputs, on Actions."""

from pathlib import Path
import sys

import yaml


class NoAliasesDumper(yaml.SafeDumper):
    # The Actions runner does not support YAML anchors or aliases.
    def ignore_aliases(self, data):
        return True


root = Path(sys.argv[1])
routes = ("unflagged", "encrypted", "withheld")
receipt = f"1:1:{'0' * 64}"
registration = '{"result":"failure"}'
if len(sys.argv) == 3:
    # Compare downloaded bytes, not the YAML spelling of an upload condition.
    downloaded = Path(sys.argv[2])
    prefix = f"finding-{root.name}-"
    expected = {
        f"{prefix}unflagged-agent-run/condensed.log": b"fixture log",
        f"{prefix}unflagged-agent-transcript/transcript.tar.zst": b"fixture transcript",
        f"{prefix}unflagged-safe-outputs/proposal": b"fixture hand-back",
        f"{prefix}unflagged-registration-failure-{root.name}/summary.json": registration.encode(),
        f"{prefix}encrypted-protected-run/run.tar.gpg": (root / "encrypted/out/run.tar.gpg").read_bytes(),
    }
    actual = {str(p.relative_to(downloaded)): p.read_bytes() for p in downloaded.rglob("*") if p.is_file()}
    if actual != expected:
        sys.exit(f"Unexpected upload contents: got {sorted(actual)}, expected {sorted(expected)}")
    for route in routes:
        marker = root / route / "evidence-uploaded"
        if route == "unflagged":
            if not marker.is_file() or marker.read_text() != receipt:
                sys.exit("The unflagged evidence worker did not receive the fixture receipt")
        elif marker.exists():
            sys.exit(f"The evidence worker ran on the {route} route")
    sys.exit(0)

# The upload boundary starts after the visibility recheck. Replay the run
# step's disposition; leave the predicates and upload actions to Actions.
action = yaml.safe_load(Path("run/action.yml").read_text())
steps = action["runs"]["steps"]
start = next(i for i, s in enumerate(steps) if s.get("name") == "Check again that the repositories are public") + 1
env = {"JOB_DIR": "${{ inputs.job-dir }}"}
action["runs"]["steps"] = [
    {"id": "settings", "shell": "bash", "env": env,
     "run": 'cat "$JOB_DIR/settings" >> "$GITHUB_OUTPUT"'},
    {"id": "run", "shell": "bash", "env": env,
     "run": 'cat "$JOB_DIR/step-output" >> "$GITHUB_OUTPUT"'},
    *steps[start:],
]
del action["outputs"]
fixture = Path("finding-upload-action")
fixture.mkdir()
(fixture / "action.yml").write_text(yaml.dump(action, Dumper=NoAliasesDumper))

for route in routes:
    job = root / route
    (job / "settings").write_text(f"artifact_prefix=finding-{root.name}-{route}-\nupload_evidence=true\n")
    with (job / "step-output").open("a") as outputs:
        outputs.write(f"registration-summary=true\nevidence-receipt={receipt}\n")
    # Record invocation even when the production step tolerates worker failure.
    worker = job / "agentic-job"
    worker.write_text('#!/bin/bash\nprintf %s "$5" > "${3%/out}/evidence-uploaded"\n')
    worker.chmod(0o755)
    # Even the withheld fixture has plaintext at every ordinary upload path.
    for name, contents in [("run/condensed.log", "fixture log"), ("transcript.tar.zst", "fixture transcript"),
                           ("safe-outputs/proposal", "fixture hand-back"),
                           ("work/staging/run/summary.json", registration)]:
        path = job / "out" / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(contents)
