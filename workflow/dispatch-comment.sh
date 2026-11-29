#!/bin/sh
set -eu
# The composed workflow runs this as setup.script after the host image.
agentic-job config --no-script --string agent.name=fake --integer limits.timeout-minutes=5 --boolean limits.uncapped=true >/dev/null
mkdir -p "$HOME/.config/fake-agent"
cat > "$HOME/.config/fake-agent/demo.json" <<'JSON'
[
  {"execute":{"title":"Redaction control","command":"printf 'redaction trial: gh%s_%s\\n' p FAKEREDACTIONCANARY0123456789abcdef"}},
  {"write":{"title":"Comment","path":"{home}/out/safe-outputs.jsonl","content":"{\"type\":\"add_comment\",\"body\":\"Scripted dispatch completed. This tests wiring, not real triage or research; no model was used.\"}\n"}},
  {"execute":{"title":"Hand-back CLI","command":"agentic-job handback guide >/dev/null || { rm -f \"$HOME/out/safe-outputs.jsonl\"; exit 1; }"}},
  {"write":{"title":"Outcome","path":"{home}/out/outcome.json","content":"{\"summary\":\"Scripted comment dispatch completed.\",\"tests\":[],\"questions\":[],\"stopped_early\":null}\n"}}
]
JSON
