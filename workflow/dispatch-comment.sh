#!/bin/sh
set -eu
mkdir -p "$HOME/.config/fake-agent"
# The comment stands only if the agent's `agentic-job` is the full CLI
# its brief names, not the secure-host image's binary by that name.
cat > "$HOME/.config/fake-agent/demo.json" <<'JSON'
[
  {"execute":{"title":"Redaction control","command":"printf 'redaction trial: gh%s_%s\\n' p FAKEREDACTIONCANARY0123456789abcdef"}},
  {"write":{"title":"Comment","path":"{home}/out/safe-outputs.jsonl","content":"{\"type\":\"add_comment\",\"body\":\"Scripted dispatch completed. This tests wiring, not real triage or research; no model was used.\"}\n"}},
  {"execute":{"title":"Hand-back CLI","command":"agentic-job handback guide >/dev/null || { rm -f \"$HOME/out/safe-outputs.jsonl\"; exit 1; }"}},
  {"write":{"title":"Outcome","path":"{home}/out/outcome.json","content":"{\"summary\":\"Scripted comment dispatch completed.\",\"tests\":[],\"questions\":[],\"stopped_early\":null}\n"}}
]
JSON
