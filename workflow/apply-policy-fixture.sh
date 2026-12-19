# Stage the checked policy and handler config in the test's scratch directory.
set -euo pipefail
printf '%s\n' 'hosts = ["github.com"]' 'repos = ["owner/repo"]' 'bases = ["main"]' \
    'max_outputs = 1' '[github.outputs]' \
    'create_pull_request = { max = 1, ready_when_complete = true }' > bounds.toml
./apply-binary/agentic-job policy --allow bounds.toml --repo owner/repo \
    --clone-url https://github.com/owner/repo --base main --kind branch \
    --outputs create_pull_request --max-outputs max > policy.json
jq '.safe_outputs' policy.json > config.json
