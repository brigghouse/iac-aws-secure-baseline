#!/usr/bin/env bash
# Render `terraform show -json` of a real plan for one environment without an
# AWS account. Usage: scripts/plan-json.sh environments/dev out/dev.plan.json
set -euo pipefail

env_dir="$1"
out="$(realpath -m "$2")"
here="$(cd "$(dirname "$0")" && pwd)"

mkdir -p "$(dirname "$out")"

python3 "$here/sts_stub.py" 8099 &
stub_pid=$!
override="$env_dir/zz_stub_override.tf"
cleanup() {
  kill "$stub_pid" 2>/dev/null || true
  rm -f "$override" "$env_dir/stub.tfplan"
}
trap cleanup EXIT

cp "$here/stub-provider.override.hcl" "$override"

# Throwaway credentials: the stub ignores signatures.
export AWS_ACCESS_KEY_ID=stub AWS_SECRET_ACCESS_KEY=stub AWS_SESSION_TOKEN=stub
unset AWS_PROFILE

sleep 1
terraform -chdir="$env_dir" init -backend=false -input=false >/dev/null
terraform -chdir="$env_dir" plan -input=false -lock=false -refresh=false -out=stub.tfplan >/dev/null
terraform -chdir="$env_dir" show -json stub.tfplan >"$out"
echo "wrote $out"
