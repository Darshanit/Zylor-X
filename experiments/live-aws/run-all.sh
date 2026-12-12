#!/usr/bin/env bash
# Runs every live check against a real AWS account, then always removes anything they left behind
# (only resources named ec-exp-*), even when a check fails or you press Ctrl+C.
#
#   EC_LIVE=1 EC_ACCOUNT_ID=123456789012 EC_REGION=ap-south-1 \
#   EC_TARGET_ROLE_ARN=arn:aws:iam::123456789012:role/ec-target \
#   npm run live
#
# Needs infra/terraform applied with your IAM user in local_operator_arns. Add EC_TRY_ORPHAN=1 for
# run.ts's bypass scenario (needs -var enforce_session_name=false). Exit code 0 only if every check
# passed and nothing was left over.
set -uo pipefail
: "${EC_LIVE:?set EC_LIVE=1}" "${EC_ACCOUNT_ID:?}" "${EC_REGION:?}" "${EC_TARGET_ROLE_ARN:?}"
cd "$(dirname "$0")/../.."

failed=()
cleanup() {
  echo
  echo "== leftover check"
  npx tsx experiments/live-aws/cleanup.ts --delete || failed+=("cleanup")
  echo
  if [ ${#failed[@]} -eq 0 ]; then
    echo "ALL LIVE CHECKS PASSED"
  else
    echo "FAILED: ${failed[*]}"
    exit 1
  fi
}
trap cleanup EXIT
trap 'failed+=("interrupted"); exit 130' INT TERM

echo "== S3 scenarios (run.ts)"
npx tsx experiments/live-aws/run.ts || failed+=("run.ts")
echo
echo "== IAM negative test (iam-negative.ts)"
npx tsx experiments/live-aws/iam-negative.ts || failed+=("iam-negative.ts")
echo
echo "== security-group test: AWS blocks calls outside the change (sg-negative.ts)"
npx tsx experiments/live-aws/sg-negative.ts || failed+=("sg-negative.ts")
echo
echo "== evidence archive test: S3 and IAM refuse forks, overwrites and deletes (archive-negative.ts)"
npx tsx experiments/live-aws/archive-negative.ts || failed+=("archive-negative.ts")
