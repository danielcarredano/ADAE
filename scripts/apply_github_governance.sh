#!/usr/bin/env bash
set -euo pipefail

# Apply only after this hardening PR is merged to main. Requires gh authenticated
# as a repository administrator. No token is read from files or command arguments.
repo="shshhsdans-alt/ADAE"

for tool in gh jq; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    echo "$tool is required" >&2
    exit 1
  fi
done
if [[ "$(git branch --show-current)" != "main" ]]; then
  echo "Run this script from an up-to-date main checkout after the hardening PR is merged" >&2
  exit 1
fi
if [[ -n "$(git status --porcelain)" ]]; then
  echo "Refusing to apply repository settings from a dirty worktree" >&2
  exit 1
fi
git fetch origin main --quiet
if [[ "$(git rev-parse HEAD)" != "$(git rev-parse origin/main)" ]]; then
  echo "Refresh main so it exactly matches origin/main before applying settings" >&2
  exit 1
fi
gh auth status >/dev/null
is_admin="$(gh api "repos/${repo}" --jq '.permissions.admin // false')"
if [[ "$is_admin" != "true" ]]; then
  echo "The authenticated GitHub account needs repository admin access" >&2
  exit 1
fi

backup_dir="$(mktemp -d)"
main_before_id=""
legacy_before_id=""
tag_before_id=""
main_applied_id=""
tag_applied_id=""
signoff_before=""
immutable_before=""
apply_complete=false
remote_write_started=false
local_lock_dir=""
local_lock_owner=""
lock_acquired=false

record_activation_step() {
  printf '%s\n' "$1" >>"${backup_dir}/activation-journal.txt"
}

unique_ruleset_id() {
  local listing="$1" name="$2" count
  count="$(jq -r --arg name "$name" '[.[] | select(.name == $name)] | length' <<<"$listing")"
  if [[ "$count" -gt 1 ]]; then
    echo "Multiple rulesets named ${name}; refusing an ambiguous update" >&2
    return 1
  fi
  jq -r --arg name "$name" '[.[] | select(.name == $name)] | if length == 1 then .[0].id else empty end' <<<"$listing"
}

snapshot_ruleset() {
  local id="$1" path="$2"
  gh api "repos/${repo}/rulesets/${id}" | jq 'del(.id, .node_id, .source_type, .source)' >"$path"
}

finish() {
  local rc=$?
  trap - EXIT
  if [[ "$apply_complete" == true ]]; then
    rm -rf "$backup_dir"
  elif [[ "$rc" -ne 0 && "$remote_write_started" == true ]]; then
    echo "GOVERNANCE ACTIVATION INCOMPLETE: GitHub may have accepted a subset of the requested writes" >&2
    echo "No automatic remote rollback was attempted; a read-then-restore sequence could overwrite a concurrent administrator change" >&2
    echo "Known main ruleset id: ${main_applied_id:-not confirmed; inspect by name}" >&2
    echo "Known release-tag ruleset id: ${tag_applied_id:-not confirmed; inspect by name}" >&2
    echo "Recovery snapshot and activation journal retained at: ${backup_dir}" >&2
  elif [[ "$rc" -ne 0 ]]; then
    echo "Governance preflight failed before any remote write; recovery snapshot retained at: ${backup_dir}" >&2
  else
    echo "Governance script exited before verified completion; retaining recovery snapshot at: ${backup_dir}" >&2
    rc=1
  fi
  if [[ "$lock_acquired" == true ]]; then
    local current_lock_owner
    current_lock_owner="$(cat "${local_lock_dir}/owner" 2>/dev/null || true)"
    if [[ "$current_lock_owner" == "$local_lock_owner" ]]; then
      rm -f "${local_lock_dir}/owner"
      rmdir "$local_lock_dir" || { echo "Could not remove local governance lock ${local_lock_dir}" >&2; rc=1; }
    else
      echo "Local governance lock ownership changed; leaving ${local_lock_dir} untouched" >&2
      rc=1
    fi
  fi
  exit "$rc"
}
trap finish EXIT

# Serialize invocations sharing this Git checkout without creating a remotely
# mutable branch ref. This is a local guard only: run this one-time administrative
# migration from one checkout/operator and coordinate with other repository admins.
git_common_dir="$(git rev-parse --git-common-dir)"
if [[ "$git_common_dir" != /* ]]; then
  git_common_dir="$(cd "$git_common_dir" && pwd)"
fi
local_lock_dir="${git_common_dir}/adae-governance-activation.lock"
local_lock_owner="${BASHPID:-$$}:$(date +%s):${RANDOM}${RANDOM}:$(git rev-parse HEAD)"
if ! mkdir "$local_lock_dir" 2>/dev/null; then
  echo "Another governance activation may be running in this checkout, or a stale local lock needs inspection: ${local_lock_dir}" >&2
  exit 1
fi
lock_acquired=true
printf '%s\n' "$local_lock_owner" >"${local_lock_dir}/owner"

# Validate policy inputs and snapshot all settings before the first write.
jq -e '.name == "ADAE Main Governance" and .target == "branch" and (.rules | length > 0)' .github/rulesets/main-branch.json >/dev/null
jq -e '.name == "ADAE Release Tags" and .target == "tag" and (.rules | length > 0)' .github/rulesets/release-tags.json >/dev/null
listing="$(gh api "repos/${repo}/rulesets?per_page=100")"
main_before_id="$(unique_ruleset_id "$listing" "ADAE Main Governance")"
legacy_before_id="$(unique_ruleset_id "$listing" "ADAEe")"
tag_before_id="$(unique_ruleset_id "$listing" "ADAE Release Tags")"
if [[ -n "$main_before_id" && -n "$legacy_before_id" ]]; then
  echo "Both ADAE Main Governance and legacy ADAEe exist; reconcile them manually before applying settings" >&2
  exit 1
fi
if [[ -n "$main_before_id" ]]; then
  snapshot_ruleset "$main_before_id" "${backup_dir}/main.json"
elif [[ -n "$legacy_before_id" ]]; then
  main_before_id="$legacy_before_id"
  snapshot_ruleset "$main_before_id" "${backup_dir}/main.json"
fi
if [[ -n "$tag_before_id" ]]; then
  snapshot_ruleset "$tag_before_id" "${backup_dir}/tags.json"
fi

repo_settings="$(gh api "repos/${repo}")"
printf '%s\n' "$repo_settings" >"${backup_dir}/repository-settings.json"
signoff_before="$(jq -r '.web_commit_signoff_required // false' <<<"$repo_settings")"
if gh api "repos/${repo}/immutable-releases" --jq '.enabled' >"${backup_dir}/immutable" 2>"${backup_dir}/immutable.err"; then
  immutable_before="$(cat "${backup_dir}/immutable")"
else
  if grep -q 'HTTP 404' "${backup_dir}/immutable.err"; then
    immutable_before=false
  else
    cat "${backup_dir}/immutable.err" >&2
    exit 1
  fi
fi

# Keep a write-ahead journal so an administrator can reconcile partial
# activation without depending on an unsafe automated restore operation.
record_activation_step "preflight snapshots complete"
if [[ -n "$main_before_id" ]]; then
  main_applied_id="$main_before_id"
  record_activation_step "main ruleset update attempted: id=${main_applied_id}"
  remote_write_started=true
  gh api --method PUT "repos/${repo}/rulesets/${main_before_id}" --input .github/rulesets/main-branch.json >/dev/null
else
  record_activation_step "main ruleset creation attempted: name=ADAE Main Governance"
  remote_write_started=true
  main_response="$(gh api --method POST "repos/${repo}/rulesets" --input .github/rulesets/main-branch.json)"
  main_applied_id="$(jq -er '.id' <<<"$main_response")"
  record_activation_step "main ruleset creation response: id=${main_applied_id}"
fi

if [[ -n "$tag_before_id" ]]; then
  tag_applied_id="$tag_before_id"
  record_activation_step "release-tag ruleset update attempted: id=${tag_applied_id}"
  remote_write_started=true
  gh api --method PUT "repos/${repo}/rulesets/${tag_before_id}" --input .github/rulesets/release-tags.json >/dev/null
else
  record_activation_step "release-tag ruleset creation attempted: name=ADAE Release Tags"
  remote_write_started=true
  tag_response="$(gh api --method POST "repos/${repo}/rulesets" --input .github/rulesets/release-tags.json)"
  tag_applied_id="$(jq -er '.id' <<<"$tag_response")"
  record_activation_step "release-tag ruleset creation response: id=${tag_applied_id}"
fi

# These are monotonic security controls for this workflow. Never disable them
# automatically on a later failure; an administrator may have changed them too.
if [[ "$signoff_before" != true ]]; then
  record_activation_step "web commit sign-off enable attempted"
  remote_write_started=true
  gh api --method PATCH "repos/${repo}" -F web_commit_signoff_required=true >/dev/null
fi
if [[ "$immutable_before" != true ]]; then
  record_activation_step "immutable-release enable attempted"
  remote_write_started=true
  gh api --method PUT "repos/${repo}/immutable-releases" >/dev/null
fi

# The ruleset collection endpoint is only a summary and omits each ruleset's
# rules. Resolve exact IDs, then verify the complete objects from detail endpoints.
rulesets="$(gh api "repos/${repo}/rulesets?per_page=100")"
main_id="$(unique_ruleset_id "$rulesets" "ADAE Main Governance")"
tag_id="$(unique_ruleset_id "$rulesets" "ADAE Release Tags")"
if [[ -z "$main_id" || -z "$tag_id" ]] || jq -e 'any(.[]; .name == "ADAEe")' <<<"$rulesets" >/dev/null; then
  echo "Expected exactly one new main and release-tag ruleset, with no legacy ADAEe ruleset" >&2
  exit 1
fi
main_ruleset="$(gh api "repos/${repo}/rulesets/${main_id}")"
tag_ruleset="$(gh api "repos/${repo}/rulesets/${tag_id}")"

jq -e --argjson id "$main_id" '
  .id == $id and
  .name == "ADAE Main Governance" and
  .target == "branch" and
  .enforcement == "active" and
  .conditions.ref_name.include == ["refs/heads/main"] and
  (.bypass_actors | length == 0) and
  any(.rules[]; .type == "pull_request" and .parameters.required_approving_review_count == 1 and .parameters.require_last_push_approval == true and .parameters.dismiss_stale_reviews_on_push == true and .parameters.required_review_thread_resolution == true) and
  any(.rules[]; .type == "commit_message_pattern" and (.parameters.pattern | contains("Signed-off-by"))) and
  any(.rules[]; .type == "required_status_checks" and .parameters.strict_required_status_checks_policy == true and (.parameters.required_status_checks | length > 0)) and
  any(.rules[]; .type == "code_scanning")
' <<<"$main_ruleset" >/dev/null
jq -e --argjson id "$tag_id" '
  .id == $id and
  .name == "ADAE Release Tags" and
  .target == "tag" and
  .enforcement == "active" and
  .conditions.ref_name.include == ["refs/tags/v*"] and
  (.bypass_actors | length == 0) and
  any(.rules[]; .type == "update") and
  any(.rules[]; .type == "deletion")
' <<<"$tag_ruleset" >/dev/null

gh api "repos/${repo}" --jq 'if .web_commit_signoff_required == true then "Web commit sign-off: enabled" else error("Web commit sign-off did not enable") end'
gh api "repos/${repo}/immutable-releases" --jq 'if .enabled == true then "Immutable releases: enabled" else error("Immutable releases did not enable") end'
echo "Verified: exact main/tag ruleset details, independent review, DCO, strict required checks, CodeQL, and no bypass actors"
apply_complete=true
