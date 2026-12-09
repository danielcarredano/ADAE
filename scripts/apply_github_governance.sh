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
main_changed=false
tag_changed=false
signoff_before=""
immutable_before=""
apply_complete=false
local_lock_dir=""
local_lock_owner=""
lock_acquired=false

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

ruleset_matches_policy() {
  local id="$1" policy_path="$2" current expected actual
  current="$(gh api "repos/${repo}/rulesets/${id}")" || return 2
  expected="$(jq -S '{name, target, enforcement, conditions, rules, bypass_actors}' "$policy_path")" || return 2
  actual="$(jq -S '{name, target, enforcement, conditions, rules, bypass_actors}' <<<"$current")" || return 2
  [[ "$actual" == "$expected" ]]
}

rollback() {
  local cause="$1" failed=0
  set +e
  echo "Governance activation failed (exit ${cause}); attempting conflict-aware ruleset recovery" >&2

  if [[ "$main_changed" == true ]]; then
    if [[ -n "$main_before_id" ]]; then
      if ruleset_matches_policy "$main_before_id" .github/rulesets/main-branch.json; then
        gh api --method PUT "repos/${repo}/rulesets/${main_before_id}" --input "${backup_dir}/main.json" >/dev/null || failed=1
      else
        echo "Main ruleset changed since this activation; refusing to overwrite the newer policy" >&2
        failed=1
      fi
    elif [[ -n "$main_applied_id" ]]; then
      if ruleset_matches_policy "$main_applied_id" .github/rulesets/main-branch.json; then
        gh api --method DELETE "repos/${repo}/rulesets/${main_applied_id}" >/dev/null || failed=1
      else
        echo "Created main ruleset no longer matches this activation; refusing to delete it" >&2
        failed=1
      fi
    else
      echo "Could not identify the main ruleset created by this run; leaving it untouched" >&2
      failed=1
    fi
  fi
  if [[ "$tag_changed" == true ]]; then
    if [[ -n "$tag_before_id" ]]; then
      if ruleset_matches_policy "$tag_before_id" .github/rulesets/release-tags.json; then
        gh api --method PUT "repos/${repo}/rulesets/${tag_before_id}" --input "${backup_dir}/tags.json" >/dev/null || failed=1
      else
        echo "Release-tag ruleset changed since this activation; refusing to overwrite the newer policy" >&2
        failed=1
      fi
    elif [[ -n "$tag_applied_id" ]]; then
      if ruleset_matches_policy "$tag_applied_id" .github/rulesets/release-tags.json; then
        gh api --method DELETE "repos/${repo}/rulesets/${tag_applied_id}" >/dev/null || failed=1
      else
        echo "Created release-tag ruleset no longer matches this activation; refusing to delete it" >&2
        failed=1
      fi
    else
      echo "Could not identify the release-tag ruleset created by this run; leaving it untouched" >&2
      failed=1
    fi
  fi
  # Web commit sign-off and immutable releases are security-strengthening
  # controls. Never compensate by disabling them: another administrator may
  # have enabled them independently while this activation was running.
  echo "Repository-level web sign-off and immutable-release settings are not automatically reverted; verify their current state manually" >&2

  if [[ "$failed" == 0 ]]; then
    echo "Ruleset recovery completed without overwriting a conflicting policy" >&2
    return 0
  fi
  echo "RULESET RECOVERY INCOMPLETE: inspect repository rulesets, web sign-off and immutable-release settings before further changes" >&2
  return 1
}

finish() {
  local rc=$? rollback_rc=0
  trap - EXIT
  if [[ "$rc" -ne 0 && "$apply_complete" != true ]]; then
    rollback "$rc" || rollback_rc=$?
  fi
  if [[ "$rc" -ne 0 ]]; then
    echo "Recovery snapshot retained at: ${backup_dir}" >&2
    echo "Repository-level security controls are intentionally not rolled back; verify them before retrying" >&2
  elif [[ "$rollback_rc" -eq 0 ]]; then
    rm -rf "$backup_dir"
  else
    echo "Recovery snapshot retained at: ${backup_dir}" >&2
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

# Record the intended ruleset policy before each write so failure recovery can
# compare the live policy with this run before restoring its saved snapshot.
main_changed=true
if [[ -n "$main_before_id" ]]; then
  gh api --method PUT "repos/${repo}/rulesets/${main_before_id}" --input .github/rulesets/main-branch.json >/dev/null
  main_applied_id="$main_before_id"
else
  main_response="$(gh api --method POST "repos/${repo}/rulesets" --input .github/rulesets/main-branch.json)"
  main_applied_id="$(jq -er '.id' <<<"$main_response")"
fi

tag_changed=true
if [[ -n "$tag_before_id" ]]; then
  gh api --method PUT "repos/${repo}/rulesets/${tag_before_id}" --input .github/rulesets/release-tags.json >/dev/null
  tag_applied_id="$tag_before_id"
else
  tag_response="$(gh api --method POST "repos/${repo}/rulesets" --input .github/rulesets/release-tags.json)"
  tag_applied_id="$(jq -er '.id' <<<"$tag_response")"
fi

# These are monotonic security controls for this workflow. If a later write
# fails, leave them enabled rather than risking reversal of another admin's change.
if [[ "$signoff_before" != true ]]; then
  gh api --method PATCH "repos/${repo}" -F web_commit_signoff_required=true >/dev/null
fi
if [[ "$immutable_before" != true ]]; then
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
