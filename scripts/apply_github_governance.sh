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
signoff_changed=false
immutable_changed=false
apply_complete=false
lock_ref="refs/heads/adae-governance-activation-lock"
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
  local cause="$1" failed=0 immutable_now
  set +e
  echo "Governance activation failed (exit ${cause}); restoring prior repository settings" >&2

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
  if [[ "$signoff_changed" == true ]]; then
    gh api --method PATCH "repos/${repo}" -F "web_commit_signoff_required=${signoff_before}" >/dev/null || failed=1
  fi
  if [[ "$immutable_changed" == true ]]; then
    if immutable_now="$(gh api "repos/${repo}/immutable-releases" --jq '.enabled' 2>/dev/null)"; then
      if [[ "$immutable_now" != "$immutable_before" ]]; then
        if [[ "$immutable_before" == true ]]; then
          gh api --method PUT "repos/${repo}/immutable-releases" >/dev/null || failed=1
        else
          gh api --method DELETE "repos/${repo}/immutable-releases" >/dev/null || failed=1
        fi
      fi
    else
      echo "Could not read immutable-release state; leaving it unchanged" >&2
      failed=1
    fi
  fi

  if [[ "$failed" == 0 ]]; then
    echo "Rollback completed; the pre-activation settings were restored" >&2
    return 0
  fi
  echo "ROLLBACK INCOMPLETE: inspect repository rulesets, web sign-off and immutable-release settings before further changes" >&2
  return 1
}

finish() {
  local rc=$? rollback_rc=0
  trap - EXIT
  if [[ "$rc" -ne 0 && "$apply_complete" != true ]]; then
    rollback "$rc" || rollback_rc=$?
  fi
  if [[ "$rollback_rc" -eq 0 ]]; then
    rm -rf "$backup_dir"
  else
    echo "Recovery snapshot retained at: ${backup_dir}" >&2
  fi
  if [[ "$lock_acquired" == true ]]; then
    if gh api --method DELETE "repos/${repo}/git/refs/heads/adae-governance-activation-lock" >/dev/null; then
      lock_acquired=false
    else
      echo "Could not release governance activation lock; inspect and remove ${lock_ref} only after confirming no activation is running" >&2
      rc=1
    fi
  fi
  exit "$rc"
}
trap finish EXIT

# Atomically serialize activations. A stale lock after process/host failure is
# deliberately fail-closed and requires an administrator to inspect before removal.
lock_sha="$(git rev-parse HEAD)"
if gh api --method POST "repos/${repo}/git/refs" -f "ref=${lock_ref}" -f "sha=${lock_sha}" >/dev/null; then
  lock_acquired=true
else
  echo "Could not acquire ${lock_ref}; another activation may be running or a stale lock needs administrator inspection" >&2
  exit 1
fi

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

# Apply each control while recording that rollback is required before issuing
# the request, so an ambiguous transport failure cannot leave an untracked write.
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

signoff_changed=true
gh api --method PATCH "repos/${repo}" -F web_commit_signoff_required=true >/dev/null
immutable_changed=true
gh api --method PUT "repos/${repo}/immutable-releases" >/dev/null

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
