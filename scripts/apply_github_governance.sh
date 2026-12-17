#!/usr/bin/env bash
set -euo pipefail

# Apply only after this hardening PR is merged to main. Requires gh authenticated
# as a repository administrator. No token is read from files or command arguments.
repo="danielcarredano/ADAE"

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

# Native required approvals count only reviewers with repository write access.
# GitHub's standard organization roles also couple these capabilities: Write,
# Maintain, and Admin can approve required reviews and create/edit releases;
# Read, Triage, and Moderate cannot approve required reviews. Enterprise Cloud
# custom repository roles inherit one of those roles and do not expose approval
# as a separate add-on permission. Moving this repo to an organization alone
# therefore does not remove the trade-off. Require exactly one explicitly
# designated, trusted, non-owner Write reviewer; deny all other non-owner
# writers and every non-owner admin/maintain role. The reviewer can still
# publish a Release from an existing tag, so this residual privilege must be
# knowingly accepted by the owner. Strict publisher separation needs a
# separately designed review/approval architecture.
independent_reviewer="$(printenv ADAE_INDEPENDENT_REVIEWER_LOGIN || true)"
if [[ ! "$independent_reviewer" =~ ^[A-Za-z0-9-]{1,39}$ || "$independent_reviewer" == "danielcarredano" ]]; then
  echo "Set ADAE_INDEPENDENT_REVIEWER_LOGIN to the designated independent GitHub reviewer (not the repository owner)" >&2
  exit 1
fi
collaborators="$(gh api "repos/danielcarredano/ADAE/collaborators?affiliation=all&per_page=100")"
collaborator_count="$(jq 'length' <<<"$collaborators")"
if [[ "$collaborator_count" -ge 100 ]]; then
  echo "More than 99 collaborators were returned; refusing an incomplete reviewer/release-operator audit" >&2
  exit 1
fi
reviewer_count="$(jq --arg login "$independent_reviewer" '[.[] | select(.login == $login)] | length' <<<"$collaborators")"
if [[ "$reviewer_count" -ne 1 ]]; then
  echo "The designated independent reviewer must be an existing repository collaborator: $independent_reviewer" >&2
  exit 1
fi
reviewer_is_write_only="$(jq -r --arg login "$independent_reviewer" '([.[] | select(.login == $login)] | length == 1) and ([.[] | select(.login == $login)][0].permissions.push == true) and ([.[] | select(.login == $login)][0].permissions.maintain != true) and ([.[] | select(.login == $login)][0].permissions.admin != true)' <<<"$collaborators")"
if [[ "$reviewer_is_write_only" != "true" ]]; then
  echo "The designated independent reviewer must have exactly Write (push=true, maintain=false, admin=false): $independent_reviewer" >&2
  exit 1
fi
non_owner_admins="$(jq -r '.[] | select(.login != "danielcarredano" and ((.permissions.admin // false) or (.permissions.maintain // false))) | .login' <<<"$collaborators")"
if [[ -n "$non_owner_admins" ]]; then
  echo "Remove admin/maintain access from non-owner collaborators before enabling owner-admin tag creation:" >&2
  printf '%s\n' "$non_owner_admins" >&2
  exit 1
fi
non_owner_writers="$(jq -r --arg reviewer "$independent_reviewer" '.[] | select(.login != "danielcarredano" and .login != $reviewer and (.permissions.push // false)) | .login' <<<"$collaborators")"
if [[ -n "$non_owner_writers" ]]; then
  echo "Only the designated independent reviewer may retain non-owner Write access:" >&2
  printf '%s\n' "$non_owner_writers" >&2
  exit 1
fi

backup_dir=""
recovery_root=""
main_before_id=""
legacy_before_id=""
tag_before_id=""
tag_creation_before_id=""
legacy_tag_before_id=""
main_applied_id=""
tag_applied_id=""
tag_creation_applied_id=""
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
  local rc=$? lock_released=true
  trap - EXIT

  if [[ "$lock_acquired" == true ]]; then
    if [[ "$apply_complete" == true || "$remote_write_started" != true ]]; then
      local current_lock_owner current_recovery_dir
      current_lock_owner="$(cat "${local_lock_dir}/owner" 2>/dev/null || true)"
      current_recovery_dir="$(cat "${local_lock_dir}/recovery_dir" 2>/dev/null || true)"
      if [[ "$current_lock_owner" == "$local_lock_owner" && "$current_recovery_dir" == "$backup_dir" ]]; then
        rm -f "${local_lock_dir}/owner" "${local_lock_dir}/recovery_dir"
        rmdir "$local_lock_dir" || { echo "Could not remove local governance lock ${local_lock_dir}" >&2; rc=1; lock_released=false; }
      else
        echo "Local governance lock ownership or recovery path changed; leaving ${local_lock_dir} untouched" >&2
        rc=1
        lock_released=false
      fi
    else
      # A partial remote write needs manual reconciliation. Keep the lock so a
      # retry from this checkout cannot mistake partial enforcement for baseline.
      echo "Retaining governance activation lock: ${local_lock_dir}" >&2
      echo "Owner token: ${local_lock_owner}" >&2
      echo "Recovery record: ${backup_dir}" >&2
      lock_released=false
    fi
  fi

  if [[ "$apply_complete" == true ]]; then
    if [[ "$lock_released" == true ]]; then
      rm -rf "$backup_dir"
    else
      echo "Governance policies were verified, but local lock cleanup failed; retain the recovery record at: ${backup_dir}" >&2
      rc=1
    fi
  elif [[ "$remote_write_started" == true ]]; then
    echo "GOVERNANCE ACTIVATION INCOMPLETE: GitHub may have accepted a subset of the requested writes" >&2
    echo "No automatic remote rollback was attempted; a read-then-restore sequence could overwrite a concurrent administrator change" >&2
    echo "Known main ruleset id: ${main_applied_id:-not confirmed; inspect by name}" >&2
    echo "Known release-tag ruleset id: ${tag_applied_id:-not confirmed; inspect by name}" >&2
    echo "Known owner-only tag-creation ruleset id: ${tag_creation_applied_id:-not confirmed; inspect by name}" >&2
    echo "Recovery snapshots and write-ahead journal retained at: ${backup_dir}" >&2
    echo "Inspect GitHub state and this recovery record before manually clearing the retained lock" >&2
  elif [[ "$rc" -ne 0 ]]; then
    echo "This invocation performed no remote writes; any prior recovery state remains unchanged" >&2
    if [[ -n "$backup_dir" && -d "$backup_dir" && "$lock_released" == true ]]; then
      rm -rf "$backup_dir"
    fi
  else
    echo "Governance script exited before verified completion; retaining recovery record at: ${backup_dir}" >&2
    rc=1
  fi
  exit "$rc"
}
trap finish EXIT

# The lock and its recovery directory share this Git common directory. The
# persistent journal remains discoverable after SIGKILL or host interruption.
git_common_dir="$(git rev-parse --git-common-dir)"
if [[ "$git_common_dir" != /* ]]; then
  git_common_dir="$(cd "$git_common_dir" && pwd)"
fi
local_lock_dir="${git_common_dir}/adae-governance-activation.lock"
recovery_root="${git_common_dir}/adae-governance-recovery"
local_lock_owner="${BASHPID:-$$}:$(date +%s):${RANDOM}${RANDOM}:$(git rev-parse HEAD)"
backup_dir="${recovery_root}/${local_lock_owner}"
mkdir -p "$recovery_root"
chmod 0700 "$recovery_root"
mkdir -m 0700 "$backup_dir"
printf '%s\n' "$local_lock_owner" >"${backup_dir}/owner"
printf '%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" >"${backup_dir}/started-at"
printf '%s\n' "$repo" >"${backup_dir}/repository"
printf '%s\n' "$(git rev-parse HEAD)" >"${backup_dir}/main-commit"

if ! mkdir "$local_lock_dir" 2>/dev/null; then
  existing_owner="$(cat "${local_lock_dir}/owner" 2>/dev/null || true)"
  existing_recovery="$(cat "${local_lock_dir}/recovery_dir" 2>/dev/null || true)"
  echo "Another governance activation or unreconciled stale lock exists: ${local_lock_dir}" >&2
  echo "Existing owner token: ${existing_owner:-not recorded}" >&2
  if [[ -n "$existing_recovery" && -d "$existing_recovery" ]]; then
    echo "Existing recovery record: ${existing_recovery}" >&2
    if [[ -f "${existing_recovery}/activation-journal.txt" ]]; then
      cat "${existing_recovery}/activation-journal.txt" >&2
    fi
  elif [[ -n "$existing_owner" && -d "${recovery_root}/${existing_owner}" ]]; then
    echo "Derived recovery record: ${recovery_root}/${existing_owner}" >&2
  else
    echo "Inspect ${recovery_root} for an interrupted preflight record" >&2
  fi
  echo "Confirm no activation process is running and reconcile live GitHub settings before clearing the lock" >&2
  rm -rf "$backup_dir"
  backup_dir=""
  exit 1
fi
lock_acquired=true
printf '%s\n' "$local_lock_owner" >"${local_lock_dir}/owner"
printf '%s\n' "$backup_dir" >"${local_lock_dir}/recovery_dir"

# Validate policy inputs and snapshot all settings before the first write.
jq -e '.name == "ADAE Main Governance" and .target == "branch" and (.rules | length > 0)' .github/rulesets/main-branch.json >/dev/null
jq -e '.name == "ADAE Release Tags" and .target == "tag" and (.rules | length > 0)' .github/rulesets/release-tags.json >/dev/null
jq -e '.name == "ADAE Release Tag Creation" and .target == "tag" and (.rules | length == 1) and .rules[0].type == "creation" and (.bypass_actors | length == 1 and .[0].actor_type == "User" and .[0].actor_id == 251787422 and .[0].bypass_mode == "always")' .github/rulesets/release-tag-creation.json >/dev/null
listing="$(gh api "repos/${repo}/rulesets?per_page=100")"
main_before_id="$(unique_ruleset_id "$listing" "ADAE Main Governance")"
legacy_before_id="$(unique_ruleset_id "$listing" "ADAEe")"
tag_before_id="$(unique_ruleset_id "$listing" "ADAE Release Tags")"
legacy_tag_before_id="$(unique_ruleset_id "$listing" "ADAE version tags (v*)")"
tag_creation_before_id="$(unique_ruleset_id "$listing" "ADAE Release Tag Creation")"
if [[ -n "$tag_before_id" && -n "$legacy_tag_before_id" ]]; then
  echo "Both ADAE Release Tags and legacy ADAE version tags (v*) exist; reconcile them manually before applying settings" >&2
  exit 1
fi
if [[ -z "$tag_before_id" ]]; then
  tag_before_id="$legacy_tag_before_id"
fi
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
if [[ -n "$tag_creation_before_id" ]]; then
  snapshot_ruleset "$tag_creation_before_id" "${backup_dir}/tag-creation.json"
fi

repo_settings="$(gh api "repos/${repo}")"
printf '%s\n' "$repo_settings" >"${backup_dir}/repository-settings.json"
signoff_before="$(jq -r '.web_commit_signoff_required // false' <<<"$repo_settings")"
workflow_listing="$(gh api "repos/${repo}/actions/workflows?per_page=100")"
printf '%s\n' "$workflow_listing" >"${backup_dir}/workflows.json"
legacy_release_workflow_id="$(jq -er '[.workflows[] | select(.path == ".github/workflows/release.yml")] | if length == 1 then .[0].id else error("expected exactly one legacy release.yml workflow") end' <<<"$workflow_listing")"
verified_release_workflow_id="$(jq -er '[.workflows[] | select(.path == ".github/workflows/release-hardened.yml")] | if length == 1 then .[0].id else error("expected exactly one release-hardened.yml workflow") end' <<<"$workflow_listing")"
if [[ "$legacy_release_workflow_id" == "$verified_release_workflow_id" ]]; then
  echo "Legacy and verified release workflow IDs must be distinct" >&2
  exit 1
fi
legacy_release_workflow_state="$(jq -er --argjson id "$legacy_release_workflow_id" '.workflows[] | select(.id == $id) | .state' <<<"$workflow_listing")"
verified_release_workflow_state="$(jq -er --argjson id "$verified_release_workflow_id" '.workflows[] | select(.id == $id) | .state' <<<"$workflow_listing")"
if [[ "$verified_release_workflow_state" != "active" ]]; then
  echo "The new release-hardened.yml workflow must be active before retiring the legacy publisher (state=$verified_release_workflow_state)" >&2
  exit 1
fi
case "$legacy_release_workflow_state" in
  active|disabled_manually|disabled_inactivity) ;;
  *)
    echo "Unexpected legacy release workflow state: $legacy_release_workflow_state" >&2
    exit 1
    ;;
esac
printf '%s\n' "$legacy_release_workflow_id" >"${backup_dir}/legacy-release-workflow-id"
printf '%s\n' "$legacy_release_workflow_state" >"${backup_dir}/legacy-release-workflow-state"
printf '%s\n' "$verified_release_workflow_id" >"${backup_dir}/verified-release-workflow-id"
printf '%s\n' "$verified_release_workflow_state" >"${backup_dir}/verified-release-workflow-state"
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
# Disable the historical publisher before protecting version tags. GitHub uses
# the workflow file from the tagged commit for push events; a pre-hardening tag
# can therefore execute an old release.yml unless that workflow ID is disabled.
record_activation_step "legacy release workflow disable attempted: id=${legacy_release_workflow_id} state=${legacy_release_workflow_state}"
if [[ "$legacy_release_workflow_state" == "active" ]]; then
  remote_write_started=true
  gh api --method PUT "repos/${repo}/actions/workflows/${legacy_release_workflow_id}/disable" >/dev/null
fi
legacy_release_workflow_after="$(gh api "repos/${repo}/actions/workflows/${legacy_release_workflow_id}")"
legacy_release_workflow_after_state="$(jq -er '.state' <<<"$legacy_release_workflow_after")"
verified_release_workflow_after="$(gh api "repos/${repo}/actions/workflows/${verified_release_workflow_id}")"
verified_release_workflow_after_state="$(jq -er '.state' <<<"$verified_release_workflow_after")"
if [[ "$legacy_release_workflow_after_state" != "disabled_manually" && "$legacy_release_workflow_after_state" != "disabled_inactivity" ]]; then
  echo "Legacy release.yml was not disabled; refusing to apply tag immutability" >&2
  exit 1
fi
if [[ "$verified_release_workflow_after_state" != "active" ]]; then
  echo "Verified release-hardened.yml is not active; refusing to apply tag immutability" >&2
  exit 1
fi
record_activation_step "legacy release workflow disabled and verified publisher active"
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

if [[ -n "$tag_creation_before_id" ]]; then
  tag_creation_applied_id="$tag_creation_before_id"
  record_activation_step "owner-only tag-creation ruleset update attempted: id=${tag_creation_applied_id}"
  remote_write_started=true
  gh api --method PUT "repos/${repo}/rulesets/${tag_creation_before_id}" --input .github/rulesets/release-tag-creation.json >/dev/null
else
  record_activation_step "owner-only tag-creation ruleset creation attempted: name=ADAE Release Tag Creation"
  remote_write_started=true
  tag_creation_response="$(gh api --method POST "repos/${repo}/rulesets" --input .github/rulesets/release-tag-creation.json)"
  tag_creation_applied_id="$(jq -er '.id' <<<"$tag_creation_response")"
  record_activation_step "owner-only tag-creation ruleset creation response: id=${tag_creation_applied_id}"
fi

if [[ -n "$tag_before_id" ]]; then
  tag_applied_id="$tag_before_id"
  record_activation_step "release-tag immutability ruleset update attempted: id=${tag_applied_id}"
  remote_write_started=true
  gh api --method PUT "repos/${repo}/rulesets/${tag_before_id}" --input .github/rulesets/release-tags.json >/dev/null
else
  record_activation_step "release-tag immutability ruleset creation attempted: name=ADAE Release Tags"
  remote_write_started=true
  tag_response="$(gh api --method POST "repos/${repo}/rulesets" --input .github/rulesets/release-tags.json)"
  tag_applied_id="$(jq -er '.id' <<<"$tag_response")"
  record_activation_step "release-tag immutability ruleset creation response: id=${tag_applied_id}"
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

# The collection endpoint is a summary only. Resolve its names and verify
# that they still point to the exact IDs written by this activation; fetch each
# detail by that recorded ID, then compare the complete normalized policy.
rulesets="$(gh api "repos/${repo}/rulesets?per_page=100")"
main_id="$(unique_ruleset_id "$rulesets" "ADAE Main Governance")"
tag_id="$(unique_ruleset_id "$rulesets" "ADAE Release Tags")"
tag_creation_id="$(unique_ruleset_id "$rulesets" "ADAE Release Tag Creation")"
if [[ -z "$main_id" || -z "$tag_id" || -z "$tag_creation_id" || "$main_id" != "$main_applied_id" || "$tag_id" != "$tag_applied_id" || "$tag_creation_id" != "$tag_creation_applied_id" ]] || jq -e 'any(.[]; .name == "ADAEe" or .name == "ADAE version tags (v*)")' <<<"$rulesets" >/dev/null; then
  echo "Expected the exact main, tag-immutability and owner-only tag-creation ruleset IDs written by this activation, with no legacy rulesets" >&2
  exit 1
fi
main_ruleset="$(gh api "repos/${repo}/rulesets/${main_applied_id}")"
tag_ruleset="$(gh api "repos/${repo}/rulesets/${tag_applied_id}")"
tag_creation_ruleset="$(gh api "repos/${repo}/rulesets/${tag_creation_applied_id}")"
jq -e --argjson id "$main_applied_id" '.id == $id' <<<"$main_ruleset" >/dev/null
jq -e --argjson id "$tag_applied_id" '.id == $id' <<<"$tag_ruleset" >/dev/null
jq -e --argjson id "$tag_creation_applied_id" '.id == $id' <<<"$tag_creation_ruleset" >/dev/null

normalize_ruleset_policy() {
  jq -S '
    def normalized_parameters:
      (.parameters // {})
      | if has("required_status_checks") then
          .required_status_checks |= sort_by(.context, (.integration_id // -1))
        else . end
      | if has("code_scanning_tools") then
          .code_scanning_tools |= sort_by(.tool)
        else . end;
    {
      name,
      target,
      enforcement,
      bypass_actors: (.bypass_actors // [] | sort_by(.actor_type // "", .actor_id // -1)),
      conditions: (
        .conditions
        | .ref_name.include = (.ref_name.include // [] | sort)
        | .ref_name.exclude = (.ref_name.exclude // [] | sort)
      ),
      rules: ([.rules[] | {type, parameters: normalized_parameters}] | sort_by(.type))
    }
  '
}

expected_main_policy="$(normalize_ruleset_policy <.github/rulesets/main-branch.json)"
actual_main_policy="$(normalize_ruleset_policy <<<"$main_ruleset")"
if [[ "$actual_main_policy" != "$expected_main_policy" ]]; then
  echo "The live main ruleset does not exactly match .github/rulesets/main-branch.json" >&2
  diff -u <(printf '%s\n' "$expected_main_policy") <(printf '%s\n' "$actual_main_policy") >&2 || true
  exit 1
fi
expected_tag_policy="$(normalize_ruleset_policy <.github/rulesets/release-tags.json)"
actual_tag_policy="$(normalize_ruleset_policy <<<"$tag_ruleset")"
if [[ "$actual_tag_policy" != "$expected_tag_policy" ]]; then
  echo "The live release-tag immutability ruleset does not exactly match .github/rulesets/release-tags.json" >&2
  diff -u <(printf '%s\n' "$expected_tag_policy") <(printf '%s\n' "$actual_tag_policy") >&2 || true
  exit 1
fi
expected_tag_creation_policy="$(normalize_ruleset_policy <.github/rulesets/release-tag-creation.json)"
actual_tag_creation_policy="$(normalize_ruleset_policy <<<"$tag_creation_ruleset")"
if [[ "$actual_tag_creation_policy" != "$expected_tag_creation_policy" ]]; then
  echo "The live owner-only tag-creation ruleset does not exactly match .github/rulesets/release-tag-creation.json" >&2
  diff -u <(printf '%s\n' "$expected_tag_creation_policy") <(printf '%s\n' "$actual_tag_creation_policy") >&2 || true
  exit 1
fi

gh api "repos/${repo}" --jq 'if .web_commit_signoff_required == true then "Web commit sign-off: enabled" else error("Web commit sign-off did not enable") end'
gh api "repos/${repo}/immutable-releases" --jq 'if .enabled == true then "Immutable releases: enabled" else error("Immutable releases did not enable") end'
legacy_final_state="$(gh api "repos/${repo}/actions/workflows/${legacy_release_workflow_id}" --jq '.state')"
verified_final_state="$(gh api "repos/${repo}/actions/workflows/${verified_release_workflow_id}" --jq '.state')"
if [[ "$legacy_final_state" != "disabled_manually" && "$legacy_final_state" != "disabled_inactivity" ]]; then
  echo "Legacy release workflow unexpectedly became active during governance activation" >&2
  exit 1
fi
if [[ "$verified_final_state" != "active" ]]; then
  echo "Verified release workflow unexpectedly became inactive during governance activation" >&2
  exit 1
fi
echo "Verified: legacy publisher disabled, verified publisher active, designated independent Write reviewer only, no non-owner admins, repository-admin-only tag creation, exact main/tag policies, DCO, strict required checks, CodeQL and immutable releases"
apply_complete=true
