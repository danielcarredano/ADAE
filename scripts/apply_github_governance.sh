#!/usr/bin/env bash
set -euo pipefail

# Apply only after this hardening PR is merged to main. Requires gh authenticated
# as a repository administrator. No token is read from files or command arguments.
repo="shshhsdans-alt/ADAE"

if ! command -v gh >/dev/null 2>&1; then
  echo "GitHub CLI (gh) is required" >&2
  exit 1
fi
if ! command -v jq >/dev/null 2>&1; then
  echo "jq is required" >&2
  exit 1
fi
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

apply_ruleset() {
  local file="$1" name="$2" legacy_name="${3:-}" listing exact_id legacy_id exact_count legacy_count
  listing="$(gh api "repos/${repo}/rulesets?per_page=100")"
  exact_count="$(jq -r --arg name "$name" '[.[] | select(.name == $name)] | length' <<<"$listing")"
  if [[ "$exact_count" -gt 1 ]]; then
    echo "Multiple rulesets named ${name}; refusing an ambiguous update" >&2
    exit 1
  fi
  exact_id="$(jq -r --arg name "$name" '[.[] | select(.name == $name)] | if length == 1 then .[0].id else empty end' <<<"$listing")"
  legacy_id=""
  if [[ -n "$legacy_name" ]]; then
    legacy_count="$(jq -r --arg name "$legacy_name" '[.[] | select(.name == $name)] | length' <<<"$listing")"
    if [[ "$legacy_count" -gt 1 ]]; then
      echo "Multiple legacy rulesets named ${legacy_name}; refusing an ambiguous update" >&2
      exit 1
    fi
    legacy_id="$(jq -r --arg name "$legacy_name" '[.[] | select(.name == $name)] | if length == 1 then .[0].id else empty end' <<<"$listing")"
  fi

  if [[ -n "$exact_id" ]]; then
    gh api --method PUT "repos/${repo}/rulesets/${exact_id}" --input "$file" >/dev/null
    echo "Updated ruleset: ${name} (${exact_id})"
    if [[ -n "$legacy_id" ]]; then
      gh api --method DELETE "repos/${repo}/rulesets/${legacy_id}" >/dev/null
      echo "Removed superseded legacy ruleset: ${legacy_name} (${legacy_id})"
    fi
  elif [[ -n "$legacy_id" ]]; then
    gh api --method PUT "repos/${repo}/rulesets/${legacy_id}" --input "$file" >/dev/null
    echo "Upgraded legacy ruleset to ${name} (${legacy_id})"
  else
    gh api --method POST "repos/${repo}/rulesets" --input "$file" >/dev/null
    echo "Created ruleset: ${name}"
  fi
}

# Replace the existing active legacy ruleset (ADAEe) rather than leaving its
# integration bypass actors active alongside the new policy.
apply_ruleset .github/rulesets/main-branch.json "ADAE Main Governance" "ADAEe"
apply_ruleset .github/rulesets/release-tags.json "ADAE Release Tags"
gh api --method PATCH "repos/${repo}" -F web_commit_signoff_required=true >/dev/null
gh api --method PUT "repos/${repo}/immutable-releases" >/dev/null

# The ruleset collection endpoint is only a summary and omits each ruleset's
# full rules array. Resolve exact IDs from that collection, then fetch each
# detail endpoint before evaluating the policy. This makes read-after-write
# verification check the actual persisted rule definitions.
rulesets="$(gh api "repos/${repo}/rulesets?per_page=100")"
main_id="$(jq -er '[.[] | select(.name == "ADAE Main Governance")] | if length == 1 then .[0].id else error("expected exactly one ADAE Main Governance ruleset") end' <<<"$rulesets")"
tag_id="$(jq -er '[.[] | select(.name == "ADAE Release Tags")] | if length == 1 then .[0].id else error("expected exactly one ADAE Release Tags ruleset") end' <<<"$rulesets")"
if jq -e 'any(.[]; .name == "ADAEe")' <<<"$rulesets" >/dev/null; then
  echo "Superseded ADAEe ruleset still exists; refusing to report governance as complete" >&2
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
