#!/usr/bin/env bash
# hermes-merge-report.sh — Hermes-Dev H5 (hermes-dev docs/design.md §7), REPORT-ONLY (operator, 2026-11-30).
#
# CLAUDE.md non-negotiable 5: nothing public happens without a human; agents never merge PRs. So this NEVER merges
# (there is no merge command here, and its workflow's token is read-only): it reports which of Hermes-Dev's open PRs
# QUALIFY for the operator to merge, and why each other one does not. Run by .github/workflows/hermes-merge-report.yml
# from the DEFAULT BRANCH, never from a PR; it reads PRs through the API only and never checks out or runs PR code.
# A PR QUALIFIES only when ALL hold:
#   - opened by the bot user $HERMES_PR_ACCOUNT (wholefoo-bot) from a fork owned by $HERMES_PR_FORK_OWNER
#     (the wholefoo-lab organization), branch hermes/*, into the default branch;
#   - not a draft, no `hold` label, GitHub reports it MERGEABLE;
#   - every check the RULESET requires on the default branch (read from GitHub, the one source of truth) has a
#     successful run on the PR's head commit, from the app the ruleset names;
#   - STRICT path rule (operator, 2026-11-29): it touches no tests, no .github/, no action/, no evals/, no build
#     or dependency files — anything else waits for the operator;
#   - small: at most $MAX_FILES files and $MAX_LINES changed lines.
# Every mission PR's plan was approved by the operator before it was built (Hermes-Dev's plan gate). The report
# names the head commit it judged: merge THAT commit (gh pr merge N --merge --match-head-commit <sha>).
set -euo pipefail

REPO=${GITHUB_REPOSITORY:?GITHUB_REPOSITORY is required}
ACCOUNT=${HERMES_PR_ACCOUNT:-wholefoo-bot}      # the bot USER that opens the PRs (it cannot merge)
FORK_OWNER=${HERMES_PR_FORK_OWNER:-wholefoo-lab}  # the ORGANIZATION that owns the forks the PRs come from
[ "$ACCOUNT" != "$FORK_OWNER" ] || { echo "HERMES_PR_ACCOUNT must not equal HERMES_PR_FORK_OWNER ($ACCOUNT)" >&2; exit 1; }
MAX_FILES=${HERMES_MERGE_MAX_FILES:-20}
MAX_LINES=${HERMES_MERGE_MAX_LINES:-400}
SUMMARY=${GITHUB_STEP_SUMMARY:-/dev/null}

# Paths that make a PR need the operator's closer review (a PR's CI runs the PR's own code, tests included).
DENY='(^\.github/)|(^action/)|((^|/)evals?/)|((^|/)tests?/)|((^|/)test_[^/]*\.py$)|((^|/)[^/]*_test\.py$)|((^|/)conftest\.py$)'
DENY="$DENY"'|((^|/)(Makefile|pyproject\.toml|setup\.py|setup\.cfg|tox\.ini|noxfile\.py|[^/]*\.lock|package(-lock)?\.json|Dockerfile[^/]*|docker-compose[^/]*\.ya?ml|\.redblue\.ya?ml)$)'
DENY="$DENY"'|((^|/)requirements[^/]*\.(txt|in)$)'

say() { printf '%s\n' "$*"; printf '%s\n' "$*" >> "$SUMMARY"; }
say "## Hermes merge report — which of Hermes-Dev's PRs qualify (this never merges; you do)"

BASE=$(gh api "repos/$REPO" | jq -r '.default_branch')
REQUIRED=$(gh api "repos/$REPO/rules/branches/$BASE" | jq -c '[.[] | select(.type == "required_status_checks") | .parameters.required_status_checks[] | {context, app: (.integration_id // null)}]')
if [ "$(jq 'length' <<< "$REQUIRED")" -eq 0 ]; then
  say "Nothing qualifies: the ruleset requires no checks on $BASE, so \"green\" would mean nothing."
  exit 0
fi
say "Required on $BASE (from the ruleset): $(jq -r '[.[].context] | join(", ")' <<< "$REQUIRED")"

PRS=$(gh pr list -R "$REPO" --state open --author "$ACCOUNT" --limit 50 \
  --json number,title,author,headRefName,headRefOid,headRepositoryOwner,isCrossRepository,isDraft,labels,mergeable,baseRefName,changedFiles,additions,deletions)
n=$(jq 'length' <<< "$PRS")
[ "$n" -gt 0 ] || { say "No open PRs from $ACCOUNT."; exit 0; }

# Echo EXACTLY "OK" when a PR may merge, otherwise the reason it waits. FAIL CLOSED: it runs in $(...), where
# bash does not apply set -e, so a failed API read must never fall through to "may merge" — anything but the
# literal OK (an empty answer included) means wait.
verdict() {
  local pr="$1" num sha
  num=$(jq -r '.number' <<< "$pr"); sha=$(jq -r '.headRefOid' <<< "$pr")
  # --author already filtered the list; check again here so a wrong author can never reach "OK".
  [ "$(jq -r '.author.login' <<< "$pr")" = "$ACCOUNT" ] || { echo "not opened by $ACCOUNT"; return; }
  [ "$(jq -r '.headRepositoryOwner.login' <<< "$pr")" = "$FORK_OWNER" ] && [ "$(jq -r '.isCrossRepository' <<< "$pr")" = true ] || { echo "not from $FORK_OWNER's fork"; return; }
  [[ "$(jq -r '.headRefName' <<< "$pr")" == hermes/* ]] || { echo "branch is not hermes/*"; return; }
  [ "$(jq -r '.baseRefName' <<< "$pr")" = "$BASE" ] || { echo "not into $BASE"; return; }
  [ "$(jq -r '.isDraft' <<< "$pr")" = false ] || { echo "draft"; return; }
  jq -e '[.labels[].name] | index("hold") | not' <<< "$pr" > /dev/null || { echo "labelled hold"; return; }
  local mg; mg=$(jq -r '.mergeable' <<< "$pr")
  [ "$mg" = MERGEABLE ] || { echo "GitHub reports mergeable=$mg"; return; }
  local files lines
  files=$(jq -r '.changedFiles' <<< "$pr"); lines=$(jq -r '.additions + .deletions' <<< "$pr")
  [ "$files" -le "$MAX_FILES" ] || { echo "$files files (cap $MAX_FILES)"; return; }
  [ "$lines" -le "$MAX_LINES" ] || { echo "$lines changed lines (cap $MAX_LINES)"; return; }
  [[ "$sha" =~ ^[0-9a-f]{40}$ ]] || { echo "no head commit"; return; }
  # Every path, including a rename's OLD path (moving a test away is touching it).
  local paths bad
  paths=$(gh api --paginate "repos/$REPO/pulls/$num/files?per_page=100" | jq -rs 'add | .[] | .filename, (.previous_filename // empty)') \
    || { echo "could not read its files"; return; }
  [ "$(printf '%s\n' "$paths" | grep -c .)" -ge 1 ] || { echo "no files listed"; return; }
  bad=$(printf '%s\n' "$paths" | grep -E "$DENY" | head -3 | tr '\n' ' ' || true)
  [ -z "$bad" ] || { echo "touches protected paths: $bad"; return; }
  # Required checks: the newest run of each required name, from the required app, must be a success.
  local runs missing
  runs=$(gh api --paginate "repos/$REPO/commits/$sha/check-runs?per_page=100" | jq -s '[.[].check_runs[]]') \
    || { echo "could not read its checks"; return; }
  jq -e 'type == "array" and length > 0' <<< "$runs" > /dev/null 2>&1 || { echo "no check runs reported"; return; }
  missing=$(jq -r --argjson req "$REQUIRED" '
    . as $runs | $req[] | . as $r
    | ([$runs[] | select(.name == $r.context and ($r.app == null or .app.id == $r.app))] | sort_by(.started_at // "") | last) as $run
    | select($run == null or $run.status != "completed" or $run.conclusion != "success")
    | "\($r.context)=\(if $run == null then "missing" else ($run.conclusion // $run.status) end)"' <<< "$runs" | head -4 | tr '\n' ' ') \
    || { echo "could not judge its checks"; return; }
  [ -z "$missing" ] || { echo "required checks not green: $missing"; return; }
  echo OK
}

qualify=0
for i in $(seq 0 $((n - 1))); do
  pr=$(jq -c ".[$i]" <<< "$PRS")
  num=$(jq -r '.number' <<< "$pr"); sha=$(jq -r '.headRefOid' <<< "$pr"); title=$(jq -r '.title' <<< "$pr")
  why=$(verdict "$pr" || true)
  if [ "$why" != OK ]; then say "- #$num needs your review — ${why:-no verdict (an error)} ($title)"; continue; fi
  say "- #$num QUALIFIES at ${sha:0:12} — merge it yourself: gh pr merge $num --merge --match-head-commit $sha ($title)"
  qualify=$((qualify + 1))
done
say "Done: $qualify of $n qualify. Nothing was merged: merging is yours."
