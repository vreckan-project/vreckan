#!/usr/bin/env bash
# wait-mergeable-guard.sh — the settle/confirm merge-readiness guard for
# the bump-and-tag job in .github/workflows/gitea-mirror-trigger.yml
# (ANT-1710; the force-push→merge race that struck the v0.13.12 bump,
# 2026-12-10).
#
# SOURCE ME — DO NOT EXECUTE ME: this file only defines constants and
# shell functions for the sourcing shell (the workflow step, which runs
# with `set -euo pipefail` already on); it has no main flow and no side
# effects at source time. It lives in a script file because the step's
# run block is a single GitHub Actions expression with a hard length
# limit (21000 chars) — the guard's code and documentation outgrew it.
#
# Why the guard exists: the bump path force-pushes a staging branch and
# merges its PR once the required checks are green. On 2026-12-10 a
# re-run read GitHub's mergeStateStatus ~1 s after the force-push and
# got a STALE CLEAN — the pre-force-push state, computed before the new
# head's required checks re-posted — and the merge was rejected 405
# "rule violations", needing a manual merge. The head ref's OID (the git
# ref) updates promptly; the COMPUTED merge state is what lags. The rule this
# guard encodes: a single merge-state read is never the merge decision.
#
# The pieces (each keeps its full documentation inline):
#   REQUIRED_CHECKS       the main-protection ruleset's required statuses
#   SETTLE_SECONDS et al. the settle/confirm + bounded-retry constants
#   wait_for_checks()     poll a SHA's commit statuses until all green
#   confirm_merge_ready() head == staged SHA + checks green on that SHA
#                         + CLEAN stable for SETTLE_SECONDS -> ready
#   wait_for_mergeable()  poll the PR's merge state; CLEAN hands off to
#                         confirm_merge_ready (its rc passes through)
#
# Caller contract — the sourcing shell must define, before first call:
#   API, AUTH (array), PR_AUTH (array), GITHUB_REPOSITORY, GH_TOKEN.
# The functions read them at call time (bash dynamic scoping).
#
# Test suite: scripts/tests/test-wait-mergeable-guard.sh — it extracts
# the workflow step's shell, sources this file through the step's
# production source line, and drives it with mocked date/sleep/git/curl.

# The contexts the main-protection ruleset requires as commit
# statuses (Gitea posts them on whatever commit it builds — for
# a PR, the head). CodeQL + code quality are NOT statuses; they
# surface in the PR merge state, which is what we poll.
REQUIRED_CHECKS=("VRECKAN: Smoke (Rust)" "VRECKAN: Test (Rust)" "VRECKAN: Scan (Rust)" "VRECKAN: i18n Parity (Rust)")
# Settle/confirm constants (ANT-1710 — the v0.13.12
# force-push→merge race, 2026-12-10): a single merge-state read
# is never the merge decision. That day a re-run read GitHub's
# mergeStateStatus ~1 s after a force-push and got a STALE
# CLEAN — the pre-force-push state, computed before the new
# head's required checks re-posted — and the merge was rejected
# 405 "rule violations", needing a manual merge. The guard:
# before the merge, confirm the PR head equals the SHA this run
# staged, the required checks are green on that exact SHA, and
# the merge state reads CLEAN on consecutive reads at least
# SETTLE_SECONDS apart with the head unchanged (the settle
# window gives the ruleset evaluation time to propagate the new
# head). A merge rejected 405 re-enters the confirm within a
# bounded budget; MERGE_MAX_ATTEMPTS caps the loop so a
# persistently rejected merge still fails loud.
SETTLE_SECONDS=45
UNSTABLE_STREAK_LIMIT=4
MERGE_MAX_ATTEMPTS=3
MERGE_RETRY_BACKOFF=30
CONFIRM_RETRY_BUDGET=300

# Poll the head commit's combined status until every required
# VRECKAN check is green. Failure/error states fail fast (the
# Gitea run linked from the status has the log). The Gitea build
# dispatched by the PR run posts these; observed wall time is
# ~4 min warm and up to ~50 min when the shared runner is
# starved, so the budget is generous.
# $2 (optional) = an outer deadline (epoch seconds): the confirm
# path (ANT-1710) passes its own so the settle/confirm budget
# stays inside the job's original 60-minute wait. Default: +60m.
wait_for_checks() {
  local sha="$1" deadline="${2:-$(( $(date +%s) + 3600 ))}" state ctx ok
  echo "Waiting for the required checks on ${sha:0:8} (posted by the Gitea build for PR #${PR_NUM:-?})"
  while :; do
    ok=0
    for ctx in "${REQUIRED_CHECKS[@]}"; do
      state=$(curl -sS --max-time 30 "${AUTH[@]}" \
        "${API}/commits/${sha}/status" \
        | jq -r --arg c "$ctx" '[.statuses[]? | select(.context == $c) | .state] | first // "expected"')
      case "$state" in
        success) ok=$((ok+1)) ;;
        failure|error)
          echo "ERROR: required check '$ctx' reported $state on ${sha:0:8} — the Gitea run linked from the status has the log" >&2
          return 1 ;;
      esac
    done
    if [ "$ok" = "${#REQUIRED_CHECKS[@]}" ]; then
      echo "All ${#REQUIRED_CHECKS[@]} required checks green on ${sha:0:8}"
      return 0
    fi
    if [ "$(date +%s)" -ge "$deadline" ]; then
      echo "ERROR: timed out waiting for required checks on ${sha:0:8} — if the Gitea build ran but never posted, re-dispatch build-test-rust.yml with branch=${BUMP_BRANCH} sha=${sha}, then re-run this job" >&2
      return 1
    fi
    sleep 30
  done
}
# Settle/confirm read (ANT-1710): never merge on a single
# merge-state read. The v0.13.12 incident (2026-12-10): the
# re-run read mergeStateStatus ~1 s after a force-push and got
# a STALE CLEAN — the pre-force-push state, computed before the
# new head's required checks re-posted — and the merge was
# rejected 405 "rule violations", needing a manual merge. This
# confirm re-verifies immediately before the merge:
#   1. the PR head must equal the SHA this run staged
#      (the head ref's OID — the git ref; the computed merge state is
#      what lags, the head ref is what the merge acts on),
#   2. the required commit statuses must be green on that exact
#      SHA (wait_for_checks — a direct per-SHA read that cannot
#      be stale PR-level state), so a stale CLEAN cannot ride
#      the settle window while the new head's checks have not
#      posted yet,
#   3. mergeStateStatus must read CLEAN on consecutive reads at
#      least SETTLE_SECONDS apart with the head unchanged — the
#      settle window gives the ruleset evaluation time to
#      propagate; any read that breaks the pattern (head moved,
#      state not CLEAN) restarts it.
# One GraphQL read fetches the head ref AND the merge state
# together, so the pair is always from the same instant.
# Returns 0 confirmed, 1 hard fail (timeout/unreadable/check
# failure/unstable), 3 head diverged and never converged (the
# caller re-derives from the new tip — the same recovery as
# BEHIND).
confirm_merge_ready() {
  local pr="$1" expected="$2" deadline="$3"
  local head mstate first_clean=0 errs=0 unstable=0 code body gerr
  owner="${GITHUB_REPOSITORY%%/*}"
  name="${GITHUB_REPOSITORY##*/}"
  echo "Confirming PR #${pr} merge-ready on ${expected:0:8}: head check + per-SHA checks + ${SETTLE_SECONDS}s settle window"
  while :; do
    # The head SHA rides headRef.target…Commit.oid: the GraphQL Ref type
    # has NO oid field of its own (verified against the live schema
    # 2026-12-13, ANT-1776 — the v0.13.13 run died here: every confirm
    # read answered "Field 'oid' doesn't exist on type 'Ref'").
    body=$(jq -n --arg q "query{repository(owner:\"${owner}\",name:\"${name}\"){pullRequest(number:${pr}){headRef{target{... on Commit{oid}}} mergeStateStatus}}}" '{query: $q}')
    code=$(curl -sS --max-time 30 -o /tmp/pr-confirm.json -w '%{http_code}' \
      "${PR_AUTH[@]}" -X POST -H "Content-Type: application/json" \
      -d "$body" "https://api.github.com/graphql" || echo 000)
    head=$(jq -r '.data.repository.pullRequest.headRef.target.oid // empty' /tmp/pr-confirm.json 2>/dev/null)
    mstate=$(jq -r '.data.repository.pullRequest.mergeStateStatus // empty' /tmp/pr-confirm.json 2>/dev/null)
    gerr=$(jq -r '.errors[0].message // empty' /tmp/pr-confirm.json 2>/dev/null)
    if [ -z "$head" ] || [ -z "$mstate" ] || [ "$mstate" = "null" ] || [ -n "$gerr" ]; then
      # Same transient-hiccup tolerance as the merge-state poll:
      # log it, keep polling, give up after 10 straight bad reads.
      errs=$((errs+1))
      echo "WARN: PR #${pr} confirm read bad (HTTP ${code}${gerr:+, graphql: ${gerr}}, streak ${errs})" >&2
      if [ "$errs" -ge 10 ]; then
        echo "ERROR: PR #${pr} confirm read unreadable 10 polls in a row — re-run this job to continue" >&2
        return 1
      fi
      sleep 15
      continue
    fi
    errs=0
    if [ "$mstate" = "BEHIND" ] || [ "$mstate" = "DIRTY" ]; then
      # main moved (or a conflicting bump landed) while
      # confirming: waiting will not fix it — re-derive.
      echo "PR #${pr} is ${mstate} — main moved while confirming, re-deriving from the new tip" >&2
      return 3
    fi
    if [ "$head" != "$expected" ]; then
      # The head is not the SHA this run staged: GitHub may
      # still be propagating a force-push, or the branch moved
      # under us. Wait for convergence; a deadline reached with
      # the head still elsewhere is a diverged branch — return
      # 3 so the caller re-derives from the new tip.
      first_clean=0
      unstable=0
      echo "PR #${pr} head ${head:0:8} != staged ${expected:0:8} (merge state ${mstate}) — waiting for the head to converge"
    elif [ "$mstate" != "CLEAN" ]; then
      first_clean=0
      case "$mstate" in
        UNSTABLE)
          # A force-push can leave a transient stale UNSTABLE
          # (the old head's checks being re-evaluated while the
          # new head's are still posting — the v0.13.12 first
          # failure, 2026-12-10). Tolerate a bounded streak
          # before failing: a genuinely failed check stays
          # UNSTABLE across reads.
          unstable=$((unstable+1))
          if [ "$unstable" -ge "$UNSTABLE_STREAK_LIMIT" ]; then
            echo "ERROR: PR #${pr} is unstable — a required check (VRECKAN/CodeQL/code quality) failed; the run logs have the detail" >&2
            return 1
          fi
          echo "WARN: PR #${pr} reads UNSTABLE on the staged head (streak ${unstable}/${UNSTABLE_STREAK_LIMIT}) — a transient stale UNSTABLE after a force-push settles; waiting"
          ;;
        *)
          unstable=0
          echo "PR #${pr} head matches but merge state is ${mstate} — waiting for the ruleset evaluation to settle on CLEAN"
          ;;
      esac
    else
      # Head matches and the state reads CLEAN. The settle
      # window only counts once the required checks are green
      # ON THIS SHA (wait_for_checks — a no-op single read when
      # they already are): the v0.13.12 stale CLEAN was exactly
      # this shape — CLEAN before the new head's checks had
      # posted.
      unstable=0
      wait_for_checks "$expected" "$deadline" || return 1
      if [ "$first_clean" -eq 0 ]; then
        first_clean=$(date +%s)
        echo "PR #${pr} CLEAN on ${expected:0:8} with checks green — settling ${SETTLE_SECONDS}s (one more CLEAN read, head unchanged, before the merge)"
      elif [ $(( $(date +%s) - first_clean )) -ge "$SETTLE_SECONDS" ]; then
        echo "PR #${pr} confirmed merge-ready: head ${head:0:8}, checks green, CLEAN stable for $(( $(date +%s) - first_clean ))s"
        return 0
      fi
    fi
    if [ "$(date +%s)" -ge "$deadline" ]; then
      if [ "$head" != "$expected" ]; then
        echo "ERROR: PR #${pr} head never converged to ${expected:0:8} (last head: ${head:0:8}) — the branch moved under the run; re-deriving" >&2
        return 3
      fi
      echo "ERROR: timed out confirming PR #${pr} merge-readiness (last: head ${head:0:8}, state ${mstate}) — re-run this job to continue waiting" >&2
      return 1
    fi
    sleep 15
  done
}
# Wait for the PR to become mergeable. The merge state is GitHub's
# verdict on the WHOLE ruleset (required statuses + CodeQL +
# code quality), so it is the single correct gate:
#   CLEAN  -> settle/confirm (confirm_merge_ready), then merge —
#           never on this single read: the v0.13.12 race (2026-
#           12-10) had a force-push followed ~1 s later by a
#           STALE CLEAN read and a 405 merge rejection
#   BEHIND -> main moved under us (or a conflicting bump landed
#           and DIRTY-conflicted on the version files) -> the
#           caller re-derives from the new tip and re-stages
#   UNSTABLE -> a required check failed -> fail the job, after a
#           bounded transient tolerance (UNSTABLE_STREAK_LIMIT):
#           a force-push can leave a stale UNSTABLE while the
#           new head's checks re-post
#   BLOCKED/other -> checks still running -> keep waiting
# $2 = the SHA this run staged (the expected PR head): a CLEAN
# read only proceeds to the merge once the confirm has verified
# that exact head.
wait_for_mergeable() {
  local pr="$1" expected_sha="$2" deadline=$(( $(date +%s) + 3600 )) state last="" code errs=0 gerr detail owner name gql_query body unstable=0 crc=0
  owner="${GITHUB_REPOSITORY%%/*}"
  name="${GITHUB_REPOSITORY##*/}"
  # GraphQL, not REST: the REST /pulls/{n} merge_state_status
  # field is null in this environment even for a mergeable PR
  # (verified against a full-scope PAT and an explicit
  # X-GitHub-Api-Version); GraphQL mergeStateStatus reliably
  # returns CLEAN/BEHIND/DIRTY/UNSTABLE/BLOCKED (ANT-1050).
  gql_query="query{repository(owner:\"${owner}\",name:\"${name}\"){pullRequest(number:${pr}){mergeStateStatus}}}"
  while :; do
    body=$(jq -n --arg q "$gql_query" '{query: $q}')
    code=$(curl -sS --max-time 30 -o /tmp/pr-state.json -w '%{http_code}' \
      "${PR_AUTH[@]}" -X POST -H "Content-Type: application/json" \
      -d "$body" "https://api.github.com/graphql" || echo 000)
    state=$(jq -r '.data.repository.pullRequest.mergeStateStatus // empty' /tmp/pr-state.json 2>/dev/null)
    gerr=$(jq -r '.errors[0].message // empty' /tmp/pr-state.json 2>/dev/null)
    if [ -z "$state" ] || [ "$state" = "null" ] || [ -n "$gerr" ]; then
      # A transient API hiccup must not kill the wait: log it,
      # keep polling, give up only after 10 straight bad answers.
      errs=$((errs+1))
      detail="HTTP ${code}"
      [ -n "$gerr" ] && detail="${detail}, graphql: ${gerr}"
      [ -n "$state" ] && [ "$state" != "null" ] && detail="${detail}, mergeStateStatus='${state}'"
      echo "WARN: PR #${pr} merge-state fetch bad (${detail}, streak ${errs})" >&2
      if [ "$errs" -ge 10 ]; then
        echo "ERROR: PR #${pr} merge state unreadable 10 polls in a row (last HTTP ${code}) — re-run this job to continue waiting" >&2
        return 1
      fi
    else
      errs=0
      if [ "$state" != "UNSTABLE" ]; then unstable=0; fi
    fi
    if [ "$state" != "$last" ]; then
      echo "PR #${pr} merge state: ${state}"
      last="$state"
    fi
    case "$state" in
      CLEAN)
        # Settle/confirm (ANT-1710): this single read is never
        # the merge decision — a force-push can leave it stale
        # (the v0.13.12 race). confirm_merge_ready re-verifies
        # the staged head, the per-SHA checks, and a stable
        # CLEAN window before returning; its rc passes through
        # (3 = head diverged, the caller re-derives).
        echo "PR #${pr} merge state reads CLEAN — running the settle/confirm read before the merge"
        confirm_merge_ready "$pr" "$expected_sha" "$deadline" || crc=$?
        return "$crc"
        ;;
      BEHIND|DIRTY) return 3 ;;
      UNSTABLE)
        # A force-push can leave a transient stale UNSTABLE (the
        # old head's checks being re-evaluated while the new
        # head's are still posting — the v0.13.12 first failure,
        # 2026-12-10). Tolerate a bounded streak before failing:
        # a genuinely failed check stays UNSTABLE across reads.
        unstable=$((unstable+1))
        if [ "$unstable" -ge "$UNSTABLE_STREAK_LIMIT" ]; then
          echo "ERROR: PR #${pr} is unstable — a required check (VRECKAN/CodeQL/code quality) failed; the run logs have the detail" >&2
          return 1
        fi
        echo "WARN: PR #${pr} reads UNSTABLE (streak ${unstable}/${UNSTABLE_STREAK_LIMIT}) — a transient stale UNSTABLE after a force-push settles; waiting"
        ;;
    esac
    if [ "$(date +%s)" -ge "$deadline" ]; then
      echo "ERROR: timed out (60m) waiting for PR #${pr} to become mergeable (last state: ${state}) — re-run this job to continue waiting" >&2
      return 1
    fi
    sleep 30
  done
}
