#!/usr/bin/env bash
# Test suite for the ANT-1710 settle/confirm merge-readiness guard
# (scripts/wait-mergeable-guard.sh, sourced by the bump-and-tag job's
# "Bump patch version + push" step in
# .github/workflows/gitea-mirror-trigger.yml — the force-push -> merge
# race, v0.13.12 incident 2026-12-10).
#
# The workflow step's shell is extracted from the YAML itself (indent-based
# block-scalar extraction, the two ${{ }} expressions substituted, no YAML
# parser needed), split at the `rc=0` main-flow marker so only the function
# definitions load, and driven with a fake clock (date/sleep), a fake git,
# and a scenario-driven fake curl. The extracted step sources the guard
# script through its production source line (GITHUB_WORKSPACE points at
# the repo root), so every case runs the PRODUCTION code — a regression in
# the guard or in the step's wiring to it fails here.
#
# Cases:
#   t-happy                  confirm: head matches, checks green, CLEAN
#                            stable                     -> 0, elapsed >=
#                            SETTLE_SECONDS (the settle window really
#                            re-reads)
#   t-stale-clean-race       THE incident regression: GitHub answers CLEAN
#                            on the staged head while the per-SHA
#                            statuses have not posted yet (the stale
#                            v0.13.12 read). The guard must NOT start the
#                            settle window on it: it waits for the
#                            checks on the exact SHA, then the window -> 0,
#                            elapsed >= status-wait + SETTLE_SECONDS
#   t-head-diverged          confirm: the head never converges to the
#                            staged SHA                  -> 3 (re-derive)
#                            at the deadline, bounded
#   t-behind-in-confirm      confirm: BEHIND mid-confirm  -> 3 immediately
#                            (waiting will not fix it)
#   t-check-failure          confirm: a required status
#                            reported failure            -> 1 fast
#                            (wait_for_checks fail-fast inside the window
#                            gate)
#   t-unstable-transient     confirm: 3 UNSTABLE reads then CLEAN (a
#                            transient stale UNSTABLE after a force-push)
#                            -> 0 after the bounded streak tolerance
#   t-unstable-persistent    confirm: UNSTABLE forever   -> 1 at the
#                            streak limit, bounded (not an infinite wait)
#   t-mergeable-clean-to-confirm  wait_for_mergeable: CLEAN -> confirm
#                            pass-through               -> 0 with both
#                            "settle/confirm read" and "confirmed
#                            merge-ready" in the log
#   t-mergeable-unstable-transient  wait_for_mergeable: 3 UNSTABLE reads
#                            (30s cadence) then CLEAN  -> 0
#   t-mergeable-unstable-fail  wait_for_mergeable: UNSTABLE forever -> 1
#                            at the streak limit
#   t-try-push-405-retry     try_push: merge rejected 405 once, re-confirm
#                            succeeds, retry merges     -> 0, 2 merge PUTs
#   t-try-push-405-persistent  try_push: 405 forever    -> 1 after
#                            MERGE_MAX_ATTEMPTS merge PUTs (fails loud,
#                            bounded)
#   t-try-push-405-diverge   try_push: 405, then the re-confirm sees the
#                            head diverged (budget
#                            shrunk)                    -> 3 (the caller
#                            re-derives) with the 405 in the log
#
# Not covered here (structurally shared code, covered by the cases above):
#   the 405 wrapper's confirm-rc pass-through for rc=1 (the persistent
#   case exercises the post-loop failure path; the rc=3 pass-through is
#   exercised by t-try-push-405-diverge), and the main flow's re-derive
#   (unchanged pre-ANT-1710 logic; the guard only feeds it the rc).
set -u

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
WORKFLOW="$REPO_ROOT/.github/workflows/gitea-mirror-trigger.yml"
WORK="${ANT1710_TEST_WORK:-$(mktemp -d "${TMPDIR:-/tmp}/wait-mergeable-guard-test.XXXXXX")}"
KEEP_FIXTURE="${ANT1710_TEST_KEEP:-0}"
trap '[ "${KEEP_FIXTURE}" = 1 ] || rm -rf "$WORK"' EXIT

PASS=0
FAIL=0
CUR=""

T0=1700000000
PR_NUM=42
STUB_VERSION="0.13.13"
STAGED_SHA="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
OLD_SHA="bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

die() { echo "FATAL: $*" >&2; exit 1; }

ok()   { PASS=$((PASS+1)); echo "  ok: $1"; }
bad()  { FAIL=$((FAIL+1)); echo "  FAIL $CUR: $1"; }
check(){ if [ "$2" = 1 ]; then ok "$1"; else bad "$1"; fi; }

# -- Extract the bump step's run block from the workflow YAML.
# Indent-based block-scalar extraction (the block ends exactly at the next
# 6-space-indent step boundary; a mis-indented content line would truncate
# the block and the function-presence assertions below would catch it).
python3 - "$WORKFLOW" "$WORK/bump-step.sh" "$WORK/funcs.sh" <<'PYEOF'
import re, sys
path, out_full, out_funcs = sys.argv[1], sys.argv[2], sys.argv[3]
lines = open(path).read().splitlines()
try:
    start = next(i for i, ln in enumerate(lines)
                 if ln == "      - name: Bump patch version + push (per-push release)")
except StopIteration:
    sys.exit("FATAL: bump step not found in the workflow")
try:
    run_idx = next(j for j in range(start, start + 60) if lines[j] == "        run: |")
except StopIteration:
    sys.exit("FATAL: run block not found in the bump step")
body = []
for k in range(run_idx + 1, len(lines)):
    ln = lines[k]
    if ln.strip() == "":
        body.append("")
        continue
    if ln.startswith("          "):
        body.append(ln[10:])
        continue
    break
script = "\n".join(body)
script = script.replace("${{ steps.version.outputs.tag }}", "v0.0.0-test")
script = script.replace("${{ steps.exists.outputs.tag_commit }}",
                        "0000000000000000000000000000000000000000")
leftover = re.findall(r"\$\{\{[^}]*\}\}", script)
if leftover:
    sys.exit(f"FATAL: unsubstituted expressions remain: {leftover}")
open(out_full, "w").write(script + "\n")
# Split at the main-flow marker: everything before the first `rc=0` line is
# the function/constant section the test sources.
fn_lines = []
for ln in script.splitlines():
    if ln == "rc=0":
        break
    fn_lines.append(ln)
open(out_funcs, "w").write("\n".join(fn_lines) + "\n")
print(f"extracted {len(body)} run-block lines, {len(fn_lines)} function-section lines")
PYEOF
[ -s "$WORK/funcs.sh" ] || die "function section extraction produced an empty file"

# The extracted section must still wire the guard in and keep its own
# pieces; the guard script must carry the moved pieces (a regression on
# either side fails the suite here, loudly).
GUARD="$REPO_ROOT/scripts/wait-mergeable-guard.sh"
[ -f "$GUARD" ] || die "guard script missing: scripts/wait-mergeable-guard.sh"
grep -q '^try_push()' "$WORK/funcs.sh" || die "workflow regression: try_push() missing from the extracted step"
grep -q 'wait-mergeable-guard\.sh' "$WORK/funcs.sh" || die "workflow regression: the extracted step does not source scripts/wait-mergeable-guard.sh"
for fn in wait_for_checks confirm_merge_ready wait_for_mergeable; do
  grep -q "^${fn}()" "$GUARD" || die "guard regression: $fn() missing from scripts/wait-mergeable-guard.sh"
done
for v in SETTLE_SECONDS UNSTABLE_STREAK_LIMIT MERGE_MAX_ATTEMPTS MERGE_RETRY_BACKOFF CONFIRM_RETRY_BUDGET; do
  grep -q "^${v}=" "$GUARD" || die "guard regression: $v missing from scripts/wait-mergeable-guard.sh"
done
grep -q '^REQUIRED_CHECKS=(' "$GUARD" || die "guard regression: REQUIRED_CHECKS missing from scripts/wait-mergeable-guard.sh"
# The confirm query's head-SHA selector must be headRef.target…Commit.oid:
# the GraphQL Ref type has no oid field of its own (ANT-1776 — the v0.13.13
# run died on "Field 'oid' doesn't exist on type 'Ref'", 10 bad confirm
# reads, then a manual merge). The mock below mirrors the payload shape;
# these pins catch a query-side revert the mock cannot see.
grep -q 'headRef{target{\.\.\. on Commit{oid}}}' "$GUARD" || die "guard regression: the confirm query must read the head SHA via headRef{target{... on Commit{oid}}} (ANT-1776)"
! grep -q 'headRef{oid}' "$GUARD" || die "guard regression: headRef{oid} is not a valid GraphQL selector — Ref has no oid field (ANT-1776)"

# Build a statuses fixture from the workflow's own REQUIRED_CHECKS so the
# fixture tracks the ruleset list. $1 = output file, $2 = success|failure|missing.
build_statuses() {
  local out="$1" state="$2" ctxs
  ctxs=$(sed -n 's/^REQUIRED_CHECKS=(\(.*\))$/\1/p' "$GUARD" | head -n 1)
  [ -n "$ctxs" ] || die "could not parse REQUIRED_CHECKS from scripts/wait-mergeable-guard.sh"
  if [ "$state" = "missing" ]; then
    printf '{"statuses":[]}\n' > "$out"
    return 0
  fi
  printf '%s' "$ctxs" | grep -o '"[^"]*"' | tr -d '"' \
    | jq -R -s --arg st "$state" 'split("\n") | map(select(length > 0)) | {statuses: map({context: ., state: $st})}' > "$out"
}

# The mock prelude: fake clock, fake git, scenario-driven fake curl.
# Sourced by every scenario child BEFORE the extracted functions.
cat > "$WORK/prelude.sh" <<'PRELUDE'
FAKE_NOW="$T0"
date() {
  if [ "${1:-}" = "+%s" ]; then echo "$FAKE_NOW"; else command date "$@"; fi
}
sleep() { FAKE_NOW=$(( FAKE_NOW + $1 )); }
git() {
  local sub=""
  while [ $# -gt 0 ]; do
    case "$1" in
      -c|-C) shift 2 ;;
      -*) shift ;;
      *) sub="$1"; shift; break ;;
    esac
  done
  echo "git $sub $*" >> "$MOCK_DIR/calls.log"
  case "$sub" in
    config) return 0 ;;
    diff) cat "$MOCK_DIR/git_diff.out" 2>/dev/null || true; return 0 ;;
    log) cat "$MOCK_DIR/git_log.out" 2>/dev/null || true; return 0 ;;
    rev-parse) echo "$STAGED_SHA"; return 0 ;;
    *) return 0 ;;
  esac
}
curl() {
  local out="" wf="" method="" url="" a
  local -a args=("$@")
  local i=0 n=${#args[@]}
  while [ $i -lt $n ]; do
    a="${args[$i]}"
    case "$a" in
      -sS|-s|-S|--silent|--show-error) i=$((i+1)) ;;
      -o|-w|-X|-H|-d|-u|--max-time|--data|--data-binary|--location|-L|-f|--fail)
        case "$a" in
          -o) out="${args[$((i+1))]}" ;;
          -w) wf="${args[$((i+1))]}" ;;
          -X) method="${args[$((i+1))]}" ;;
        esac
        i=$((i+2)) ;;
      https://*|http://*) url="$a"; i=$((i+1)) ;;
      *) i=$((i+1)) ;;
    esac
  done
  echo "curl ${method:-GET} $url" >> "$MOCK_DIR/calls.log"
  case "$url" in
    *"/graphql"*)
      local cnt line head state http
      cnt=$(cat "$MOCK_DIR/graphql_n" 2>/dev/null || echo 0)
      cnt=$((cnt+1)); echo "$cnt" > "$MOCK_DIR/graphql_n"
      line=$(sed -n "${cnt}p" "$MOCK_DIR/graphql_seq" 2>/dev/null || true)
      if [ -z "$line" ]; then line=$(tail -n 1 "$MOCK_DIR/graphql_seq" 2>/dev/null || true); fi
      head=$(printf '%s' "$line" | jq -r '.head // empty')
      state=$(printf '%s' "$line" | jq -r '.state // empty')
      http=$(printf '%s' "$line" | jq -r '.http // 200')
      if [ -n "$head" ] && [ -n "$state" ]; then
        jq -n --arg h "$head" --arg s "$state" \
          '{data:{repository:{pullRequest:{headRef:{target:{oid:$h}},mergeStateStatus:$s}}}}' > "$out"
      else
        printf '{"data":{"repository":{"pullRequest":{"headRef":{"target":{}},"mergeStateStatus":null}}}}\n' > "$out"
      fi
      if [ -n "$wf" ]; then echo "$http"; fi
      return 0 ;;
    *"/commits/"*"/status"*)
      if [ -f "$MOCK_DIR/status_after_epoch" ] && [ "$FAKE_NOW" -ge "$(cat "$MOCK_DIR/status_after_epoch")" ]; then
        cat "$MOCK_DIR/statuses_late.json" 2>/dev/null || printf '{"statuses":[]}\n'
      else
        cat "$MOCK_DIR/statuses.json" 2>/dev/null || printf '{"statuses":[]}\n'
      fi
      return 0 ;;
    *"/merge"*)
      local cnt code
      cnt=$(cat "$MOCK_DIR/merge_n" 2>/dev/null || echo 0)
      cnt=$((cnt+1)); echo "$cnt" > "$MOCK_DIR/merge_n"
      code=$(sed -n "${cnt}p" "$MOCK_DIR/merge_seq" 2>/dev/null || true)
      if [ -z "$code" ]; then code=$(tail -n 1 "$MOCK_DIR/merge_seq" 2>/dev/null || echo 405); fi
      printf '{"message":"Mocked merge response (attempt %s)"}\n' "$cnt" > "$out"
      if [ -n "$wf" ]; then echo "$code"; fi
      return 0 ;;
    *"/pulls?"*)
      cat "$MOCK_DIR/pr_find.json" > "$out" 2>/dev/null || printf '[]\n' > "$out"
      if [ -n "$wf" ]; then echo 200; fi
      return 0 ;;
    *"/pulls")
      cat "$MOCK_DIR/pr_create.json" > "$out" 2>/dev/null || printf '{}\n' > "$out"
      if [ -n "$wf" ]; then echo 201; fi
      return 0 ;;
    *)
      if [ -n "$out" ]; then printf '{"message":"not found (mock default)"}\n' > "$out"; fi
      if [ -n "$wf" ]; then echo 404; fi
      return 0 ;;
  esac
}
PRELUDE

# run_scenario <name> <expected_rc> — builds the fixture + the scenario's
# child script, runs it, and exposes $WORK/<name>/mock/{result,output,...}.
run_scenario() {
  CUR="$1"
  local expected_rc="$2"
  local dir="$WORK/$CUR"
  rm -rf "$dir"
  mkdir -p "$dir/mock" "$dir/fixture/scripts"
  : > "$dir/mock/calls.log"
  printf '#!/usr/bin/env bash\nset -euo pipefail\necho "%s"\n' "$STUB_VERSION" \
    > "$dir/fixture/scripts/bump-version.sh"
  chmod +x "$dir/fixture/scripts/bump-version.sh"
  printf -- '- fixture commit subject\n' > "$dir/mock/git_log.out"
  : > "$dir/mock/git_diff.out"

  local invoke='rc=0
wait_for_mergeable "$PR_NUM" "$STAGED_SHA" || rc=$?'
  local extra_setup=""
  case "$CUR" in
    t-happy)
      printf '{"head":"%s","state":"CLEAN"}\n' "$STAGED_SHA" > "$dir/mock/graphql_seq"
      build_statuses "$dir/mock/statuses.json" success
      invoke='rc=0
confirm_merge_ready "$PR_NUM" "$STAGED_SHA" "$((T0 + 3600))" || rc=$?'
      ;;
    t-stale-clean-race)
      # GitHub stays on the stale CLEAN answer for the staged head while the
      # per-SHA statuses have not posted (the v0.13.12 read). Statuses go
      # green at T0+120 via the time hook.
      printf '{"head":"%s","state":"CLEAN"}\n' "$STAGED_SHA" > "$dir/mock/graphql_seq"
      build_statuses "$dir/mock/statuses.json" missing
      build_statuses "$dir/mock/statuses_late.json" success
      echo "$((T0 + 120))" > "$dir/mock/status_after_epoch"
      invoke='rc=0
confirm_merge_ready "$PR_NUM" "$STAGED_SHA" "$((T0 + 3600))" || rc=$?'
      ;;
    t-head-diverged)
      printf '{"head":"%s","state":"CLEAN"}\n' "$OLD_SHA" > "$dir/mock/graphql_seq"
      build_statuses "$dir/mock/statuses.json" success
      invoke='rc=0
confirm_merge_ready "$PR_NUM" "$STAGED_SHA" "$((T0 + 90))" || rc=$?'
      ;;
    t-behind-in-confirm)
      printf '{"head":"%s","state":"BEHIND"}\n' "$STAGED_SHA" > "$dir/mock/graphql_seq"
      build_statuses "$dir/mock/statuses.json" success
      invoke='rc=0
confirm_merge_ready "$PR_NUM" "$STAGED_SHA" "$((T0 + 3600))" || rc=$?'
      ;;
    t-check-failure)
      printf '{"head":"%s","state":"CLEAN"}\n' "$STAGED_SHA" > "$dir/mock/graphql_seq"
      build_statuses "$dir/mock/statuses.json" failure
      invoke='rc=0
confirm_merge_ready "$PR_NUM" "$STAGED_SHA" "$((T0 + 3600))" || rc=$?'
      ;;
    t-unstable-transient)
      {
        printf '{"head":"%s","state":"UNSTABLE"}\n' "$STAGED_SHA"
        printf '{"head":"%s","state":"UNSTABLE"}\n' "$STAGED_SHA"
        printf '{"head":"%s","state":"UNSTABLE"}\n' "$STAGED_SHA"
        printf '{"head":"%s","state":"CLEAN"}\n' "$STAGED_SHA"
      } > "$dir/mock/graphql_seq"
      build_statuses "$dir/mock/statuses.json" success
      invoke='rc=0
confirm_merge_ready "$PR_NUM" "$STAGED_SHA" "$((T0 + 3600))" || rc=$?'
      ;;
    t-unstable-persistent)
      printf '{"head":"%s","state":"UNSTABLE"}\n' "$STAGED_SHA" > "$dir/mock/graphql_seq"
      build_statuses "$dir/mock/statuses.json" success
      invoke='rc=0
confirm_merge_ready "$PR_NUM" "$STAGED_SHA" "$((T0 + 3600))" || rc=$?'
      ;;
    t-mergeable-clean-to-confirm)
      printf '{"head":"%s","state":"CLEAN"}\n' "$STAGED_SHA" > "$dir/mock/graphql_seq"
      build_statuses "$dir/mock/statuses.json" success
      ;;
    t-mergeable-unstable-transient)
      {
        printf '{"head":"%s","state":"UNSTABLE"}\n' "$STAGED_SHA"
        printf '{"head":"%s","state":"UNSTABLE"}\n' "$STAGED_SHA"
        printf '{"head":"%s","state":"UNSTABLE"}\n' "$STAGED_SHA"
        printf '{"head":"%s","state":"CLEAN"}\n' "$STAGED_SHA"
      } > "$dir/mock/graphql_seq"
      build_statuses "$dir/mock/statuses.json" success
      ;;
    t-mergeable-unstable-fail)
      printf '{"head":"%s","state":"UNSTABLE"}\n' "$STAGED_SHA" > "$dir/mock/graphql_seq"
      build_statuses "$dir/mock/statuses.json" success
      ;;
    t-try-push-405-retry)
      printf '{"head":"%s","state":"CLEAN"}\n' "$STAGED_SHA" > "$dir/mock/graphql_seq"
      build_statuses "$dir/mock/statuses.json" success
      printf '405\n200\n' > "$dir/mock/merge_seq"
      printf '[{"number":%s,"head":{"ref":"release/bump-%s"}}]\n' "$PR_NUM" "$STUB_VERSION" \
        > "$dir/mock/pr_find.json"
      invoke='rc=0
try_push || rc=$?'
      ;;
    t-try-push-405-persistent)
      printf '{"head":"%s","state":"CLEAN"}\n' "$STAGED_SHA" > "$dir/mock/graphql_seq"
      build_statuses "$dir/mock/statuses.json" success
      printf '405\n' > "$dir/mock/merge_seq"
      printf '[{"number":%s,"head":{"ref":"release/bump-%s"}}]\n' "$PR_NUM" "$STUB_VERSION" \
        > "$dir/mock/pr_find.json"
      invoke='rc=0
try_push || rc=$?'
      ;;
    t-try-push-405-diverge)
      # The first confirm consumes graphql reads 1-5 (phase-1 read + the
      # settle window); from read 6 on the head is the OLD sha, so the
      # post-405 re-confirm (budget shrunk to 30s) diverges and returns 3.
      {
        printf '{"head":"%s","state":"CLEAN"}\n' "$STAGED_SHA"
        printf '{"head":"%s","state":"CLEAN"}\n' "$STAGED_SHA"
        printf '{"head":"%s","state":"CLEAN"}\n' "$STAGED_SHA"
        printf '{"head":"%s","state":"CLEAN"}\n' "$STAGED_SHA"
        printf '{"head":"%s","state":"CLEAN"}\n' "$STAGED_SHA"
        printf '{"head":"%s","state":"CLEAN"}\n' "$OLD_SHA"
      } > "$dir/mock/graphql_seq"
      build_statuses "$dir/mock/statuses.json" success
      printf '405\n' > "$dir/mock/merge_seq"
      printf '[{"number":%s,"head":{"ref":"release/bump-%s"}}]\n' "$PR_NUM" "$STUB_VERSION" \
        > "$dir/mock/pr_find.json"
      extra_setup='CONFIRM_RETRY_BUDGET=30'
      invoke='rc=0
try_push || rc=$?'
      ;;
    *) die "unknown scenario $CUR" ;;
  esac

  cat > "$dir/run.sh" <<RUNEOF
source "\$MOCK_PRELUDE"
source "\$FUNCS_FILE"
cd "\$FIXTURE_DIR"
$extra_setup
$invoke
{ echo "RC=\$rc"; echo "ELAPSED=\$(( FAKE_NOW - T0 ))"; } >> "\$MOCK_DIR/result"
exit "\$rc"
RUNEOF

  env MOCK_DIR="$dir/mock" FIXTURE_DIR="$dir/fixture" \
    T0="$T0" PR_NUM="$PR_NUM" STUB_VERSION="$STUB_VERSION" \
    STAGED_SHA="$STAGED_SHA" OLD_SHA="$OLD_SHA" \
    GITHUB_REPOSITORY="vreckan-project/vreckan" GITHUB_SHA="$STAGED_SHA" \
    GITHUB_WORKSPACE="$REPO_ROOT" \
    GH_TOKEN="mock-app-token" PR_TOKEN="mock-pat-token" \
    MOCK_PRELUDE="$WORK/prelude.sh" FUNCS_FILE="$WORK/funcs.sh" \
    bash "$dir/run.sh" > "$dir/mock/output" 2>&1
  local child_rc=$?

  local got_rc got_elapsed
  got_rc=$(sed -n 's/^RC=//p' "$dir/mock/result" 2>/dev/null)
  got_elapsed=$(sed -n 's/^ELAPSED=//p' "$dir/mock/result" 2>/dev/null)
  if [ -z "$got_rc" ]; then
    bad "scenario produced no result (child rc=$child_rc) — output:"
    sed 's/^/    /' "$dir/mock/output"
    return 1
  fi
  check "child exit rc=$expected_rc" "$([ "$got_rc" = "$expected_rc" ] && echo 1 || echo 0)"
  [ "$child_rc" = "$expected_rc" ] || bad "child process rc=$child_rc (expected $expected_rc)"
}

result_of() { sed -n 's/^RC=//p' "$WORK/$1/mock/result"; }
elapsed_of() { sed -n 's/^ELAPSED=//p' "$WORK/$1/mock/result"; }
has_log() { grep -qF "$2" "$WORK/$1/mock/output"; }
check_log() { check "log contains: $2" "$(has_log "$1" "$2" && echo 1 || echo 0)"; }
check_nolog() { check "log excludes: $2" "$(has_log "$1" "$2" && echo 0 || echo 1)"; }
check_elapsed_ge() { check "elapsed >= $2s (got $(elapsed_of "$1")s)" "$([ "$(elapsed_of "$1")" -ge "$2" ] && echo 1 || echo 0)"; }
check_elapsed_le() { check "elapsed <= $2s (got $(elapsed_of "$1")s)" "$([ "$(elapsed_of "$1")" -le "$2" ] && echo 1 || echo 0)"; }
check_counter() { check "$2 == $3 (got $(cat "$WORK/$1/mock/$2" 2>/dev/null || echo missing))" "$([ "$(cat "$WORK/$1/mock/$2" 2>/dev/null)" = "$3" ] && echo 1 || echo 0)"; }
check_counter_ge() { check "$2 >= $3 (got $(cat "$WORK/$1/mock/$2" 2>/dev/null || echo missing))" "$([ "$(cat "$WORK/$1/mock/$2" 2>/dev/null || echo 0)" -ge "$3" ] && echo 1 || echo 0)"; }

SETTLE=$(sed -n 's/^SETTLE_SECONDS=//p' "$GUARD" | head -n 1)
STREAK=$(sed -n 's/^UNSTABLE_STREAK_LIMIT=//p' "$GUARD" | head -n 1)
MAXATT=$(sed -n 's/^MERGE_MAX_ATTEMPTS=//p' "$GUARD" | head -n 1)
[ -n "$SETTLE" ] && [ -n "$STREAK" ] && [ -n "$MAXATT" ] || die "constant extraction failed from scripts/wait-mergeable-guard.sh"

# -- t-happy: the clean confirm path really settles (re-reads) before 0.
run_scenario t-happy 0
check "rc=0" "$([ "$(result_of t-happy)" = 0 ] && echo 1 || echo 0)"
check_elapsed_ge t-happy "$SETTLE"
check_log t-happy "confirmed merge-ready"
check_counter_ge t-happy graphql_n 2

# -- t-stale-clean-race: THE incident regression. Stale CLEAN on the staged
# head with the per-SHA statuses unposted must not ride the settle window.
run_scenario t-stale-clean-race 0
check "rc=0" "$([ "$(result_of t-stale-clean-race)" = 0 ] && echo 1 || echo 0)"
check_elapsed_ge t-stale-clean-race $((120 + SETTLE))
check_log t-stale-clean-race "Waiting for the required checks"
check_log t-stale-clean-race "confirmed merge-ready"
check_counter_ge t-stale-clean-race graphql_n 2

# -- t-head-diverged: the head never converges -> 3 at the deadline.
run_scenario t-head-diverged 3
check "rc=3" "$([ "$(result_of t-head-diverged)" = 3 ] && echo 1 || echo 0)"
check_elapsed_ge t-head-diverged 90
check_elapsed_le t-head-diverged 120
check_log t-head-diverged "head never converged"
check_log t-head-diverged "re-deriving"

# -- t-behind-in-confirm: BEHIND mid-confirm -> immediate 3.
run_scenario t-behind-in-confirm 3
check "rc=3" "$([ "$(result_of t-behind-in-confirm)" = 3 ] && echo 1 || echo 0)"
check_elapsed_le t-behind-in-confirm 15
check_log t-behind-in-confirm "main moved while confirming"

# -- t-check-failure: a failing required status fails fast inside the window
# gate (the stale CLEAN must not win over a red check).
run_scenario t-check-failure 1
check "rc=1" "$([ "$(result_of t-check-failure)" = 1 ] && echo 1 || echo 0)"
check_elapsed_le t-check-failure 30
check_log t-check-failure "reported failure"

# -- t-unstable-transient / t-unstable-persistent: bounded UNSTABLE
# tolerance in the confirm path.
run_scenario t-unstable-transient 0
check "rc=0" "$([ "$(result_of t-unstable-transient)" = 0 ] && echo 1 || echo 0)"
check_elapsed_ge t-unstable-transient $((3 * 15 + SETTLE))
check_log t-unstable-transient "reads UNSTABLE"
check_log t-unstable-transient "confirmed merge-ready"

run_scenario t-unstable-persistent 1
check "rc=1" "$([ "$(result_of t-unstable-persistent)" = 1 ] && echo 1 || echo 0)"
check_elapsed_le t-unstable-persistent $((STREAK * 15 + 15))
check_log t-unstable-persistent "is unstable"
check_nolog t-unstable-persistent "confirmed merge-ready"

# -- wait_for_mergeable integration: CLEAN -> confirm pass-through, and the
# phase-1 UNSTABLE streak tolerance (30s cadence).
run_scenario t-mergeable-clean-to-confirm 0
check "rc=0" "$([ "$(result_of t-mergeable-clean-to-confirm)" = 0 ] && echo 1 || echo 0)"
check_log t-mergeable-clean-to-confirm "running the settle/confirm read"
check_log t-mergeable-clean-to-confirm "confirmed merge-ready"

run_scenario t-mergeable-unstable-transient 0
check "rc=0" "$([ "$(result_of t-mergeable-unstable-transient)" = 0 ] && echo 1 || echo 0)"
check_log t-mergeable-unstable-transient "reads UNSTABLE (streak"
check_log t-mergeable-unstable-transient "confirmed merge-ready"

run_scenario t-mergeable-unstable-fail 1
check "rc=1" "$([ "$(result_of t-mergeable-unstable-fail)" = 1 ] && echo 1 || echo 0)"
check_elapsed_le t-mergeable-unstable-fail $((STREAK * 30 + 30))
check_log t-mergeable-unstable-fail "is unstable"

# -- try_push: the 405 retry wrapper.
run_scenario t-try-push-405-retry 0
check "rc=0" "$([ "$(result_of t-try-push-405-retry)" = 0 ] && echo 1 || echo 0)"
check_counter t-try-push-405-retry merge_n 2
check_log t-try-push-405-retry "rejected HTTP 405"
check_log t-try-push-405-retry "re-confirming"
check_log t-try-push-405-retry "Merged PR #42"

run_scenario t-try-push-405-persistent 1
check "rc=1" "$([ "$(result_of t-try-push-405-persistent)" = 1 ] && echo 1 || echo 0)"
check_counter t-try-push-405-persistent merge_n "$MAXATT"
check_log t-try-push-405-persistent "returned HTTP 405"
check_nolog t-try-push-405-persistent "Merged PR #42"

run_scenario t-try-push-405-diverge 3
check "rc=3" "$([ "$(result_of t-try-push-405-diverge)" = 3 ] && echo 1 || echo 0)"
check_log t-try-push-405-diverge "rejected HTTP 405"
check_log t-try-push-405-diverge "head never converged"
check_counter t-try-push-405-diverge merge_n 1

echo
echo "results: $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]