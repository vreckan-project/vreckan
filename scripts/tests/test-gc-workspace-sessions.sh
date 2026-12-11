#!/usr/bin/env bash
# Test suite for scripts/gc-workspace-sessions.sh (ANT-965).
#
# Builds a local fixture — a bare "origin" plus one agent workspace holding a
# base repo and one worktree per scenario — serves a stub Paperclip API
# (issues + execution-workspaces both return []), runs the GC script for real
# against the fixture, and asserts the reclaim/keep verdicts from the
# manifest.
#
# Scenarios (worktrees are aged 2 days unless noted, past the 24 h grace):
#   stale     : branch deleted from origin, local tracking ref NOT pruned
#               -> RECLAIMED, "gone from remotes" (the ANT-965 fix: the stale
#               tracking ref must not short-circuit the ls-remote confirm)
#   unpushed  : branch never pushed, no tracking ref
#               -> RECLAIMED, "gone from remotes" (ANT-962/964 regression)
#   merged    : branch merged into main
#               -> RECLAIMED, "merged into main" (unchanged behavior)
#   live      : branch still present on origin
#               -> KEPT, "not merged/gone" (no false reclamation)
#   noremotes : tracking ref present, all remotes removed from config
#               -> KEPT (in doubt -> keep)
#   unreach   : tracking ref present, origin URL bogus (unreachable)
#               -> KEPT (in doubt -> keep; a remote that cannot be
#               confirmed against must not count as "confirmed absent")
#   doubt     : branch never pushed (no tracking ref), origin URL bogus
#               -> KEPT (in doubt -> keep; the pre-fix code reclaimed
#               here, since an unreachable remote left gone_confirmed=1)
#   young     : gone from origin but worktree mtime is fresh
#               -> KEPT, "young" (24 h grace)
#   active    : gone from origin but the worktree is the GC run's cwd
#               -> KEPT, "active" (active-run protection)
#
# Volume scenarios (ANT-1002; a fake `docker` CLI stands in for the daemon):
#   vol-done    : ant-900-sccache, unreferenced, ANT-900 done 2 days ago
#               -> RECLAIMED, "orphaned volume"
#   vol-ref     : ant-901-sccache, mounted by a container
#               -> KEPT, "referenced by container"
#   vol-active  : ant-902-sccache, unreferenced, ANT-902 in_progress
#               -> KEPT, "not terminal"
#   vol-young   : ant-903-sccache, unreferenced, ANT-903 done 2 hours ago
#               -> KEPT, "terminal only" (< 24 h terminal age)
#   vol-unknown : ant-904-sccache, unreferenced, no such issue in the API
#               -> KEPT, "unresolvable" (when in doubt, keep)
#   vol-noid    : ant-noid-cache, no issue number in the name
#               -> KEPT, "owning issue not derivable from name"
#   other-vol   : does not match the ant- prefix
#               -> absent from the manifest entirely
#
# Anonymous-volume scenarios (ANT-1724; the fake docker's `volume inspect`
# answers {{json .Labels}} from `fake-vol-labels/<name>`, absent -> null —
# what the real daemon prints for a volume without labels):
#   anon-old    : 64-hex name, anonymous label, 3 days old, no container
#                 -> RECLAIMED, "dangling anonymous volume" (>= 48h gate)
#   anon-young  : anonymous label, 2 hours old, no container
#                 -> KEPT, "young" (< 48h gate)
#   anon-ref    : anonymous label, 3 days old, mounted by a container
#                 -> KEPT, "referenced by container"
#   anon-nolabel: 64-hex name, NO label, 3 days old, no container
#                 -> absent from the manifest (the label is the only signal)
#   vreckan-sccache: named cache volume, no label
#                 -> absent from the manifest (named volumes are never
#                    anonymous; the intentional cache survives every sweep)
# The second run passes --no-anon-volume-sweep (the pass skips); the third
# run re-runs with --anon-volume-age-hours 999999 against a re-created old
# anonymous volume: the gate then KEEPS it "young" (the gate is respected).
#
# Build-dir prune scenarios (ANT-1199; the worktree is KEPT by the
# worktree sweep — branch still on origin — while its target/ and
# node_modules/ are judged against the owning issue's terminal state):
#   build-done  : worktree with uncommitted tracked work + target/ +
#                 node_modules/, ANT-910 done 2 days ago
#               -> worktree kept, both build dirs PRUNED, tracked work intact
#   build-open  : same shape, ANT-911 in_progress
#               -> build dirs KEPT, "not terminal"
#   build-tracked: target/ contains a git-TRACKED file, ANT-912 done
#               -> target/ KEPT, "git-tracked entries"
#   build-root  : target/ carries a foreign-owned (root-owned) entry,
#                 ANT-913 done; the local rm fails
#               -> target/ PRUNED via the host-sudo fallback
#   build-active: ANT-914 done, but the API reports an active execution
#                 workspace whose cwd is inside the worktree
#               -> build dirs KEPT, "active match"
#   build-mounted: ANT-915 done, but a RUNNING container carries a
#                 workspace-scoped bind mount on the base repo (the
#                 vreckan dev-container shape)
#               -> target/ KEPT, "bind-mounted by a running container"
#
# Broken-pointer / live-mount guard scenarios (ANT-1557):
#   broken-free   : broken .git pointer (worktree metadata removed), no
#                 running container mounts the base repo
#               -> RECLAIMED, "broken .git pointer" (existing behavior must
#                 be unchanged for worktrees no live container covers)
#   broken-mounted: same broken pointer, but a RUNNING container carries a
#                 workspace-scoped bind mount on the base repo (the
#                 ant-1548-scan incident shape of the 2026-12-02 run)
#               -> KEPT, "kept for manual review", directory intact
#   merged-mounted: branch merged into main, worktree under a RUNNING
#                 container's bind mount on the base repo
#               -> KEPT, "kept for manual review" (the merged/gone reclaim
#                 path carries the same hazard)

set -u -o pipefail

TESTS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "$TESTS_DIR/.." && pwd)"
GC="$REPO_DIR/gc-workspace-sessions.sh"

if [[ ! -f "$GC" ]]; then
  echo "FAIL: $GC not found" >&2
  exit 1
fi
if ! command -v python3 >/dev/null 2>&1; then
  echo "FAIL: python3 is required for the stub API server" >&2
  exit 1
fi

PASS=0
FAIL=0
pass() { echo "ok   - $1"; PASS=$((PASS + 1)); }
fail() { echo "FAIL - $1" >&2; FAIL=$((FAIL + 1)); }

FIXTURE="${GC_TEST_FIXTURE:-$(mktemp -d "${TMPDIR:-/tmp}/gc-workspace-sessions-test.XXXXXX")}"
# shellcheck disable=SC2329  # invoked via 'trap cleanup EXIT' below; shellcheck 0.11.0 does not track trap invocations here (false positive; no-op on 0.10.0)
cleanup() {
  # shellcheck disable=SC2317  # body runs from the EXIT trap
  [[ -n "${FAKE_PID:-}" ]] && kill "$FAKE_PID" 2>/dev/null
  # shellcheck disable=SC2317
  [[ "${GC_TEST_KEEP_FIXTURE:-0}" == 1 ]] || rm -rf "$FIXTURE"
}
trap cleanup EXIT

# ------------------------------------------------------------------- fixture --
WSROOT="$FIXTURE/workspaces/bobara"
ORIGINS="$FIXTURE/origins"
SCRATCH="$FIXTURE/scratch"
MANIFESTS="$FIXTURE/manifests"
PORT_FILE="$FIXTURE/api-port"
FAKE_API="$FIXTURE/fake-api.py"
FAKE_PID=""

mkdir -p "$ORIGINS" "$SCRATCH" "$MANIFESTS" "$WSROOT"

cat > "$FAKE_API" <<'PY'
import http.server
import json
import os
import sys
from datetime import datetime, timedelta, timezone
from urllib.parse import urlparse, parse_qs

def ts(delta):
    # RFC3339 with Z, matching the real API's completedAt/cancelledAt shape.
    return (datetime.now(timezone.utc) - delta).isoformat().replace("+00:00", "Z")

# Issue fixtures for the volume sweep (ANT-1002) and the build-dir prune
# (ANT-1199): the stub answers `?q=ANT-<n>` with the matching issue,
# everything else (status filters) with []. The `id` field matters: the GC
# script treats a match without an id as "no issue with this identifier".
ISSUES = {
    "ANT-900": {"id": "fixture-ant-900", "identifier": "ANT-900", "status": "done",
                "completedAt": ts(timedelta(days=2)), "cancelledAt": None},
    "ANT-901": {"id": "fixture-ant-901", "identifier": "ANT-901", "status": "done",
                "completedAt": ts(timedelta(days=2)), "cancelledAt": None},
    "ANT-902": {"id": "fixture-ant-902", "identifier": "ANT-902", "status": "in_progress",
                "completedAt": None, "cancelledAt": None},
    "ANT-903": {"id": "fixture-ant-903", "identifier": "ANT-903", "status": "done",
                "completedAt": ts(timedelta(hours=2)), "cancelledAt": None},
    "ANT-910": {"id": "fixture-ant-910", "identifier": "ANT-910", "status": "done",
                "completedAt": ts(timedelta(days=2)), "cancelledAt": None},
    "ANT-911": {"id": "fixture-ant-911", "identifier": "ANT-911", "status": "in_progress",
                "completedAt": None, "cancelledAt": None},
    "ANT-912": {"id": "fixture-ant-912", "identifier": "ANT-912", "status": "done",
                "completedAt": ts(timedelta(days=2)), "cancelledAt": None},
    "ANT-913": {"id": "fixture-ant-913", "identifier": "ANT-913", "status": "done",
                "completedAt": ts(timedelta(days=2)), "cancelledAt": None},
    "ANT-914": {"id": "fixture-ant-914", "identifier": "ANT-914", "status": "done",
                "completedAt": ts(timedelta(days=2)), "cancelledAt": None},
    "ANT-915": {"id": "fixture-ant-915", "identifier": "ANT-915", "status": "done",
                "completedAt": ts(timedelta(days=2)), "cancelledAt": None},
}

class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        q = parse_qs(urlparse(self.path).query)
        if "q" in q:
            body = json.dumps([i for k, i in ISSUES.items() if k == q["q"][0]]).encode()
        elif "execution-workspaces" in self.path:
            # ANT-1199: an active execution workspace whose cwd sits inside
            # a scenario worktree (FAKE_ACTIVE_CWD; empty -> []).
            cwd = os.environ.get("FAKE_ACTIVE_CWD", "")
            if cwd:
                body = json.dumps([{"status": "active", "cwd": cwd}]).encode()
            else:
                body = b"[]"
        else:
            body = b"[]"
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass

port_file = sys.argv[1]
server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
with open(port_file, "w") as f:
    f.write(str(server.server_address[1]))
server.serve_forever()
PY

# Fake `docker` CLI for the volume sweep. State lives in
# $FAKE_DOCKER_FIXTURE: `fake-volumes` (one name per line, the `volume ls -q`
# output), `fake-vol-refs/<name>` (non-empty => a container mounts it),
# `fake-vol-created/<name>` (the CreatedAt; also the existence marker that
# the volume still exists after `volume rm`), `fake-vol-labels/<name>` (the
# `{{json .Labels}}` answer; absent => null, ANT-1724).
FAKE_BIN="$FIXTURE/bin"
mkdir -p "$FAKE_BIN"
cat > "$FAKE_BIN/docker" <<'SH'
#!/usr/bin/env bash
fix="$FAKE_DOCKER_FIXTURE"
case "${1:-}" in
  volume)
    case "${2:-}" in
      ls) sed -n 's/^vol://p' "$fix/fake-volumes" ;;
      inspect)
        # ... -f {{.CreatedAt}} <name>  or  -f '{{json .Labels}}' <name>
        # (ANT-1724): the label format answers from fake-vol-labels/<name>;
        # a missing file prints null, what the real daemon prints for a
        # volume without labels.
        name="${@: -1}"
        case "${4:-}" in
          *Labels*) cat "$fix/fake-vol-labels/$name" 2>/dev/null || echo null ;;
          *)        cat "$fix/fake-vol-created/$name" 2>/dev/null || true ;;
        esac
        ;;
      rm)
        name="$3"
        if [[ -e "$fix/fake-vol-created/$name" ]]; then
          rm -f "$fix/fake-vol-created/$name" "$fix/fake-vol-labels/$name"
          echo "$name" >> "$fix/reclaimed-volumes"
        else
          echo "Error: no such volume: $name" >&2
          exit 1
        fi
        ;;
    esac
    ;;
  ps)
    case "${2:-}" in
      -q)
        # Running container ids (ANT-1199 mount-source collection; per-id
        # running state since ANT-1557): one id per line in
        # `fake-container-ids`; an id counts as RUNNING only when the
        # fixture also carries `running-<id>` (a listed-but-exited container
        # holds no live writer). `ps-down` makes the daemon query fail.
        [[ -f "$fix/ps-down" ]] && exit 1
        while IFS= read -r id; do
          [[ -n "$id" && -f "$fix/running-$id" ]] && echo "$id"
        done < "$fix/fake-container-ids" 2>/dev/null || true
        ;;
    esac
    # ... -aq --filter volume=<name>
    case "${4:-}" in
      volume=*)
        name="${4#volume=}"
        cat "$fix/fake-vol-refs/$name" 2>/dev/null || true
        ;;
    esac
    ;;
  inspect)
    # ... -f <fmt> <container-id>... — the GC passes the ids from
    # `ps -q`; the fake prints the bind source of each modelled container
    # (lines of `<id> <source>` in `fake-container-mounts`; containers
    # without a line contribute nothing).
    shift
    [[ "${1:-}" == -f ]] && shift 2
    for id in "$@"; do
      [[ -n "${id:-}" ]] || continue
      awk -v i="$id" '$1 == i { $1=""; sub(/^ /,""); print; exit }' \
        "$fix/fake-container-mounts" 2>/dev/null
    done
    ;;
  system)
    # ... df -v
    echo "Local Volumes space usage:"
    echo
    echo "VOLUME NAME   LINKS   SIZE"
    sed -n 's/^vol://p' "$fix/fake-volumes" | while read -r n; do
      [[ -n "$n" ]] || continue
      size="$(awk -v n="$n" '$1 == n { print $2; exit }' "$fix/fake-vol-sizes" 2>/dev/null)"
      echo "$n   0   ${size:-0B}"
    done
    ;;
esac
exit 0
SH
chmod +x "$FAKE_BIN/docker"

# Fake `ssh` + `sudo` for the host-sudo fallback test (ANT-1111): the fake
# ssh ignores the transport options, runs the remote command locally (so a
# foreign-owned tree is deleted the way the host's sudo would delete it),
# and exits 255 when the fixture carries an `unreachable` marker — a failed
# connection. The fake sudo records its command line and execs it as-is (no
# real privilege escalation: the simulation exercises the script's control
# flow, not root). FAKE_HOST_SUDO_FIXTURE is threaded from the GC invocation
# below.
HOSTFIX="$FIXTURE/host-sudo"
mkdir -p "$HOSTFIX"
: > "$HOSTFIX/cmds"
: > "$HOSTFIX/sudo-cmds"
: > "$HOSTFIX/git-calls"
# BASH_ENV override: some runtimes (the Paperclip agent sandbox) export
# BASH_ENV pointing at a .bashrc that re-prepends a runtime bin dir to PATH
# for every child bash — that dir carries a managed `git` wrapper that would
# shadow the fake git (and any other fake) in $FAKE_BIN. Point BASH_ENV at a
# no-op file for the GC invocation so $FAKE_BIN stays first.
NOOP_BASHRC="$FIXTURE/noop-bashrc"
: > "$NOOP_BASHRC"
cat > "$FAKE_BIN/ssh" <<'SH'
#!/usr/bin/env bash
fix="${FAKE_HOST_SUDO_FIXTURE:-}"
cmd=""
seen_user=0
lastarg=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    -i) shift 2 ;;
    -o) shift 2 ;;
    -*) shift ;;
    --) shift; break ;;
    *)
      if [[ "$seen_user" -eq 0 ]]; then
        seen_user=1
      else
        cmd="${cmd:+$cmd }$1"
      fi
      lastarg="$1"
      shift
      ;;
  esac
done
[[ -n "$fix" ]] && printf '%s\n' "$cmd" >> "$fix/cmds"
# Per-target reachability: `unreachable-<basename of the remote target>` in
# the fixture makes only that target's connection fail (a failed ssh), so
# multiple host-sudo scenarios can share one fake ssh. The remote command is
# `sudo rm -rf '<path>'` — peel off the prefix and the quotes.
target=""
if [[ -n "$lastarg" && "$lastarg" == *rm\ -rf\ * ]]; then
  target="${lastarg#*rm -rf }"
  target="${target#\'}"
  target="${target%\'}"
fi
if [[ -n "$fix" && -n "$target" ]] && [[ -f "$fix/unreachable-$(basename "$target")" ]]; then
  echo "ssh: connect to host (fake) port 22: Connection timed out" >&2
  exit 255
fi
[[ -n "$cmd" ]] || exit 0
bash -c "$cmd"
SH
cat > "$FAKE_BIN/sudo" <<'SH'
#!/usr/bin/env bash
fix="${FAKE_HOST_SUDO_FIXTURE:-}"
[[ -n "$fix" ]] && printf '%s\n' "$*" >> "$fix/sudo-cmds"
# The host's sudo runs the command as root, and root can unlink everything —
# so this execs the REAL rm (absolute path: the fake rm on PATH must not
# re-trigger the marker failure on the already-deleted tree).
exec /usr/bin/rm "${@:2}"
SH
chmod +x "$FAKE_BIN/ssh" "$FAKE_BIN/sudo"
# The fake git makes `worktree remove` fail when the target tree carries the
# foreign-owned marker — exactly what real git does on a root-owned tree
# (it cannot unlink the file, reports it, and exits non-zero). Without this
# the fake `git worktree remove --force` on an all-node-owned fixture would
# delete the marker first, and the GC's subsequent `rm -rf` would see a
# clean tree and never reach the host-sudo fallback. Every other git
# invocation delegates to the real git untouched.
cat > "$FAKE_BIN/git" <<'SH'
#!/usr/bin/env bash
real=/usr/bin/git
fix="${FAKE_HOST_SUDO_FIXTURE:-}"
[[ -n "$fix" ]] && printf 'git %s\n' "$*" >> "$fix/git-calls"
mode=""
for a in "$@"; do
  case "$a" in
    worktree) mode=worktree ;;
    remove) [[ "$mode" == worktree ]] && mode=remove ;;
  esac
done
if [[ "$mode" == remove ]]; then
  for a in "$@"; do
    if [[ -d "$a" ]] && find "$a" -name .gc-foreign-owned 2>/dev/null | grep -q .; then
      echo "error: failed to delete '$a/target/release/deps/.gc-foreign-owned': Permission denied" >&2
      exit 1
    fi
  done
fi
exec "$real" "$@"
SH
chmod +x "$FAKE_BIN/git"

# --- volume fixtures (ANT-1002, ANT-1724) ---
VOLREFS="$FIXTURE/fake-vol-refs"
VOLCREATED="$FIXTURE/fake-vol-created"
VOLLABELS="$FIXTURE/fake-vol-labels"
mkdir -p "$VOLREFS" "$VOLCREATED" "$VOLLABELS"
: > "$FIXTURE/fake-volumes"
: > "$FIXTURE/fake-vol-sizes"
: > "$FIXTURE/reclaimed-volumes"
add_fake_volume() { # name size [created] [refs...]
  local name="$1" size="$2" created="${3:-}"
  echo "vol:$name" >> "$FIXTURE/fake-volumes"
  echo "$name $size" >> "$FIXTURE/fake-vol-sizes"
  [[ -n "$created" ]] && printf '%s' "$created" > "$VOLCREATED/$name"
  shift $(( $# > 3 ? 3 : $# ))
  [[ $# -gt 0 ]] && printf '%s\n' "$@" > "$VOLREFS/$name"
}
add_fake_volume ant-900-sccache 10.5MB  "$(date -u -d '3 days ago' +%Y-%m-%dT%H:%M:%S.000Z)"
add_fake_volume ant-901-sccache 5.2MB   "$(date -u -d '3 days ago' +%Y-%m-%dT%H:%M:%S.000Z)" c0ffee01 c0ffee02
add_fake_volume ant-902-sccache 7.7MB   "$(date -u -d '3 days ago' +%Y-%m-%dT%H:%M:%S.000Z)"
add_fake_volume ant-903-sccache 1.1MB   "$(date -u -d '3 days ago' +%Y-%m-%dT%H:%M:%S.000Z)"
add_fake_volume ant-904-sccache 3.3MB   "$(date -u -d '3 days ago' +%Y-%m-%dT%H:%M:%S.000Z)"
add_fake_volume ant-noid-cache  0.5MB   "$(date -u -d '3 days ago' +%Y-%m-%dT%H:%M:%S.000Z)"
add_fake_volume other-vol       9.9MB   "$(date -u -d '3 days ago' +%Y-%m-%dT%H:%M:%S.000Z)"

# --- anonymous-volume fixtures (ANT-1724) ---
# Anonymous volumes carry docker's com.docker.volume.anonymous label and a
# 64-char hex name; the dangling shape a `docker rm` without -v leaves behind.
# vreckan-sccache is the intentional persistent named cache: old and
# unreferenced, but unlabeled — the label is the only reclaim signal.
set_fake_vol_labels() { # name labels-json
  printf '%s' "$2" > "$VOLLABELS/$1"
}
ANON_LABELED='{"com.docker.volume.anonymous":""}'
ANON_OLD_ID="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
ANON_YOUNG_ID="bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
ANON_REF_ID="cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
ANON_NOLABEL_ID="dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"
add_fake_volume "$ANON_OLD_ID"    2.2MB "$(date -u -d '3 days ago' +%Y-%m-%dT%H:%M:%S.000Z)"
set_fake_vol_labels "$ANON_OLD_ID" "$ANON_LABELED"
add_fake_volume "$ANON_YOUNG_ID"  0.1MB "$(date -u -d '2 hours ago' +%Y-%m-%dT%H:%M:%S.000Z)"
set_fake_vol_labels "$ANON_YOUNG_ID" "$ANON_LABELED"
add_fake_volume "$ANON_REF_ID"    1.5MB "$(date -u -d '3 days ago' +%Y-%m-%dT%H:%M:%S.000Z)" c0ffeeaa
set_fake_vol_labels "$ANON_REF_ID" "$ANON_LABELED"
add_fake_volume "$ANON_NOLABEL_ID" 0.9MB "$(date -u -d '3 days ago' +%Y-%m-%dT%H:%M:%S.000Z)"
add_fake_volume vreckan-sccache   4.7GB "$(date -u -d '30 days ago' +%Y-%m-%dT%H:%M:%S.000Z)"

# Each scenario gets its own base repo + bare origin so remote-config
# mutations (set-url / remote remove) cannot leak between scenarios.
# mk_base <name> creates $WSROOT/<name> (base; remote "origin" ->
# $ORIGINS/<name>; main pushed) and prints the base path.
mk_base() {
  local name="$1" base="$WSROOT/$1" origin="$ORIGINS/$1"
  git init -q --bare "$origin"
  git init -q -b main "$base"
  git -C "$base" config user.name gc-test
  git -C "$base" config user.email gc-test@vreckan.local
  git -C "$base" remote add origin "$origin"
  echo "$name" > "$base/base.txt"
  git -C "$base" add -A
  git -C "$base" commit -qm seed
  git -C "$base" push -q origin main >/dev/null
  echo "$base"
}

# add_wt <base> <wt-name> <branch> [start-point] — prints the worktree path
add_wt() {
  local base="$1" name="$2" branch="$3" start="${4:-main}"
  git -C "$base" worktree add -q -b "$branch" "$base/$name" "$start" >/dev/null
  echo "$base/$name"
}

commit_in() { # $1 = dir, $2 = file
  echo "$1 content" > "$1/$2"
  git -C "$1" add -A
  git -C "$1" commit -qm "$2"
}

push_b() { git -C "$1" push -q origin "$2" >/dev/null; }
# Delete the branch ON the bare origin without touching the base's tracking
# ref: `git push --delete` from the base would prune it, which is NOT the
# scenario under test (remote-side deletion, e.g. a squash-merge PR, with
# no `git fetch --prune` since).
del_b() {
  local origin
  origin="$(git -C "$1" config --get remote.origin.url)"
  git --git-dir="$origin" update-ref -d "refs/heads/$2"
}

# Age dirs 2 days back (past the 24 h grace). Must run after all in-tree git
# work: any file creation would bump the dir mtime again.
age_out() {
  local d
  for d in "$@"; do touch -d "2 days ago" "$d"; done
}

# --- scenario: stale (deleted on origin, tracking ref left behind) ---
S="$(mk_base stale)"; WT_STALE="$(add_wt "$S" stale stale-branch)"
commit_in "$WT_STALE" stale.txt
push_b "$S" stale-branch
del_b "$S" stale-branch
# NOTE: no `git fetch --prune` — refs/remotes/origin/stale-branch stays.
# Uncommitted work: exercises salvage-before-delete on a reclaimed worktree
# (must stay in front of the age_out batch, which backdates the dir mtime).
echo dirty > "$WT_STALE/dirty.txt"

# --- scenario: unpushed (never pushed, no tracking ref at all) ---
S="$(mk_base unpushed)"; WT_UNPUSHED="$(add_wt "$S" unpushed unpushed-branch)"
commit_in "$WT_UNPUSHED" unpushed.txt

# --- scenario: merged (fast-forwarded into main) ---
S="$(mk_base merged)"; WT_MERGED="$(add_wt "$S" merged merged-branch)"
commit_in "$WT_MERGED" merged.txt
push_b "$S" merged-branch
git -C "$S" merge -q --ff-only merged-branch
push_b "$S" main

# --- scenario: live (still present on origin) ---
S="$(mk_base live)"; WT_LIVE="$(add_wt "$S" live live-branch)"
commit_in "$WT_LIVE" live.txt
push_b "$S" live-branch

# --- scenario: noremotes (tracking ref present, remotes removed) ---
S="$(mk_base noremotes)"; WT_NOREMOTES="$(add_wt "$S" noremotes noremotes-branch)"
commit_in "$WT_NOREMOTES" noremotes.txt
push_b "$S" noremotes-branch
git -C "$S" remote remove origin

# --- scenario: unreach (tracking ref present, origin URL bogus) ---
S="$(mk_base unreach)"; WT_UNREACH="$(add_wt "$S" unreach unreach-branch)"
commit_in "$WT_UNREACH" unreach.txt
push_b "$S" unreach-branch
git -C "$S" remote set-url origin "$ORIGINS/no-such-remote"

# --- scenario: doubt (never pushed, no tracking ref, origin unreachable) ---
# The in-doubt case where the pre-fix code reclaimed: with no tracking ref
# the confirmation loop ran, found the only remote unreachable, and set
# gone_confirmed=1 anyway -> reclaim. Now unreachable means "in doubt" ->
# keep (consistent with the script's "when in doubt, keep" model).
S="$(mk_base doubt)"; WT_DOUBT="$(add_wt "$S" doubt doubt-branch)"
commit_in "$WT_DOUBT" doubt.txt
git -C "$S" remote set-url origin "$ORIGINS/no-such-remote-2"

# --- scenario: young (gone from origin, but worktree mtime is fresh) ---
S="$(mk_base young)"; WT_YOUNG="$(add_wt "$S" young young-branch)"
commit_in "$WT_YOUNG" young.txt
push_b "$S" young-branch
del_b "$S" young-branch

# --- scenario: active (gone from origin, but is the GC run's cwd) ---
S="$(mk_base active)"; WT_ACTIVE="$(add_wt "$S" active active-branch)"
commit_in "$WT_ACTIVE" active.txt
push_b "$S" active-branch
del_b "$S" active-branch

# --- scenario: host-sudo (ANT-1111) ---
# Merged branch, but the tree carries foreign-owned build output (a root-owned
# target/ from an as-root container build): the sandbox `rm -rf` fails after
# a partial delete (the fake rm emulates that via the marker file), and the
# host-sudo fallback must finish the job. -> RECLAIMED, "via host sudo".
S="$(mk_base host-sudo)"; WT_HOSTSUDO="$(add_wt "$S" host-sudo host-sudo-branch)"
commit_in "$WT_HOSTSUDO" host-sudo.txt
push_b "$S" host-sudo-branch
git -C "$S" merge -q --ff-only host-sudo-branch
push_b "$S" main
mkdir -p "$WT_HOSTSUDO/target/release/deps"
echo root-owned > "$WT_HOSTSUDO/target/release/deps/.gc-foreign-owned"

# --- scenario: host-unreach (ANT-1111) ---
# Same foreign-owned tree, but the host is unreachable (fake ssh exits 255):
# keep-and-record — the stale "kept" row must say the host was unreachable.
S="$(mk_base host-unreach)"; WT_HOSTUNREACH="$(add_wt "$S" host-unreach host-unreach-branch)"
commit_in "$WT_HOSTUNREACH" host-unreach.txt
push_b "$S" host-unreach-branch
git -C "$S" merge -q --ff-only host-unreach-branch
push_b "$S" main
mkdir -p "$WT_HOSTUNREACH/target/release/deps"
echo root-owned > "$WT_HOSTUNREACH/target/release/deps/.gc-foreign-owned"

# --- build-dir prune scenarios (ANT-1199) ---
# Each is a worktree whose branch is still on origin (so the worktree sweep
# KEEPS it: "not merged/gone") while its build dirs are judged against the
# owning issue's terminal state via the API. The worktree basename is the
# issue id, mirroring the real <agent>/<repo>/<TASK-ID> layout the sweep
# derives the owning issue from.
# build-done: uncommitted tracked work + target/ + node_modules/ (the
# ANT-808 shape); ANT-910 done -> worktree kept, both build dirs PRUNED,
# tracked work intact.
S="$(mk_base build-done)"; WT_BUILDDONE="$(add_wt "$S" ANT-910 build-done-branch)"
commit_in "$WT_BUILDDONE" build-done.txt
push_b "$S" build-done-branch
echo dirty > "$WT_BUILDDONE/build-done-dirty.txt"
mkdir -p "$WT_BUILDDONE/target/release/deps" "$WT_BUILDDONE/node_modules/pkg"
echo obj > "$WT_BUILDDONE/target/release/deps/lib.a"
echo js > "$WT_BUILDDONE/node_modules/pkg/index.js"
# build-open: same shape, ANT-911 in_progress -> both build dirs kept.
S="$(mk_base build-open)"; WT_BUILDOPE="$(add_wt "$S" ANT-911 build-open-branch)"
commit_in "$WT_BUILDOPE" build-open.txt
push_b "$S" build-open-branch
echo dirty > "$WT_BUILDOPE/build-open-dirty.txt"
mkdir -p "$WT_BUILDOPE/target/release/deps" "$WT_BUILDOPE/node_modules/pkg"
echo obj > "$WT_BUILDOPE/target/release/deps/lib.a"
echo js > "$WT_BUILDOPE/node_modules/pkg/index.js"
# build-tracked: target/ carries a git-TRACKED file (with untracked build
# output beside it); ANT-912 done -> target/ KEPT, the tracked file stays.
S="$(mk_base build-tracked)"; WT_BUILDTRACKED="$(add_wt "$S" ANT-912 build-tracked-branch)"
mkdir -p "$WT_BUILDTRACKED/target/keep"
echo tracked > "$WT_BUILDTRACKED/target/keep/keep.txt"
git -C "$WT_BUILDTRACKED" add target
git -C "$WT_BUILDTRACKED" commit -qm "track target/keep"
push_b "$S" build-tracked-branch
mkdir -p "$WT_BUILDTRACKED/target/release/deps"
echo obj > "$WT_BUILDTRACKED/target/release/deps/lib.a"
# build-root: target/ carries a foreign-owned (root-owned) entry, ANT-913
# done; the fake rm emulates the sandbox rm's permission failure (partial
# delete), so the host-sudo fallback must finish the prune.
S="$(mk_base build-root)"; WT_BUILDROOT="$(add_wt "$S" ANT-913 build-root-branch)"
commit_in "$WT_BUILDROOT" build-root.txt
push_b "$S" build-root-branch
mkdir -p "$WT_BUILDROOT/target/release/deps"
echo root-owned > "$WT_BUILDROOT/target/release/deps/.gc-foreign-owned"
# build-active: ANT-914 done, but the stub API reports an active execution
# workspace whose cwd sits inside the worktree -> build dirs kept ("active
# match"). FAKE_ACTIVE_CWD is exported at the stub server's startup below.
S="$(mk_base build-active)"; WT_BUILDACTIVE="$(add_wt "$S" ANT-914 build-active-branch)"
commit_in "$WT_BUILDACTIVE" build-active.txt
push_b "$S" build-active-branch
mkdir -p "$WT_BUILDACTIVE/target/release/deps"
echo obj > "$WT_BUILDACTIVE/target/release/deps/lib.a"
# build-mounted: target/, ANT-915 done, but a RUNNING container carries a
# workspace-scoped bind mount on the base repo (the vreckan dev-container
# shape) -> target/ KEPT, "bind-mounted by a running container". The fake
# docker below reports that container via fake-container-ids/mounts.
S="$(mk_base build-mounted)"; WT_BUILDMOUNTED="$(add_wt "$S" ANT-915 build-mounted-branch)"
commit_in "$WT_BUILDMOUNTED" build-mounted.txt
push_b "$S" build-mounted-branch
mkdir -p "$WT_BUILDMOUNTED/target/release/deps"
echo obj > "$WT_BUILDMOUNTED/target/release/deps/lib.a"
# --- broken-pointer / live-mount guard scenarios (ANT-1557) ---
# broken-free: the .git pointer is broken (the base's worktree metadata dir
# is gone) and NO running container mounts the base repo -> the broken-
# pointer reclaim path runs exactly as before (reclaim, salvage first).
S="$(mk_base broken-free)"; WT_BROKENFREE="$(add_wt "$S" broken-free broken-free-branch)"
commit_in "$WT_BROKENFREE" broken-free.txt
push_b "$S" broken-free-branch
rm -rf "$S/.git/worktrees/broken-free"
echo dirty > "$WT_BROKENFREE/broken-free-dirty.txt"
# broken-mounted: the incident shape of the 2026-12-02 run (ANT-1553):
# broken pointer on a worktree sitting in the base clone that a RUNNING
# container has bind-mounted (ant-1548-scan mounted bobverley's vreckan
# base at /app) -> KEPT for manual review, not reclaimed out from under
# the live session.
S="$(mk_base broken-mounted)"; WT_BROKENMOUNTED="$(add_wt "$S" broken-mounted broken-mounted-branch)"
commit_in "$WT_BROKENMOUNTED" broken-mounted.txt
push_b "$S" broken-mounted-branch
rm -rf "$S/.git/worktrees/broken-mounted"
# merged-mounted: branch merged into main, worktree under a RUNNING
# container's workspace-scoped bind mount on the base repo -> the
# merged/gone reclaim path keeps it for manual review.
S="$(mk_base merged-mounted)"; WT_MERGEDMOUNTED="$(add_wt "$S" merged-mounted merged-mounted-branch)"
commit_in "$WT_MERGEDMOUNTED" merged-mounted.txt
push_b "$S" merged-mounted-branch
git -C "$S" merge -q --ff-only merged-mounted-branch
push_b "$S" main
# broken-unreach: broken pointer while the docker daemon query fails (the
# fake `ps -q` exits 1 via the `ps-down` marker, created right before the
# GC's second run) -> the in-use check cannot run, so the worktree is kept
# when in doubt.
S="$(mk_base broken-unreach)"; WT_BROKENUNREACH="$(add_wt "$S" broken-unreach broken-unreach-branch)"
commit_in "$WT_BROKENUNREACH" broken-unreach.txt
push_b "$S" broken-unreach-branch
rm -rf "$S/.git/worktrees/broken-unreach"
# Four modelled containers: c0ffee99 is the build-mounted base repo (the
# ANT-1199 scenario); c0ffee98/c0ffee97/c0ffee96 are dev containers whose
# base-clone bind mounts cover the broken-mounted / merged-mounted /
# broken-unreach worktrees (ANT-1557). Sandbox-space paths, compared as-is;
# only paths under each source count as "in use". An id counts as RUNNING
# for the first GC run only when its `running-<id>` marker exists (an
# exited container holds no live writer).
printf 'c0ffee99\nc0ffee98\nc0ffee97\nc0ffee96\n' > "$FIXTURE/fake-container-ids"
{
  printf 'c0ffee99 %s\n' "$WSROOT/build-mounted"
  printf 'c0ffee98 %s\n' "$WSROOT/broken-mounted"
  printf 'c0ffee97 %s\n' "$WSROOT/merged-mounted"
  printf 'c0ffee96 %s\n' "$WSROOT/broken-unreach"
} > "$FIXTURE/fake-container-mounts"
for id in c0ffee99 c0ffee98 c0ffee97 c0ffee96; do
  touch "$FIXTURE/running-$id"
done

# Per-target reachability marker (see the fake ssh): only the host-unreach
# worktree's host connection fails.
touch "$HOSTFIX/unreachable-host-unreach"
# The fake rm emulates the sandbox rm's permission failure: when the target
# tree contains the foreign-owned marker anywhere (a root-owned file from an
# as-root container build), it performs a PARTIAL delete — every top-level
# entry that does not itself contain the marker goes away (including the
# .git pointer file, exactly as in the ANT-1110 incident), the marker's
# ancestor chain stays — and the command fails. Any rm whose arguments hold
# no marker delegates to the real rm untouched.
cat > "$FAKE_BIN/rm" <<'SH'
#!/usr/bin/env bash
real=/usr/bin/rm
for a in "$@"; do
  [[ -d "$a" ]] || continue
  if find "$a" -name .gc-foreign-owned 2>/dev/null | grep -q .; then
    for e in "$a"/* "$a"/.[!.]* "$a"/..?*; do
      [[ -e "$e" || -L "$e" ]] || continue
      if ! find "$e" -name .gc-foreign-owned 2>/dev/null | grep -q .; then
        "$real" -rf "$e"
      fi
    done
    echo "rm: cannot remove '$a/target/release/deps/.gc-foreign-owned': Permission denied" >&2
    exit 1
  fi
done
exec "$real" "$@"
SH
chmod +x "$FAKE_BIN/rm"

age_out "$WT_STALE" "$WT_UNPUSHED" "$WT_MERGED" "$WT_LIVE" \
  "$WT_NOREMOTES" "$WT_UNREACH" "$WT_DOUBT" "$WT_ACTIVE" \
  "$WT_HOSTSUDO" "$WT_HOSTUNREACH" \
  "$WT_BUILDDONE" "$WT_BUILDOPE" "$WT_BUILDTRACKED" \
  "$WT_BUILDROOT" "$WT_BUILDACTIVE" "$WT_BUILDMOUNTED" \
  "$WT_BROKENFREE" "$WT_BROKENMOUNTED" "$WT_MERGEDMOUNTED" \
  "$WT_BROKENUNREACH"
# $WT_YOUNG intentionally keeps its fresh mtime.

# --- stub API server ---
# FAKE_ACTIVE_CWD: the execution-workspaces endpoint reports one active
# workspace whose cwd sits inside the build-active worktree (ANT-1199);
# the python server reads the env var per request, so it must be fixed at
# startup.
FAKE_ACTIVE_CWD="$WT_BUILDACTIVE" python3 "$FAKE_API" "$PORT_FILE" &
FAKE_PID=$!
for _ in $(seq 1 50); do
  [[ -s "$PORT_FILE" ]] && break
  sleep 0.1
done
if [[ ! -s "$PORT_FILE" ]]; then
  echo "FAIL: stub API server did not start" >&2
  exit 1
fi
API_PORT="$(cat "$PORT_FILE")"

# ------------------------------------------------------------------- run GC --
SUMMARY="$(
  PATH="$FAKE_BIN:$PATH" \
  BASH_ENV="$NOOP_BASHRC" \
  PAPERCLIP_API_URL="http://127.0.0.1:${API_PORT}/api" \
  PAPERCLIP_API_KEY=test \
  PAPERCLIP_COMPANY_ID=test \
  PAPERCLIP_RUN_ID=gc-test-run \
  FAKE_DOCKER_FIXTURE="$FIXTURE" \
  FAKE_HOST_SUDO_FIXTURE="$HOSTFIX" \
    bash "$GC" \
    --workspace-root "$FIXTURE/workspaces" \
    --scratch-root "$SCRATCH" \
    --salvage-dir "$SCRATCH/salvage" \
    --manifest-dir "$MANIFESTS" \
    --cwd "$WT_ACTIVE" \
    --docker-bin "$FAKE_BIN/docker" \
    2>"$FIXTURE/gc-stderr"
)" || {
  echo "FAIL: gc script exited non-zero:" >&2
  cat "$FIXTURE/gc-stderr" >&2
  exit 1
}
MANIFEST="$(grep '^manifest: ' <<<"$SUMMARY" | sed 's/^manifest: //')"
if [[ ! -f "$MANIFEST" ]]; then
  echo "FAIL: manifest not found at $MANIFEST" >&2
  echo "$SUMMARY" >&2
  exit 1
fi

reclaimed_rows() { awk '/^## Reclaimed/,/^## Kept/' "$MANIFEST"; }
kept_rows() { awk '/^## Kept/,/^## Salvage/' "$MANIFEST"; }

# expect_reclaimed <name> <worktree-dir> <reason-substring>. The manifest
# greps on the unique worktree basename (robust to symlinked TMPDIR
# prefixes); the on-disk check uses the full dir.
expect_reclaimed() {
  local name="$1" dir="$2" why="$3" row
  row="$(reclaimed_rows | grep -F "/${name}\`" || true)"
  if [[ -n "$row" && "$row" == *"$why"* && ! -d "$dir" ]]; then
    pass "${name}: reclaimed (${why}), directory removed"
  else
    [[ -n "$row" ]] || row="<absent from Reclaimed section>"
    fail "${name}: expected RECLAIMED (${why}); manifest row: ${row}"
  fi
}

expect_kept() {
  local name="$1" dir="$2" why="$3" row
  row="$(kept_rows | grep -F "/${name}\`" || true)"
  if [[ -n "$row" && "$row" == *"$why"* && -d "$dir" ]]; then
    pass "${name}: kept (${why}), directory intact"
  else
    [[ -n "$row" ]] || row="<absent from Kept section>"
    fail "${name}: expected KEPT (${why}); manifest row: ${row}"
  fi
}

# ------------------------------------------------------------------ asserts --
expect_reclaimed stale     "$WT_STALE"     "gone from remotes"
expect_reclaimed unpushed  "$WT_UNPUSHED"  "gone from remotes"
expect_reclaimed merged    "$WT_MERGED"    "merged into main"
expect_kept      live      "$WT_LIVE"      "not merged/gone"
expect_kept      unreach   "$WT_UNREACH"   "not merged/gone"
expect_kept      doubt     "$WT_DOUBT"     "not merged/gone"
expect_kept      noremotes "$WT_NOREMOTES" "not merged/gone"
expect_kept      young     "$WT_YOUNG"     "young"
expect_kept      active    "$WT_ACTIVE"    "active"

# --- host-sudo fallback assertions (ANT-1111) ---
# The foreign-owned (fake marker) tree must be finished by the host sudo path,
# and the unreachable host must keep-and-record instead of a bare "rm failed".
expect_reclaimed host-sudo    "$WT_HOSTSUDO"    "reclaimed via host sudo"
expect_kept      host-unreach "$WT_HOSTUNREACH" "host sudo unreachable"
if grep -qF "rm -rf $WT_HOSTSUDO" "$HOSTFIX/sudo-cmds"; then
  pass "host-sudo: fake sudo received 'rm -rf <worktree>' on the host"
else
  fail "host-sudo: fake sudo did not receive the rm -rf for $WT_HOSTSUDO (cmds: $(cat "$HOSTFIX/sudo-cmds"))"
fi
if grep -qF "$WT_HOSTUNREACH" "$HOSTFIX/cmds"; then
  pass "host-unreach: the ssh attempt was made and failed (command logged)"
else
  fail "host-unreach: no ssh attempt logged for $WT_HOSTUNREACH (cmds: $(cat "$HOSTFIX/cmds"))"
fi

# --- build-dir prune assertions (ANT-1199) ---
# All five worktrees are kept by the worktree sweep (branch still on origin;
# build-active additionally by the active-workspace match) while the build
# dirs are judged against the owning issue's terminal state.
expect_kept ANT-910 "$WT_BUILDDONE"     "not merged/gone"
expect_kept ANT-911 "$WT_BUILDOPE"      "not merged/gone"
expect_kept ANT-912 "$WT_BUILDTRACKED"  "not merged/gone"
expect_kept ANT-913 "$WT_BUILDROOT"     "not merged/gone"
expect_kept ANT-914 "$WT_BUILDACTIVE"   "active"
# build-done (the ANT-808 shape): both build dirs pruned, tracked work intact.
expect_reclaimed "ANT-910/target"       "$WT_BUILDDONE/target"       "regenerable build dir"
expect_reclaimed "ANT-910/node_modules" "$WT_BUILDDONE/node_modules" "regenerable build dir"
if [[ -f "$WT_BUILDDONE/build-done-dirty.txt" ]]; then
  pass "build-done: uncommitted tracked work survived the prune"
else
  fail "build-done: uncommitted tracked work missing after the prune"
fi
# build-open: issue not terminal -> both dirs kept.
expect_kept "ANT-911/target"       "$WT_BUILDOPE/target"       "not terminal"
expect_kept "ANT-911/node_modules" "$WT_BUILDOPE/node_modules" "not terminal"
# build-tracked: git-tracked entries under target/ keep the whole dir.
expect_kept "ANT-912/target" "$WT_BUILDTRACKED/target" "git-tracked entries"
if [[ -f "$WT_BUILDTRACKED/target/keep/keep.txt" ]]; then
  pass "build-tracked: the git-tracked file under target/ survived"
else
  fail "build-tracked: the git-tracked file under target/ is missing"
fi
# build-root: the local rm failed on the foreign-owned tree; the host-sudo
# fallback finished the prune.
expect_reclaimed "ANT-913/target" "$WT_BUILDROOT/target" "reclaimed via host sudo"
if grep -qF "rm -rf $WT_BUILDROOT/target" "$HOSTFIX/sudo-cmds"; then
  pass "build-root: fake sudo received 'rm -rf <worktree>/target' on the host"
else
  fail "build-root: fake sudo did not receive the target prune (cmds: $(cat "$HOSTFIX/sudo-cmds"))"
fi
# build-active: active execution workspace cwd inside -> kept, active match.
expect_kept "ANT-914/target" "$WT_BUILDACTIVE/target" "active match"
# build-mounted: a running container with a workspace-scoped bind mount on
# the base repo marks the worktree in use -> target/ kept.
expect_kept ANT-915 "$WT_BUILDMOUNTED" "not merged/gone"
expect_kept "ANT-915/target" "$WT_BUILDMOUNTED/target" "bind-mounted by a running container"

# --- broken-pointer / live-mount guard assertions (ANT-1557) ---
# broken-free: unmounted broken-pointer worktree still reclaims (the guard
# must not change behavior for worktrees no running container covers).
expect_reclaimed broken-free "$WT_BROKENFREE" "broken .git pointer"
# broken-mounted: the incident shape — the live bind mount on the base
# clone keeps the broken-pointer worktree (manual-review flag).
expect_kept broken-mounted "$WT_BROKENMOUNTED" "kept for manual review"
# merged-mounted: the merged/gone reclaim path carries the same guard.
expect_kept merged-mounted "$WT_MERGEDMOUNTED" "kept for manual review"
# broken-unreach (first of two runs): its base clone is mounted by a
# RUNNING container -> kept for manual review. The second run (daemon
# down) reuses this worktree for the docker-unreachable keep.
expect_kept broken-unreach "$WT_BROKENUNREACH" "kept for manual review"

# Salvage-before-delete: the reclaimed stale worktree had uncommitted work;
# the manifest's Salvage section must list the patch and it must exist.
SALVAGE_LISTED="$(awk '/^## Salvage artifacts/,/^## Totals/' "$MANIFEST" | grep -c '^- /' || true)"
if [[ "$SALVAGE_LISTED" -ge 1 ]] && ls "$SCRATCH/salvage"/*.patch >/dev/null 2>&1; then
  pass "salvage-before-delete: patch listed in manifest and written to $SCRATCH/salvage"
else
  fail "salvage-before-delete: expected a salvage patch for the reclaimed stale worktree (listed=${SALVAGE_LISTED})"
fi

# The stub API must have been reachable (otherwise every merged/gone
# candidate is kept "when in doubt" and the reclaimed asserts above would
# already have failed — make it explicit for the manifest narrative).
if grep -q 'API signals: ok' "$MANIFEST"; then
  pass "API signals: ok (stub served both endpoints)"
else
  fail "API signals not ok: $(grep 'API signals' "$MANIFEST" || echo 'missing')"
fi

# --- volume sweep assertions (ANT-1002) ---
# Volume manifest rows use the `volume:<name>` path form.
vol_reclaimed_rows() { awk '/^## Reclaimed/,/^## Kept/' "$MANIFEST"; }
vol_kept_rows() { awk '/^## Kept/,/^## Salvage/' "$MANIFEST"; }

expect_volume_reclaimed() { # name reason-substring
  local name="$1" why="$2" row
  row="$(vol_reclaimed_rows | grep -F "volume:${name}\`" || true)"
  if [[ -n "$row" && "$row" == *"$why"* ]] \
     && grep -qx "$name" "$FIXTURE/reclaimed-volumes" \
     && [[ ! -e "$VOLCREATED/$name" ]]; then
    pass "vol ${name}: reclaimed (${why}), fake volume removed"
  else
    [[ -n "$row" ]] || row="<absent from Reclaimed section>"
    fail "vol ${name}: expected RECLAIMED (${why}); manifest row: ${row}"
  fi
}

expect_volume_kept() { # name reason-substring
  local name="$1" why="$2" row
  row="$(vol_kept_rows | grep -F "volume:${name}\`" || true)"
  if [[ -n "$row" && "$row" == *"$why"* ]] \
     && [[ -e "$VOLCREATED/$name" ]]; then
    pass "vol ${name}: kept (${why}), fake volume intact"
  else
    [[ -n "$row" ]] || row="<absent from Kept section>"
    fail "vol ${name}: expected KEPT (${why}); manifest row: ${row}"
  fi
}

expect_volume_reclaimed ant-900-sccache "orphaned volume"
expect_volume_kept      ant-901-sccache "referenced by container"
expect_volume_kept      ant-902-sccache "not terminal"
expect_volume_kept      ant-903-sccache "terminal only"
expect_volume_kept      ant-904-sccache "unresolvable"
expect_volume_kept      ant-noid-cache  "owning issue not derivable from name"

# The non-matching volume must not be judged at all.
if grep -q "volume:other-vol" "$MANIFEST"; then
  fail "vol other-vol: absent-prefix volume appears in the manifest"
else
  pass "vol other-vol: absent from the manifest (prefix not matched)"
fi

# --- anonymous-volume assertions (ANT-1724) ---
# The labeled old+unreferenced anonymous volume reclaims; the young and the
# referenced ones keep; the unlabeled 64-hex volume and the named
# vreckan-sccache cache carry no anonymous label -> never judged, absent.
expect_volume_reclaimed "$ANON_OLD_ID" "dangling anonymous volume"
expect_volume_kept      "$ANON_YOUNG_ID" "young"
expect_volume_kept      "$ANON_REF_ID" "referenced by container"
for absent_vol in "$ANON_NOLABEL_ID" vreckan-sccache; do
  if grep -q "volume:${absent_vol}" "$MANIFEST"; then
    fail "vol ${absent_vol}: non-anonymous volume appears in the manifest"
  else
    pass "vol ${absent_vol}: absent from the manifest (no anonymous label)"
  fi
done
if grep -qF 'ok (3 anonymous of 6 non-ant-* volumes checked)' "$MANIFEST"; then
  pass "anon pass note: 3 anonymous of 6 non-prefix volumes checked"
else
  fail "anon pass note missing/wrong: $(grep -i 'anonymous' "$MANIFEST" || echo 'no Anonymous volumes line')"
fi

# The reclaimed volume's bytes must be counted in the totals line (the
# reclaimed ant-900-sccache is 10.5MB = 10,500,000 bytes; worktree reclaims
# only add to it).
FREED="$(grep 'Bytes freed:' "$MANIFEST" 2>/dev/null | grep -oE '[0-9]+$' || true)"
if [[ -n "$FREED" ]] && [[ "$FREED" -ge 10500000 ]]; then
  pass "totals: reclaimed volume bytes included in Bytes freed (${FREED})"
else
  fail "totals: Bytes freed does not include the reclaimed volume: $(grep 'Bytes freed' "$MANIFEST" || echo 'missing')"
fi

# ------------------------------------------- second run: docker daemon down --
# The `ps-down` marker makes the fake `ps -q` fail, so the GC cannot list
# running containers and MOUNTS_OK stays 0. Every worktree whose verdict
# would otherwise be "reclaim" must now be kept when in doubt. The first
# run already reclaimed the reclaimable-and-unmounted worktrees, so the
# three surviving candidates (broken-mounted, broken-unreach,
# merged-mounted) all hit the docker-unreachable keep path on re-judgment.
touch "$FIXTURE/ps-down"
SUMMARY2="$(
  PATH="$FAKE_BIN:$PATH" \
  BASH_ENV="$NOOP_BASHRC" \
  PAPERCLIP_API_URL="http://127.0.0.1:${API_PORT}/api" \
  PAPERCLIP_API_KEY=test \
  PAPERCLIP_COMPANY_ID=test \
  PAPERCLIP_RUN_ID=gc-test-run-2 \
  FAKE_DOCKER_FIXTURE="$FIXTURE" \
  FAKE_HOST_SUDO_FIXTURE="$HOSTFIX" \
    bash "$GC" \
    --workspace-root "$FIXTURE/workspaces" \
    --scratch-root "$SCRATCH" \
    --salvage-dir "$SCRATCH/salvage" \
    --manifest-dir "$MANIFESTS" \
    --cwd "$WT_ACTIVE" \
    --docker-bin "$FAKE_BIN/docker" \
    --no-anon-volume-sweep \
    2>"$FIXTURE/gc-stderr-2"
)" || {
  echo "FAIL: second gc run exited non-zero:" >&2
  cat "$FIXTURE/gc-stderr-2" >&2
  exit 1
}
MANIFEST2="$(grep '^manifest: ' <<<"$SUMMARY2" | sed 's/^manifest: //')"
if [[ ! -f "$MANIFEST2" ]]; then
  echo "FAIL: second manifest not found at $MANIFEST2" >&2
  echo "$SUMMARY2" >&2
  exit 1
fi
reclaimed_rows2() { awk '/^## Reclaimed/,/^## Kept/' "$MANIFEST2"; }
kept_rows2() { awk '/^## Kept/,/^## Salvage/' "$MANIFEST2"; }
expect_kept2() { # name worktree-dir reason-substring
  local name="$1" dir="$2" why="$3" row
  row="$(kept_rows2 | grep -F "/${name}\`" || true)"
  if [[ -n "$row" && "$row" == *"$why"* && -d "$dir" ]]; then
    pass "${name}: 2nd run kept (${why}), directory intact"
  else
    [[ -n "$row" ]] || row="<absent from Kept section>"
    fail "${name}: 2nd run expected KEPT (${why}); manifest row: ${row}"
  fi
}
# All three are otherwise reclaimable (broken pointer or merged branch,
# aged past grace, API still reachable) — with the daemon down the in-use
# check cannot run, so they must be kept, not reclaimed.
expect_kept2 broken-mounted "$WT_BROKENMOUNTED" "docker unreachable"
expect_kept2 broken-unreach "$WT_BROKENUNREACH" "docker unreachable"
expect_kept2 merged-mounted "$WT_MERGEDMOUNTED" "docker unreachable"
# The manifest must say the mount check could not run.
if grep -q 'unavailable' "$MANIFEST2"; then
  pass "2nd run manifest: mount check marked unavailable"
else
  fail "2nd run manifest: mount check note not marked unavailable: $(grep -i 'mount' "$MANIFEST2" || echo 'missing')"
fi
# --no-anon-volume-sweep: the anonymous pass must record its skip.
if grep -qF 'Anonymous volumes' "$MANIFEST2" && grep -qF 'skipped (--no-anon-volume-sweep)' "$MANIFEST2"; then
  pass "2nd run manifest: anonymous pass skipped (--no-anon-volume-sweep)"
else
  fail "2nd run manifest: anonymous skip note missing: $(grep -i 'anonymous' "$MANIFEST2" || echo 'no Anonymous volumes line')"
fi

# ------------------------------------------- third run: anonymous age gate --
# --anon-volume-age-hours 999999 puts the gate out of reach. The run-1
# victim (ANON_OLD_ID) is restored on the fake daemon (its created/label
# files were deleted by the reclaim) and must now be KEPT "young" instead
# of reclaimed — the age gate is respected, not just the label and the
# dangling check. The daemon is back up (ps-down removed).
rm -f "$FIXTURE/ps-down"
printf '%s' "$(date -u -d '3 days ago' +%Y-%m-%dT%H:%M:%S.000Z)" > "$VOLCREATED/$ANON_OLD_ID"
set_fake_vol_labels "$ANON_OLD_ID" "$ANON_LABELED"
SUMMARY3="$(
  PATH="$FAKE_BIN:$PATH" \
  BASH_ENV="$NOOP_BASHRC" \
  PAPERCLIP_API_URL="http://127.0.0.1:${API_PORT}/api" \
  PAPERCLIP_API_KEY=test \
  PAPERCLIP_COMPANY_ID=test \
  PAPERCLIP_RUN_ID=gc-test-run-3 \
  FAKE_DOCKER_FIXTURE="$FIXTURE" \
  FAKE_HOST_SUDO_FIXTURE="$HOSTFIX" \
    bash "$GC" \
    --workspace-root "$FIXTURE/workspaces" \
    --scratch-root "$SCRATCH" \
    --salvage-dir "$SCRATCH/salvage" \
    --manifest-dir "$MANIFESTS" \
    --cwd "$WT_ACTIVE" \
    --docker-bin "$FAKE_BIN/docker" \
    --anon-volume-age-hours 999999 \
    2>"$FIXTURE/gc-stderr-3"
)" || {
  echo "FAIL: third gc run exited non-zero:" >&2
  cat "$FIXTURE/gc-stderr-3" >&2
  exit 1
}
MANIFEST3="$(grep '^manifest: ' <<<"$SUMMARY3" | sed 's/^manifest: //')"
if [[ ! -f "$MANIFEST3" ]]; then
  echo "FAIL: third manifest not found at $MANIFEST3" >&2
  echo "$SUMMARY3" >&2
  exit 1
fi
kept_rows3() { awk '/^## Kept/,/^## Salvage/' "$MANIFEST3"; }
expect_kept3() { # name reason-substring
  local name="$1" why="$2" row
  row="$(kept_rows3 | grep -F "volume:${name}\`" || true)"
  if [[ -n "$row" && "$row" == *"$why"* && -e "$VOLCREATED/$name" ]]; then
    pass "vol ${name}: 3rd run kept (${why}), fake volume intact"
  else
    [[ -n "$row" ]] || row="<absent from Kept section>"
    fail "vol ${name}: 3rd run expected KEPT (${why}); manifest row: ${row}"
  fi
}
expect_kept3 "$ANON_OLD_ID" "young"
expect_kept3 "$ANON_YOUNG_ID" "young"
expect_kept3 "$ANON_REF_ID" "referenced by container"
if grep -qF 'age >= 999999h' "$MANIFEST3"; then
  pass "3rd run manifest: anonymous age gate flag plumbed through (--anon-volume-age-hours 999999)"
else
  fail "3rd run manifest: age gate not visible: $(grep -i 'anonymous' "$MANIFEST3" || echo 'no Anonymous volumes line')"
fi
# ANON_OLD_ID was reclaimed in run 1 (its name is in reclaimed-volumes);
# the 3rd-run keep must NOT have re-reclaimed it: the created file survived
# (checked above) and no second reclaim entry appeared for it.
if [[ "$(grep -xc "$ANON_OLD_ID" "$FIXTURE/reclaimed-volumes")" == 1 ]]; then
  pass "3rd run: the gated anonymous volume was not reclaimed a second time"
else
  fail "3rd run: reclaimed-volumes log shows $(grep -xc "$ANON_OLD_ID" "$FIXTURE/reclaimed-volumes") entries for $ANON_OLD_ID"
fi

echo
echo "test-gc-workspace-sessions: ${PASS} passed, ${FAIL} failed"
[[ "$FAIL" -eq 0 ]] || exit 1
exit 0
