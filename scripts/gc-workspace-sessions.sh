#!/usr/bin/env bash
# gc-workspace-sessions.sh — standing GC for Paperclip agent workspaces (ANT-716 / ANT-717).
#
# Reclaims, daily and idempotently:
#   1. Stale per-session clones:
#        <workspace>/.paperclip-runtime/detached-repositories/<uuid>/
#      older than --ttl-days (mtime) that are not the workspace of an active run.
#   2. Orphaned worktrees: worktrees whose `.git` pointer is broken (its base
#      repo is gone) or whose branch is merged into main / gone from the
#      remotes — under agent workspaces and under the scratch root. A
#      worktree at or under a RUNNING container's bind mount is never
#      reclaimed (ANT-1557): the live session sees the directory vanish out
#      from under it — the 2026-12-02 run reclaimed bobverley's ANT-1548
#      worktree out of the base clone that container ant-1548-scan had
#      mounted at /app (ANT-1553).
#   3. Orphaned docker volumes (ANT-1002, ANT-1724):
#        a) named volumes whose name matches --volume-prefix (default ant-),
#           with no container (running or exited) mounting them, whose owning
#           Paperclip issue (ant-945-sccache -> ANT-945) has been terminal
#           (done/cancelled) for --volume-terminal-hours (default 24);
#        b) anonymous volumes — the com.docker.volume.anonymous label docker
#           sets on them — with no container (running or exited) referencing
#           them and older than --anon-volume-age-hours (default 48): the
#           shape a `docker rm` without -v leaves behind (docker run --rm
#           self-cleans anonymous volumes since docker 29). Named volumes
#           (vreckan-sccache et al.) carry no such label and are never
#           touched by this pass.
#   4. Regenerable build dirs in terminal worktrees (ANT-1199): `target/` and
#      `node_modules/` inside worktrees whose owning issue
#      (worktree name <agent-ws>/<TASK-ID> -> TASK-ID) is terminal
#      (done/cancelled) per the Paperclip API — pruned even when the
#      worktree itself is kept (uncommitted tracked changes, unmerged
#      branch, ...). Build output only: git-tracked entries are never
#      touched, and the worktree's tracked changes stay intact.
#
# Safety model (hard constraints from ANT-716):
#   - The current run's own workspace (--cwd) is never reclaimed.
#   - A worktree at or under a running container's bind mount source is
#     never reclaimed (ANT-1557): the session in that container is live, and
#     deleting the worktree from the base clone it is mounted from makes it
#     vanish from the container's view mid-session. The mount list covers
#     running containers only (an exited container holds no live writer).
#     Docker unreachable = the in-use check cannot run = keep when in doubt.
#   - Active runs/checkouts are detected via the Paperclip API (issue run ids,
#     execution-workspace cwds). If the API is unreachable, candidates are
#     KEPT ("when in doubt, keep") and the manifest says so.
#   - Anything with uncommitted work is salvaged first: `git diff` + untracked
#     files go to a patch under --salvage-dir; the patch path is listed in the
#     manifest.
#   - Volumes keep-and-record on any doubt: referenced by a container, owning
#     issue not terminal or not queryable, API/docker unreachable.
#   - Anonymous volumes keep-and-record on any doubt: a container references
#     them, the creation timestamp is unreadable, or the age gate
#     (--anon-volume-age-hours) has not been reached. The anonymous label is
#     the only reclaim signal: a volume whose labels cannot be read is not
#     treated as anonymous (never reclaimed by doubt).
#   - Build-dir pruning keep-and-records on any doubt: issue not terminal or
#     not queryable, API/docker unreachable, tracked entries under the build
#     dir, a running container with a workspace-scoped bind mount over the
#     worktree (a live dev session), unreadable git metadata, or the current
#     run's own workspace.
#
# Output: a markdown manifest under --manifest-dir (durable) plus a short
# machine-readable summary on stdout. Exit 0 on a completed sweep (even a
# no-op), 1 on fatal errors.

set -u -o pipefail

# ---------------------------------------------------------------- defaults --
WORKSPACE_ROOT="/paperclip/workspaces"   # agent workspaces: <root>/<agent>/<ws>
SCRATCH_ROOT="/paperclip/tmp"            # scratch root scanned for orphans
TTL_DAYS=7                               # session-clone age threshold
GRACE_HOURS=24                           # min age before reclaiming merged/gone worktrees
SALVAGE_DIR="$SCRATCH_ROOT/ant-716-salvage"
MANIFEST_DIR="$SCRATCH_ROOT/ant-716-manifest"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
MANIFEST_NAME="gc-ant716-${STAMP}"
API_URL="${PAPERCLIP_API_URL:-}"
API_KEY="${PAPERCLIP_API_KEY:-}"
COMPANY_ID="${PAPERCLIP_COMPANY_ID:-}"
RUN_ID="${PAPERCLIP_RUN_ID:-}"
CURRENT_CWD="$(pwd -P)"
DRY_RUN=0
SCAN_MAXDEPTH=4                          # how deep to scan for .git pointer files
DOCKER_BIN="docker"                      # docker CLI used by the volume sweep
VOLUME_PREFIX="ant-"                     # volume name prefix swept (ANT-1002)
VOLUME_TERMINAL_HOURS=24                 # owning issue must be terminal this long
ANON_VOLUME_SWEEP=1                      # 3rd-sweep pass: dangling anonymous volumes (ANT-1724)
ANON_VOLUME_AGE_HOURS=48                 # min age before reclaiming an anonymous volume
ANON_VOLUME_LABEL="com.docker.volume.anonymous"  # docker's anonymous-volume label
BUILD_PRUNE=1                            # 4th sweep: prune build dirs in terminal worktrees (ANT-1199)
# Host-side root of the data tree the docker daemon bind-mounts: on
# paperclip01 the daemon sees /srv/paperclip/data where the sandbox sees
# /paperclip (ANT-343). Mount sources from `docker inspect` live in the
# host's path space and are translated with this before they are compared
# against sandbox-space worktree paths.
HOST_DATA_ROOT="/srv/paperclip/data"
# Host-sudo fallback for rm failures on foreign-owned (root-owned) trees
# (ANT-1111): a container build that ran as root against a mounted worktree
# leaves root-owned entries the sandbox user cannot unlink. The paperclip01
# host sees the same tree (/paperclip -> /srv/paperclip/data, ANT-343) and
# jdee has passwordless sudo there, so the reclaim is re-issued over SSH.
HOST_SUDO_SSH_TARGET="jdee@172.18.0.1"   # paperclip01 host (docker bridge gateway)
HOST_SUDO_SSH_KEY_ENV="INTEGRATIONS_PAPERCLIP01_SSH_KEY"  # env var holding the PEM key
HOST_SUDO_ENABLED=1                      # 0 disables the fallback (plain keep-and-record)

usage() {
  cat <<'EOF'
Usage: gc-workspace-sessions.sh [options]

Options:
  --workspace-root DIR  agent-workspace root to sweep (default /paperclip/workspaces)
  --scratch-root DIR    scratch root scanned for orphaned worktrees (default /paperclip/tmp)
  --ttl-days N          session-clone age threshold in days (default 7)
  --salvage-dir DIR     where salvage patches are written (default <scratch>/ant-716-salvage)
  --manifest-dir DIR    where the manifest is written (default <scratch>/ant-716-manifest)
  --api-url URL         Paperclip API URL (default $PAPERCLIP_API_URL)
  --api-key KEY         Paperclip API key (default $PAPERCLIP_API_KEY)
  --company-id ID       company id (default $PAPERCLIP_COMPANY_ID)
  --run-id ID           current run id (default $PAPERCLIP_RUN_ID)
  --cwd PATH            current run's workspace cwd (default $PWD)
  --docker-bin BIN      docker CLI for the volume sweep (default docker)
  --volume-prefix P     volume name prefix to sweep (default ant-)
  --volume-terminal-hours N
                        owning issue must be terminal this long to reclaim
                        (default 24)
  --anon-volume-age-hours N
                        reclaim anonymous (com.docker.volume.anonymous
                        label) dangling volumes at least this old (default
                        48; ANT-1724)
  --no-anon-volume-sweep
                        skip the anonymous-volume pass of the volume sweep
                        (ANT-1724)
  --no-build-prune      skip the build-dir sweep (ANT-1199): target/ +
                        node_modules/ in done/cancelled-issue worktrees are
                        left alone
  --host-data-root DIR  host-side root of the bind-mounted data tree used to
                        translate docker mount sources into the sandbox path
                        space (default /srv/paperclip/data)
  --host-sudo-ssh-target USER@HOST
                        host used to reclaim foreign-owned trees after a
                        local rm failure (default jdee@172.18.0.1, paperclip01)
  --host-sudo-ssh-key-env ENVVAR
                        env var holding the multi-line PEM ssh key for that
                         host (default INTEGRATIONS_PAPERCLIP01_SSH_KEY)
  --no-host-sudo        disable the host-sudo fallback; a local rm failure
                        keeps the item and records why
  --dry-run             report what would be reclaimed without deleting
  -h, --help            this help
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --workspace-root) WORKSPACE_ROOT="$2"; shift 2 ;;
    --scratch-root)   SCRATCH_ROOT="$2"; shift 2 ;;
    --ttl-days)       TTL_DAYS="$2"; shift 2 ;;
    --salvage-dir)    SALVAGE_DIR="$2"; shift 2 ;;
    --manifest-dir)   MANIFEST_DIR="$2"; shift 2 ;;
    --api-url)        API_URL="$2"; shift 2 ;;
    --api-key)        API_KEY="$2"; shift 2 ;;
    --company-id)     COMPANY_ID="$2"; shift 2 ;;
    --run-id)         RUN_ID="$2"; shift 2 ;;
     --cwd)            CURRENT_CWD="$(realpath -m "$2")"; shift 2 ;;
     --docker-bin)     DOCKER_BIN="$2"; shift 2 ;;
     --volume-prefix)  VOLUME_PREFIX="$2"; shift 2 ;;
     --volume-terminal-hours) VOLUME_TERMINAL_HOURS="$2"; shift 2 ;;
     --anon-volume-age-hours) ANON_VOLUME_AGE_HOURS="$2"; shift 2 ;;
     --no-anon-volume-sweep)  ANON_VOLUME_SWEEP=0; shift ;;
     --no-build-prune) BUILD_PRUNE=0; shift ;;
     --host-data-root) HOST_DATA_ROOT="$2"; shift 2 ;;
     --host-sudo-ssh-target) HOST_SUDO_SSH_TARGET="$2"; shift 2 ;;
     --host-sudo-ssh-key-env) HOST_SUDO_SSH_KEY_ENV="$2"; shift 2 ;;
     --no-host-sudo)   HOST_SUDO_ENABLED=0; shift ;;
     --dry-run)        DRY_RUN=1; shift ;;
    -h|--help)        usage; exit 0 ;;
    *) echo "unknown argument: $1" >&2; usage; exit 1 ;;
  esac
done

# ------------------------------------------------------------------ state --
NOW="$(date +%s)"
SCRATCH_ROOT="$(realpath -m "$SCRATCH_ROOT")"
SALVAGE_DIR="$(realpath -m "$SALVAGE_DIR")"
MANIFEST_DIR="$(realpath -m "$MANIFEST_DIR")"
WORKSPACE_ROOT="$(realpath -m "$WORKSPACE_ROOT")"
HOST_DATA_ROOT="$(realpath -m "$HOST_DATA_ROOT")"
SANDBOX_ROOT="${WORKSPACE_ROOT%/*}"       # /paperclip: sandbox side of HOST_DATA_ROOT
CURRENT_CWD="$(realpath -m "$CURRENT_CWD")"
MANIFEST="$MANIFEST_DIR/${MANIFEST_NAME}.md"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

RECLAIMED_ROWS=""      # markdown table rows: reclaimed items
KEPT_ROWS=""           # markdown table rows: kept items
BYTES_FREED=0
SALVAGE_FILE="$TMP/salvage-list"   # newline list of salvage artifact paths
touch "$SALVAGE_FILE"
API_OK=0
API_NOTE="not attempted"
VOLUME_NOTE="not attempted"
ANON_VOLUME_NOTE="not attempted"
BUILD_PRUNE_NOTE="not attempted"
MOUNTS_OK=0                     # set 1 when docker mount sources were collected
MOUNTS_NOTE="not attempted"     # manifest line for the worktree in-use check
RECLAIM_COUNT=0
KEEP_COUNT=0
RECLAIM_HOST_SUDO_NOTE="rm failed; kept"   # last host-sudo attempt's keep reason

ACTIVE_IDS="$TMP/active-ids"        # run ids / workspace ids of active issues
ACTIVE_CWDS="$TMP/active-cwds"      # realpath'd cwds of active execution workspaces
touch "$ACTIVE_IDS" "$ACTIVE_CWDS" "$TMP/judged-rows"

REGEN_EXCLUDES="target node_modules dist build .next .nuxt .venv venv __pycache__ .pytest_cache .mypy_cache .ruff_cache .cache coverage vendor out .turbo"

log() { echo "[gc-ant716] $*" >&2; }

add_reclaimed() { # path size age reason salvage
  local path="$1" size="$2" age="$3" reason="$4" salvage="${5:-}"
  grep -qxF "${path}|reclaimed" "$TMP/judged-rows" 2>/dev/null && return 0
  echo "${path}|reclaimed" >> "$TMP/judged-rows"
  RECLAIMED_ROWS="${RECLAIMED_ROWS}| \`${path}\` | ${size} | ${age} | ${reason} | ${salvage} |\n"
  RECLAIM_COUNT=$((RECLAIM_COUNT + 1))
}

add_kept() { # path size age reason
  local path="$1" size="$2" age="$3" reason="$4"
  grep -qxF "${path}|kept" "$TMP/judged-rows" 2>/dev/null && return 0
  echo "${path}|kept" >> "$TMP/judged-rows"
  KEPT_ROWS="${KEPT_ROWS}| \`${path}\` | ${size} | ${age} | ${reason} |\n"
  KEEP_COUNT=$((KEEP_COUNT + 1))
}

add_salvage() { # path
  echo "$1" >> "$SALVAGE_FILE"
}

# ------------------------------------------- active-signal collection (API) --
collect_api_signals() {
  if [[ -z "$API_URL" || -z "$API_KEY" || -z "$COMPANY_ID" ]]; then
    API_NOTE="skipped (env vars not set)"
    return 0
  fi
  local base="${API_URL%/}"; base="${base%/api}"
  local ok=0
  if curl -sS --max-time 60 -H "Authorization: Bearer $API_KEY" \
      "$base/api/companies/$COMPANY_ID/issues?status=in_progress,in_review&limit=500" \
      -o "$TMP/issues.json" 2>"$TMP/issues.err"; then
    if jq -e 'type == "array"' "$TMP/issues.json" >/dev/null 2>&1; then
      jq -r '.[] | [ (.checkoutRunId // ""), (.executionRunId // ""), (.executionWorkspaceId // ""), ((.activeRun // {}).id // "") ] | .[] | select(. != "")' \
        "$TMP/issues.json" >> "$ACTIVE_IDS" 2>/dev/null || true
      ok=1
    else
      API_NOTE="issues endpoint returned non-array response"
    fi
  else
    API_NOTE="issues fetch failed: $(head -c 120 "$TMP/issues.err" 2>/dev/null)"
  fi
  if curl -sS --max-time 120 -H "Authorization: Bearer $API_KEY" \
      "$base/api/companies/$COMPANY_ID/execution-workspaces?limit=2000" \
      -o "$TMP/ws.json" 2>"$TMP/ws.err"; then
    if jq -e 'type == "array"' "$TMP/ws.json" >/dev/null 2>&1; then
      jq -r '.[] | select((.status // "") == "active") | (.cwd // "")' "$TMP/ws.json" 2>/dev/null \
        | while IFS= read -r c; do
            [[ -n "$c" ]] && realpath -m "$c"
          done >> "$ACTIVE_CWDS"
      ok=1
    else
      API_NOTE="${API_NOTE}; workspaces endpoint returned non-array response"
    fi
  else
    API_NOTE="${API_NOTE}; workspaces fetch failed: $(head -c 120 "$TMP/ws.err" 2>/dev/null)"
  fi
  if [[ -n "$RUN_ID" ]]; then
    echo "$RUN_ID" >> "$ACTIVE_IDS"
  fi
  echo "$CURRENT_CWD" >> "$ACTIVE_CWDS"
  sort -u "$ACTIVE_IDS" -o "$ACTIVE_IDS"
  sort -u "$ACTIVE_CWDS" -o "$ACTIVE_CWDS"
  if [[ "$ok" -eq 1 ]]; then
    API_OK=1
    API_NOTE="ok ($(wc -l < "$ACTIVE_IDS") active ids, $(wc -l < "$ACTIVE_CWDS") active cwds)"
  fi
  return 0
}

# Is $1 (a realpath'd path) the current run's workspace or tied to an active
# run/workspace id? Returns 0 if active. $2 = "session" or "worktree":
# a session is the current run's workspace only when it IS the cwd (a run is
# provisioned with the session dir as its cwd); a worktree is protected when
# the cwd is inside it (the run works inside the worktree).
is_active_path() {
  local p="$1" kind="${2:-worktree}" name c
  name="$(basename "$p")"
  if [[ "$kind" == "session" ]]; then
    [[ "$p" == "$CURRENT_CWD" ]] && return 0
  else
    if [[ "$p" == "$CURRENT_CWD" || "$CURRENT_CWD" == "$p"/* || "$p" == "$CURRENT_CWD"/* ]]; then
      return 0
    fi
  fi
  if grep -qxF "$name" "$ACTIVE_IDS"; then
    return 0
  fi
  if grep -qxF "$p" "$ACTIVE_CWDS"; then
    return 0
  fi
  while IFS= read -r c; do
    if [[ "$c" == "$p"/* ]]; then
      return 0
    fi
  done < "$ACTIVE_CWDS"
  return 1
}

# Salvage uncommitted work in git dir $1 (label $2). Records artifacts via
# add_salvage. Returns 0 if anything was salvaged or the tree was clean.
salvage_git_dir() {
  local d="$1" label="$2"
  local tag patch untr st
  tag="$(printf '%s' "$label" | tr -c 'A-Za-z0-9._-' '_')"
  patch="$SALVAGE_DIR/${STAMP}-${tag}.patch"
  if [[ ! -e "$d/.git" ]]; then
    return 1
  fi
  if ! git -C "$d" rev-parse --git-dir >/dev/null 2>&1; then
    return 1
  fi
  st="$(git -C "$d" status --porcelain 2>/dev/null || true)"
  if [[ -z "$st" ]]; then
    return 1
  fi
  mkdir -p "$SALVAGE_DIR"
  (
    cd "$d" || exit 1
    git add -A --intent-to-add >/dev/null 2>&1
    git diff --binary HEAD > "$patch"
  ) || true
  untr="$(git -C "$d" ls-files --others --exclude-standard 2>/dev/null || true)"
  if [[ -n "$untr" ]]; then
    printf '%s\n' "$untr" > "$patch.untracked.txt"
  fi
  if [[ -s "$patch" ]]; then
    add_salvage "$patch"
    return 0
  fi
  if [[ -s "$patch.untracked.txt" ]]; then
    add_salvage "$patch.untracked.txt"
    return 0
  fi
  rm -f "$patch" "$patch.untracked.txt"
  return 1
}

# Tar-based insurance for dirs with broken/missing git metadata. Excludes
# regenerable build output. Returns 0 if an artifact was produced.
salvage_tar_dir() {
  local d="$1" label="$2"
  local tag tar size excludes entry
  tag="$(printf '%s' "$label" | tr -c 'A-Za-z0-9._-' '_')"
  tar="$SALVAGE_DIR/${STAMP}-${tag}.tar.gz"
  size="$(du -sb "$d" 2>/dev/null | awk '{print $1}')"
  excludes=""
  for entry in $REGEN_EXCLUDES; do
    excludes="$excludes --exclude=$entry"
  done
  if [[ -n "${size:-}" && "$size" -gt 2000000000 ]]; then
    # Too big even after exclusions are applied lazily: keep a file inventory
    # instead of a full tarball.
    mkdir -p "$SALVAGE_DIR"
    find "$d" -mindepth 1 \
      \( -name target -o -name node_modules -o -name dist -o -name build -o -name .next -o -name .nuxt -o -name .venv -o -name venv -o -name __pycache__ -o -name .cache -o -name vendor -o -name .turbo \) -prune -o \
      -printf '%s %p\n' 2>/dev/null | sort -rn | head -5000 > "$SALVAGE_DIR/${STAMP}-${tag}.inventory.txt"
    add_salvage "$SALVAGE_DIR/${STAMP}-${tag}.inventory.txt"
    return 0
  fi
  mkdir -p "$SALVAGE_DIR"
  # shellcheck disable=SC2086  # word-split on purpose: list of --exclude= flags
  if tar czf "$tar" $excludes -C "$(dirname "$d")" "$(basename "$d")" 2>"$TMP/tar.err"; then
    if [[ -s "$tar" ]]; then
      add_salvage "$tar"
      return 0
    fi
    rm -f "$tar"
  else
    log "tar salvage failed for $d: $(head -c 200 "$TMP/tar.err" 2>/dev/null)"
  fi
  return 1
}

# Salvage for any dir: git patch when metadata is intact, tar insurance when
# it is not. Returns 0 if artifacts were produced.
salvage_dir() {
  salvage_git_dir "$1" "$2" && return 0
  salvage_tar_dir "$1" "$2"
}

# Salvage $1 (label $2) and set NEW_SALVAGES to the newly created artifact
# paths (space-separated; empty when nothing was salvaged). A tree with
# intact git metadata and an empty `git status` has nothing to lose (ignored
# files are regenerable), so it is skipped outright.
run_salvage() {
  local n_before n_after st
  if [[ -e "$1/.git" ]] && git -C "$1" rev-parse --git-dir >/dev/null 2>&1; then
    st="$(git -C "$1" status --porcelain 2>/dev/null || true)"
    if [[ -z "$st" ]]; then
      NEW_SALVAGES=""
      return 0
    fi
  fi
  n_before="$(wc -l < "$SALVAGE_FILE")"
  if ! salvage_dir "$1" "$2"; then
    NEW_SALVAGES=""
    return 0
  fi
  n_after="$(wc -l < "$SALVAGE_FILE")"
  if (( n_after > n_before )); then
    NEW_SALVAGES="$(tail -n +$((n_before + 1)) "$SALVAGE_FILE" | tr '\n' ' ')"
  else
    NEW_SALVAGES=""
  fi
  return 0
}

# ------------------------------------------------- host-sudo fallback (ANT-1111) --
# The sandbox user (node, uid 1000) cannot unlink foreign-owned entries: a
# container build that ran as root against a mounted worktree leaves a
# root-owned target/ tree behind, and `rm -rf` fails after a partial delete.
# Re-issued through the paperclip01 host, which sees the same tree
# (/paperclip -> /srv/paperclip/data, ANT-343 — the absolute path is valid
# on both sides) and whose jdee user has passwordless sudo. Every doubt path
# (no key material, host unreachable, remote rm failed) keeps the path and
# records why — same "when in doubt, keep" semantics as a plain rm failure.

# Run a remote command on the host with the agent's SSH key. The key (a
# multi-line PEM in $HOST_SUDO_SSH_KEY_ENV) is materialized into $TMP once.
# Returns the remote command's exit status.
host_ssh() {
  local keyvar keyfile
  keyvar="${!HOST_SUDO_SSH_KEY_ENV-}"
  if [[ -z "$keyvar" ]]; then
    RECLAIM_HOST_SUDO_NOTE="rm failed; host sudo key env ${HOST_SUDO_SSH_KEY_ENV} not set; kept"
    return 1
  fi
  keyfile="$TMP/host-sudo-key"
  if [[ ! -f "$keyfile" ]]; then
    printf '%s\n' "${keyvar%$'\n'}" > "$keyfile"
    chmod 600 "$keyfile"
  fi
  ssh -i "$keyfile" \
      -o BatchMode=yes \
      -o StrictHostKeyChecking=accept-new \
      -o ConnectTimeout=15 \
      -o LogLevel=ERROR \
      "$HOST_SUDO_SSH_TARGET" "$@"
}

# Reclaim $1 (a path the local rm could not fully remove) with `sudo rm -rf`
# on the host. $2 = base repo for a `git worktree prune` (optional; empty
# when the base is gone — a broken-pointer orphan has no metadata left to
# prune). On success the prune runs locally as the sandbox user (the base's
# .git is node-owned; the sudo was only needed for the foreign-owned files).
# Sets RECLAIM_HOST_SUDO_NOTE on failure. Returns 0 when the path is gone,
# 1 otherwise.
reclaim_foreign_owned() {
  local path="$1" base="${2:-}"
  [[ -e "$path" ]] || return 0
  if [[ "$HOST_SUDO_ENABLED" -ne 1 ]]; then
    RECLAIM_HOST_SUDO_NOTE="rm failed; host sudo disabled; kept"
    return 1
  fi
  local foreign esc
  foreign="$(find "$path" -not -uid "$(id -u)" -print -quit 2>/dev/null || true)"
  esc="${path//\'/\'\\\'\'}"
  if host_ssh "sudo rm -rf '$esc'"; then
    if [[ -n "$base" && -d "$base" ]]; then
      git -C "$base" worktree prune >/dev/null 2>&1 || true
    fi
    if [[ ! -e "$path" ]]; then
      log "reclaimed ${path} via host sudo (${HOST_SUDO_SSH_TARGET})"
      return 0
    fi
    if [[ -n "$foreign" ]]; then
      RECLAIM_HOST_SUDO_NOTE="rm failed (foreign-owned entries, e.g. ${foreign}); host sudo rm left it in place; kept"
    else
      RECLAIM_HOST_SUDO_NOTE="rm failed (no foreign-owned entry found); host sudo rm left it in place; kept"
    fi
    log "host sudo rm on ${path} returned 0 but the path still exists"
    return 1
  fi
  if [[ -n "$foreign" ]]; then
    RECLAIM_HOST_SUDO_NOTE="rm failed (foreign-owned entries, e.g. ${foreign}); host sudo unreachable; kept"
  else
    RECLAIM_HOST_SUDO_NOTE="rm failed (no foreign-owned entry found); host sudo unreachable; kept"
  fi
  log "host sudo reclaim of ${path} failed (unreachable); kept"
  return 1
}

# ----------------------------------------------- session-clone sweep (1/2) --
consider_session() {
  local agent="$1" ws="$2" s="$3"
  local s_real mt age size reason salvages
  s_real="$(realpath -m "$s")"
  mt="$(stat -c %Y "$s" 2>/dev/null)" || {
    KEPT_ROWS="${KEPT_ROWS}| \`${s}\` | ? | ? | stat failed; kept |\n"
    KEEP_COUNT=$((KEEP_COUNT + 1))
    return 0
  }
  age=$(( (NOW - mt) / 86400 ))
  size="$(du -sb "$s" 2>/dev/null | awk '{print $1}')"
  size="${size:-?}"

  if (( age < TTL_DAYS )); then
    add_kept "$s" "$size" "${age}d" "young (${age}d < ${TTL_DAYS}d TTL)"
    return 0
  fi
  if is_active_path "$s_real" "session"; then
    add_kept "$s" "$size" "${age}d" "active run/workspace (current cwd or API id/cwd match)"
    return 0
  fi
  if (( API_OK == 0 )); then
    add_kept "$s" "$size" "${age}d" "stale but API unreachable; kept when in doubt"
    return 0
  fi

  # --- reclaim: salvage first, then delete
  run_salvage "$s" "session-${agent}-$(basename "$s")"
  local salvages="$NEW_SALVAGES"
  if (( DRY_RUN == 0 )); then
    if rm -rf "$s" 2>/dev/null; then
      add_reclaimed "$s" "$size" "${age}d" "stale session clone (> ${TTL_DAYS}d, not an active run)" "$salvages"
      BYTES_FREED=$((BYTES_FREED + ${size:-0}))
      log "reclaimed session ${s} (${size} bytes, age ${age}d)"
    elif reclaim_foreign_owned "$s" ""; then
      add_reclaimed "$s" "$size" "${age}d" "stale session clone (> ${TTL_DAYS}d), foreign-owned entries reclaimed via host sudo" "$salvages"
      BYTES_FREED=$((BYTES_FREED + ${size:-0}))
      log "reclaimed session ${s} via host sudo (${size} bytes, age ${age}d)"
    else
      add_kept "$s" "$size" "${age}d" "$RECLAIM_HOST_SUDO_NOTE"
    fi
  else
    add_reclaimed "$s" "$size" "${age}d" "DRY-RUN: stale session clone (> ${TTL_DAYS}d, not an active run)" "$salvages"
  fi
  return 0
}

sweep_sessions() {
  local agent_dir agent ws det s
  for agent_dir in "$WORKSPACE_ROOT"/*/; do
    [[ -d "$agent_dir" ]] || continue
    agent="$(basename "$agent_dir")"
    for ws in "$agent_dir"*/; do
      [[ -d "$ws" ]] || continue
      ws="${ws%/}"
      det="$ws/.paperclip-runtime/detached-repositories"
      [[ -d "$det" ]] || continue
      for s in "$det"/*/; do
        [[ -d "$s" ]] || continue
        consider_session "$agent" "$ws" "${s%/}"
      done
    done
  done
}

# --------------------------------------------- orphaned-worktree sweep (2/2) --
# Classify one worktree dir whose .git pointer file is at $1 (gitdir target
# resolved to $2). Decides reclaim/keep for broken-pointer and merged/gone
# branches.
consider_worktree() {
  local wt="$1" gitdir="$2" scope="$3"
  local wt_real base branch mainref remotes age size reason salvages
  wt_real="$(realpath -m "$wt")"
  mt="$(stat -c %Y "$wt" 2>/dev/null)" || return 0
  age=$(( (NOW - mt) / 86400 ))
  size="$(du -sb "$wt" 2>/dev/null | awk '{print $1}')"
  size="${size:-?}"

  if is_active_path "$wt_real"; then
    add_kept "$wt" "$size" "${age}d" "active run/workspace (current cwd or API id/cwd match)"
    return 0
  fi

  # (A) broken pointer: base repo is gone
  if [[ -z "$gitdir" || ! -e "$gitdir" ]]; then
    if (( API_OK == 0 )); then
      add_kept "$wt" "$size" "${age}d" "broken .git pointer but API unreachable; kept when in doubt"
      return 0
    fi
    if (( MOUNTS_OK != 1 )); then
      add_kept "$wt" "$size" "${age}d" "broken .git pointer but docker unreachable (in-use check impossible); kept when in doubt"
      return 0
    fi
    if worktree_mounted_live "$wt_real"; then
      # A running container holds a bind mount covering this worktree (the
      # dev-container shape: the base clone mounted at /app) — a live
      # session would lose the directory out from under it. Kept and flagged
      # for manual review (ANT-1557: the 2026-12-02 run reclaimed
      # bobverley's ANT-1548 worktree out of ant-1548-scan's /app mount).
      add_kept "$wt" "$size" "${age}d" "broken .git pointer but bind-mounted by a running container (live session); kept for manual review"
      return 0
    fi
    run_salvage "$wt" "worktree-${scope}-$(basename "$wt")"
    local salvages="$NEW_SALVAGES"
    if (( DRY_RUN == 0 )); then
      if rm -rf "$wt" 2>/dev/null; then
        add_reclaimed "$wt" "$size" "${age}d" "orphaned worktree (broken .git pointer)" "$salvages"
        BYTES_FREED=$((BYTES_FREED + ${size:-0}))
        log "reclaimed orphan worktree ${wt} (${size} bytes)"
      elif reclaim_foreign_owned "$wt" ""; then
        add_reclaimed "$wt" "$size" "${age}d" "orphaned worktree (broken .git pointer), foreign-owned entries reclaimed via host sudo" "$salvages"
        BYTES_FREED=$((BYTES_FREED + ${size:-0}))
        log "reclaimed orphan worktree ${wt} via host sudo (${size} bytes)"
      else
        add_kept "$wt" "$size" "${age}d" "$RECLAIM_HOST_SUDO_NOTE"
      fi
    else
      add_reclaimed "$wt" "$size" "${age}d" "DRY-RUN: orphaned worktree (broken .git pointer)" "$salvages"
    fi
    return 0
  fi

  # (B) pointer resolves: judge the branch against the base repo
  base="$(cd "$gitdir" 2>/dev/null && git rev-parse --git-common-dir 2>/dev/null)" || base=""
  if [[ -z "$base" ]]; then
    add_kept "$wt" "$size" "${age}d" "worktree pointer resolves but base unreadable; kept"
    return 0
  fi
  base="$(realpath -m "$base")"
  branch="$(git -C "$wt" symbolic-ref --short -q HEAD 2>/dev/null || true)"

  if [[ -z "$branch" ]]; then
    add_kept "$wt" "$size" "${age}d" "detached HEAD worktree (no branch rule); kept"
    return 0
  fi
  if ! git -C "$base" rev-parse -q --verify "refs/heads/$branch" >/dev/null 2>&1; then
    add_kept "$wt" "$size" "${age}d" "local branch ${branch} missing from base; kept"
    return 0
  fi

  # Which main? prefer local main, then origin/main, then the remote's HEAD.
  mainref=""
  if git -C "$base" rev-parse -q --verify refs/heads/main >/dev/null 2>&1; then
    mainref="refs/heads/main"
  elif git -C "$base" rev-parse -q --verify refs/remotes/origin/main >/dev/null 2>&1; then
    mainref="refs/remotes/origin/main"
  else
    local originhead
    originhead="$(git -C "$base" symbolic-ref --short -q refs/remotes/origin/HEAD 2>/dev/null || true)"
    if [[ -n "$originhead" ]] && git -C "$base" rev-parse -q --verify "$originhead" >/dev/null 2>&1; then
      mainref="$originhead"
    fi
  fi

  merged=0; gone=0
  if [[ -n "$mainref" ]] && git -C "$base" merge-base --is-ancestor "$branch" "$mainref" >/dev/null 2>&1; then
    merged=1
  fi
  # The "gone" confirmation costs network round-trips, so only run it when
  # the branch was not already caught as merged.
  if (( merged == 0 )); then
   # "gone from remotes" only when the base actually has remote-tracking refs
   # (i.e. has been fetched at least once); otherwise a never-fetched base
   # would make every pushed branch look "gone". (Grep the ref list:
   # for-each-ref's `*` does not cross `/`, so the old 'refs/remotes/*'
   # pattern never matched the real refs/remotes/<remote>/<ref> layout.)
   if git -C "$base" for-each-ref --format='%(refname)' 2>/dev/null | grep -qm1 '^refs/remotes/'; then
    # A local tracking ref is NOT proof the branch still exists remotely:
    # after the remote deletes the branch, refs/remotes/<remote>/<branch>
    # lingers until `git fetch --prune`, so an unmerged branch is always
    # confirmed against the reachable remotes (ANT-965). Any remote that
    # still has it means "not gone"; the branch is "gone" only when every
    # remote is reachable AND none of them has it. No remotes left in the
    # config, or any unreachable remote, means "in doubt" -> keep.
    local r in_doubt=0 gone_confirmed=0
    remotes="$(git -C "$base" remote 2>/dev/null || true)"
    if [[ -n "$remotes" ]]; then
      gone_confirmed=1
      # shellcheck disable=SC2086  # word-split on purpose: one remote per line
      for r in $remotes; do
        if git -C "$base" ls-remote --exit-code "$r" "refs/heads/${branch}" >/dev/null 2>&1; then
          gone_confirmed=0   # still on this remote: not gone
          break
        fi
        if ! git -C "$base" ls-remote "$r" >/dev/null 2>&1; then
          in_doubt=1         # unreachable: absence unconfirmed
          break
        fi
      done
      if (( gone_confirmed == 1 && in_doubt == 0 )); then
        gone=1
      fi
    fi
   fi
   fi

  if (( merged == 0 && gone == 0 )); then
    add_kept "$wt" "$size" "${age}d" "branch ${branch} not merged/gone"
    return 0
  fi
  if (( age * 24 < GRACE_HOURS )); then
    add_kept "$wt" "$size" "${age}d" "merged/gone branch ${branch} but young (${age}d < ${GRACE_HOURS}h grace)"
    return 0
  fi
  if (( API_OK == 0 )); then
    add_kept "$wt" "$size" "${age}d" "merged/gone branch but API unreachable; kept when in doubt"
    return 0
  fi
  if (( MOUNTS_OK != 1 )); then
    add_kept "$wt" "$size" "${age}d" "merged/gone branch ${branch} but docker unreachable (in-use check impossible); kept when in doubt"
    return 0
  fi
  if worktree_mounted_live "$wt_real"; then
    # Same hazard as the broken-pointer case (ANT-1557): the live dev
    # session would lose the worktree directory out from under it.
    add_kept "$wt" "$size" "${age}d" "merged/gone branch ${branch} but bind-mounted by a running container (live session); kept for manual review"
    return 0
  fi

  run_salvage "$wt" "worktree-${scope}-$(basename "$wt")"
  local salvages="$NEW_SALVAGES"
  local why
  if (( merged == 1 && gone == 1 )); then why="merged into main and gone from remotes";
  elif (( merged == 1 )); then why="merged into main";
  else why="gone from remotes"; fi

  if (( DRY_RUN == 0 )); then
    if ! git -C "$base" worktree remove --force "$wt" >/dev/null 2>&1; then
      git -C "$base" worktree prune >/dev/null 2>&1 || true
    fi
    if rm -rf "$wt" 2>/dev/null; then
      add_reclaimed "$wt" "$size" "${age}d" "worktree branch ${branch} ${why}" "$salvages"
      BYTES_FREED=$((BYTES_FREED + ${size:-0}))
      log "reclaimed worktree ${wt} (${size} bytes, ${why})"
    elif reclaim_foreign_owned "$wt" "$base"; then
      add_reclaimed "$wt" "$size" "${age}d" "worktree branch ${branch} ${why}, foreign-owned entries reclaimed via host sudo" "$salvages"
      BYTES_FREED=$((BYTES_FREED + ${size:-0}))
      log "reclaimed worktree ${wt} via host sudo (${size} bytes, ${why})"
    else
      add_kept "$wt" "$size" "${age}d" "$RECLAIM_HOST_SUDO_NOTE"
    fi
  else
    add_reclaimed "$wt" "$size" "${age}d" "DRY-RUN: worktree branch ${branch} ${why}" "$salvages"
  fi
  return 0
}

# Scan a root for .git pointer files (worktrees). $1 = root, $2 = scope label.
scan_worktree_pointers() {
  local root="$1" scope="$2" gf gitdir
  while IFS= read -r -d '' gf; do
    [[ -f "$gf" ]] || continue
    local wt_dir; wt_dir="$(dirname "$gf")"
    if grep -qxF "$wt_dir" "$TMP/judged" 2>/dev/null; then
      continue
    fi
    gitdir=""
    if head -c 8 "$gf" 2>/dev/null | grep -q '^gitdir:'; then
      gitdir="$(sed -n '1s/^gitdir:[[:space:]]*//p' "$gf" 2>/dev/null)"
      if [[ -n "$gitdir" && "$gitdir" != /* ]]; then
        gitdir="$(dirname "$gf")/$gitdir"
      fi
      gitdir="$(realpath -m "$gitdir" 2>/dev/null || echo "$gitdir")"
    elif [[ -s "$gf" ]]; then
      # A .git file that is not a worktree pointer: not ours to judge.
      add_kept "$wt_dir" "?" "?" ".git file without a gitdir pointer; kept"
      continue
    fi
    echo "$wt_dir" >> "$TMP/judged"
    consider_worktree "$wt_dir" "$gitdir" "$scope"
  done < <(find "$root" -mindepth 2 -maxdepth "$SCAN_MAXDEPTH" \
      \( -type d \( -name .git -o -name target -o -name node_modules -o -name dist \
        -o -name build -o -name .next -o -name .nuxt -o -name .venv -o -name venv \
        -o -name __pycache__ -o -name .cache -o -name vendor -o -name .turbo \) \) -prune -o \
      \( -type f -name .git -print0 \) 2>/dev/null)
}

# Judge one `worktree list --porcelain` entry. $1=path $2=gitdir $3=base
# $4=scope.
judge_porcelain_entry() {
  local wt="$1" gitdir="$2" base="$3" scope="$4"
  [[ -n "$wt" && "$wt" != "$base" ]] || return 0
  if grep -qxF "$wt" "$TMP/judged" 2>/dev/null; then
    return 0
  fi
  # Some git builds omit the `gitdir:` key from `worktree list --porcelain`;
  # fall back to the worktree's own .git pointer file.
  if [[ -z "$gitdir" && -f "$wt/.git" ]]; then
    gitdir="$(sed -n '1s/^gitdir:[[:space:]]*//p' "$wt/.git" 2>/dev/null)"
    [[ -n "$gitdir" && "$gitdir" != /* ]] && gitdir="$wt/$gitdir"
  fi
  if [[ -z "$gitdir" ]]; then
    if [[ -d "$wt/.git" ]]; then
      add_kept "$wt" "?" "?" "primary checkout of a shared repo; kept"
    else
      add_kept "$wt" "?" "?" "registered worktree without resolvable gitdir; kept"
    fi
    return 0
  fi
  if [[ -d "$wt" ]]; then
    echo "$wt" >> "$TMP/judged"
    consider_worktree "$wt" "$(realpath -m "$gitdir")" "$scope"
  else
    echo "$wt" >> "$TMP/judged"
    add_kept "$wt" "?" "?" "registered worktree, directory already gone (metadata pruned)"
  fi
  return 0
}

# Registered worktrees of a base repo. Parses `git worktree list --porcelain`
# so we get the real gitdir for each worktree and prune vanished metadata.
# $1 = base repo, $2 = scope label.
sweep_base_worktrees() {
  local base="$1" scope="$2" wt gitdir line
  local porcelain; porcelain="$(git -C "$base" worktree list --porcelain 2>/dev/null || true)"
  wt=""; gitdir=""
  while IFS= read -r line; do
    case "$line" in
      worktree\ *)    wt="${line#worktree }" ;;
      "gitdir: "*)    gitdir="${line#gitdir: }" ;;
      "")             # end of block
        judge_porcelain_entry "$wt" "$gitdir" "$base" "$scope"
        wt=""; gitdir=""
        ;;
      *) : ;;
    esac
  done <<< "$porcelain"
  judge_porcelain_entry "$wt" "$gitdir" "$base" "$scope"
  if printf '%s\n' "$porcelain" | grep -q 'prunable'; then
    git -C "$base" worktree prune >/dev/null 2>&1 || true
    log "pruned stale worktree metadata in ${base}"
  fi
  return 0
}

sweep_worktrees() {
  local agent_dir agent ws d gf
  touch "$TMP/judged"
  for agent_dir in "$WORKSPACE_ROOT"/*/; do
    [[ -d "$agent_dir" ]] || continue
    agent="$(basename "$agent_dir")"
    for ws in "$agent_dir"*/; do
      [[ -d "$ws" ]] || continue
      ws="${ws%/}"
      # A workspace root that is itself a worktree (`.git` pointer file).
      if [[ -f "$ws/.git" ]]; then
        if ! grep -qxF "$ws" "$TMP/judged"; then
          echo "$ws" >> "$TMP/judged"
          local gd; gd="$(sed -n '1s/^gitdir:[[:space:]]*//p' "$ws/.git" 2>/dev/null)"
          [[ -n "$gd" && "$gd" != /* ]] && gd="$ws/$gd"
          consider_worktree "$ws" "$(realpath -m "$gd" 2>/dev/null || echo "$gd")" "ws:${agent}:$(basename "$ws")"
        fi
      fi
      # A workspace root that is itself a base repo: judge its registered
      # worktrees and prune vanished worktree metadata.
      [[ -d "$ws/.git" ]] && sweep_base_worktrees "$ws" "ws:${agent}:$(basename "$ws")"
      for d in "$ws"/*/; do
        [[ -d "$d" ]] || continue
        d="${d%/}"
        # Only true base repos (`.git` directory) get the registered-worktree
        # pass; worktrees (`.git` file) are covered by the pointer scans.
        [[ -d "$d/.git" ]] && sweep_base_worktrees "$d" "ws:${agent}:$(basename "$ws")"
      done
      scan_worktree_pointers "$ws" "ws:${agent}:$(basename "$ws")"
    done
  done
  scan_worktree_pointers "$SCRATCH_ROOT" "scratch"
  if (( MOUNTS_OK == 1 )); then
    MOUNTS_NOTE="ok ($(wc -l < "$TMP/mount-sources" 2>/dev/null || echo 0) live mount sources)"
  else
    MOUNTS_NOTE="in-use check unavailable (docker not queryable); worktree reclaims kept when in doubt"
  fi
}

# --------------------------------------- orphaned ant-* volume sweep (3/4) --
# Query the owning issue for a volume name. Echoes "<verdict>|<detail>" where
# verdict is one of: terminal|<ISO timestamp>, not-terminal|<status>,
# no-timestamp, unknown (API unreachable or no issue with that identifier).
query_issue_verdict() {
  local key="$1" base url out id status ts
  if [[ -z "$API_URL" || -z "$API_KEY" || -z "$COMPANY_ID" ]]; then
    echo "unknown|env vars not set"
    return 0
  fi
  base="${API_URL%/}"; base="${base%/api}"
  url="${base}/api/companies/${COMPANY_ID}/issues?q=$(printf '%s' "$key" | jq -rn --arg s "$key" '$s|@uri')&limit=100"
  if ! out="$(curl -sS --max-time 60 -H "Authorization: Bearer $API_KEY" "$url" 2>/dev/null)" ||
     ! jq -e 'type == "array"' >/dev/null 2>&1 <<<"$out"; then
    echo "unknown|API unreachable or non-array response"
    return 0
  fi
  IFS='|' read -r id status ts <<<"$(jq -r --arg k "$key" \
    '[.[] | select(.identifier == $k)][0] | [ (.id // ""), (.status // ""), ((.completedAt // .cancelledAt) // "") ] | join("|")' \
    <<<"$out" 2>/dev/null)"
  if [[ -z "$id" ]]; then
    echo "unknown|no issue with identifier ${key}"
    return 0
  fi
  case "$status" in
    done|cancelled)
      if [[ -n "$ts" ]]; then echo "terminal|$ts"; else echo "no-timestamp|"; fi
      ;;
    *) echo "not-terminal|$status" ;;
  esac
  return 0
}

# Human size string for a volume from the `docker system df -v` table; empty
# when the volume is not in the table.
volume_size_str() {
  awk -v n="$1" '$1 == n { print $NF; exit }' "$TMP/vol-df" 2>/dev/null
}

# Convert a docker size string (100B / 10.82MB / 4.736GB / 1.2GiB) to whole
# bytes; echoes nothing when unparseable.
size_to_bytes() {
  local num unit
  [[ "$1" =~ ^([0-9]+(\.[0-9]+)?)\s*([A-Za-z]*)$ ]] || return 0
  num="${BASH_REMATCH[1]}"; unit="${BASH_REMATCH[3]}"
  awk -v n="$num" -v u="$unit" 'BEGIN {
    m = 1
    if      (u == "kB" || u == "KB" || u == "K")    m = 1000
    else if (u == "MB" || u == "M")                m = 1e6
    else if (u == "GB" || u == "G")                m = 1e9
    else if (u == "TB" || u == "T")                m = 1e12
    else if (u == "kiB" || u == "KiB" || u == "Ki") m = 1024
    else if (u == "MiB" || u == "Mi")              m = 1024 * 1024
    else if (u == "GiB" || u == "Gi")              m = 1024 * 1024 * 1024
    else if (u == "TiB" || u == "Ti")              m = 1024 * 1024 * 1024 * 1024
    else if (u != "B" && u != "")                 m = 0
    if (m > 0) printf "%d", n * m
  }'
}

# Whole days since the volume was created, from `docker volume inspect`;
# empty when unreadable.
volume_age_days() {
  local created
  created="$("$DOCKER_BIN" volume inspect -f '{{.CreatedAt}}' "$1" 2>/dev/null)" || created=""
  [[ -n "$created" ]] || return 0
  echo $(( (NOW - $(date -d "$created" +%s 2>/dev/null || echo "$NOW")) / 86400 ))
}

# 0 when volume $1 carries the anonymous label (com.docker.volume.anonymous,
# the label docker sets on the anonymous volumes `docker run` creates for
# unnamed mounts — ANT-1724). The label JSON is read with
# `volume inspect -f '{{json .Labels}}'` and matched as a quoted substring:
# a named volume's label set is null, and a volume whose labels cannot be
# read simply does not match — a volume is never anonymous by doubt.
volume_is_anonymous() {
  local labels
  labels="$("$DOCKER_BIN" volume inspect -f '{{json .Labels}}' "$1" 2>/dev/null)" || return 1
  [[ "$labels" == *"\"${ANON_VOLUME_LABEL}\""* ]]
}

# Whole hours since the volume was created, from `docker volume inspect`'s
# CreatedAt; echoes nothing when the timestamp is unreadable or unparseable
# (the caller then keeps the volume — the age gate cannot be judged).
volume_age_hours() {
  local created ts
  created="$("$DOCKER_BIN" volume inspect -f '{{.CreatedAt}}' "$1" 2>/dev/null)" || created=""
  [[ -n "$created" ]] || return 0
  ts="$(date -d "$created" +%s 2>/dev/null)" || ts=""
  [[ -n "$ts" ]] || return 0
  echo $(( (NOW - ts) / 3600 ))
}

# Reclaim a named docker volume that no container (running or exited) mounts
# and whose owning issue has been terminal for long enough. The volume name
# carries the owner: ant-945-sccache -> ANT-945. Every doubt path keeps the
# volume and records why. $1 = volume name.
consider_volume() {
  local name="$1" refs size_h size_b age key verdict term_ts hours
  refs="$("$DOCKER_BIN" ps -aq --filter "volume=$name" 2>/dev/null || true)"
  size_h="$(volume_size_str "$name")"
  size_b="$(size_to_bytes "$size_h")"
  age="$(volume_age_days "$name")"

  if [[ -n "$refs" ]]; then
    add_kept "volume:$name" "${size_b:-${size_h:-?}}" "${age}d" \
      "referenced by container(s): $(echo "$refs" | tr '\n' ' ')"
    return 0
  fi
  if [[ ! "$name" =~ ^ant-([0-9]+) ]]; then
    add_kept "volume:$name" "${size_b:-${size_h:-?}}" "${age}d" \
      "owning issue not derivable from name; kept"
    return 0
  fi
  key="ANT-${BASH_REMATCH[1]}"

  local verdict_file="$TMP/vol-issue-$key"
  if [[ ! -f "$verdict_file" ]]; then
    query_issue_verdict "$key" > "$verdict_file"
  fi
  IFS='|' read -r verdict term_ts < "$verdict_file"

  case "$verdict" in
    unknown)
      add_kept "volume:$name" "${size_b:-${size_h:-?}}" "${age}d" \
        "owning issue ${key} unresolvable (${term_ts}); kept when in doubt"
      return 0
      ;;
    not-terminal)
      add_kept "volume:$name" "${size_b:-${size_h:-?}}" "${age}d" \
        "owning issue ${key} not terminal (status: ${term_ts}); kept"
      return 0
      ;;
    no-timestamp)
      add_kept "volume:$name" "${size_b:-${size_h:-?}}" "${age}d" \
        "owning issue ${key} terminal but no terminal timestamp; kept when in doubt"
      return 0
      ;;
  esac

  hours=$(( (NOW - $(date -d "$term_ts" +%s 2>/dev/null || echo "$NOW")) / 3600 ))
  if (( hours < VOLUME_TERMINAL_HOURS )); then
    add_kept "volume:$name" "${size_b:-${size_h:-?}}" "${age}d" \
      "owning issue ${key} terminal only ${hours}h (< ${VOLUME_TERMINAL_HOURS}h); kept"
    return 0
  fi

  if (( DRY_RUN == 0 )); then
    if "$DOCKER_BIN" volume rm "$name" 2>/dev/null; then
      add_reclaimed "volume:$name" "${size_b:-${size_h:-?}}" "${age}d" \
        "orphaned volume (owning issue ${key} terminal ${hours}h)" ""
      if [[ -n "$size_b" ]]; then
        BYTES_FREED=$((BYTES_FREED + size_b))
      fi
      log "reclaimed volume ${name} (${size_h:-?} bytes, ${key} terminal ${hours}h)"
    else
      add_kept "volume:$name" "${size_b:-${size_h:-?}}" "${age}d" "volume rm failed; kept"
    fi
  else
    add_reclaimed "volume:$name" "${size_b:-${size_h:-?}}" "${age}d" \
      "DRY-RUN: orphaned volume (owning issue ${key} terminal ${hours}h)" ""
  fi
  return 0
}

# Reclaim an ANONYMOUS docker volume (the com.docker.volume.anonymous label,
# ANT-1724) that no container (running or exited) references and that is at
# least --anon-volume-age-hours old. The orphan shape: a container
# `docker rm`'d without -v — `docker run --rm` self-cleans anonymous volumes
# since docker 29, but a plain rm leaves the volume dangling on the daemon.
# The caller (sweep_volumes) pre-filters on the anonymous label, so every
# volume reaching here is anonymous, unreferenced-or-not and judged on the
# remaining criteria; every doubt path keeps the volume and records why.
# $1 = volume name/id.
consider_anonymous_volume() {
  local name="$1" refs size_h size_b age_h
  refs="$("$DOCKER_BIN" ps -aq --filter "volume=$name" 2>/dev/null || true)"
  size_h="$(volume_size_str "$name")"
  size_b="$(size_to_bytes "$size_h")"
  age_h="$(volume_age_hours "$name")"

  if [[ -n "$refs" ]]; then
    add_kept "volume:$name" "${size_b:-${size_h:-?}}" "${age_h:-?}h" \
      "referenced by container(s): $(echo "$refs" | tr '\n' ' ')"
    return 0
  fi
  if [[ -z "$age_h" ]]; then
    add_kept "volume:$name" "${size_b:-${size_h:-?}}" "?" \
      "creation timestamp unreadable; kept when in doubt"
    return 0
  fi
  if (( age_h < ANON_VOLUME_AGE_HOURS )); then
    add_kept "volume:$name" "${size_b:-${size_h:-?}}" "${age_h}h" \
      "young (age ${age_h}h < ${ANON_VOLUME_AGE_HOURS}h gate)"
    return 0
  fi

  if (( DRY_RUN == 0 )); then
    if "$DOCKER_BIN" volume rm "$name" 2>/dev/null; then
      add_reclaimed "volume:$name" "${size_b:-${size_h:-?}}" "${age_h}h" \
        "dangling anonymous volume (no container references it, age ${age_h}h >= ${ANON_VOLUME_AGE_HOURS}h gate)" ""
      if [[ -n "$size_b" ]]; then
        BYTES_FREED=$((BYTES_FREED + size_b))
      fi
      log "reclaimed anonymous volume ${name} (${size_h:-?} bytes, age ${age_h}h)"
    else
      add_kept "volume:$name" "${size_b:-${size_h:-?}}" "${age_h}h" "volume rm failed; kept"
    fi
  else
    add_reclaimed "volume:$name" "${size_b:-${size_h:-?}}" "${age_h}h" \
      "DRY-RUN: dangling anonymous volume (no container references it, age ${age_h}h >= ${ANON_VOLUME_AGE_HOURS}h gate)" ""
  fi
  return 0
}

sweep_volumes() {
  local name
  if ! command -v "$DOCKER_BIN" >/dev/null 2>&1; then
    VOLUME_NOTE="skipped (${DOCKER_BIN} not found)"
    ANON_VOLUME_NOTE="$VOLUME_NOTE"
    return 0
  fi
  if ! "$DOCKER_BIN" volume ls -q > "$TMP/vols" 2>"$TMP/vol-ls.err"; then
    VOLUME_NOTE="skipped (volume ls failed: $(head -c 120 "$TMP/vol-ls.err" 2>/dev/null))"
    ANON_VOLUME_NOTE="$VOLUME_NOTE"
    return 0
  fi
  "$DOCKER_BIN" system df -v > "$TMP/vol-df" 2>/dev/null || true
  local scanned=0 anon_checked=0 anon_found=0
  while IFS= read -r name; do
    [[ -n "$name" ]] || continue
    case "$name" in
      "$VOLUME_PREFIX"*)
        scanned=$((scanned + 1))
        consider_volume "$name"
        ;;
      *)
        # Anonymous-volume pass (ANT-1724): every non-prefix volume is a
        # candidate; the anonymous label is the reclaim signal, so anything
        # else (named caches, unrelated volumes) is skipped silently.
        if (( ANON_VOLUME_SWEEP == 0 )); then
          continue
        fi
        anon_checked=$((anon_checked + 1))
        if volume_is_anonymous "$name"; then
          anon_found=$((anon_found + 1))
          consider_anonymous_volume "$name"
        fi
        ;;
    esac
  done < "$TMP/vols"
  VOLUME_NOTE="ok (${scanned} ${VOLUME_PREFIX}* volumes scanned)"
  if (( ANON_VOLUME_SWEEP == 0 )); then
    ANON_VOLUME_NOTE="skipped (--no-anon-volume-sweep)"
  else
    ANON_VOLUME_NOTE="ok (${anon_found} anonymous of ${anon_checked} non-${VOLUME_PREFIX}* volumes checked)"
  fi
  return 0
}

# --------------------------- build-dir prune for terminal worktrees (ANT-1199) --
# Worktrees whose owning issue is terminal (done/cancelled) are often kept
# for other reasons — uncommitted tracked changes, an unmerged branch — and
# the regenerable build output inside them keeps living on: rob's ANT-1067
# worktree held 36 GB of target/, bobby's kept ANT-808 worktree 5.8 GB. This
# sweep prunes only the build dirs (target/, node_modules/); the worktree
# itself — and its tracked changes, which the prune never touches because
# anything git-tracked under a build dir is kept — stays intact. sccache
# makes the rebuild cheap: this is build cache, never source.
#
# The owning issue is derived from the worktree name
# (<agent-workspace>/<TASK-ID> -> TASK-ID) and confirmed terminal via the
# Paperclip API (query_issue_verdict, shared with the volume sweep).
# Keep-and-record on any doubt: issue not terminal or unresolvable, API or
# docker unreachable, unreadable git metadata, tracked entries under the
# build dir, a running container with a workspace-scoped bind mount over
# the worktree (a live dev session), or the current run's own workspace.
# Foreign-owned (root-owned) build trees reuse the host-sudo fallback
# (ANT-1111).

# Issue key from a worktree basename: echoes "ANT-<n>"; nothing when the
# name carries no issue id.
issue_key_from_name() {
  local b="$1"
  if [[ "$b" =~ ^[Aa][Nn][Tt]-([0-9]+)$ ]]; then
    printf 'ANT-%s' "${BASH_REMATCH[1]}"
  fi
}

# Collect the mount source paths of every RUNNING container on the docker
# daemon and translate them from the host's path space into the sandbox
# path space (HOST_DATA_ROOT -> SANDBOX_ROOT; sources outside that prefix
# are kept as-is, so a daemon that already sees the sandbox's paths works
# unchanged). One unique source per line in $1. Sets MOUNTS_OK=0 when the
# daemon cannot be queried (the sweeps then keep "in doubt"). Only running
# containers matter: an exited container holds no live writer, so build
# output under its mount is safe to prune, and the worktree itself is safe
# to reclaim (a deleted worktree under an exited container's mount is
# invisible but nobody is working in it). Called once before sweep_worktrees
# (ANT-1557: the worktree reclaims consult the same list); sweep_build_dirs
# re-runs it so its verdicts reflect containers started in between.
collect_mount_sources() {
  local out="$1" ids s mapped rc
  MOUNTS_OK=0
  if ! command -v "$DOCKER_BIN" >/dev/null 2>&1; then
    return 0
  fi
  rc=0
  ids="$("$DOCKER_BIN" ps -q 2>/dev/null)" || rc=$?
  if (( rc != 0 )); then
    # `ps` failed (daemon down): a failed query is not "no running
    # containers", so MOUNTS_OK stays 0 and the sweep keeps "in doubt".
    return 0
  fi
  if [[ -z "$ids" ]]; then
    : > "$out"
    MOUNTS_OK=1
    return 0
  fi
  # A vanished container makes inspect exit non-zero overall; the sources of
  # the surviving ones are still printed.
  # shellcheck disable=SC2086  # word-split on purpose: one container id per word
  "$DOCKER_BIN" inspect -f '{{range .Mounts}}{{.Source}}{{"\n"}}{{end}}' $ids 2>/dev/null |
    while IFS= read -r s; do
      mapped="$s"
      if [[ "$s" == "$HOST_DATA_ROOT" ]]; then
        mapped="$SANDBOX_ROOT"
      elif [[ "$s" == "$HOST_DATA_ROOT"/* ]]; then
        mapped="$SANDBOX_ROOT/${s#"$HOST_DATA_ROOT"/}"
      fi
      printf '%s\n' "$mapped"
    done | sort -u > "$out"
  MOUNTS_OK=1
  return 0
}

# 0 when a running container carries a bind mount that covers worktree $1:
# source == the worktree, a source inside the worktree (a container mounted
# INTO it — the vreckan dev-container shape), or a workspace-scoped
# ancestor source (a container mounted on the repo/base tree the worktree
# lives under). Ancestor sources OUTSIDE the agent-workspace root are the
# runtime's housing mounts (e.g. the paperclip container's data-root mount,
# which covers every worktree without making any of them "in use") and do
# not count. Consulted by the worktree sweep's reclaim paths (ANT-1557)
# and by the build-dir prune.
worktree_mounted_live() {
  local wt="$1" s
  [[ -s "$TMP/mount-sources" ]] || return 1
  while IFS= read -r s; do
    [[ -n "$s" ]] || continue
    if [[ "$s" == "$wt" || "$s" == "$wt"/* ]]; then
      return 0
    fi
    if [[ "$wt" == "$s"/* ]] && [[ "$s" == "$WORKSPACE_ROOT"/* ]]; then
      return 0
    fi
  done < "$TMP/mount-sources"
  return 1
}

# Judge the build dirs of one worktree ($1). Emits per-dir kept/reclaimed
# rows; pruned bytes count toward the totals.
consider_build_dirs() {
  local wt="$1"
  local name key
  name="$(basename "$wt")"
  key="$(issue_key_from_name "$name")"
  [[ -n "$key" ]] || return 0
  local mt age
  mt="$(stat -c %Y "$wt" 2>/dev/null)" || return 0
  age=$(( (NOW - mt) / 86400 ))

  if is_active_path "$(realpath -m "$wt")"; then
    local d
    for d in target node_modules; do
      [[ -d "$wt/$d" ]] && \
        add_kept "$wt/$d" "?" "${age}d" "current run's workspace (cwd/API active match); kept"
    done
    return 0
  fi
  if [[ ! -e "$wt/.git" ]] ||
     ! git -C "$wt" rev-parse --git-dir >/dev/null 2>&1; then
    return 0
  fi

  local verdict_file="$TMP/wt-issue-$key"
  if [[ ! -f "$verdict_file" ]]; then
    query_issue_verdict "$key" > "$verdict_file"
  fi
  local verdict term_ts
  IFS='|' read -r verdict term_ts < "$verdict_file"

  local d b size tracked
  for d in target node_modules; do
    b="$wt/$d"
    [[ -d "$b" ]] || continue
    size="$(du -sb "$b" 2>/dev/null | awk '{print $1}')"
    size="${size:-?}"
    if [[ -z "$verdict" || "$verdict" == "unknown" ]]; then
      add_kept "$b" "$size" "${age}d" \
        "owning issue ${key} unresolvable (${term_ts:-API unreachable}); kept when in doubt"
    elif [[ "$verdict" == "not-terminal" ]]; then
      add_kept "$b" "$size" "${age}d" \
        "owning issue ${key} not terminal (status: ${term_ts}); kept"
    elif [[ "$verdict" == "no-timestamp" ]]; then
      add_kept "$b" "$size" "${age}d" \
        "owning issue ${key} terminal but no terminal timestamp; kept when in doubt"
    else
      local tracked rc=0
      tracked="$(git -C "$wt" ls-files -z -- "$d" 2>/dev/null)" || rc=$?
      if (( rc != 0 )); then
        add_kept "$b" "$size" "${age}d" \
          "git ls-files failed for ${d}/; kept when in doubt"
        continue
      fi
      if [[ -n "$tracked" ]]; then
        add_kept "$b" "$size" "${age}d" \
          "git-tracked entries under ${d}/; kept"
        continue
      fi
      if [[ "$MOUNTS_OK" -ne 1 ]]; then
        add_kept "$b" "$size" "${age}d" \
          "in-use check skipped (docker unreachable); kept when in doubt"
      elif worktree_mounted_live "$wt"; then
        add_kept "$b" "$size" "${age}d" \
          "bind-mounted by a running container (live dev session); kept"
      elif (( DRY_RUN == 0 )); then
        if rm -rf "$b" 2>/dev/null; then
          add_reclaimed "$b" "$size" "${age}d" \
            "regenerable build dir (owning issue ${key} terminal)" ""
          [[ "$size" =~ ^[0-9]+$ ]] && BYTES_FREED=$((BYTES_FREED + size))
          log "pruned ${b} (${size} bytes, ${key} terminal)"
        elif reclaim_foreign_owned "$b" ""; then
          add_reclaimed "$b" "$size" "${age}d" \
            "regenerable build dir (owning issue ${key} terminal), foreign-owned entries reclaimed via host sudo" ""
          [[ "$size" =~ ^[0-9]+$ ]] && BYTES_FREED=$((BYTES_FREED + size))
          log "pruned ${b} via host sudo (${size} bytes, ${key} terminal)"
        else
          add_kept "$b" "$size" "${age}d" "$RECLAIM_HOST_SUDO_NOTE"
        fi
      else
        add_reclaimed "$b" "$size" "${age}d" \
          "DRY-RUN: regenerable build dir (owning issue ${key} terminal)" ""
      fi
    fi
  done
  return 0
}

# Walk the agent workspaces (depths 1-3: <agent>/<repo>/<task>, plus any
# layout one level shallower) and the scratch root for dirs whose basename
# carries an issue id, and judge their build dirs. Dirs without an issue
# id in the name (base repos, session clones, scratch tools) are skipped
# silently — they are not attributable to an issue. Worktrees the
# orphaned-worktree sweep already reclaimed are gone by now and are
# skipped naturally.
sweep_build_dirs() {
  if (( BUILD_PRUNE == 0 )); then
    BUILD_PRUNE_NOTE="skipped (--no-build-prune)"
    return 0
  fi
  collect_mount_sources "$TMP/mount-sources"
  local agent_dir repo d scanned=0
  for agent_dir in "$WORKSPACE_ROOT"/*/; do
    [[ -d "$agent_dir" ]] || continue
    for repo in "$agent_dir"*/; do
      [[ -d "$repo" ]] || continue
      repo="${repo%/}"
      scanned=$((scanned + 1))
      consider_build_dirs "$repo"
      for d in "$repo"/*/; do
        [[ -d "$d" ]] || continue
        d="${d%/}"
        scanned=$((scanned + 1))
        consider_build_dirs "$d"
      done
    done
  done
  for d in "$SCRATCH_ROOT"/*/; do
    [[ -d "$d" ]] || continue
    d="${d%/}"
    scanned=$((scanned + 1))
    consider_build_dirs "$d"
  done
  local mounts_note
  if [[ "$MOUNTS_OK" -eq 1 ]]; then
    mounts_note=", $(wc -l < "$TMP/mount-sources" 2>/dev/null || echo 0) live mount sources"
  else
    mounts_note=", docker unreachable"
  fi
  BUILD_PRUNE_NOTE="ok (${scanned} dirs scanned${mounts_note})"
  return 0
}

# ---------------------------------------------------------------- manifest --
write_manifest() {
  mkdir -p "$MANIFEST_DIR"
  {
    echo "# GC manifest: stale per-session clones + orphaned worktrees (ANT-716)"
    echo
    if (( DRY_RUN == 1 )); then
      echo "- Run: ${STAMP} (UTC) — DRY RUN (nothing deleted)"
    else
      echo "- Run: ${STAMP} (UTC)"
    fi
    echo "- Trigger: routine/manual, run id ${RUN_ID:-unknown}"
    echo "- Agent workspaces root: ${WORKSPACE_ROOT}"
    echo "- Scratch root: ${SCRATCH_ROOT}"
    echo "- TTL: ${TTL_DAYS} days; worktree grace: ${GRACE_HOURS}h"
    echo "- API signals: ${API_NOTE}"
    echo "- Worktree mount check (running containers): ${MOUNTS_NOTE}"
    echo "- Volumes (${DOCKER_BIN}, prefix ${VOLUME_PREFIX}, terminal ${VOLUME_TERMINAL_HOURS}h): ${VOLUME_NOTE}"
    echo "- Anonymous volumes (${DOCKER_BIN}, label ${ANON_VOLUME_LABEL}, age >= ${ANON_VOLUME_AGE_HOURS}h): ${ANON_VOLUME_NOTE}"
    echo "- Build-dir prune (target/, node_modules/ in terminal-issue worktrees): ${BUILD_PRUNE_NOTE}"
    echo
    echo "## Reclaimed (${RECLAIM_COUNT})"
    echo
    if [[ -n "$RECLAIMED_ROWS" ]]; then
      echo "| Path | Size (bytes) | Age | Reason | Salvage |"
      echo "|---|---|---|---|---|"
      printf '%b' "$RECLAIMED_ROWS"
    else
      echo "Nothing reclaimed — tree was clean (no-op run)."
    fi
    echo
    echo "## Kept (${KEEP_COUNT})"
    echo
    if [[ -n "$KEPT_ROWS" ]]; then
      echo "| Path | Size (bytes) | Age | Reason |"
      echo "|---|---|---|---|"
      printf '%b' "$KEPT_ROWS"
    else
      echo "Nothing kept."
    fi
    echo
    echo "## Salvage artifacts"
    echo
    if grep -q . "$SALVAGE_FILE"; then
      grep . "$SALVAGE_FILE" | sed 's/^/- /'
    else
      echo "None (no uncommitted work found)."
    fi
    echo
    echo "## Totals"
    echo
    echo "- Bytes freed: ${BYTES_FREED}"
    echo "- Items reclaimed: ${RECLAIM_COUNT}; items kept: ${KEEP_COUNT}"
  } > "$MANIFEST"
}

# -------------------------------------------------------------------- main --
collect_api_signals
# The worktree sweep's reclaim paths need the running-container mount list
# before they judge (ANT-1557). sweep_build_dirs re-collects for its own
# verdicts so containers started in between are seen there too.
collect_mount_sources "$TMP/mount-sources"
sweep_sessions
sweep_worktrees
sweep_build_dirs
sweep_volumes
write_manifest

{
  echo "manifest: $MANIFEST"
  echo "api: $API_NOTE"
  echo "reclaimed: $RECLAIM_COUNT"
  echo "kept: $KEEP_COUNT"
  echo "bytes_freed: $BYTES_FREED"
  if grep -q . "$SALVAGE_FILE"; then
    echo "salvage:"
    grep . "$SALVAGE_FILE"
  fi
} | tee "$TMP/summary.txt"

exit 0
