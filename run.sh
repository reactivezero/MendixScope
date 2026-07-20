#!/usr/bin/env bash
# -----------------------------------------------------------------------------
# MendixScope — single-command launcher.
#   ./run.sh            build + start (retries until healthy), open the URL
#   ./run.sh down       stop & remove the container
#   ./run.sh logs       follow container logs
#   ./run.sh rebuild    force a clean rebuild
#   PORT=9000 ./run.sh  run on a different host port
# -----------------------------------------------------------------------------
set -uo pipefail
cd "$(dirname "$0")"

PORT="${PORT:-8780}"; export PORT
URL="http://localhost:${PORT}"
CMD="${1:-up}"

c(){ printf '\033[%sm%s\033[0m\n' "$1" "$2"; }
ok(){ c '32' "  ✓ $*"; }
inf(){ c '36' "  • $*"; }
err(){ c '31' "  ✗ $*"; }

# ---- self-update: fast-forward the checkout to the latest committed version --
# Best-effort and NON-fatal: skips cleanly on NO_UPDATE=1, no git, no checkout,
# no upstream, offline, diverged history, or a dirty tree — never blocks a run.
# When run.sh itself changes it re-execs once so the newest launcher takes effect.
self_update(){
  [ "${NO_UPDATE:-0}" = "1" ] && { inf "self-update disabled (NO_UPDATE=1)"; return 0; }
  command -v git >/dev/null 2>&1 || { inf "git not found — skipping update"; return 0; }
  git rev-parse --is-inside-work-tree >/dev/null 2>&1 || { inf "not a git checkout — skipping update"; return 0; }

  local branch up remote have want base self_before
  branch="$(git rev-parse --abbrev-ref HEAD 2>/dev/null)"
  up="$(git rev-parse --abbrev-ref --symbolic-full-name '@{u}' 2>/dev/null)" \
    || { inf "branch '${branch}' has no upstream — skipping update"; return 0; }
  remote="${up%%/*}"

  inf "checking ${up} for updates…"
  git fetch --quiet "$remote" >/dev/null 2>&1 || { inf "git fetch failed (offline?) — using current version"; return 0; }

  have="$(git rev-parse @ 2>/dev/null)"
  want="$(git rev-parse '@{u}' 2>/dev/null)"
  base="$(git merge-base @ '@{u}' 2>/dev/null)"
  [ "$have" = "$want" ] && { ok "already up to date (${have:0:7})"; return 0; }
  [ "$have" != "$base" ] && { inf "local commits diverge from ${up} — skipping auto-pull (use 'git pull' manually)"; return 0; }
  if ! git diff --quiet || ! git diff --cached --quiet; then
    err "uncommitted local changes — NOT pulling (commit/stash them, or set NO_UPDATE=1)"; return 0
  fi

  self_before="$(git hash-object run.sh 2>/dev/null)"
  inf "updating ${have:0:7} -> ${want:0:7}…"
  git merge --ff-only --quiet '@{u}' >/dev/null 2>&1 \
    && ok "updated to latest (${want:0:7})" \
    || { err "fast-forward failed — using current version"; return 0; }

  if [ -z "${MXS_REEXEC:-}" ] && [ "$self_before" != "$(git hash-object run.sh 2>/dev/null)" ]; then
    inf "launcher changed in this update — restarting with the new run.sh"
    MXS_REEXEC=1 exec bash "$PWD/run.sh" "$@"
  fi
  return 0
}

# ---- docker compose shim (v2 plugin or legacy binary) -----------------------
if docker compose version >/dev/null 2>&1; then DC=(docker compose)
elif command -v docker-compose >/dev/null 2>&1; then DC=(docker-compose)
else err "Docker Compose not found. Install Docker Desktop / docker-compose."; exit 1; fi

if ! docker info >/dev/null 2>&1; then
  err "Docker daemon is not running. Start Docker Desktop and re-run."; exit 1
fi

# pull the latest committed version before building/running (not for down|logs)
case "$CMD" in down|logs) ;; *) self_update "$@" ;; esac

case "$CMD" in
  down)    "${DC[@]}" down; ok "stopped"; exit 0 ;;
  logs)    "${DC[@]}" logs -f; exit 0 ;;
  rebuild) "${DC[@]}" build --no-cache ;;
esac

c '1;36' "MendixScope launcher  (port ${PORT})"
mkdir -p data

# ---- build + start, with up to 3 attempts -----------------------------------
attempt=0; started=0
while [ "$attempt" -lt 3 ]; do
  attempt=$((attempt+1))
  inf "attempt ${attempt}: building & starting…"
  if "${DC[@]}" up -d --build; then started=1; break; fi
  err "compose up failed — retrying in 4s"; sleep 4
done
[ "$started" = 1 ] || { err "could not start container"; "${DC[@]}" logs --tail=60; exit 1; }

# ---- wait for health --------------------------------------------------------
inf "waiting for the app to become healthy…"
for i in $(seq 1 45); do
  if curl -fsS "${URL}/api/health" >/dev/null 2>&1; then
    echo
    ok "MendixScope is up!"
    c '1;32' "  →  ${URL}"
    echo
    inf "logs:  ./run.sh logs        stop:  ./run.sh down"
    exit 0
  fi
  sleep 2
done

err "app did not become healthy in time — recent logs:"
"${DC[@]}" logs --tail=80
exit 1
