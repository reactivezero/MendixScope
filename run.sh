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

# ---- docker compose shim (v2 plugin or legacy binary) -----------------------
if docker compose version >/dev/null 2>&1; then DC=(docker compose)
elif command -v docker-compose >/dev/null 2>&1; then DC=(docker-compose)
else err "Docker Compose not found. Install Docker Desktop / docker-compose."; exit 1; fi

if ! docker info >/dev/null 2>&1; then
  err "Docker daemon is not running. Start Docker Desktop and re-run."; exit 1
fi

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
