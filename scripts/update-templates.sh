#!/usr/bin/env bash
# Refresh Nuclei's mounted templates from poslogica/nuclei-templates through
# basewarden. No `nuclei -update-templates` network fetch is used.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TPL="${NUCLEI_TEMPLATES_DIR:-$(cd "$ROOT/../nuclei-templates" && pwd)}"
BASE="${BASEWARDEN_BIN:-basewarden}"

branch="$(git -C "$TPL" rev-parse --abbrev-ref HEAD)"
if [[ "$branch" != basewarden/* ]]; then
  echo "nuclei-templates is on $branch, expected a basewarden/* branch" >&2
  exit 1
fi

# Update only our basewarden branch; never the fork's main/dev.
git -C "$TPL" fetch upstream
git -C "$TPL" merge --no-edit upstream/main
git -C "$TPL" push origin "$branch"

(cd "$ROOT/../basewarden" && "$BASE" -C "$TPL" build nuclei-templates)
docker compose -f "$ROOT/docker-compose.yml" up -d --force-recreate nuclei-templates

echo "templates refreshed from $TPL at $(git -C "$TPL" rev-parse --short HEAD)"
