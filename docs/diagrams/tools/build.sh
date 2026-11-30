#!/bin/sh
# Rebuild all six diagrams. Run from the repo root in Git Bash (Windows) or any POSIX shell.
#   ARCHIFY_DIR  path to the Archify skill (default ~/.claude/skills/archify; tt-a1i/archify v3.3.2 @ fe63737)
#   OUT_DIR      scratch dir for Archify intermediates (default ../cs-scratch/archify-out, outside the repo)
#   NODE_IMAGE   any local Linux image with Node >= 18 (default cybershield-frontend:0.1.0, built by this repo)
# Why a container: Archify publishes files with hard links while the file is still open; Windows refuses that,
# so Archify cannot write output on Windows (even its own demo fails). Linux in Docker works. --network none.
set -e
ARCHIFY_DIR=${ARCHIFY_DIR:-$HOME/.claude/skills/archify}
OUT_DIR=${OUT_DIR:-$(cd .. && pwd)/cs-scratch/archify-out}
NODE_IMAGE=${NODE_IMAGE:-cybershield-frontend:0.1.0}
mkdir -p "$OUT_DIR"
run() {
  MSYS_NO_PATHCONV=1 docker run --rm --network none --entrypoint sh \
    -v "$ARCHIFY_DIR:/archify:ro" -v "$(pwd)/docs/diagrams/src:/src:ro" -v "$OUT_DIR:/out" \
    -v "$(pwd)/docs/diagrams/tools/archify-in-container.sh:/run.sh:ro" "$NODE_IMAGE" /run.sh "$@"
}
run architecture 01-system-architecture 02-security-architecture 03-browser-extension-architecture \
  04-privacy-preserving-collaborative-defense 06-threat-intelligence-pipeline
run lifecycle 05-security-risk-management-lifecycle
for f in docs/diagrams/src/*.notes.json; do
  n=$(basename "$f" .notes.json)
  node docs/diagrams/tools/compose.mjs "$n" "$OUT_DIR/$n.archify.svg"
done
node docs/diagrams/tools/render-png.mjs docs/diagrams/svg/*.svg
