#!/bin/sh
# Runs inside a Linux Node 22 container (see build.sh). Validates, renders and exports each Archify JSON.
# usage: archify-in-container.sh <type> <name>...   mounts: /archify (skill, ro), /src (docs/diagrams/src, ro), /out (output)
set -e
T=$1; shift
mkdir -p /tmp/w/docs/diagrams/html && cd /tmp/w
export ARCHIFY_UPDATE_CHECK_DISABLED=1   # no network: skip Archify's update-manifest check
for N in "$@"; do
  [ -f /src/$N.$T.json ] || { echo "missing $N.$T.json"; exit 1; }
  node /archify/bin/archify.mjs validate $T /src/$N.$T.json --quality showcase --json > /out/$N.validate.json || { echo "VALIDATE FAIL $N"; exit 1; }
  node /archify/bin/archify.mjs render $T /src/$N.$T.json docs/diagrams/html/$N.html --quality showcase
  node /archify/bin/archify.mjs export-svg $T /src/$N.$T.json /tmp/w/$N --theme light --json > /out/$N.export.json
  cp docs/diagrams/html/$N.html /out/ ; cp /tmp/w/$N.svg /out/$N.archify.svg
  echo "OK $N"
done
