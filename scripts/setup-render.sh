#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
docker pull mcr.microsoft.com/playwright:v1.65.1-noble
RENDER_BASE=$(docker image inspect mcr.microsoft.com/playwright:v1.65.1-noble --format '{{index .RepoDigests 0}}')
mkdir -p state
printf '%s\n' "$RENDER_BASE" > state/render-base.txt
docker build --build-arg "BASE_IMAGE=$RENDER_BASE" -f sandbox/Dockerfile -t belljar-sandbox:render .
docker image inspect belljar-sandbox:render --format '{{.Id}}' > state/render-image.txt
