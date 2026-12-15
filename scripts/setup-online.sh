#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
# Reuse the already pinned OS base, install the browser matching the pinned Patchright.
BASE_IMAGE=$(cat state/render-base.txt)
docker build --build-arg "BASE_IMAGE=$BASE_IMAGE" -f sandbox/Dockerfile.online -t belljar-sandbox:online .
docker image inspect belljar-sandbox:online --format '{{.Id}}' > state/online-image.txt
