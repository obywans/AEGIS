#!/bin/sh
# Build and run the isolated lab. NET_ADMIN lets nftables work inside the container only.
set -eu
cd "$(dirname "$0")/.."
docker build -q -f lab/Dockerfile -t aegis-lab .
docker run --rm --cap-add NET_ADMIN --network none aegis-lab "$@"
