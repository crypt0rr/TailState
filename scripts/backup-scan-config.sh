#!/usr/bin/env bash
set -euo pipefail

# Any change to the pinned image restores Grype's default policy.
if [[ "${1:?expected backup image}" == "docker.io/library/busybox:1.37@sha256:5b0da975d434fb4475a57a353c505122dffbe8b066b7414a3a4391e20bc41028" ]]; then
    echo ".github/grype-backup.yaml"
fi
