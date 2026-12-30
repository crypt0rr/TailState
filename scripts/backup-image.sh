#!/usr/bin/env bash
set -euo pipefail

# Keep the registry and namespace explicit so Docker and Renovate resolve the
# same official image instead of relying on each tool's default registry.
# renovate: datasource=docker depName=docker.io/library/busybox
backup_image="${TAILSTATE_BACKUP_IMAGE:-docker.io/library/busybox:1.37@sha256:5b0da975d434fb4475a57a353c505122dffbe8b066b7414a3a4391e20bc41028}"
printf '%s\n' "$backup_image"
