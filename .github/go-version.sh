#!/usr/bin/env bash
# Prints version=<major.minor> of the golang image the Dockerfile builds with,
# so that CI and the published image cannot drift apart.
set -euo pipefail

version=$(sed -nE 's/^FROM .*[ /]golang:([0-9]+\.[0-9]+).*/\1/p' "${1:-Dockerfile}")
[ -n "$version" ] || { echo "No golang image in ${1:-Dockerfile}" >&2; exit 1; }
echo "version=$version"
