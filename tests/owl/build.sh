#!/usr/bin/env bash
# CI hook (scripts/ci.sh owl-tests): OWL_SRC is a patched OWL checkout, OWL_BUILD a scratch dir.
# The tests themselves live in run.sh, which takes the checkout as OWL.
set -euo pipefail
OWL="${OWL_SRC:?OWL_SRC must point at a patched OWL checkout}" exec bash "$(dirname "$0")/run.sh"
