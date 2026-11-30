#!/usr/bin/env bash
set -euo pipefail

target=${1:?Specify the GitHub Pages output directory}
pages=$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
python3 "$pages/build.py" "$target"
