#!/usr/bin/env bash
set -euo pipefail

target=${1:?Specify the GitHub Pages output directory}
landing=$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
mkdir -p -- "$target"
cp "$landing"/dist/{commands.html,commands.js,logo.png,site.css,hopworld-router-installer.zip} "$target/"
cp "$landing"/pages/{index.html,github-install.css,github-install.js} "$target/"
