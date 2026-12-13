#!/usr/bin/env bash
# These jobs use only Ubuntu packages. Unrelated feeds on hosted runners can fail independently.
set -euo pipefail

sources=/etc/apt/sources.list.d/ubuntu.sources
if [[ ! -s $sources ]]; then
    sources=/etc/apt/sources.list
fi
apt=(sudo apt-get -o "Dir::Etc::sourcelist=$sources" -o Dir::Etc::sourceparts=-)
"${apt[@]}" update
"${apt[@]}" install --yes "$@"
