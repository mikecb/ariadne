#!/usr/bin/env bash
# Runs every fuzz target in the module for a short time each. CI runs this on
# every change; pass a longer time to search harder, for example:
#
#	scripts/fuzz.sh 10m
set -euo pipefail
cd "$(dirname "$0")/.."

fuzztime=${1:-30s}
for pkg in $(grep -rl --include='*_test.go' '^func Fuzz' . | xargs -n1 dirname | sort -u); do
	for target in $(go test -list '^Fuzz' "$pkg" | grep '^Fuzz'); do
		echo "==> $pkg $target ($fuzztime)"
		go test -run '^$' -fuzz "^${target}\$" -fuzztime "$fuzztime" "$pkg"
	done
done
