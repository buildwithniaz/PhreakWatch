#!/bin/sh
# Compares PhreakWatch with Wireshark, value by value. Needs Node and tshark.
set -eu
cd "$(dirname "$0")/../.."
dir=${1:-$(mktemp -d)}
mkdir -p "$dir"
tshark --version | head -n 1
tshark -G fields | cut -f 3 > "$dir/names.txt"
fields=$(node test/oracle/oracle.mjs fields "$dir")
node test/oracle/oracle.mjs make "$dir"
# shellcheck disable=SC2086
tshark -r "$dir/oracle.pcapng" -T fields -E header=y -E occurrence=a -E "aggregator=$(printf '\037')" $fields > "$dir/wireshark.tsv"
node test/oracle/oracle.mjs check "$dir"
