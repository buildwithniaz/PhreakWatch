#!/bin/sh
# Compares PhreakWatch with Wireshark, value by value. Needs Node and tshark.
set -eu
cd "$(dirname "$0")/../.."
dir=${1:-$(mktemp -d)}
node test/oracle/oracle.mjs make "$dir"
# shellcheck disable=SC2046
tshark -r "$dir/oracle.pcapng" -T fields -E occurrence=a -E "aggregator=$(printf '\037')" $(node test/oracle/oracle.mjs fields) > "$dir/wireshark.tsv"
node test/oracle/oracle.mjs check "$dir"
