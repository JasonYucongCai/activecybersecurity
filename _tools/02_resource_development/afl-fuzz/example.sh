#!/bin/sh
# Example invocation for afl-fuzz (category: 02_resource_development).
# Source: _tools/02_resource_development/tools.json (id: kali-afl-fuzz, package: afl++)
set -eu

# Baseline example: show the tool help/usage.
afl-fuzz -h
