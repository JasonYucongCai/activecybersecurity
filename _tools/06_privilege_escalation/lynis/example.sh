#!/bin/sh
# Example invocation for lynis (category: 06_privilege_escalation).
# Source: _tools/06_privilege_escalation/tools.json (id: lynis, package: lynis)
set -eu

# Baseline example: show the tool help/usage.
sudo lynis audit system
