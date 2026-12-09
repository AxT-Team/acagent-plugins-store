#!/bin/sh
# Prints one JSON document on stdout; that is the whole plugin contract.
# The config set in the panel is the JSON file named by ACAGENT_PLUGIN_CONFIG.
users=$(who 2>/dev/null | wc -l | tr -d ' ')
load=$(cut -d ' ' -f 1 /proc/loadavg 2>/dev/null || uptime | sed 's/.*averages\{0,1\}: *\([0-9.]*\).*/\1/')
printf '{"users": %s, "load1": %s, "kernel": "%s"}\n' "${users:-0}" "${load:-0}" "$(uname -r)"
