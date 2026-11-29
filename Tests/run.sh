#!/bin/bash
# Builds the app sources (without the app bootstrap) together with Tests/SelfTest.swift and runs them.
set -euo pipefail
cd "$(dirname "$0")/.."
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
# Everything except the app entry point and the menu bar UI
for f in Sources/*.swift; do
  case "$(basename "$f")" in main.swift|AppDelegate*.swift|Intents.swift) ;; *) cp "$f" "$T/" ;; esac
done
cp Tests/SelfTest.swift "$T/main.swift"
cp Tests/OpenVPNTests.swift "$T/"
# SANITIZE=thread Tests/run.sh: same tests under Thread Sanitizer
swiftc ${SANITIZE:+-sanitize=$SANITIZE} -o "$T/selftest" "$T"/*.swift
"$T/selftest"
# shell completions must at least parse
bash -n Resources/completions/wgtoggle.bash
zsh -n Resources/completions/_wgtoggle
if command -v fish > /dev/null; then fish -n Resources/completions/wgtoggle.fish; fi
echo "completions parse"
