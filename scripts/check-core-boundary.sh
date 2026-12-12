#!/usr/bin/env bash
# Boundary gate: 0-libs is the shared backend substrate. Its crates may use crates.io dependencies
# (including persistence helpers such as sqlx) and depend on each other, but must NOT depend on any app
# or an app's platform kernel — that would turn the substrate into a framework that fights every new
# app. See 0-contrib standards/versioning.md (the core/adapter boundary).
set -euo pipefail

fail=0
shopt -s nullglob
for toml in crates/*/Cargo.toml; do
    # (a) an app's platform kernel
    if hits=$(grep -nE '^[[:space:]]*platform-kernel[[:space:]]*(=|\.)' "$toml"); then
        echo "BOUNDARY VIOLATION (platform kernel) in ${toml}:"
        echo "${hits}"
        fail=1
    fi
    # (b) a git dependency (the substrate pins only crates.io + sibling crates)
    if hits=$(grep -nE '^[[:space:]]*[A-Za-z0-9_-]+[[:space:]]*=.*\bgit[[:space:]]*=' "$toml"); then
        echo "BOUNDARY VIOLATION (git dependency) in ${toml}:"
        echo "${hits}"
        fail=1
    fi
    # (c) a path dependency escaping the repo (i.e. an app crate)
    if hits=$(grep -nE 'path[[:space:]]*=[[:space:]]*"\.\./\.\./' "$toml"); then
        echo "BOUNDARY VIOLATION (path dep outside repo) in ${toml}:"
        echo "${hits}"
        fail=1
    fi
done

if [ "${fail}" -ne 0 ]; then
    echo
    echo "0-libs crates must stay app-free: no platform kernel, no git deps, no path deps outside the repo."
    exit 1
fi

echo "boundary OK: no app/kernel/git deps in the substrate crates."
