#!/usr/bin/env sh
set -eu
cd "$(git rev-parse --show-toplevel)"
chmod +x scripts/hooks/*
git config core.hooksPath scripts/hooks
echo "Git hooks installed (core.hooksPath=scripts/hooks)."
