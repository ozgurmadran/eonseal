#!/bin/sh
# T7(c), INTENT.md K1: the `age` crate must be built with exactly the features `armor` and `legacy-decrypt`.
# `legacy` (encryption to non-PQ recipients) and `ssh` must never appear, in any build, dev builds included.
set -eu

tree=$(cargo tree --workspace -e features -i age)
features=$(printf '%s\n' "$tree" | sed -n 's/.*[^A-Za-z0-9_-]age feature "\([^"]*\)".*/\1/p' | sort -u | tr '\n' ' ')
expected="armor legacy-decrypt "

echo "age features: $features"
if [ "$features" != "$expected" ]; then
    echo "T7(c) FAILED: expected exactly 'armor legacy-decrypt', got '$features'" >&2
    exit 1
fi
echo "T7(c) passed"
