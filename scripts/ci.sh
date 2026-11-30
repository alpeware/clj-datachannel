#!/usr/bin/env bash
set -euo pipefail

command -v clojure >/dev/null 2>&1 || { echo "ERROR: clojure CLI not found on PATH" >&2; exit 1; }
command -v node >/dev/null 2>&1 || { echo "ERROR: node not found on PATH" >&2; exit 1; }

echo "==> [1/4] Format check (clojure -M:format)"
clojure -M:format
git diff --exit-code

echo "==> [2/4] Lint (clojure -M:lint)"
clojure -M:lint

echo "==> [3/4] JVM tests (clojure -M:test)"
clojure -M:test

echo "==> [4/4] CLJS (Node) tests (clojure -M:test-cljs)"
clojure -M:test-cljs

echo "==> ALL CI CHECKS PASSED"
