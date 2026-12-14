#!/usr/bin/env bash
# Use disposable services. These suites reset test tables and flush Redis databases.
set -euo pipefail
: "${RBAC_TEST_MYSQL_DSN:?set an isolated MySQL test DSN}"
: "${RBAC_TEST_REDIS_ADDR:?set an isolated Redis test address}"
log=$(mktemp)
trap 'rm -f "$log"' EXIT
go test -mod=readonly -race -count=1 -v ./internal/repository/gormrepo/ ./cache/redis/ ./modules/tenant/ | tee "$log"
if grep -q -- '--- SKIP:' "$log"; then
    echo "An integration test was skipped" >&2
    exit 1
fi
for suite in IntegrationSuite MatrixSuite RealRedisSuite SecuritySuite MigrationContractSuite IsolationSuite; do
    if ! grep -q -- "^--- PASS: Test$suite " "$log"; then
        echo "Missing required suite: Test$suite" >&2
        exit 1
    fi
done
