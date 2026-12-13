#!/bin/sh
set -eu
cd "$(dirname "$0")/.."

# With no arguments, run the complete local suite.
if [ "$#" -eq 0 ]; then set -- rust status protocol admission; fi
for check do
    case "$check" in
        rust)
            cargo fmt --all --check
            cargo clippy --workspace --locked --all-targets --all-features -- -D warnings
            cargo test --workspace --locked
            cargo test --workspace --locked --all-features
            ;;
        status) python3 scripts/test_status_reference.py ;;
        protocol) python3 protocol/scripts/check-reference.py ;;
        admission) (cd conformance/admission && go test -mod=readonly -run '^TestFinalDeleteFixture$' ./...) ;;
        *) echo "Unknown check: $check" >&2; exit 2 ;;
    esac
done
