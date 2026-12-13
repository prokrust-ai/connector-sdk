#!/bin/sh
set -eu
cd "$(dirname "$0")/.."

# With no arguments, run the complete local suite.
if [ "$#" -eq 0 ]; then set -- resolve rust status admission; fi
for check do
    case "$check" in
        syntax) sh -n scripts/check.sh ;;
        # New consumers resolve dependencies without the SDK lockfile.
        resolve) cargo update --dry-run ;;
        rust)
            cargo fmt --all --check
            cargo clippy --workspace --locked --all-targets --all-features -- -D warnings
            cargo check --workspace --locked --all-targets
            cargo test --workspace --locked --all-features
            ;;
        status) python3 scripts/test_status_reference.py ;;
        admission) (cd conformance/admission && PROKRUST_CONNECTOR_PROVIDER=synthetic go test -mod=readonly -count=1 ./...) ;;
        *) echo "Unknown check: $check" >&2; exit 2 ;;
    esac
done
