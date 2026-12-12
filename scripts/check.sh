#!/bin/sh
set -eu
cd "$(dirname "$0")/.."

cargo fmt --all --check
cargo clippy --workspace --locked --all-targets --all-features -- -D warnings
cargo test --workspace --locked
cargo test --workspace --locked --all-features
python3 scripts/test_status_reference.py
(cd protocol && buf format --diff --exit-code && buf lint && buf build)
python3 protocol/scripts/check-reference.py
python3 protocol/scripts/generate.py --check-metadata
(cd conformance/admission && go test -mod=readonly -run '^TestFinalDeleteFixture$' ./...)
