# Contributing

Use synthetic data, example identities and local fixtures in tests. Remove
credentials and operational identifiers from examples. Keep changes to the
wire contract and controller behavior covered by focused tests.

## Run the checks

Install rustup, Python 3.12 or newer, Go 1.23 or newer and Buf 1.76.0.
The default checks use public dependencies and local fixtures.

```sh
sh scripts/check.sh
```

This checks formatting, Clippy, default and all-feature Rust tests, SDK pin
validation, protobuf source examples, enum metadata and the synthetic Pod
deletion fixture. Use `cargo test --locked --features controller --lib` to
iterate on the controller alone.

## Update the protocol

Choose a reviewed commit from the [connector schema](https://buf.build/prokrust/connector-api).
In [protocol/Cargo.toml](protocol/Cargo.toml), pin its full commit ID and
the corresponding Buffa and Connect for Rust versions from the public
[Cargo registry](https://buf.build/docs/bsr/generated-sdks/cargo/). Keep
the registry index on both dependencies so consumers can build from Git.

```sh
cargo check --workspace
python3 protocol/scripts/check-reference.py --update
sh scripts/check.sh
```

Review the lockfile and the updated enum metadata. The reference check
decodes the examples for both services and verifies their public audiences.
The protocol uses numeric enum values for canonical ProtoJSON artifacts,
including nested messages and repeated fields. The tests pin these bytes
and the identities used for mutual TLS.

## Change a controller condition

Update [the status rules](src/controller/status_reference.rs), explain each
outcome and identify the next field or resource to check. Exercise the
production writer in a controller test. Keep volatile timestamps, Pod UIDs
and other instance-specific values out of the published example.

From this repository, regenerate the SDK catalog and review the diff.

```sh
PROKRUST_CONNECTOR_REFERENCE_OUT=reference/connector-status.json \
  cargo test --locked --features controller --lib \
  controller::tests::closing_admission_publishes_control_epoch_without_hiding_draining_runtime -- --exact
cargo test --locked --features controller --lib
```

After a provider pins the reviewed commit, run the exporter from that SDK
checkout with Git and Helm installed.

```sh
python3 scripts/export-status-reference.py --provider ../connector-synthetic
python3 scripts/export-status-reference.py --provider ../connector-synthetic --check
```

The exporter checks the repository and full revision in the provider's
manifest and lockfile. It exports the committed SDK tree into a temporary
directory, checks both package versions and the catalog, renders the
provider CRD, then runs the drain fixture. The resulting chart reference
records the SDK repository, revision, version and catalog SHA-256. Use
`--output-dir DIR` for a separate copy. Run the provider's own package
checks after regeneration.

## Exercise a provider's Kubernetes admission policies

Install Helm and put the provider checkout next to this repository using
its GitHub name, for example `connector-synthetic`. Run the following
from the SDK root.

```sh
cd conformance/admission
PROKRUST_CONNECTOR_PROVIDER=synthetic go test -count=1 ./...
```

Set `PROKRUST_CONNECTOR_CHARTS_ROOT` to the parent of those checkouts when
they live elsewhere. Omit `PROKRUST_CONNECTOR_PROVIDER` to exercise all six
providers. The suite renders each provider's policy template with its
chart defaults, values schema and helpers. It evaluates CEL expressions
for runtime resources, connection status, token requests and final Pod
deletion. All node identities, groups and Pod UIDs are synthetic.
