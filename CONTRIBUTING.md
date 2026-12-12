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

## Change the provider protocol

Edit [connector.proto](protocol/proto/prokrust/connector/v1/connector.proto).
Keep field numbers stable and reserve removed numbers and names. Document
each method, message, field, enum and enum value. Give each method a
ProtoJSON request and response with the `@request` and `@response` directives.
Describe the event shown for streaming responses and keep the
`@audience provider` service directive.

```sh
(cd protocol && buf format -w && buf lint && buf build)
python3 protocol/scripts/check-reference.py
python3 protocol/scripts/generate.py
cargo test --locked --workspace --all-features
```

Generation uses the remote Buf plugins and revisions in
`protocol/buf.gen.yaml`. Review the generated Rust bindings and enum metadata
with the source changes. For a local metadata comparison without remote
generation, use `python3 protocol/scripts/generate.py --check-metadata`.
The protocol tests pin canonical ProtoJSON bytes and the identities used
for mutual TLS.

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
