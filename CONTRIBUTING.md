# Contributing

Follow the [Prokrust contribution guide](https://github.com/prokrust-ai/.github/blob/main/CONTRIBUTING.md)
for issue triage, review and the `ci/run` label.

Use synthetic data, example identities and local fixtures in tests. Remove
credentials and operational identifiers from examples. Keep changes to the
wire contract and controller behavior covered by focused tests.

## Run the checks

Install rustup, Python 3.12 or newer, Go 1.23 or newer and Helm 3.19.
For the admission tests, put the synthetic provider next to the SDK.
To reproduce the CI fixture in a fresh checkout, run
`git clone --depth 1 --branch v1.6.0 https://github.com/prokrust-ai/connector-synthetic ../connector-synthetic`.

```sh
sh scripts/check.sh
```

This checks fresh dependency resolution, formatting, Clippy, a default-feature build,
all-feature Rust tests, status references and rendered synthetic admission
policies. Use `cargo test --locked --features controller --lib` to iterate on
the controller alone.

## Update the protocol dependency

The [connector protocol repository](https://github.com/prokrust-ai/connector-proto)
owns the schema, generated binding pins, examples and canonical encoding.
Choose a reviewed release there. In [Cargo.toml](Cargo.toml), update
`prokrust-connector-proto` to its exact package version and full Git commit.

```sh
cargo check
sh scripts/check.sh
```

Review and commit `Cargo.toml` and `Cargo.lock` together. Keep the SDK's
`protocol` and `wire` reexports compatible with existing providers.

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

The exporter verifies the provider's SDK pin and exports the committed
SDK tree into a temporary directory. It checks the provider's lockfile
against the SDK version and its protocol dependency, including both Git
repositories and full revisions. It checks the catalog, renders the provider
CRD and adds its kind and single served API version to the pinned catalog.
The SDK controller test verifies the catalog against the drain fixture.
The resulting chart reference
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
