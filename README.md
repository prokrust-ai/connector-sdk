# Prokrust connector SDK

Build a Rust data connector that serves one connection over Connect RPC and
reconciles its Kubernetes runtime. The protocol crate reexports the Rust
bindings for ConnectorService and TableProfileService from the
[public connector schema](https://buf.build/prokrust/connector) at `v0.3.0-rc.2`.

| Package | Version | Entry point |
| --- | --- | --- |
| `prokrust-connector-sdk` | `0.4.0` | [Runtime and controller](src/lib.rs) |
| `prokrust-connector-proto` | `0.3.0-rc.2` | [Wire types and canonical encoding](protocol/src/lib.rs) |

Both packages use an exact Git revision. Cargo retrieves the protocol from
the same checkout and the generated crates from Buf's public registry.
The [protocol manifest](protocol/Cargo.toml) pins both crates to one
schema commit. Building a provider requires no Buf account, CLI or
additional Cargo configuration.

## Start with the SDK

Install Rust through rustup. The repository pins the toolchain in
`rust-toolchain.toml`. Run the following from the workspace root.

```sh
cargo test --locked --workspace --all-features
```

From a provider's Rust project, select a reviewed SDK commit. This example
uses the commit checked out in a sibling `connector-sdk` repository.

```sh
revision=$(git -C ../connector-sdk rev-parse HEAD)
cargo add prokrust-connector-sdk --git https://github.com/prokrust-ai/connector-sdk --rev "$revision" --features controller
```

Commit the provider's `Cargo.toml` and `Cargo.lock` together. Use
`prokrust_connector_sdk::wire` for generated messages and
`prokrust_connector_sdk::protocol` for canonical encoding and identity helpers.

| Feature | Use |
| --- | --- |
| Default | Runtime, discovery, planning, staging, usage reporting and artifact I/O |
| `controller` | Reconcile connections in enrolled workspaces and publish status |
| `google-source-auth` | Use a projected identity to access an explicitly selected Google source account |
| `lakehouse` | Read object storage and catalog data for lakehouse providers |
| `conformance` | Run a local single-file scan with in-memory artifact storage in provider tests |

## Write a provider

1. Define an immutable connection configuration and versioned selector
   schemas. Validate both before accepting work.
2. Implement [SourceDiscovery and PartitionedSource](src/runtime.rs). The
   planner describes partitions and fixes a source view. Each staging attempt
   reads one authorized partition and writes bounded output manifests.
3. Load the packaged configuration and schemas in the runtime entry point.
   Use [serve_from_files](src/bootstrap.rs) to serve Connect over mutual TLS.
4. Build the controller with the `controller` feature. The controller checks
   namespace UID, installation assignment and enrollment phase. A drain
   request closes new admissions while preserving already authorized work.

The [Synthetic connector](https://github.com/prokrust-ai/connector-synthetic)
provides a deterministic example without external source credentials.

## Controller workspace scope

Render `workspaceRbacBindings` in the controller's `settings.json` from the
same list of namespace names the chart uses for its workspace RoleBindings.
An empty list disables reconciliation in every workspace. The controller
checks enrollment before listing connections, including those being drained.
Kubernetes still enforces access and the controller reports failures for
configured workspaces.

## Runtime behavior

- The runtime listens on port 8443 for Connect and 8081 for health checks.
  Verified client certificates distinguish planners from executors.
  Each grant binds a caller, budget, output scope and options.
- Use `AttemptContext` to meter source requests and accepted bytes. Count
  rows when you can measure them. Scope work to the current invocation so
  cancellation drops it. Keep tokens, credentials and raw records out of
  diagnostics.
- Artifact storage must support immutable versions and atomic creation.
  A fixed marker claims an attempt once. The SDK writes the completed plan
  or receipt last. Configure lifecycle cleanup for abandoned multipart uploads.
- Staging validates the adopted plan and manifest membership before reading.
  Preserve original files byte for byte. When a source creates temporary
  sessions, support release after successful planning and after an abandoned
  attempt.
- `ProbeArtifactAccess` checks the same artifact binding used by scans.
  The controller reports `ArtifactAccessReady` from the latest result for
  the current generation, epoch and release. A source probe checks the
  upstream system separately.

## Local conformance

Enable `conformance` as a development dependency at the same SDK revision
as the runtime. Call `conformance::scan_single_file(source, schemas, selector)`
in an async test. This plans a snapshot, adopts it, authorizes a partition,
stages it and returns the committed original bytes after checking their
digest. Supply a local source producing one file in one partition with
at most 1 KiB of source data and 64 KiB of staged data per attempt.
The harness replaces artifact storage. The source itself still runs its
normal code, including any network requests.

See [CONTRIBUTING.md](CONTRIBUTING.md) for the full checks, protocol
updates, chart conformance and status reference export.

## Releases

To cut a release candidate, merge `main` into `pre-release` through a pull
request using a merge commit. Before a stable release, update the SDK
version in `Cargo.toml`, `Cargo.lock` and the table above on `main`.
Cargo reads that version directly from the Git checkout. Then merge
`main` into `release` the same way. [Promotion](.github/workflows/promote.yml) tags
the tested `main` commit. [Publication](.github/workflows/publish.yml) creates
a GitHub Release for the SDK. Keep dependencies pinned to the full Git commit.
This library ships without a container image, Helm chart or crates.io package.

## License

[Apache License 2.0](LICENSE). See [NOTICE](NOTICE) for attribution.
