#!/usr/bin/env python3
"""Render a provider's CRD and replay its status writer from the locked SDK commit."""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import re
import subprocess
import tarfile
import tempfile
import tomllib

SDK = Path(__file__).resolve().parents[1]
REPOSITORY = "https://github.com/prokrust-ai/connector-sdk"
PACKAGE = "prokrust-connector-sdk"
PROTOCOL = "prokrust-connector-proto"
CATALOG = Path("reference/connector-status.json")
FIXTURE = "controller::tests::closing_admission_publishes_control_epoch_without_hiding_draining_runtime"


def toml(path):
    with path.open("rb") as stream:
        return tomllib.load(stream)


def locked_revision(manifest, packages):
    dependency = manifest["dependencies"][PACKAGE]
    revision = dependency.get("rev", "")
    if dependency.get("git") != REPOSITORY or not re.fullmatch("[0-9a-f]{40}", revision):
        raise ValueError(f"Pin {PACKAGE} to a full commit at {REPOSITORY}")
    expected = f"git+{REPOSITORY}?rev={revision}#{revision}"
    pins = {}
    for name in (PACKAGE, PROTOCOL):
        matches = [p for p in packages if p["name"] == name]
        if len(matches) != 1 or matches[0].get("source") != expected:
            raise ValueError(f"Cargo.lock must resolve one {name} at the pinned SDK commit")
        pins[name] = matches[0]["version"]
    return revision, pins


def checkout_fixture(destination, revision, pins):
    # Cargo's Git checkouts include local bookkeeping. Export the committed
    # tree so that ignored, untracked or modified source cannot affect replay.
    git = ["git", "--no-replace-objects", "-C", str(SDK)]
    head = subprocess.check_output(git + ["rev-parse", "HEAD"], text=True).strip()
    if head != revision:
        raise ValueError(f"Run the exporter from the provider's SDK commit {revision}")
    data = subprocess.check_output(git + ["archive", "--format=tar", revision])
    with tarfile.open(fileobj=io.BytesIO(data)) as archive:
        archive.extractall(destination, filter="data")
    for name, root in ((PACKAGE, destination), (PROTOCOL, destination / "protocol")):
        package = toml(root / "Cargo.toml")["package"]
        if (package["name"], package["version"]) != (name, pins[name]):
            raise ValueError(f"Locked {name} version differs from the pinned source")
    catalog = (destination / CATALOG).read_bytes()
    if catalog != (SDK / CATALOG).read_bytes():
        raise ValueError("Status catalog differs from the pinned SDK commit")
    return hashlib.sha256(catalog).hexdigest()


def render_reference(provider, name, revision, pins):
    chart = provider / "charts" / f"prokrust-{name}-crds"
    with tempfile.TemporaryDirectory() as temp:
        scratch = Path(temp).resolve()
        sdk = scratch / "sdk"
        digest = checkout_fixture(sdk, revision, pins)
        crd = scratch / "connection.yaml"
        with crd.open("wb") as out:
            subprocess.run(["helm", "template", "reference", chart, "--show-only", "templates/connection.yaml"],
                           stdout=out, check=True)
        result = scratch / "status.json"
        target = Path(os.environ.get("CARGO_TARGET_DIR", provider / "target")).resolve()
        env = os.environ | {"PROKRUST_CONNECTOR_REFERENCE_OUT": str(result),
                            "PROKRUST_CONNECTOR_REFERENCE_CRD": str(crd),
                            "CARGO_TARGET_DIR": str(target)}
        subprocess.run(["cargo", "test", "--locked", "-p", PACKAGE, "--features", "controller",
                        "--lib", FIXTURE, "--", "--exact"], cwd=sdk, env=env, check=True)
        reference = json.loads(result.read_bytes())
    reference["sdk"] = {"version": pins[PACKAGE], "repository": REPOSITORY,
                        "revision": revision, "catalogSha256": digest}
    return reference


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--provider", required=True, type=Path, help="Root of the provider repository")
    parser.add_argument("--output-dir", type=Path, help="Defaults to files/reference in the runtime chart")
    parser.add_argument("--check", action="store_true", help="Compare with the selected output instead of writing")
    args = parser.parse_args()
    provider = args.provider.resolve()
    manifest = toml(provider / "Cargo.toml")
    match = re.fullmatch(r"prokrust-connector-([a-z][a-z0-9-]*)", manifest["package"]["name"])
    if not match:
        parser.error("Expected a prokrust-connector-<provider> crate")
    name = match[1]
    revision, pins = locked_revision(manifest, toml(provider / "Cargo.lock")["package"])
    reference = render_reference(provider, name, revision, pins)
    version = reference["apiVersion"].split("/")[1]
    directory = args.output_dir or provider / "charts" / f"connector-{name}" / "files/reference"
    path = directory / f"{reference['kind'].lower()}-{version}.json"
    payload = (json.dumps(reference, ensure_ascii=False, indent=2, sort_keys=True) + "\n").encode()
    if args.check:
        if path.read_bytes() != payload:
            raise SystemExit(f"Stale connector status reference at {path}")
    else:
        directory.mkdir(parents=True, exist_ok=True)
        path.write_bytes(payload)
    print(path)


if __name__ == "__main__":
    main()
