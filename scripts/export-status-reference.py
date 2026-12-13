#!/usr/bin/env python3
"""Combine a provider's rendered CRD with the locked SDK status catalog."""
import argparse
import hashlib
import io
import json
from pathlib import Path
import re
import shutil
import subprocess
import tarfile
import tempfile
import tomllib

SDK = Path(__file__).resolve().parents[1]
REPOSITORY = "https://github.com/prokrust-ai/connector-sdk"
PROTOCOL_REPOSITORY = "https://github.com/prokrust-ai/connector-proto"
PACKAGE = "prokrust-connector-sdk"
PROTOCOL = "prokrust-connector-proto"
CATALOG = Path("reference/connector-status.json")


def toml(path):
    with path.open("rb") as stream:
        return tomllib.load(stream)


def locked_pin(manifest, packages, name, repository):
    dependency = manifest["dependencies"][name]
    revision = dependency.get("rev", "")
    if dependency.get("git") != repository or not re.fullmatch("[0-9a-f]{40}", revision):
        raise ValueError(f"Pin {name} to a full commit at {repository}")
    expected = f"git+{repository}?rev={revision}#{revision}"
    matches = [p for p in packages if p["name"] == name]
    if len(matches) != 1 or matches[0].get("source") != expected:
        raise ValueError(f"Cargo.lock must resolve one {name} at the pinned commit")
    version = matches[0]["version"]
    if dependency.get("version") != f"={version}":
        raise ValueError(f"Locked {name} version differs from the SDK pin")
    return revision, version


def checkout_fixture(destination, revision, version, packages):
    # Cargo's Git checkouts include local bookkeeping. Export the committed
    # tree so that ignored, untracked or modified source cannot affect the result.
    git = ["git", "--no-replace-objects", "-C", str(SDK)]
    head = subprocess.check_output(git + ["rev-parse", "HEAD"], text=True).strip()
    if head != revision:
        raise ValueError(f"Run the exporter from the provider's SDK commit {revision}")
    data = subprocess.check_output(git + ["archive", "--format=tar", revision])
    with tarfile.open(fileobj=io.BytesIO(data)) as archive:
        archive.extractall(destination, filter="data")
    manifest = toml(destination / "Cargo.toml")
    package = manifest["package"]
    if (package["name"], package["version"]) != (PACKAGE, version):
        raise ValueError(f"Locked {PACKAGE} version differs from the pinned source")
    locked_pin(manifest, packages, PROTOCOL, PROTOCOL_REPOSITORY)
    catalog = (destination / CATALOG).read_bytes()
    if catalog != (SDK / CATALOG).read_bytes():
        raise ValueError("Status catalog differs from the pinned SDK commit")
    return hashlib.sha256(catalog).hexdigest()


def connection_type(chart, scratch):
    # Use Helm's YAML parser on the rendered template without a Python YAML dependency.
    crds = shutil.copytree(chart, scratch / "crds")
    (crds / "templates/identity.yaml").write_text(
        '{{ include (print .Template.BasePath "/connection.yaml") . | fromYaml | toJson }}'
    )
    rendered = subprocess.check_output(["helm", "template", "reference", crds, "--show-only", "templates/identity.yaml"])
    resource = json.loads(rendered.splitlines()[-1])
    if resource["kind"] != "CustomResourceDefinition":
        raise ValueError("Expected a connection CRD")
    spec = resource["spec"]
    served = [v["name"] for v in spec["versions"] if v["served"] is True]
    if len(served) != 1:
        raise ValueError("Expected exactly one served connection version")
    return {"apiVersion": f"{spec['group']}/{served[0]}", "kind": spec["names"]["kind"]}


def render_reference(provider, name, manifest):
    packages = toml(provider / "Cargo.lock")["package"]
    revision, version = locked_pin(manifest, packages, PACKAGE, REPOSITORY)
    chart = provider / "charts" / f"prokrust-{name}-crds"
    with tempfile.TemporaryDirectory() as temp:
        scratch = Path(temp).resolve()
        sdk = scratch / "sdk"
        digest = checkout_fixture(sdk, revision, version, packages)
        reference = json.loads((sdk / CATALOG).read_bytes())
        reference.update(connection_type(chart, scratch))
    reference["sdk"] = {"version": version, "repository": REPOSITORY,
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
    reference = render_reference(provider, name, manifest)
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
