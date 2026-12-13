"""Check the Git and catalog inputs before running any provider fixture."""
import hashlib
import importlib.util
import io
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("exporter", Path(__file__).with_name("export-status-reference.py"))
exporter = importlib.util.module_from_spec(spec)
spec.loader.exec_module(exporter)


class PinnedStatusTest(unittest.TestCase):
    def setUp(self):
        self.revision = "a" * 40
        self.sdk = exporter.toml(exporter.SDK / "Cargo.toml")
        self.version = self.sdk["package"]["version"]
        self.dependency = {"git": exporter.REPOSITORY, "rev": self.revision, "version": f"={self.version}"}
        self.manifest = {"dependencies": {exporter.PACKAGE: self.dependency}}
        self.packages = exporter.toml(exporter.SDK / "Cargo.lock")["package"]
        package, = (p for p in self.packages if p["name"] == exporter.PACKAGE)
        package["source"] = f"git+{exporter.REPOSITORY}?rev={self.revision}#{self.revision}"

    def test_rendered_connection_type(self):
        with tempfile.TemporaryDirectory() as tmp:
            chart = Path(tmp) / "source"
            (chart / "templates").mkdir(parents=True)
            (chart / "Chart.yaml").write_text("apiVersion: v2\nname: example\nversion: 1.0.0\n")
            template = chart / "templates/connection.yaml"
            crd = """apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
metadata:
  name: examples.sources.example
spec:
  group: sources.example
  names: {kind: Example}
  versions:
    - {name: v1, served: false}
    - {name: "{{ .Chart.Name }}", served: true}
"""
            template.write_text(crd)
            self.assertEqual(exporter.connection_type(chart, Path(tmp) / "one"),
                             {"apiVersion": "sources.example/example", "kind": "Example"})
            for old, new in (("true", "false"), ("false", "true")):
                template.write_text(crd.replace(old, new))
                with self.assertRaisesRegex(ValueError, "exactly one served"):
                    exporter.connection_type(chart, Path(tmp) / new)

    def test_exact_sources(self):
        for manifest, name, repository in (
            (self.manifest, exporter.PACKAGE, exporter.REPOSITORY),
            (self.sdk, exporter.PROTOCOL, exporter.PROTOCOL_REPOSITORY),
        ):
            locked, = (p for p in self.packages if p["name"] == name)
            dependency = manifest["dependencies"][name]
            revision = dependency["rev"]
            self.assertEqual(exporter.locked_pin(manifest, self.packages, name, repository),
                             (revision, locked["version"]))
            for source in (
                locked["source"].replace(revision, "b" * 40),
                locked["source"].replace("#" + revision, "#" + "b" * 40),
                locked["source"].replace("prokrust-ai", "example"),
            ):
                with self.subTest(name=name, source=source), self.assertRaises(ValueError):
                    exporter.locked_pin(manifest, [locked | {"source": source}], name, repository)
            with self.assertRaises(ValueError):
                exporter.locked_pin(manifest, self.packages + [locked], name, repository)
            dependency["rev"] = revision[:8]
            with self.assertRaises(ValueError):
                exporter.locked_pin(manifest, self.packages, name, repository)

    def checkout(self, catalog, version=None):
        data = io.BytesIO()
        with tarfile.open(fileobj=data, mode="w") as archive:
            archive.add(exporter.SDK / "Cargo.toml", arcname="Cargo.toml")
            entry = tarfile.TarInfo(str(exporter.CATALOG))
            entry.size = len(catalog)
            archive.addfile(entry, io.BytesIO(catalog))
        with tempfile.TemporaryDirectory() as tmp, patch.object(
            exporter.subprocess, "check_output", side_effect=[self.revision, data.getvalue()]
        ):
            return exporter.checkout_fixture(Path(tmp), self.revision, version or self.version, self.packages)

    def test_checkout_revision_and_catalog(self):
        with tempfile.TemporaryDirectory() as tmp:
            with patch.object(exporter.subprocess, "check_output", return_value="b" * 40):
                with self.assertRaisesRegex(ValueError, "SDK commit"):
                    exporter.checkout_fixture(Path(tmp), self.revision, self.version, self.packages)
        with self.assertRaisesRegex(ValueError, "catalog differs"):
            self.checkout(b"{}")
        with self.assertRaisesRegex(ValueError, exporter.PACKAGE):
            self.checkout(b"{}", version="0.0.0")
        catalog = (exporter.SDK / exporter.CATALOG).read_bytes()
        self.assertEqual(self.checkout(catalog), hashlib.sha256(catalog).hexdigest())

    def test_provider_must_lock_the_protocol_from_the_committed_sdk_manifest(self):
        protocol, = (p for p in self.packages if p["name"] == exporter.PROTOCOL)
        source = protocol["source"]
        protocol["source"] = f"git+{exporter.REPOSITORY}?rev={self.revision}#{self.revision}"
        with self.assertRaisesRegex(ValueError, exporter.PROTOCOL):
            self.checkout(b"{}")
        protocol["source"] = source
        protocol["version"] = "0.0.0"
        with self.assertRaisesRegex(ValueError, exporter.PROTOCOL):
            self.checkout(b"{}")


if __name__ == "__main__":
    unittest.main()
