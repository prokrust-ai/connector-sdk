"""Check the Git and catalog inputs before running any provider fixture."""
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
        self.source = f"git+{exporter.REPOSITORY}?rev={self.revision}#{self.revision}"
        self.pins = {
            exporter.PACKAGE: exporter.toml(exporter.SDK / "Cargo.toml")["package"]["version"],
            exporter.PROTOCOL: exporter.toml(exporter.SDK / "protocol/Cargo.toml")["package"]["version"],
        }
        self.dependency = {"git": exporter.REPOSITORY, "rev": self.revision}
        self.manifest = {"dependencies": {exporter.PACKAGE: self.dependency}}
        self.packages = [{"name": name, "source": self.source, "version": version}
                         for name, version in self.pins.items()]

    def test_exact_source(self):
        self.assertEqual(exporter.locked_revision(self.manifest, self.packages), (self.revision, self.pins))
        for index in range(2):
            for source in (
                self.source.replace(self.revision, "b" * 40),
                self.source.replace("#" + self.revision, "#" + "b" * 40),
                self.source.replace("prokrust-ai", "example"),
            ):
                changed = list(self.packages)
                changed[index] = changed[index] | {"source": source}
                with self.assertRaises(ValueError):
                    exporter.locked_revision(self.manifest, changed)
        with self.assertRaises(ValueError):
            exporter.locked_revision(self.manifest, self.packages + self.packages[:1])
        self.dependency["rev"] = self.revision[:8]
        with self.assertRaises(ValueError):
            exporter.locked_revision(self.manifest, self.packages)

    def test_checkout_revision_and_catalog(self):
        with tempfile.TemporaryDirectory() as tmp:
            destination = Path(tmp) / "sdk"
            with patch.object(exporter.subprocess, "check_output", return_value="b" * 40):
                with self.assertRaisesRegex(ValueError, "SDK commit"):
                    exporter.checkout_fixture(destination, self.revision, self.pins)
            data = io.BytesIO()
            with tarfile.open(fileobj=data, mode="w") as archive:
                for name in ("Cargo.toml", "protocol/Cargo.toml"):
                    archive.add(exporter.SDK / name, arcname=name)
                fake = tarfile.TarInfo(str(exporter.CATALOG))
                fake.size = 2
                archive.addfile(fake, io.BytesIO(b"{}"))
            with patch.object(exporter.subprocess, "check_output", side_effect=[self.revision, data.getvalue()]):
                with self.assertRaisesRegex(ValueError, "catalog differs"):
                    exporter.checkout_fixture(destination, self.revision, self.pins)


if __name__ == "__main__":
    unittest.main()
