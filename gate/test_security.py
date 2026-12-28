import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from gate import pipeline, security, release


class SecurityTests(unittest.TestCase):
    def setUp(self):
        self.os_result = {"Class": "os-pkgs", "Packages": [{"Name": "example"}]}
        self.report = {"SchemaVersion": 2, "ArtifactType": "container_image",
                       "Metadata": {"ImageID": "expected"}, "Results": [self.os_result]}

    def test_inventory_and_identity(self):
        self.assertEqual(security.findings(self.report, "expected"), [])
        with self.assertRaises(ValueError):
            security.findings(self.report, "wrong")
        with self.assertRaises(ValueError):
            security.findings(self.report, "expected", True)
        self.report["Results"].append({"Type": "python-pkg", "Packages": ["example"]})
        self.assertEqual(security.findings(self.report, "expected", True), [])
        self.report["Results"].clear()
        with self.assertRaises(ValueError):
            security.findings(self.report, "expected")

    def test_blocking_severities(self):
        self.os_result["Vulnerabilities"] = [
            {"Severity": level, "VulnerabilityID": level}
            for level in ("MEDIUM", "HIGH", "CRITICAL")]
        self.assertEqual(security.findings(self.report, "expected"), ["HIGH", "CRITICAL"])

    def test_no_promotion_on_failure(self):
        for failure in ("scan_images", "archive_digest"):
            with (self.subTest(failure=failure), tempfile.TemporaryDirectory() as temp,
                  patch.object(release, "REPORTS", Path(temp)),
                  patch.object(release, "build", return_value="sha256:example"),
                  patch.object(release, "run", return_value=release.CPU_IMAGE) as run,
                  patch.object(release, "check_model", return_value="Paris"),
                  patch.object(security, "scan_images", return_value="digest"),
                  patch.object(security, "archive_digest", return_value="digest"),
                  patch("sys.argv", ["release", "--deploy-local"])):
                if failure == "scan_images":
                    security.scan_images.side_effect = ValueError("blocked")
                else:
                    security.archive_digest.return_value = "changed"
                with self.assertRaisesRegex(ValueError, "blocked|Model archive changed"):
                    release.main()
                self.assertFalse(list(Path(temp).rglob("approved.json")))
                self.assertFalse(any("apply" in c.args or "load" in c.args for c in run.call_args_list))

    def test_verified_archive_is_imported(self):
        with (tempfile.TemporaryDirectory() as temp,
              patch.object(release, "REPORTS", Path(temp)),
              patch.object(release, "build", return_value="sha256:example"),
              patch.object(release, "run") as run,
              patch.object(release, "check_model", return_value="Paris"),
              patch.object(security, "scan_images", return_value="digest"),
              patch.object(security, "archive_digest", return_value="digest") as digest,
              patch("sys.argv", ["release", "--deploy-local"])):
            def command(*args):
                if "inspect" in args:
                    return "sha256:example"
                if "docker-image" in args:
                    self.assertTrue(digest.called)
                    self.assertEqual(args[3], "docker.io/local/inference-runtime:example")
                    return ""
                if "load" in args:
                    self.assertTrue(digest.called)
                    self.assertEqual(args[2], "image-archive")
                    self.assertEqual(args[3], digest.call_args.args[0] / "model.tar")
                return (release.CPU_IMAGE + "\n"
                        + release.PLACEHOLDER + " MODEL_SHA256")
            run.side_effect = command
            release.main()
            self.assertTrue(any("load" in c.args for c in run.call_args_list))
            self.assertTrue(any("apply" in c.args for c in run.call_args_list))

    def test_pipeline_steps_share_checked_images(self):
        def scan(images, directory, model):
            self.assertEqual(images, {"model": "M", "scanner": "S", "runtime": "R"})
            self.assertEqual(model, "M")
            (directory / "model.tar").write_bytes(b"fixture")
            return security.archive_digest(directory)

        with (tempfile.TemporaryDirectory() as temp,
              patch.object(pipeline, "DIRECTORY", Path(temp) / "pipeline") as directory,
              patch.object(release, "load_base"),
              patch.object(release, "build", side_effect=lambda name, *args: name[0]),
              patch.object(security, "scan_images", side_effect=scan),
              patch.object(release, "checked_weights") as weights,
              patch.object(release, "audit_model") as audit,
              patch.object(release, "test_inference") as inference):
            for step in ("validate", "scanner", "model", "runtime", "trivy", "audit"):
                pipeline.run_step(step)
            weights.assert_called_once_with("M")
            offline = weights.return_value.__enter__.return_value
            audit.assert_called_once_with("S", directory, offline)
            archive = directory / "model.tar"
            archive.write_bytes(b"changed")
            with self.assertRaisesRegex(ValueError, "Model archive changed"):
                pipeline.run_step("inference")
            archive.write_bytes(b"fixture")
            pipeline.run_step("inference")
            inference.assert_called_with("S", "R", offline)
            self.assertFalse(archive.exists())

    def test_check_only_discards_archive(self):
        def scan(images, directory, tag):
            (directory / "model.tar").write_bytes(b"fixture")
            return security.archive_digest(directory)

        with (tempfile.TemporaryDirectory() as temp,
              patch.object(release, "REPORTS", Path(temp)),
              patch.object(release, "build", return_value="sha256:example"),
              patch.object(release, "run", return_value=release.CPU_IMAGE) as run,
              patch.object(release, "check_model", return_value="Paris") as probe,
              patch.object(security, "scan_images", side_effect=scan),
              patch("sys.argv", ["release", "--check-only"])):
            release.main()
            probe.assert_called_once()
            self.assertFalse(any("apply" in c.args or "load" in c.args for c in run.call_args_list))
            self.assertFalse(list(Path(temp).rglob("model.tar")))
            self.assertFalse(list(Path(temp).rglob("approved.json")))
