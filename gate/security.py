"""Local Docker archive scanning."""
import hashlib
import json
import subprocess

# trivy image with a pinned digest to avoid accidental upgrades. The Trivy cache is shared in a Docker volume.
TRIVY = "aquasec/trivy:0.71.0@sha256:016eae51fdcf989332a5404af7e8f625cd5d95d7c0907a221d080a996f556500"


def docker(*args, output=None):
    subprocess.run(["docker", *args], stdout=output, check=True, timeout=1200)


def findings(report, expected, python_packages=False):
    """
    Inspect a Trivy JSON report for high or critical vulnerabilities. The expected image ID is checked to ensure the report matches the scanned image.
    """
    # Match the scanned image ID even when Docker exported the archive by tag.
    if (report.get("SchemaVersion") != 2 or report.get("ArtifactType") != "container_image"
            or report["Metadata"]["ImageID"] != expected):
        raise ValueError("Missing or mismatched Trivy image identity")
    results = report["Results"]
    # An empty findings list is meaningful only if Trivy inventoried the expected packages.
    if not any(r.get("Class") == "os-pkgs" and r.get("Packages") for r in results):
        raise ValueError("No OS inventory")
    if python_packages and not any(r.get("Type") == "python-pkg" and r.get("Packages") for r in results):
        raise ValueError("No Python dependency inventory")
    return [v["VulnerabilityID"] for r in results for v in r.get("Vulnerabilities", [])
            if v["Severity"] in ("HIGH", "CRITICAL")]


def archive_digest(directory):
    """
    Compute the model archive SHA-256 to detect changes after scanning.
    """
    with (directory / "model.tar").open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


class VulnerabilityError(ValueError):
    """Release policy rejected one or more complete Trivy reports."""


def scan_images(images, directory, model_tag):
    """
    Scan the model, runtime, and scanner images for high or critical vulnerabilities.
    Keep the scanned model archive for integrity checks and local deployment.
    """
    blocked = {}
    for name, image_id in images.items():
        print("Scanning", name, flush=True)
        archive = directory / (name + ".tar")
        report = directory / ("trivy-" + name + ".json")
        try:
            docker("save", "-o", str(archive), model_tag if name == "model" else image_id)
            if name == "model":
                digest = archive_digest(directory)
            # A read-only archive lets Trivy inspect layers without access to the Docker socket.
            with report.open("wb") as stream:
                docker("run", "--rm", "-v", "inference-trivy:/root/.cache/trivy",
                       "-v", f"{archive}:/image.tar:ro", TRIVY, "image", "--input", "/image.tar",
                       "--scanners", "vuln", "--pkg-types", "os,library", "--list-all-pkgs",
                       "--skip-version-check", "--no-progress", "--format", "json", "--timeout", "15m", output=stream)
            issues = findings(json.loads(report.read_bytes()), image_id, name == "scanner")
            # Collect all blocking counts so one run identifies every image needing fixes.
            if issues:
                blocked[name] = len(issues)
        finally:
            if name != "model":
                archive.unlink(missing_ok=True)
    if blocked:
        raise VulnerabilityError(f"Release blocked by High or Critical findings {blocked}. See {directory}/trivy-*.json")
    return digest
