"""Run one Azure Pipelines step on the shared build agent."""
import argparse

from . import release, security

DIRECTORY = release.REPORTS / "pipeline"
BUILDS = {"scanner": "Scanner", "model": "Model", "runtime": "Runtime"}


def run_step(step):
    if step == "validate":
        release.load_base()
        DIRECTORY.mkdir(parents=True)
        return

    if step in BUILDS:
        args = ["--build-arg", "SHA=" + release.SHA] if step == "model" else []
        image_id = release.build(BUILDS[step], *args)
        (DIRECTORY / step).write_text(image_id)
        return

    # Carry immutable image IDs across steps on the same Docker daemon.
    images = {name: (DIRECTORY / name).read_text() for name in BUILDS}
    checksum = DIRECTORY / "model.tar.sha256"
    if step == "trivy":
        digest = security.scan_images(images, DIRECTORY, images["model"])
        checksum.write_text(digest)
        return

    with release.checked_weights(images["model"]) as offline:
        if step == "audit":
            release.audit_model(images["scanner"], DIRECTORY, offline)
            return
        release.test_inference(images["scanner"], images["runtime"], offline)

    if security.archive_digest(DIRECTORY) != checksum.read_text():
        raise ValueError("Model archive changed after Trivy scan")
    (DIRECTORY / "model.tar").unlink()


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("step", choices=["validate", *BUILDS, "trivy", "audit", "inference"])
    run_step(parser.parse_args().step)
