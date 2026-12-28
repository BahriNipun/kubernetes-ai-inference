"""Prepare a digest-only GitOps update from the current build artifact."""
import os
from pathlib import Path
import re
import subprocess
import sys

from .release import SHA


def update(text, artifact, registry, commit):
    fields = {}
    for line in artifact.splitlines():
        key, sep, value = line.partition("=")
        if not sep or key in fields:
            raise ValueError("Malformed or duplicate release field")
        fields[key] = value
    if set(fields) != {"SOURCE_COMMIT", "MODEL_SHA256", "MODEL_IMAGE", "RUNTIME_IMAGE"}:
        raise ValueError("Unexpected release fields")
    if fields["SOURCE_COMMIT"] != commit or fields["MODEL_SHA256"] != SHA:
        raise ValueError("Release does not match the checked-out source")

    for key, repo in (("MODEL_IMAGE", "weights"), ("RUNTIME_IMAGE", "runtime")):
        image = re.escape(f"{registry}.azurecr.io/inference/{repo}@sha256:") + "[0-9a-f]{64}"
        if not re.fullmatch(image, fields[key]):
            raise ValueError(f"Invalid digest reference for {key}")
        text, count = re.subn(r"^( +image: )" + image + r"$", r"\g<1>" + fields[key], text, flags=re.M)
        if count != 1:
            raise ValueError(f"Expected one pinned {repo} image")
    text, count = re.subn(r'(?<=echo ")[0-9a-f]{64}(?=  /tmp/model\.gguf" \| sha256sum -c -)', SHA, text)
    if count != 1:
        raise ValueError("Expected one GGUF checksum check")
    return text, fields


def prepare(artifact, app, registry, commit):
    import yaml

    path = app / "deployment.yaml"
    text, fields = update(path.read_text(), artifact.read_text(), registry, commit)
    path.write_text(text)
    rendered = subprocess.check_output(["kubectl", "kustomize", str(app)])
    deployment, = [obj for obj in yaml.safe_load_all(rendered)
                   if obj["kind"] == "Deployment" and obj["metadata"]["name"] == "llm"]
    pod = deployment["spec"]["template"]["spec"]
    init, = [c for c in pod["initContainers"] if c["name"] == "install-approved"]
    server, = [c for c in pod["containers"] if c["name"] == "server"]
    if (init["image"] != fields["MODEL_IMAGE"] or server["image"] != fields["RUNTIME_IMAGE"]
            or f'{SHA}  /tmp/model.gguf' not in init["args"][0]):
        raise ValueError("Rendered deployment does not match the published release")


if __name__ == "__main__":
    prepare(Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3], os.environ["BUILD_SOURCEVERSION"])
