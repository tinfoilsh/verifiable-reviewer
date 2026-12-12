#!/usr/bin/env python3
"""Render a private launch config to stdout; never launch or publish it.

Usage: python3 scripts/generate-config.py --image-digest sha256:<64 lowercase hex>
Requires Go (downloads the pinned validator on first use), or TINFOIL_CONFIG_BIN
pointing to a preinstalled github.com/tinfoilsh/tinfoil-config v0.3.2 CLI.
Requires gh authenticated for read access to the image and its GitHub attestation.
The output is validated RFC 8785 canonical JSON, with no trailing newline.
By default, verified GitHub build identity is pinned as a provenance requirement.
--allow-unattested-image is an explicit local-development-only escape hatch.
--rekor-url HTTPS_ORIGIN explicitly enables logging and grants that host egress.
"""

import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
from urllib.parse import urlparse

TEMPLATE = Path(__file__).resolve().parents[1] / "tinfoil-config.template.json"
VALIDATOR = "github.com/tinfoilsh/tinfoil-config/cmd/tinfoil-config@v0.3.2"
REPOSITORY = "tinfoilsh/verifiable-reviewer"
IMAGE = "ghcr.io/" + REPOSITORY
WORKFLOW = "build-image.yml"
PLACEHOLDER = IMAGE + "@REPLACE_WITH_BUILT_IMAGE_DIGEST"


def verified_build(image_digest):
    # Extract only the certificate identity returned by gh's cryptographic
    # verification, never self-asserted fields from an unsigned predicate.
    result = subprocess.run(
        ["gh", "attestation", "verify", f"oci://{IMAGE}@{image_digest}",
         "--repo", REPOSITORY, "--format", "json"],
        check=True, stdout=subprocess.PIPE,
    )
    try:
        attestations = json.loads(result.stdout)
        if not isinstance(attestations, list) or not attestations:
            raise ValueError("no verified image attestations")
        builds = []
        for attestation in attestations:
            certificate = attestation["verificationResult"]["signature"]["certificate"]
            repository = certificate["sourceRepositoryURI"]
            repository_id = certificate["sourceRepositoryIdentifier"]
            ref = certificate["sourceRepositoryRef"]
            commit = certificate["sourceRepositoryDigest"]
            signer = certificate["buildSignerURI"]
            if repository != "https://github.com/" + REPOSITORY:
                raise ValueError("attested source repository does not match " + REPOSITORY)
            if not isinstance(repository_id, str) or not re.fullmatch(r"[1-9][0-9]*", repository_id):
                raise ValueError("attested repository ID must be a positive decimal string")
            if not isinstance(ref, str) or not re.fullmatch(r"refs/(heads|tags)/[^\s]+", ref):
                raise ValueError("attested ref must name a branch or tag")
            if not isinstance(commit, str) or not re.fullmatch(r"[0-9a-f]{40}", commit):
                raise ValueError("attested source commit must be 40 lowercase hexadecimal characters")
            if signer != f"https://github.com/{REPOSITORY}/.github/workflows/{WORKFLOW}@{ref}":
                raise ValueError("attested build signer must be build-image.yml at the source ref")
            build = {"repository": REPOSITORY, "repository_id": repository_id,
                     "workflow": WORKFLOW, "ref": ref, "commit": commit}
            if builds and builds[0] != build:
                raise ValueError("image attestations identify different builds")
            builds.append(build)
        return builds[0]
    except (KeyError, TypeError) as error:
        raise ValueError("verified attestation is missing a complete certificate identity") from error


def render(image_digest, allow_unattested_image=False, rekor_url=None):
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", image_digest):
        raise ValueError("expected sha256:<64 lowercase hexadecimal characters>")
    if image_digest == "sha256:" + "0" * 64:
        raise ValueError("the all-zero placeholder digest is forbidden")
    config = json.loads(TEMPLATE.read_text())
    container = config["containers"][0]
    if container["image"] != PLACEHOLDER:
        raise ValueError("template image placeholder changed; review generator")
    container["image"] = IMAGE + "@" + image_digest
    if rekor_url is not None:
        origin = urlparse(rekor_url)
        if (any(character.isspace() for character in rekor_url)
                or origin.scheme != "https" or not origin.hostname
                or origin.username is not None or origin.password is not None
                or origin.path or "?" in rekor_url or "#" in rekor_url
                or origin.port not in (None, 443)
                or "\\" in rekor_url or origin.netloc.endswith(":")):
            raise ValueError("--rekor-url must be an HTTPS origin with no credentials, "
                             "path, query or fragment, using the default HTTPS port")
        container.setdefault("env", []).append({"REKOR_URL": rekor_url})
        allowed = config["networks"]["web"]["allow"]
        if origin.hostname not in allowed:
            allowed.append(origin.hostname)
    if allow_unattested_image:
        print("WARNING: local development only: image source link NOT checked; "
              "no provenance requirement included", file=sys.stderr)
        container.pop("provenance", None)
    else:
        container["provenance"] = {"github": verified_build(image_digest)}
    return json.dumps(config).encode()


def canonicalize(data):
    binary = os.environ.get("TINFOIL_CONFIG_BIN")
    command = [str(Path(binary).resolve())] if binary else ["go", "run", VALIDATOR]
    with tempfile.TemporaryDirectory(prefix="reviewer-config-") as directory:
        source = Path(directory) / "config.json"
        source.write_bytes(data)
        # Run outside the app module: do not alter its Go dependencies.
        return subprocess.run(
            command + ["--json", str(source)], cwd=directory,
            check=True, stdout=subprocess.PIPE,
        ).stdout


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image-digest", required=True)
    parser.add_argument("--allow-unattested-image", action="store_true",
                        help="LOCAL DEVELOPMENT ONLY: skip image source-link verification")
    parser.add_argument("--rekor-url", metavar="HTTPS_ORIGIN",
                        help="explicitly enable log publication and allow egress to this origin")
    args = parser.parse_args()
    try:
        result = canonicalize(render(args.image_digest, args.allow_unattested_image, args.rekor_url))
    except (ValueError, OSError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"config generation failed: {error}\n")
    sys.stdout.buffer.write(result)


if __name__ == "__main__":
    main()
