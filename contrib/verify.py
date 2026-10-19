#!/usr/bin/env python3
"""Validate Litecoin Core Guix attestations using isolated GnuPG keyrings."""

import argparse
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile


VERSION = r"[0-9]+(?:\.[0-9]+)+(?:rc[1-9][0-9]*)?"
SIGNER = r"[A-Za-z0-9][A-Za-z0-9._-]*"
ATTESTATION = re.compile(
    rf"({VERSION})/({SIGNER})/((?:noncodesigned|all)\.SHA256SUMS)(\.asc)?"
)
BUILDER_KEY = re.compile(rf"builder-keys/({SIGNER})\.gpg")
MANIFEST_NAMES = ("noncodesigned.SHA256SUMS", "all.SHA256SUMS")


def ascii_file(path):
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"Expected a regular file: {path}")
    try:
        return path.read_bytes().decode("ascii")
    except UnicodeDecodeError as error:
        raise ValueError(f"Expected ASCII content: {path}") from error


def read_manifest(path):
    """Read the sha256sum format produced by guix-attest without rewriting it."""
    version = path.parts[-3]
    artifacts = {}
    for number, line in enumerate(ascii_file(path).splitlines(), 1):
        match = re.fullmatch(r"([0-9a-f]{64})  ([A-Za-z0-9][A-Za-z0-9._+-]*)", line)
        if not match:
            raise ValueError(f"{path}:{number}: expected SHA256 digest, two spaces, and basename")
        digest, artifact = match.groups()
        if not (artifact.startswith(f"litecoin-{version}-")
                or artifact in (f"litecoin-{version}.tar.gz", f"litecoin-{version}.tar.xz")):
            raise ValueError(f"{path}:{number}: artifact does not match Litecoin release {version}")
        if "codesignatures" in artifact and not artifact.endswith(f"-codesignatures-{version}.tar.gz"):
            raise ValueError(f"{path}:{number}: code signatures must use tag v{version}")
        if artifact in artifacts:
            raise ValueError(f"{path}:{number}: duplicate artifact {artifact}")
        artifacts[artifact] = digest
    if not artifacts:
        raise ValueError(f"Empty manifest: {path}")
    return artifacts


def changed_files(diff_range):
    if diff_range.startswith("-"):
        raise ValueError("The diff range must be a Git revision range")
    result = subprocess.run(
        ["git", "diff", "--no-renames", "--name-status", "-z", diff_range, "--"],
        check=True, capture_output=True,
    )
    fields = os.fsdecode(result.stdout).split("\0")
    return list(zip(fields[0:-1:2], fields[1:-1:2]))


def check_changes(changes):
    manifests = set()
    keys = set()
    pairs = {}
    for status, name in changes:
        match = ATTESTATION.fullmatch(name)
        if match:
            if status != "A":
                raise ValueError(f"Existing attestations cannot be changed or deleted: {name}")
            manifest = name.removesuffix(".asc")
            pairs.setdefault(manifest, set()).add(bool(match[4]))
            manifests.add(Path(manifest))
        elif match := BUILDER_KEY.fullmatch(name):
            if status not in ("A", "M"):
                raise ValueError(f"Builder keys may only be added or updated: {name}")
            keys.add(match[1])
        elif name in ("README.md", ".gitattributes", ".gitignore", "builder-keys/README.md"):
            continue
        elif name.startswith(("contrib/", ".github/")):
            continue
        else:
            raise ValueError(f"Unexpected repository file: {name}")
    for manifest, parts in pairs.items():
        if parts != {False, True}:
            raise ValueError(f"Add both the manifest and its .asc signature: {manifest}")
    return manifests, keys


def gpg(home, *arguments):
    result = subprocess.run(
        ["gpg", "--no-options", "--homedir", str(home), "--batch", "--no-autostart",
         "--no-auto-key-retrieve", "--auto-key-locate", "clear", *arguments],
        capture_output=True, text=True,
    )
    if result.returncode:
        raise ValueError(f"GnuPG failed: {' '.join(arguments)}\n{result.stderr.strip()}")
    return result.stdout


def import_key(home, signer):
    key = Path("builder-keys") / f"{signer}.gpg"
    content = ascii_file(key).strip()
    if not (content.startswith("-----BEGIN PGP PUBLIC KEY BLOCK-----")
            and content.endswith("-----END PGP PUBLIC KEY BLOCK-----")):
        raise ValueError(f"Expected an ASCII-armored public key: {key}")
    listing = gpg(home, "--with-colons", "--import-options", "show-only", "--import", str(key))
    records = [line.split(":")[0] for line in listing.splitlines()]
    if records.count("pub") != 1 or any(record in ("sec", "ssb") for record in records):
        raise ValueError(f"Expected exactly one primary public key and no secret keys: {key}")
    gpg(home, "--import", str(key))


def verify(manifests, keys):
    # A changed key must still verify all of that builder's historical signatures.
    for signer in keys:
        for name in MANIFEST_NAMES:
            manifests.update(Path(".").glob(f"*/{signer}/{name}"))
    builders = set(keys) | {path.parts[1] for path in manifests}
    with tempfile.TemporaryDirectory(prefix="litecoin-guix-verify-") as directory:
        for index, signer in enumerate(sorted(builders)):
            home = Path(directory) / str(index)
            home.mkdir(mode=0o700)
            import_key(home, signer)
            for manifest in sorted(path for path in manifests if path.parts[1] == signer):
                artifacts = read_manifest(manifest)
                signature = Path(f"{manifest}.asc")
                if not ascii_file(signature).startswith("-----BEGIN PGP SIGNATURE-----"):
                    raise ValueError(f"Expected an ASCII-armored detached signature: {signature}")
                status = gpg(home, "--status-fd", "1", "--verify", str(signature), str(manifest))
                if sum(line.startswith("[GNUPG:] VALIDSIG ") for line in status.splitlines()) != 1:
                    raise ValueError(f"Expected exactly one valid detached signature: {signature}")
                if manifest.name == "all.SHA256SUMS":
                    original = manifest.with_name("noncodesigned.SHA256SUMS")
                    if not read_manifest(original).items() <= artifacts.items():
                        raise ValueError(f"{manifest} must include every noncodesigned entry unchanged")
                print(f"Verified {manifest}")
    print(f"Verified {len(manifests)} manifests and {len(builders)} builder keys.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("diff_range", nargs="?", help="Git diff range; omit to verify all attestations")
    args = parser.parse_args()
    try:
        if args.diff_range:
            manifests, keys = check_changes(changed_files(args.diff_range))
        else:
            names = [str(path) for path in Path(".").glob("[0-9]*/*/*")]
            names += [str(path) for path in Path("builder-keys").glob("*.gpg")]
            manifests, keys = check_changes(("A", name) for name in names)
        verify(manifests, keys)
    except (ValueError, OSError, subprocess.CalledProcessError) as error:
        print(f"ERROR: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
