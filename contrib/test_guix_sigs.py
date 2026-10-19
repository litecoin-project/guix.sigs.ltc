"""Regression checks for submission rules, checksum reports, and real signatures."""

from contextlib import redirect_stdout
import importlib.util
import io
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

import verify

SUMMARY_SPEC = importlib.util.spec_from_file_location(
    "shasum_summary", Path(__file__).parent / "shasum-summary" / "main.py"
)
summary = importlib.util.module_from_spec(SUMMARY_SPEC)
SUMMARY_SPEC.loader.exec_module(summary)
MANIFEST = Path("24.0/alice/noncodesigned.SHA256SUMS")
ARTIFACT = "litecoin-24.0-x86_64-linux-gnu.tar.gz"
CONTENT = f"{'a' * 64}  {ARTIFACT}\n"


class SubmissionTests(unittest.TestCase):
    # Both files must be new, including for a first-time builder registering a key.
    def test_complete_submission(self):
        manifests, keys = verify.check_changes([
            ("A", str(MANIFEST)), ("A", f"{MANIFEST}.asc"),
            ("A", "builder-keys/alice.gpg"), ("M", "README.md"),
        ])
        self.assertEqual(manifests, {MANIFEST})
        self.assertEqual(keys, {"alice"})

    # A public key can be registered before a builder completes a release build.
    def test_key_only_submission(self):
        self.assertEqual(verify.check_changes([("A", "builder-keys/alice.gpg")]), (set(), {"alice"}))

    # Missing signatures, edits, deletions, unknown paths, and names are rejected.
    def test_invalid_submissions(self):
        for changes in [
            [("A", str(MANIFEST))],
            [("A", f"{MANIFEST}.asc")],
            [("M", str(MANIFEST))],
            [("D", str(MANIFEST))],
            [("D", "builder-keys/alice.gpg")],
            [("A", "24.0/alice/unknown.SHA256SUMS")],
            [("A", "24.0/../noncodesigned.SHA256SUMS")],
            [("A", "unexpected.txt")],
        ]:
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                verify.check_changes(changes)


class RepositoryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.signing_directory = tempfile.TemporaryDirectory(prefix="guix-test-keys-")
        cls.addClassCleanup(cls.signing_directory.cleanup)
        cls.home = Path(cls.signing_directory.name)
        cls.home.chmod(0o700)
        cls.addClassCleanup(subprocess.run,
                            ["gpgconf", "--homedir", str(cls.home), "--kill", "gpg-agent"],
                            check=True)
        cls.public_keys = {}
        for builder in ("alice", "bob"):
            cls.signing_gpg("--quick-generate-key", f"{builder} <{builder}@example.invalid>",
                            "ed25519", "sign", "0")
            cls.public_keys[builder] = cls.signing_gpg("--armor", "--export", builder).stdout

    @classmethod
    def signing_gpg(cls, *arguments):
        return subprocess.run(
            ["gpg", "--no-options", "--homedir", str(cls.home), "--batch", "--yes",
             "--pinentry-mode", "loopback", "--passphrase", "", *arguments],
            capture_output=True, text=True, check=True,
        )

    def setUp(self):
        self.repository = tempfile.TemporaryDirectory(prefix="guix-test-repo-")
        self.addCleanup(self.repository.cleanup)
        previous = Path.cwd()
        os.chdir(self.repository.name)
        self.addCleanup(os.chdir, previous)
        Path("builder-keys").mkdir()
        for builder, public_key in self.public_keys.items():
            Path(f"builder-keys/{builder}.gpg").write_text(public_key)
        self.write_manifest(MANIFEST, CONTENT)

    def write_manifest(self, path, content, signer="alice"):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content)
        self.signing_gpg("--armor", "--local-user", signer, "--detach-sign", str(path))

    def verify(self, manifests=None, keys=None):
        with redirect_stdout(io.StringIO()):
            verify.verify(set(manifests if manifests is not None else [MANIFEST]), set(keys or []))

    # A detached signature made by the named builder verifies in a fresh keyring.
    def test_valid_signature(self):
        self.verify()

    # A builder cannot sign with another builder's key, even in the same check.
    def test_wrong_builder_key(self):
        other = Path("24.0/bob/noncodesigned.SHA256SUMS")
        self.write_manifest(other, CONTENT, "bob")
        shutil.copyfile(f"{MANIFEST}.asc", f"{other}.asc")
        with self.assertRaises(ValueError):
            self.verify([MANIFEST, other])

    # Multiple valid signatures do not satisfy the one-builder signature contract.
    def test_multiple_signatures_rejected(self):
        signature = Path(f"{MANIFEST}.asc")
        signature.write_bytes(signature.read_bytes() * 2)
        with self.assertRaises(ValueError):
            self.verify()

    # Private key material is rejected even when its armor claims to be public.
    def test_secret_key_rejected(self):
        secret = self.signing_gpg("--armor", "--export-secret-keys", "alice").stdout
        Path("builder-keys/alice.gpg").write_text(secret.replace("PRIVATE KEY BLOCK", "PUBLIC KEY BLOCK"))
        with self.assertRaises(ValueError):
            self.verify()

    # Changing otherwise valid manifest bytes invalidates its detached signature.
    def test_tampered_manifest(self):
        MANIFEST.write_text(CONTENT.replace("a" * 64, "b" * 64))
        with self.assertRaises(ValueError):
            self.verify()

    # Malformed digests, duplicate names, wrong releases, and paths are refused.
    def test_invalid_manifests(self):
        for content in [
            "", CONTENT * 2, CONTENT.replace("a" * 64, "short"),
            CONTENT.replace(ARTIFACT, f"../{ARTIFACT}"),
            CONTENT.replace("litecoin-", "bitcoin-"),
            CONTENT.replace("24.0-", "24.1-"),
            CONTENT.replace(ARTIFACT, "litecoin-24.0.1.tar.gz"),
            CONTENT.replace(ARTIFACT, "litecoin-24.0-codesignatures-24.0rc1.tar.gz"),
            CONTENT + "\N{SNOWMAN}",
        ]:
            with self.subTest(content=content), self.assertRaises(ValueError):
                MANIFEST.write_text(content)
                verify.read_manifest(MANIFEST)

    # Stage two must preserve every original artifact and checksum.
    def test_all_manifest_preserves_original(self):
        complete = MANIFEST.with_name("all.SHA256SUMS")
        signed = f"{'b' * 64}  litecoin-24.0-win64-setup.exe\n"
        self.write_manifest(complete, CONTENT + signed)
        self.verify([MANIFEST, complete])
        self.write_manifest(complete, signed)
        with self.assertRaises(ValueError):
            self.verify([complete])

    # A missing public key and a bundle of multiple primary keys are rejected.
    def test_missing_or_multiple_keys(self):
        key = Path("builder-keys/alice.gpg")
        key.unlink()
        with self.assertRaises(ValueError):
            self.verify()
        key.write_text(self.public_keys["alice"] + self.public_keys["bob"])
        with self.assertRaises(ValueError):
            self.verify()

    # Key renewal checks past signatures even when no manifests changed in a diff.
    def test_key_change_rechecks_history(self):
        self.verify([], ["alice"])
        Path("builder-keys/alice.gpg").write_text(self.public_keys["bob"])
        with self.assertRaises(ValueError):
            self.verify([], ["alice"])

    # Registering a public key without an attestation still validates the key.
    def test_new_key_without_attestations(self):
        self.verify([], ["bob"])

    # A symlink cannot stand in for a signed manifest or submitted public key.
    def test_symlink_rejected(self):
        target = MANIFEST.with_name("original")
        MANIFEST.rename(target)
        MANIFEST.symlink_to(target.name)
        with self.assertRaises(ValueError):
            self.verify()

    # A report compares changed releases against all builders, including missing outputs.
    def test_summary_matches_mismatches_and_missing(self):
        other = Path("24.0/bob/noncodesigned.SHA256SUMS")
        self.write_manifest(other, CONTENT, "bob")
        output = io.StringIO()
        with redirect_stdout(output):
            summary.print_summaries([("A", str(MANIFEST))])
        self.assertIn("| match | match |", output.getvalue())
        other.write_text(CONTENT.replace("a" * 64, "b" * 64)
                         + f"{'c' * 64}  litecoin-24.0.tar.gz\n")
        output = io.StringIO()
        with redirect_stdout(output):
            summary.print_summaries([("A", str(MANIFEST))])
        self.assertIn("| hash 1 | hash 2 |", output.getvalue())
        self.assertIn("| missing | match |", output.getvalue())

    # Null-delimited Git output handles paths without losing the file status.
    def test_git_diff_range(self):
        def git(*arguments):
            return subprocess.run(["git", *arguments], check=True, capture_output=True, text=True)
        git("init", "--quiet")
        git("-c", "user.name=Test", "-c", "user.email=test@example.invalid",
            "-c", "commit.gpgsign=false", "commit", "--quiet", "--allow-empty", "-m", "base")
        git("add", ".")
        git("-c", "user.name=Test", "-c", "user.email=test@example.invalid",
            "-c", "commit.gpgsign=false", "commit", "--quiet", "-m", "attestations")
        manifests, keys = verify.check_changes(verify.changed_files("HEAD~..HEAD"))
        self.assertEqual(manifests, {MANIFEST})
        self.assertEqual(keys, {"alice", "bob"})
        self.verify(manifests, keys)


if __name__ == "__main__":
    unittest.main()
