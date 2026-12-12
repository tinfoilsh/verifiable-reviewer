"""Offline configuration tests; install the pinned CLI before running.

Every gh invocation is intercepted. Only the local validator binary is executed.
"""

import copy
import importlib.util
import io
import json
import subprocess
import unittest
from unittest import mock
from pathlib import Path

spec = importlib.util.spec_from_file_location("generate_config", Path(__file__).with_name("generate-config.py"))
generator = importlib.util.module_from_spec(spec)
spec.loader.exec_module(generator)
REAL_RUN = subprocess.run
DIGEST = "sha256:" + "a" * 64


class ConfigTests(unittest.TestCase):
    def setUp(self):
        self.certificate = {
            "sourceRepositoryURI": "https://github.com/tinfoilsh/verifiable-reviewer",
            "sourceRepositoryIdentifier": "123456789",
            "buildSignerURI": "https://github.com/tinfoilsh/verifiable-reviewer/.github/workflows/build-image.yml@refs/heads/main",
            "sourceRepositoryRef": "refs/heads/main",
            "sourceRepositoryDigest": "b" * 40,
        }
        self.attestations = [{"verificationResult": {"signature": {"certificate": self.certificate}}}]
        self.gh_output = None
        self.gh_error = None
        self.gh_calls = []
        patcher = mock.patch.object(generator.subprocess, "run", side_effect=self.run_command)
        patcher.start()
        self.addCleanup(patcher.stop)

    def run_command(self, command, **kwargs):
        if command[0] != "gh":
            return REAL_RUN(command, **kwargs)
        self.gh_calls.append(command)
        self.assertTrue(kwargs["check"])
        if self.gh_error:
            raise self.gh_error
        output = self.gh_output if self.gh_output is not None else json.dumps(self.attestations).encode()
        return subprocess.CompletedProcess(command, 0, stdout=output)

    def test_reject_placeholder_and_unpinned_images(self):
        for digest in ("", "latest", "sha256:" + "0" * 64,
                       "sha256:" + "a" * 63, "sha256:" + "A" * 64,
                       DIGEST + "\n", "ghcr.io/example@" + DIGEST):
            with self.subTest(digest=digest), self.assertRaises(ValueError):
                generator.render(digest)
        self.assertEqual(self.gh_calls, [])

    def test_template_cannot_launch(self):
        with self.assertRaises(subprocess.CalledProcessError):
            generator.canonicalize(generator.TEMPLATE.read_bytes())

    def test_default_verifies_exact_image_and_pins_certificate_identity(self):
        data = generator.render(DIGEST)
        self.assertEqual(self.gh_calls, [[
            "gh", "attestation", "verify", "oci://ghcr.io/tinfoilsh/verifiable-reviewer@" + DIGEST,
            "--repo", "tinfoilsh/verifiable-reviewer", "--format", "json",
        ]])
        canonical = generator.canonicalize(data)
        self.assertEqual(generator.canonicalize(canonical), canonical)
        self.assertFalse(canonical.endswith(b"\n"))
        config = json.loads(canonical)
        self.assertTrue(config["security"]["include-config-in-attestation"])
        self.assertEqual(config["attested-keys"], [
            {"id": "receipts", "key": "ecdsa-p256", "uid": 65532, "gid": 65532}
        ])
        container = config["containers"][0]
        self.assertEqual(container["image"], "ghcr.io/tinfoilsh/verifiable-reviewer@" + DIGEST)
        self.assertEqual(container["user"], "65532:65532")
        self.assertTrue(container["attestation"])
        self.assertTrue(container["read_only"])
        self.assertEqual(container["keys"], ["receipts"])
        self.assertEqual(set(container["secrets"]), {"OPENAI_API_KEY", "REVIEWER_API_KEY"})
        self.assertNotIn("volumes", container)
        self.assertNotIn("env", container)
        self.assertNotIn("rekor.sigstore.dev", config["networks"]["web"]["allow"])
        self.assertEqual(container["provenance"], {"github": {
            "repository": "tinfoilsh/verifiable-reviewer", "repository_id": "123456789",
            "workflow": "build-image.yml", "ref": "refs/heads/main", "commit": "b" * 40,
        }})
        self.assertEqual(config["networks"]["web"]["egress"], "allowlist")

    def test_explicit_local_mode_warns_and_omits_provenance(self):
        with mock.patch.object(generator.sys, "stderr", new_callable=io.StringIO) as stderr:
            data = generator.render(DIGEST, allow_unattested_image=True)
        self.assertIn("local development only", stderr.getvalue())
        self.assertIn("source link NOT checked", stderr.getvalue())
        self.assertEqual(self.gh_calls, [])
        config = json.loads(generator.canonicalize(data))
        self.assertNotIn("provenance", config["containers"][0])

    def test_explicit_rekor_origin_sets_env_and_egress(self):
        for endpoint in ("https://rekor.example.com", "https://rekor.example.com:443"):
            with self.subTest(endpoint=endpoint):
                config = json.loads(generator.canonicalize(generator.render(DIGEST, rekor_url=endpoint)))
                container = config["containers"][0]
                self.assertEqual(container["env"], [{"REKOR_URL": endpoint}])
                self.assertIn("provenance", container)
                self.assertEqual(config["networks"]["web"]["allow"], [
                    "api.openai.com", "github.com", "codeload.github.com", "rekor.example.com",
                ])
                self.assertEqual(set(container["secrets"]), {"OPENAI_API_KEY", "REVIEWER_API_KEY"})

    def test_rekor_origin_does_not_duplicate_egress_host(self):
        config = json.loads(generator.render(DIGEST, rekor_url="https://github.com"))
        self.assertEqual(config["networks"]["web"]["allow"].count("github.com"), 1)

    def test_local_image_mode_can_explicitly_enable_log_endpoint(self):
        with mock.patch.object(generator.sys, "stderr", new_callable=io.StringIO):
            data = generator.render(DIGEST, allow_unattested_image=True,
                                    rekor_url="https://rekor.example.com")
        config = json.loads(generator.canonicalize(data))
        self.assertEqual(config["containers"][0]["env"], [{"REKOR_URL": "https://rekor.example.com"}])
        self.assertNotIn("provenance", config["containers"][0])
        self.assertEqual(self.gh_calls, [])

    def test_invalid_rekor_origins_rejected_before_network_verification(self):
        for endpoint in ("", "http://rekor.example.com", "rekor.example.com", "https://",
                         "https://user@rekor.example.com", "https://user:pass@rekor.example.com",
                         "https://rekor.example.com/", "https://rekor.example.com/api/v1",
                         "https://rekor.example.com?x=1", "https://rekor.example.com?",
                         "https://rekor.example.com#fragment", "https://rekor.example.com#",
                         "https://rekor.example.com:8443", "https://rekor.example.com:",
                         "https://rekor.example.com:bad", "https://rekor.example.com\n",
                         "https://rekor.\texample.com", "https://[bad-ipv6"):
            with self.subTest(endpoint=endpoint), self.assertRaises(ValueError):
                generator.render(DIGEST, rekor_url=endpoint)
        self.assertEqual(self.gh_calls, [])

    def test_tag_identity_is_supported(self):
        self.certificate["sourceRepositoryRef"] = "refs/tags/v1.2.3"
        self.certificate["buildSignerURI"] = self.certificate["buildSignerURI"].replace("refs/heads/main", "refs/tags/v1.2.3")
        config = json.loads(generator.canonicalize(generator.render(DIGEST)))
        self.assertEqual(config["containers"][0]["provenance"]["github"]["ref"], "refs/tags/v1.2.3")

    def test_verification_failure_has_no_automatic_fallback(self):
        self.gh_error = subprocess.CalledProcessError(1, ["gh", "attestation", "verify"])
        with self.assertRaises(subprocess.CalledProcessError):
            generator.render(DIGEST)

    def test_missing_gh_fails_closed(self):
        self.gh_error = FileNotFoundError("gh")
        with self.assertRaises(FileNotFoundError):
            generator.render(DIGEST)

    def test_reject_incomplete_and_unverified_output(self):
        for output in (b"not json", b"null", b"{}", b"[]", b"[{}]", b"[null]",
                       b'[{"predicate":{"sourceRepositoryURI":"https://github.com/tinfoilsh/verifiable-reviewer"}}]'):
            self.gh_output = output
            with self.subTest(output=output), self.assertRaises(ValueError):
                generator.render(DIGEST)
        self.gh_output = None
        for field in list(self.certificate):
            value = self.certificate.pop(field)
            with self.subTest(field=field), self.assertRaises(ValueError):
                generator.render(DIGEST)
            self.certificate[field] = value

    def test_reject_invalid_certificate_identity(self):
        invalid = {
            "sourceRepositoryURI": ["https://github.com/evil/reviewer", "tinfoilsh/verifiable-reviewer", None],
            "sourceRepositoryIdentifier": [123, "0", "-1", "1.0", "01", "", None],
            "sourceRepositoryRef": ["main", "refs/pull/1/merge", "refs/heads/", "refs/heads/a\nb", None],
            "sourceRepositoryDigest": ["b" * 39, "B" * 40, "b" * 41, "b" * 40 + "\n", None],
            "buildSignerURI": [
                "https://github.com/evil/reviewer/.github/workflows/build-image.yml@refs/heads/main",
                "https://github.com/tinfoilsh/verifiable-reviewer/.github/workflows/other.yml@refs/heads/main",
                "https://github.com/tinfoilsh/verifiable-reviewer/.github/workflows/build-image.yml@refs/heads/other",
                None,
            ],
        }
        for field, values in invalid.items():
            original = self.certificate[field]
            for value in values:
                self.certificate[field] = value
                with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                    generator.render(DIGEST)
            self.certificate[field] = original

    def test_multiple_matching_attestations_are_accepted(self):
        self.attestations.append(copy.deepcopy(self.attestations[0]))
        self.assertIn("provenance", json.loads(generator.render(DIGEST))["containers"][0])

    def test_conflicting_verified_builds_are_rejected(self):
        other = copy.deepcopy(self.attestations[0])
        other["verificationResult"]["signature"]["certificate"]["sourceRepositoryDigest"] = "c" * 40
        self.attestations.append(other)
        with self.assertRaisesRegex(ValueError, "different builds"):
            generator.render(DIGEST)


if __name__ == "__main__":
    unittest.main()
