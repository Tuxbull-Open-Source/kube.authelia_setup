"""Public installer release metadata contracts, not deployment acceptance."""

import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]


class ReleaseTests(unittest.TestCase):
    def test_installer_version_is_0_2_1(self):
        self.assertEqual((ROOT / "VERSION").read_text().strip(), "0.2.1")

    def test_release_docs_match_version_and_preserve_scope(self):
        readme = (ROOT / "README.md").read_text()
        changelog = (ROOT / "CHANGELOG.md").read_text()
        policy = (ROOT / "docs/session-policy.md").read_text()
        self.assertIn("**Installer version: 0.2.1.**", readme)
        self.assertIn("## [0.2.1]", changelog)
        self.assertIn("## [0.2.0] - 2026-11-23", changelog)
        for document in (readme, changelog, policy):
            with self.subTest(document=document.splitlines()[0]):
                self.assertIn("configuration hardening only", document)
                self.assertIn("immutable", document)
                self.assertIn("twelve-hour", document)
        self.assertNotIn("runtime gate blocked", policy)
        self.assertNotIn("release blockers", readme)


if __name__ == "__main__":
    unittest.main()
