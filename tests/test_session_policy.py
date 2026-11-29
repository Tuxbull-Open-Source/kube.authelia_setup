"""Cluster-free contracts for the strict SSO session policy, not runtime expiry QA."""

import json
import pathlib
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import setup  # noqa: E402


class SessionPolicyTests(unittest.TestCase):
    def test_default_configured_expiration_is_two_hours_for_each_factor_policy(self):
        for policy in ("one_factor", "two_factor"):
            with self.subTest(policy=policy):
                config = setup.defaults() | {"policy": policy, "ldap_password": "test-only"}
                setup.validate(config)
                documents = setup.render(config)
                rendered = json.loads(
                    next(d for d in documents if d["kind"] == "ConfigMap")["data"][
                        "configuration.yml"
                    ]
                )
                self.assertEqual(setup.duration(rendered["session"]["expiration"]), 7200)
                self.assertEqual(rendered["session"]["remember_me"], -1)

    def test_saved_long_lifetimes_fail_with_deliberate_migration_guidance(self):
        for maximum in ("12h", "3h", "121m", "7201s"):
            with self.subTest(maximum=maximum):
                config = setup.defaults() | {"session_max": maximum, "ldap_password": "test-only"}
                with self.assertRaisesRegex(ValueError, "session_max.*2h.*explicitly"):
                    setup.validate(config)

    def test_passkey_first_factor_is_explicitly_disabled(self):
        documents = setup.render(setup.defaults())
        rendered = json.loads(
            next(d for d in documents if d["kind"] == "ConfigMap")["data"]["configuration.yml"]
        )
        self.assertEqual(rendered.get("webauthn", {}).get("enable_passkey_login"), False)

    def test_shipped_configs_follow_the_same_session_ceiling(self):
        example = json.loads((ROOT / "examples/config.json").read_text())
        self.assertEqual(example["session_max"], "2h")
        lab = (ROOT / "tests/lab/oidc.py").read_text()
        self.assertNotIn('session_max="12h"', lab)

    def test_existing_long_config_is_not_rewritten_or_rendered(self):
        with tempfile.TemporaryDirectory(dir=ROOT) as directory:
            path = pathlib.Path(directory) / "config.json"
            original = json.dumps(
                setup.defaults() | {"session_max": "12h", "ldap_password": "test-only"}
            )
            path.write_text(original)
            path.chmod(0o600)
            for command in (
                ["install.sh", "--config", str(path), "--render-only"],
                [
                    "configure.sh",
                    "--config",
                    str(path),
                    "--from-answers",
                    str(path),
                    "--no-install",
                ],
            ):
                with self.subTest(command=command[0]):
                    result = subprocess.run(
                        [str(ROOT / command[0]), *command[1:]], capture_output=True, text=True
                    )
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("session_max must not exceed 2h", result.stderr)
                    self.assertEqual(path.read_text(), original)
                    self.assertFalse((path.parent / "artifacts").exists())

    def test_shorter_lifetimes_and_equivalent_two_hour_units_are_allowed(self):
        for maximum, idle in (("120m", "2h"), ("7200s", "1h"), ("2m", "30s")):
            with self.subTest(maximum=maximum):
                setup.validate(
                    setup.defaults()
                    | {"session_max": maximum, "session_idle": idle, "ldap_password": "test-only"}
                )

    def test_zero_negative_malformed_and_idle_over_maximum_fail(self):
        for maximum, idle in (("0s", "1s"), ("-1", "1s"), ("2.0h", "1s"), ("2m", "121s")):
            with self.subTest(maximum=maximum, idle=idle):
                with self.assertRaises(ValueError):
                    setup.validate(
                        setup.defaults()
                        | {
                            "session_max": maximum,
                            "session_idle": idle,
                            "ldap_password": "test-only",
                        }
                    )


if __name__ == "__main__":
    unittest.main()
