import base64
import copy
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import cli
import setup


def config():
    c = setup.defaults()
    c.update(
        ldap_password="fixture-only",
        protected_domain="",
        cookie_name="isolated_session",
        oidc_clients=[
            dict(
                client_id="dashboard",
                redirect_uris=["https://dashboard.example.com/auth/callback"],
                authorization_policy="staff",
            )
        ],
        oidc_policies={"staff": {"group": "sysadmins", "policy": "one_factor"}},
    )
    return c


class OIDCTests(unittest.TestCase):
    def test_default_and_explicit_rules_do_not_rewrite_input(self):
        c = config()
        c["oidc_policies"].update(
            implicit={"group": "operators"}, explicit={"group": "operators", "policy": "two_factor"}
        )
        original = copy.deepcopy(c)
        setup.validate(c)
        docs = setup.render(c)
        self.assertEqual(c, original)
        cm = next(d for d in docs if d["kind"] == "ConfigMap")
        rules = json.loads(cm["data"]["configuration.yml"])["identity_providers"]["oidc"][
            "authorization_policies"
        ]
        self.assertEqual(rules["explicit"], rules["implicit"])
        self.assertEqual(rules["explicit"]["rules"][0]["policy"], "two_factor")

    def test_malformed_named_rules_fail_closed(self):
        c = config()
        for rule in (
            None,
            [],
            {},
            {"policy": "two_factor"},
            {"group": None},
            {"group": ""},
            {"group": "   "},
            {"group": "sysadmins", "polciy": "one_factor"},
            *(
                {"group": "sysadmins", "policy": value}
                for value in (None, "", False, 0, [], {}, "deny")
            ),
        ):
            c["oidc_policies"]["staff"] = rule
            for operation in (setup.validate, setup.render):
                with (
                    self.subTest(rule=rule, operation=operation.__name__),
                    self.assertRaises(ValueError),
                ):
                    operation(c)

    def test_native_oidc_without_forward_auth(self):
        c = config()
        setup.validate(c)
        docs = setup.render(c)
        conf = json.loads(
            next(d for d in docs if d["kind"] == "ConfigMap")["data"]["configuration.yml"]
        )
        self.assertEqual(
            conf["access_control"],
            {"default_policy": "deny", "rules": [{"domain_regex": ".*", "policy": "deny"}]},
        )
        self.assertEqual(conf["session"]["name"], "isolated_session")
        oidc = conf["identity_providers"]["oidc"]
        client = oidc["clients"][0]
        self.assertTrue(client["public"])
        self.assertTrue(client["require_pkce"])
        self.assertEqual(client["pkce_challenge_method"], "S256")
        self.assertEqual(client["token_endpoint_auth_method"], "none")
        self.assertEqual(
            oidc["authorization_policies"]["staff"],
            {
                "default_policy": "deny",
                "rules": [{"policy": "one_factor", "subject": [["group:sysadmins"]]}],
            },
        )
        first = cli.secret_doc(c)
        self.assertEqual(first, cli.secret_doc(c, first))
        keys = json.loads(base64.b64decode(first["data"]["oidc.yml"]))
        self.assertIn("PRIVATE KEY", keys["identity_providers"]["oidc"]["jwks"][0]["key"])
        self.assertNotIn("PRIVATE KEY", json.dumps(docs))
        broken = json.loads(json.dumps(first))
        del broken["data"]["oidc.yml"]
        with self.assertRaises(ValueError):
            cli.secret_doc(c, broken)
        del broken["data"]["oidc-hmac"]
        with self.assertRaises(ValueError):
            cli.secret_doc(c, broken)
