import unittest

from bridge_app.security import (
    contains_secret,
    is_allowed_ip,
    is_dangerous_command,
    is_sensitive_path,
    parse_networks,
    redact_text,
    validate_tailscale_config,
    verify_token,
)


class SecurityTests(unittest.TestCase):
    def test_redaction(self):
        self.assertEqual(redact_text("token=supersecret"), "token=[REDACTED]")
        self.assertEqual(redact_text("--password supersecret"), "--password [REDACTED]")
        self.assertEqual(redact_text("Authorization: Bearer supersecret"), "Authorization: Bearer [REDACTED]")

    def test_secret_detection(self):
        self.assertTrue(contains_secret("password=supersecret"))
        self.assertTrue(contains_secret("-----BEGIN PRIVATE KEY-----"))
        self.assertFalse(contains_secret("ordinary text"))

    def test_sensitive_paths(self):
        self.assertTrue(is_sensitive_path(".env"))
        self.assertTrue(is_sensitive_path("keys/id_rsa"))
        self.assertTrue(is_sensitive_path("cert.pem"))
        self.assertFalse(is_sensitive_path("notes.txt"))

    def test_dangerous_commands(self):
        self.assertTrue(is_dangerous_command("rm -rf /tmp/example"))
        self.assertTrue(is_dangerous_command("Remove-Item C:\\Temp\\file"))
        self.assertTrue(is_dangerous_command("shutdown /s"))
        self.assertFalse(is_dangerous_command("echo hello"))

    def test_ip_allowlist(self):
        networks = parse_networks(["127.0.0.1", "100.64.0.0/10"])
        self.assertTrue(is_allowed_ip("127.0.0.1", networks))
        self.assertTrue(is_allowed_ip("100.64.0.2", networks))
        self.assertFalse(is_allowed_ip("192.168.1.1", networks))

    def test_tailscale_validation(self):
        validate_tailscale_config("100.64.0.1", ["100.64.0.2"])
        with self.assertRaises(ValueError):
            validate_tailscale_config("127.0.0.1", ["100.64.0.2"])
        with self.assertRaises(ValueError):
            validate_tailscale_config("100.64.0.1", ["192.168.1.1"])
        with self.assertRaises(ValueError):
            validate_tailscale_config("100.64.0.1", [])

    def test_token_comparison(self):
        self.assertTrue(verify_token("abc", "abc"))
        self.assertFalse(verify_token("abc", "abd"))
        self.assertFalse(verify_token("", "abc"))


if __name__ == "__main__":
    unittest.main()
