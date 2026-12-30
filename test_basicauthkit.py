"""Tests for BasicAuthKit (unittest, zero dependencies)."""

import io
import os
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

import basicauthkit as b


class TestHeader(unittest.TestCase):
    def test_encode_known_vector(self):
        self.assertEqual(b.encode_basic("user", "pass"), "Basic dXNlcjpwYXNz")

    def test_roundtrip(self):
        header = b.encode_basic("alice", "s3cret!")
        self.assertEqual(b.decode_basic(header), ("alice", "s3cret!"))

    def test_roundtrip_unicode_and_colon_password(self):
        header = b.encode_basic("用户", "p:a:ss密码")
        self.assertEqual(b.decode_basic(header), ("用户", "p:a:ss密码"))

    def test_empty_password_allowed(self):
        self.assertEqual(b.decode_basic(b.encode_basic("alice", "")),
                         ("alice", ""))

    def test_scheme_case_insensitive(self):
        self.assertEqual(b.decode_basic("basic dXNlcjpwYXNz"), ("user", "pass"))
        self.assertEqual(b.decode_basic("  BASIC   dXNlcjpwYXNz "), ("user", "pass"))

    def test_username_colon_rejected(self):
        with self.assertRaises(b.BasicAuthError):
            b.encode_basic("a:b", "pass")

    def test_empty_username_rejected(self):
        with self.assertRaises(b.BasicAuthError):
            b.encode_basic("", "pass")

    def test_control_chars_rejected(self):
        with self.assertRaises(b.BasicAuthError):
            b.encode_basic("alice\r\nX: y", "pass")
        with self.assertRaises(b.BasicAuthError):
            b.encode_basic("alice", "pa\nss")

    def test_wrong_scheme_rejected(self):
        with self.assertRaises(b.BasicAuthError):
            b.decode_basic("Bearer dXNlcjpwYXNz")

    def test_bad_base64_rejected(self):
        with self.assertRaises(b.BasicAuthError):
            b.decode_basic("Basic !!!not-base64!!!")

    def test_missing_colon_rejected(self):
        import base64
        token = base64.b64encode(b"nocolonhere").decode()
        with self.assertRaises(b.BasicAuthError):
            b.decode_basic(f"Basic {token}")

    def test_non_utf8_rejected(self):
        import base64
        token = base64.b64encode(b"user:\xff\xfe").decode()
        with self.assertRaises(b.BasicAuthError):
            b.decode_basic(f"Basic {token}")

    def test_is_basic_header(self):
        self.assertTrue(b.is_basic_header("Basic dXNlcjpwYXNz"))
        self.assertFalse(b.is_basic_header("Bearer x"))
        self.assertFalse(b.is_basic_header(None))
        self.assertFalse(b.is_basic_header(""))

    def test_redact(self):
        self.assertEqual(b.redact_authorization("Basic dXNlcjpwYXNz"),
                         "Basic <redacted>")
        self.assertNotIn("dXNl", b.redact_authorization("Basic dXNlcjpwYXNz"))

    def test_credentials_match(self):
        header = b.encode_basic("alice", "wonderland")
        self.assertTrue(b.credentials_match(header, "alice", "wonderland"))
        self.assertFalse(b.credentials_match(header, "alice", "wrong"))
        self.assertFalse(b.credentials_match(header, "bob", "wonderland"))
        self.assertFalse(b.credentials_match("garbage", "alice", "wonderland"))

    def test_challenge(self):
        self.assertEqual(b.build_challenge("api"),
                         'Basic realm="api", charset="UTF-8"')
        self.assertEqual(b.build_challenge("api", charset=None),
                         'Basic realm="api"')

    def test_challenge_escapes_quotes_and_blocks_crlf(self):
        self.assertIn('\\"', b.build_challenge('my "realm"'))
        with self.assertRaises(b.BasicAuthError):
            b.build_challenge("api\r\nSet-Cookie: x=1")


class TestHashes(unittest.TestCase):
    def test_apr1_openssl_vector(self):
        # openssl passwd -apr1 -salt 12345678 password
        self.assertEqual(
            b.generate_hash("password", "apr1", "12345678"),
            "$apr1$12345678$9pHAGSBYtlmFtid2xxNog0")

    def test_md5crypt_openssl_vector(self):
        # openssl passwd -1 -salt 12345678 password
        self.assertEqual(
            b.generate_hash("password", "md5crypt", "12345678"),
            "$1$12345678$o2n/JiO/h5VviOInWJ4OQ/")

    def test_sha1_vector(self):
        self.assertEqual(b.generate_hash("password", "sha1"),
                         "{SHA}W6ph5Mm5Pz8GgiULbPgzG37mj9g=")

    def test_random_salt_format_and_verify(self):
        hashed = b.generate_hash("correct horse", "apr1")
        info = b.validate_hash(hashed)
        self.assertTrue(info.valid)
        self.assertEqual(info.scheme, "apr1")
        self.assertEqual(len(info.salt), 8)
        self.assertTrue(b.verify_password("correct horse", hashed))
        self.assertFalse(b.verify_password("wrong horse", hashed))

    def test_long_password_apr1(self):
        pw = "x" * 100
        hashed = b.generate_hash(pw, "apr1", "Ab3./xYz")
        self.assertTrue(b.verify_password(pw, hashed))
        self.assertFalse(b.verify_password(pw + "y", hashed))

    def test_verify_sha1_and_md5(self):
        self.assertTrue(b.verify_password(
            "password", "{SHA}W6ph5Mm5Pz8GgiULbPgzG37mj9g="))
        self.assertTrue(b.verify_password(
            "password", "$1$12345678$o2n/JiO/h5VviOInWJ4OQ/"))
        self.assertFalse(b.verify_password(
            "passw0rd", "{SHA}W6ph5Mm5Pz8GgiULbPgzG37mj9g="))

    def test_bcrypt_format_valid(self):
        hashed = "$2y$12$" + "A" * 53
        info = b.validate_hash(hashed)
        self.assertTrue(info.valid)
        self.assertEqual(info.scheme, "bcrypt")
        self.assertEqual(info.cost, 12)
        self.assertFalse(info.can_verify)
        for variant in ("2a", "2b"):
            self.assertTrue(b.is_valid_hash(f"${variant}$10$" + "./aZ09" * 8 + "abcde"))

    def test_bcrypt_format_invalid(self):
        self.assertFalse(b.is_valid_hash("$2y$12$" + "A" * 52))   # too short
        self.assertFalse(b.is_valid_hash("$2y$03$" + "A" * 53))   # cost low
        self.assertFalse(b.is_valid_hash("$2y$32$" + "A" * 53))   # cost high
        self.assertFalse(b.is_valid_hash("$2y$12$" + "A" * 52 + "!"))

    def test_bcrypt_generate_and_verify_unsupported(self):
        with self.assertRaises(b.UnsupportedSchemeError):
            b.generate_hash("password", "bcrypt")
        with self.assertRaises(b.UnsupportedSchemeError):
            b.verify_password("password", "$2y$12$" + "A" * 53)

    def test_sha_crypt_format(self):
        h512 = "$6$12345678$" + "A" * 86
        info = b.validate_hash(h512)
        self.assertTrue(info.valid)
        self.assertEqual((info.scheme, info.cost), ("sha512crypt", 5000))
        h256 = "$5$rounds=10000$somesalt$" + "B" * 43
        info = b.validate_hash(h256)
        self.assertTrue(info.valid)
        self.assertEqual((info.scheme, info.cost), ("sha256crypt", 10000))
        self.assertFalse(b.is_valid_hash("$6$12345678$" + "A" * 85))
        with self.assertRaises(b.UnsupportedSchemeError):
            b.verify_password("password", h512)

    def test_malformed_hashes(self):
        for bad in ("", "  ", "$apr1$toolongsalt$" + "A" * 22,
                    "$apr1$salt$short", "{SHA}not-base64!!",
                    "$9$salt$hash", "has space"):
            self.assertFalse(b.is_valid_hash(bad), bad)

    def test_plain_detected_and_verified(self):
        info = b.validate_hash("letmein")
        self.assertEqual(info.scheme, "plain")
        self.assertIn("insecure", info.detail)
        self.assertTrue(b.verify_password("letmein", "letmein"))
        self.assertFalse(b.verify_password("letmeout", "letmein"))

    def test_salt_validation(self):
        with self.assertRaises(b.BasicAuthError):
            b.generate_hash("pw", "apr1", "ninechars")
        with self.assertRaises(b.BasicAuthError):
            b.generate_hash("pw", "apr1", "bad salt")
        with self.assertRaises(b.BasicAuthError):
            b.generate_hash("pw", "sha1", "salt")

    def test_unknown_scheme_rejected(self):
        with self.assertRaises(b.BasicAuthError):
            b.generate_hash("pw", "argon2")

    def test_describe_hash(self):
        d = b.describe_hash("$apr1$12345678$9pHAGSBYtlmFtid2xxNog0")
        self.assertEqual(d["scheme"], "apr1")
        self.assertEqual(d["salt"], "12345678")
        self.assertTrue(d["can_verify"])


class TestHtpasswd(unittest.TestCase):
    TEXT = (
        "# comment\n"
        "\n"
        "alice:$apr1$12345678$9pHAGSBYtlmFtid2xxNog0\n"
        "bob:{SHA}W6ph5Mm5Pz8GgiULbPgzG37mj9g=\n"
    )

    def test_parse(self):
        entries = b.parse_htpasswd(self.TEXT)
        self.assertEqual(sorted(entries), ["alice", "bob"])
        self.assertEqual(entries["alice"].info.scheme, "apr1")

    def test_parse_duplicate_rejected(self):
        with self.assertRaises(b.BasicAuthError):
            b.parse_htpasswd("alice:{SHA}W6ph5Mm5Pz8GgiULbPgzG37mj9g=\n"
                             "alice:{SHA}W6ph5Mm5Pz8GgiULbPgzG37mj9g=\n")

    def test_parse_malformed_reports_line_not_content(self):
        try:
            b.parse_htpasswd("alice:ok\nno-colon-here\n")
            self.fail("expected error")
        except b.BasicAuthError as exc:
            self.assertIn("line 2", str(exc))
            self.assertNotIn("no-colon-here", str(exc))

    def test_verify_credentials(self):
        self.assertTrue(b.verify_credentials("alice", "password", self.TEXT))
        self.assertTrue(b.verify_credentials("bob", "password", self.TEXT))
        self.assertFalse(b.verify_credentials("alice", "wrong", self.TEXT))
        self.assertFalse(b.verify_credentials("mallory", "password", self.TEXT))

    def test_generate_line_roundtrip(self):
        line = b.generate_htpasswd_line("carol", "hunter2", "apr1", "salt1234")
        entry = b.parse_htpasswd_line(line)
        self.assertEqual(entry.username, "carol")
        self.assertTrue(b.verify_password("hunter2", entry.hashed))
        with self.assertRaises(b.BasicAuthError):
            b.generate_htpasswd_line("bad user", "hunter2")


def run_cli(argv, env=None, stdin_text=""):
    out, err = io.StringIO(), io.StringIO()
    with mock.patch.dict(os.environ, env or {}, clear=False), \
            mock.patch("sys.stdin", io.StringIO(stdin_text)), \
            redirect_stdout(out), redirect_stderr(err):
        # Ensure a stray real env var cannot leak into tests.
        if not env or "BASICAUTHKIT_PASSWORD" not in env:
            os.environ.pop("BASICAUTHKIT_PASSWORD", None)
        code = b.main(argv)
    return code, out.getvalue(), err.getvalue()


class TestCli(unittest.TestCase):
    def test_encode_via_env(self):
        code, out, _ = run_cli(["encode", "alice"],
                               env={"BASICAUTHKIT_PASSWORD": "wonderland"})
        self.assertEqual(code, 0)
        self.assertEqual(b.decode_basic(out.strip()), ("alice", "wonderland"))
        self.assertNotIn("wonderland", out)

    def test_encode_via_stdin(self):
        code, out, _ = run_cli(["encode", "alice", "--password-stdin"],
                               stdin_text="wonderland\n")
        self.assertEqual(code, 0)
        self.assertEqual(b.decode_basic(out.strip()), ("alice", "wonderland"))

    def test_no_password_argv_option(self):
        with redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit):
                b.main(["encode", "alice", "--password", "wonderland"])

    def test_decode_masks_password_by_default(self):
        header = b.encode_basic("alice", "wonderland")
        code, out, _ = run_cli(["decode", header])
        self.assertEqual(code, 0)
        self.assertIn("alice", out)
        self.assertNotIn("wonderland", out)
        code, out, _ = run_cli(["decode", header, "--show-password"])
        self.assertIn("wonderland", out)

    def test_hash_cli(self):
        code, out, _ = run_cli(
            ["hash", "alice", "--salt", "12345678"],
            env={"BASICAUTHKIT_PASSWORD": "password"})
        self.assertEqual(code, 0)
        self.assertEqual(out.strip(),
                         "alice:$apr1$12345678$9pHAGSBYtlmFtid2xxNog0")

    def test_verify_cli_stdin_file(self):
        text = "alice:$apr1$12345678$9pHAGSBYtlmFtid2xxNog0\n"
        code, out, _ = run_cli(["verify", "alice", "--file", "-"],
                               env={"BASICAUTHKIT_PASSWORD": "password"},
                               stdin_text=text)
        self.assertEqual((code, out.strip()), (0, "ok"))
        code, out, _ = run_cli(["verify", "alice", "--file", "-"],
                               env={"BASICAUTHKIT_PASSWORD": "wrong"},
                               stdin_text=text)
        self.assertEqual((code, out.strip()), (1, "failed"))

    def test_check_cli(self):
        code, out, _ = run_cli(
            ["check", "alice:$2y$12$" + "A" * 53])
        self.assertEqual(code, 0)
        self.assertIn("scheme: bcrypt", out)
        code, out, _ = run_cli(["check", "$apr1$bad"])
        self.assertEqual(code, 1)
        self.assertIn("valid: no", out)

    def test_challenge_cli(self):
        code, out, _ = run_cli(["challenge", "api"])
        self.assertEqual(code, 0)
        self.assertEqual(out.strip(), 'Basic realm="api", charset="UTF-8"')

    def test_missing_env_var_errors_without_leak(self):
        code, out, err = run_cli(
            ["encode", "alice", "--password-env", "NOPE_NOT_SET_XYZ"])
        self.assertEqual(code, 2)
        self.assertIn("NOPE_NOT_SET_XYZ", err)


if __name__ == "__main__":
    unittest.main()
