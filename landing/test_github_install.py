from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import os
import sys
import unittest
from unittest.mock import patch

from github_install import main
from test_installer import test_ssh as ssh_fixture


class GitHubInstallTests(unittest.TestCase):
    def test_actions_install_uses_pinned_release_and_hides_remote_output(self):
        with ssh_fixture() as (port, fingerprint, remote):
            status, output = self.run_actions(port, fingerprint)
        self.assertEqual(status, 0)
        self.assertTrue(remote.authenticated)
        self.assertIn("set -- v1.0.5 install quiet", remote.command)
        self.assertIn("管理服务已就绪", output)
        self.assertNotIn("Linux installer output", output)

    def test_actions_rejects_host_key_before_sending_credentials(self):
        with ssh_fixture() as (port, fingerprint, remote):
            wrong_key = "SHA256:" + ("A" if fingerprint[7] != "A" else "B") + fingerprint[8:]
            status, output = self.run_actions(port, wrong_key)
        self.assertEqual(status, 1)
        self.assertIn("SSH 主机指纹不匹配", output)
        self.assertFalse(remote.authenticated)
        self.assertIsNone(remote.command)

    def test_actions_propagates_remote_failure_and_update_skip(self):
        for remote_code, mode, expected in ((27, "install", 1), (10, "update", 0)):
            with self.subTest(mode=mode), ssh_fixture(remote_code) as (port, fingerprint, _remote):
                status, output = self.run_actions(port, fingerprint, mode)
                self.assertEqual(status, expected)
                self.assertNotIn("Linux installer output", output)

    def test_codespaces_interactive_check_streams_output(self):
        with ssh_fixture() as (port, fingerprint, remote):
            result = StringIO()
            with (patch.object(sys, "argv", ["github_install.py", "check"]),
                  patch.object(sys.stdin, "isatty", return_value=True),
                  patch("builtins.input", side_effect=["127.0.0.1", str(port), "", fingerprint, ""]),
                  patch("github_install.getpass", return_value="temporary-test"),
                  redirect_stdout(result)):
                self.assertEqual(main(), 0)
            self.assertIn("Linux installer output", result.getvalue())
            self.assertIn("环境检查通过", result.getvalue())
            self.assertIn("set -- v1.0.6 check stream", remote.command)

    def run_actions(self, port, fingerprint, mode="install"):
        inputs = {
            "HOPWORLD_SSH_HOST": "127.0.0.1",
            "HOPWORLD_SSH_PORT": str(port),
            "HOPWORLD_SSH_FINGERPRINT": fingerprint,
            "HOPWORLD_SSH_PASSWORD": "temporary-test",
        }
        output = StringIO()
        # Exercise the real SSH handshake on loopback without an Internet target.
        with (patch.dict(os.environ, inputs, clear=True),
              patch("installer.public_ip", return_value=inputs["HOPWORLD_SSH_HOST"]),
              patch.object(sys, "argv", ["github_install.py", mode, "--version", "v1.0.5", "--actions"]),
              redirect_stdout(output), redirect_stderr(output)):
            status = main()
        return status, output.getvalue()
