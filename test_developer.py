"""Thử GitHub và bảo vệ thông tin đăng nhập bằng dữ liệu giả, không gửi yêu cầu ra mạng."""

from __future__ import annotations

import base64
import contextlib
import io
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

import sec_audit
from checks import Finding, developer, github
from report import print_terminal, render_html

MARKER = "UNEXPECTED_FIXTURE_CONTENT"
META = {"hostname": "fixture", "os": "test", "generated_at": "today"}


def _done(value, code=0, err=b""):
    return subprocess.CompletedProcess([], code, json.dumps(value).encode(), err)


class TestDeveloper(unittest.TestCase):
    def test_inventory_uses_file_metadata_and_env_names_only(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(developer, "HOME", Path(tmp)), \
             patch.dict(os.environ, {"NPM_TOKEN": MARKER}, clear=True):
            names = (".docker/config.json", ".aws/credentials", ".config/gh/hosts.yml",
                     ".config/glab-cli/config.yml", ".npmrc", ".git-credentials")
            if developer.IS_WIN:
                names = tuple("AppData/Roaming/gh/hosts.yml" if n == ".config/gh/hosts.yml" else n for n in names)
            for relative in names:
                p = Path(tmp) / relative
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(MARKER)
                p.chmod(0o600)
            with patch.object(Path, "open", side_effect=AssertionError), \
                 patch("checks.os.open", side_effect=AssertionError), \
                 patch("subprocess.run", side_effect=AssertionError):
                results = developer._local_credentials()
            self.assertEqual(len(results[0].details), len(names) + 1)
            self.assertIn("NPM_TOKEN", str(results))
            self.assertIn("dev.storage", str(results))
            self.assertNotIn(MARKER, str(results))

    @unittest.skipUnless(os.name == "posix", "POSIX mode")
    def test_insecure_mode_and_symlink(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(developer, "HOME", Path(tmp)):
            file = Path(tmp) / ".npmrc"
            file.touch(mode=0o600)
            file.chmod(0o644)
            (Path(tmp) / ".aws").symlink_to(tmp)
            results = {f.id: f for f in developer._local_credentials()}
            self.assertEqual(results["dev.storage"].severity, "WARN")
            self.assertEqual(results["dev.unreadable"].severity, "SKIP")
            self.assertIn("0644", str(results["dev.storage"].details))

    def test_git_config_never_echoes_auth(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".git").mkdir()
            lines = [
                "# helper = store", "helper = osxkeychain", "helper = store",
                f"url = https://user:{MARKER}@example.invalid/",
                "extraHeader = Authorization: " + MARKER,
            ]
            (root / ".git" / "config").write_text("\n".join(lines))
            result, = developer.check_git_config(root)
            self.assertEqual(len(result.details), 3)
            self.assertNotIn(MARKER, str(result))
            self.assertNotIn("example.invalid", str(result))

    def test_gitleaks_summary_and_errors(self):
        row = {"File": "test.py", "Commit": "a" * 40, "StartLine": 2, "RuleID": "generic-api-key",
               "Secret": MARKER, "Match": MARKER, "Message": MARKER, "Author": MARKER}
        full = subprocess.CompletedProcess([], 0, b"false\nabc\n", b"")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.assertEqual(developer.check_history(root).severity, "SKIP")
            (root / ".git").mkdir()
            with patch("subprocess.run", side_effect=[full, _done([row], 45)]) as runner:
                result = developer.check_history(root)
                self.assertEqual(result.severity, "HIGH")
                self.assertIn("test.py", str(result.details))
                self.assertNotIn(MARKER, str(result))
                args, kwargs = runner.call_args
                self.assertIn("--redact=100", args[0])
                self.assertEqual(kwargs["env"]["GIT_ALLOW_PROTOCOL"], "")
            for response, expected in ((_done([]), "OK"), (_done([], 45), "SKIP"),
                                       (_done([], 1, MARKER.encode()), "SKIP"),
                                       (FileNotFoundError(MARKER), "SKIP"),
                                       (subprocess.TimeoutExpired(MARKER, 1), "SKIP")):
                with patch("subprocess.run", side_effect=[full, response]):
                    result = developer.check_history(root)
                    self.assertEqual(result.severity, expected)
                    self.assertNotIn(MARKER, str(result))
            shallow = subprocess.CompletedProcess([], 0, b"true\nabc\n", b"")
            with patch("subprocess.run", side_effect=[shallow, _done([])]):
                self.assertEqual(developer.check_history(root).severity, "SKIP")


class TestGitHub(unittest.TestCase):
    def test_explicit_opt_in(self):
        with patch.object(github, "run", return_value=[]) as online, \
             patch.dict(sec_audit.MODULES, {k: Mock(return_value=[]) for k in sec_audit.MODULES}), \
             patch.object(sec_audit, "print_terminal"), patch.object(sec_audit, "build_metadata", return_value=META), \
             contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(sec_audit.main(["--no-html"]), 0)
            self.assertEqual(sec_audit.main(["--only", "github", "--no-html"]), 2)
            online.assert_not_called()
            self.assertEqual(sec_audit.main(["--only", "github", "--github", "--no-html"]), 0)
            online.assert_called_once()
            for check in sec_audit.MODULES.values():
                check.assert_called_once()

    def test_transport_sets_host_uses_get_and_drops_token_overrides(self):
        with patch.dict(os.environ, {"GH_DEBUG": "api", "GH_TOKEN": MARKER, "GITHUB_TOKEN": MARKER}), \
             patch("subprocess.run", return_value=_done({"login": "test-account"})) as call:
            login, result = github._identity()
            args, kwargs = call.call_args
            self.assertEqual(login, "test-account")
            self.assertEqual(result.severity, "SKIP")
            self.assertEqual(args[0][:6], ["gh", "api", "--method", "GET", "user", "--hostname"])
            self.assertEqual(args[0][6], "github.com")
            self.assertFalse(kwargs.get("shell"))
            self.assertFalse({"GH_DEBUG", "GH_TOKEN", "GITHUB_TOKEN"} & kwargs["env"].keys())
            self.assertNotIn(MARKER, str(args))

    def test_missing_cli_http_failures_and_manual_links(self):
        for status in (FileNotFoundError(), subprocess.TimeoutExpired("gh", 1),
                       _done({}, 1, b"HTTP 403 " + MARKER.encode()),
                       subprocess.CompletedProcess([], 0, MARKER.encode(), b"")):
            with patch("subprocess.run", side_effect=[status]):
                results = github.run()
            self.assertEqual(results[-1].severity, "SKIP")
            self.assertNotIn(MARKER, str(results))
            html = render_html(results, META)
            self.assertIn('href="https://github.com/settings/tokens"', html)
            self.assertIn("github.com/settings/security-log", html)

    def test_2fa_true_false_and_unknown(self):
        for value, expected in ((True, "OK"), (False, "HIGH"), (None, "SKIP")):
            with patch.object(github, "_get", return_value={"login": "test-user", "two_factor_authentication": value}):
                self.assertEqual(github._identity()[1].severity, expected)

    def test_stop_requests_after_rate_limit_or_disconnect(self):
        for failure in (_done({}, 1, b"HTTP 429"), _done({}, 1, b"HTTP 403 API rate limit exceeded"),
                        _done({}, 1, b"error connecting " + MARKER.encode()), subprocess.TimeoutExpired(MARKER, 1)):
            replies = [_done({"login": "demo", "two_factor_authentication": True}), _done({"file": True}), failure]
            with patch("subprocess.run", side_effect=replies) as runner:
                result = {f.id: f for f in github.run()}
            self.assertEqual(runner.call_count, 3)
            self.assertEqual(result["gh.2fa"].severity, "OK")
            self.assertEqual(result["gh.storage"].severity, "WARN")
            self.assertEqual(result["gh.stopped"].severity, "SKIP")
            self.assertNotIn(MARKER, str(result))

    def test_public_keys_only_and_no_key_contents_in_report(self):
        def public(value):
            kind = b"ssh-ed25519"
            blob = len(kind).to_bytes(4, "big") + kind + value
            return "ssh-ed25519 " + base64.b64encode(blob).decode()

        local, unknown = public(b"local"), public(b"other")
        with tempfile.TemporaryDirectory() as tmp, patch.object(github, "HOME", Path(tmp)):
            ssh = Path(tmp) / ".ssh"
            ssh.mkdir()
            (ssh / "sample.pub").write_text(local + " " + MARKER)
            (ssh / "unrelated").write_text(MARKER)
            with patch.object(github, "_pages", return_value=[{"key": local}, {"key": unknown}]), \
                 patch.object(github, "safe_read_text_status", wraps=github.safe_read_text_status) as read:
                result = github._ssh_keys("test")
            read.assert_called_once_with(ssh / "sample.pub", max_bytes=16_384)
            self.assertEqual(result.severity, "WARN")
            self.assertTrue(result.details[0].startswith("SHA256:"))
            for raw in (local, unknown, MARKER):
                self.assertNotIn(raw, str(result))
            with patch.object(github, "_pages", return_value=[{"key": local}]):
                self.assertEqual(github._ssh_keys("test").severity, "OK")

    def test_paging(self):
        with patch.object(github, "_gh", side_effect=[[{}] * 100, [{}]]) as call:
            self.assertEqual(len(list(github._pages("user/repos?affiliation=owner", "{name}"))), 101)
            self.assertTrue(call.call_args.args[0][-1].endswith("&per_page=100&page=2"))

    def test_only_owned_repos_no_untrusted_route(self):
        for bad in ({"name": "../other", "owner": "test", "private": True},
                    {"name": "team", "owner": "other", "private": False}):
            pages = [{"name": "demo", "owner": "test", "private": False}, bad]
            with patch.object(github, "_get", return_value={"login": "test"}), \
                 patch.object(github, "_storage", return_value=Finding("a", "github", "", "OK", "")), \
                 patch.object(github, "_ssh_keys", return_value=Finding("b", "github", "", "OK", "")), \
                 patch.object(github, "_pages", return_value=pages), \
                 patch.object(github, "_repository", return_value=[]) as check:
                results = {f.id: f for f in github.run()}
            check.assert_called_once_with("test", "demo")
            self.assertEqual(results["gh.visibility"].details, ["demo"])
            self.assertEqual(results["gh.repo_list"].severity, "SKIP")

    def test_permissions_and_missing_access_are_not_conflated(self):
        def pages(path, fields):
            if path.endswith("hooks"):
                return [{"active": True, "url": MARKER}]
            if path.endswith("keys"):
                return [{"read_only": False, "key": MARKER}]
            return [{"login": "me", "role_name": "admin"}, {"login": "friend", "push": True}]

        def settings(path, fields):
            if path.endswith("workflow"):
                return {"default_workflow_permissions": "write", "can_approve_pull_request_reviews": True}
            if path.endswith("secrets"):
                raise github.Unavailable("HTTP 403")
            if path.endswith("workflows"):
                return {"total_count": 2}
            return {"scan": "disabled", "push": None, "updates": "enabled"}

        with patch.object(github, "_get", side_effect=settings), patch.object(github, "_pages", side_effect=pages):
            results = github._repository("me", "demo")
        self.assertEqual([f.severity for f in results], ["WARN", "SKIP"])
        self.assertIn("friend (write)", str(results[0].details))
        self.assertNotIn("me (admin)", str(results))
        self.assertIn("HTTP 403", str(results[1].details))
        self.assertIn("Push Protection", str(results[1].details))
        self.assertNotIn(MARKER, str(results))
        with contextlib.redirect_stdout(io.StringIO()) as buf:
            print_terminal(results, META, use_color=False)
        self.assertIn("friend", buf.getvalue())
        self.assertIn("demo", buf.getvalue())
