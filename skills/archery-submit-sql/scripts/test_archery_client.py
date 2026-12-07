#!/usr/bin/env python3
import json
import io
import os
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import archery_client


class FakeArcheryHandler(BaseHTTPRequestHandler):
    submissions = []
    checks = []

    def log_message(self, _format, *_args):
        pass

    def _send(self, status, body=b"", content_type="text/html", headers=None):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        for name, value in (headers or {}).items():
            values = value if isinstance(value, (list, tuple)) else [value]
            for item in values:
                self.send_header(name, item)
        self.end_headers()
        self.wfile.write(body)

    def _form(self):
        length = int(self.headers.get("Content-Length", "0"))
        return urllib.parse.parse_qs(self.rfile.read(length).decode("utf-8"))

    def _json_body(self):
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length).decode("utf-8")
        return json.loads(raw) if raw else None

    def _authenticated(self):
        return "sessionid=test-session" in self.headers.get("Cookie", "")

    def _csrf_valid(self):
        expected = "test-csrf" if self.path == "/authenticate/" else "rotated-csrf"
        return self.headers.get("X-CSRFToken") == expected

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path == "/login/":
            body = b'<input name="csrfmiddlewaretoken" value="test-csrf">'
            self._send(200, body, headers={"Set-Cookie": "csrftoken=test-csrf; Path=/"})
        elif parsed.path == "/submitsql/" and self._authenticated():
            body = (
                '<p><strong>&copy; Archery</strong>&nbsp;(v1.14.0)</p>'
                '<form id="form-submitsql"><select id="group_name">'
                '<option value="engineering" group-id="3">Engineering</option>'
                "</select></form>"
            ).encode("utf-8")
            self._send(200, body)
        elif parsed.path == "/instance/instance_resource/" and self._authenticated():
            body = json.dumps({"status": 0, "msg": "ok", "data": ["app_db"]}).encode()
            self._send(200, body, "application/json")
        elif parsed.path == "/detail/42/" and self._authenticated():
            self._send(200, b"workflow detail")
        else:
            self._send(404, b"not found")

    def do_POST(self):
        if not self._csrf_valid():
            self._send(403, b"bad csrf")
            return
        if self.path == "/authenticate/":
            form = self._form()
            if form.get("username") == ["test-user"] and form.get("password") == ["test-password"]:
                body = json.dumps({"status": 0, "msg": "ok", "data": None}).encode()
                self._send(
                    200,
                    body,
                    "application/json",
                    {
                        "Set-Cookie": [
                            "sessionid=test-session; Path=/",
                            "csrftoken=rotated-csrf; Path=/",
                        ]
                    },
                )
            else:
                body = json.dumps({"status": 1, "msg": "bad credentials"}).encode()
                self._send(200, body, "application/json")
        elif not self._authenticated():
            self._send(403, b"not authenticated")
        elif self.path == "/group/instances/":
            body = json.dumps(
                {
                    "status": 0,
                    "msg": "ok",
                    "data": [
                        {
                            "id": 6,
                            "type": "master",
                            "db_type": "mysql",
                            "instance_name": "test-write-instance",
                        }
                    ],
                },
                ensure_ascii=False,
            ).encode("utf-8")
            self._send(200, body, "application/json")
        elif self.path == "/api/v1/workflow/sqlcheck/":
            payload = self._json_body()
            self.checks.append(payload)
            sql = payload["full_sql"]
            body = json.dumps(
                {
                    "is_execute": False,
                    "checked": "",
                    "warning": "",
                    "error": "",
                    "warning_count": 1 if "WARN" in sql else 0,
                    "error_count": 1 if "BAD" in sql else 0,
                    "is_critical": False,
                    "syntax_type": 2,
                    "rows": [
                        {
                            "id": 1,
                            "sql": sql,
                            "errlevel": 1 if "BAD" in sql else 0,
                            "errormessage": "",
                            "affected_rows": 1,
                        }
                    ],
                    "column_list": ["ID", "SQL", "Affected_rows"],
                    "status": "",
                    "affected_rows": 1,
                },
                ensure_ascii=False,
            ).encode("utf-8")
            self._send(200, body, "application/json")
        elif self.path == "/api/v1/workflow/":
            payload = self._json_body()
            self.submissions.append(payload)
            body = json.dumps(
                {
                    "id": 7,
                    "workflow_id": 42,
                    "workflow": payload["workflow"],
                    "sql_content": payload["sql_content"],
                    "review_content": "[]",
                    "execute_result": "",
                },
                ensure_ascii=False,
            ).encode("utf-8")
            self._send(201, body, "application/json")
        else:
            self._send(404, b"not found")


class ArcheryClientTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), FakeArcheryHandler)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.base_url = "http://127.0.0.1:{}".format(cls.server.server_port)

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join()

    def setUp(self):
        FakeArcheryHandler.submissions = []
        FakeArcheryHandler.checks = []
        self.client = archery_client.ArcheryClient(
            self.base_url, "test-user", "test-password"
        )
        self.client.login()

    def test_login_discovers_groups_instances_and_databases(self):
        self.assertEqual(
            self.client.groups(),
            [{"name": "engineering", "label": "Engineering", "group_id": 3}],
        )
        self.assertEqual(self.client.instances("engineering")[0]["id"], 6)
        self.assertEqual(self.client.databases("test-write-instance"), ["app_db"])
        self.assertEqual(self.client.server_version, "1.14.0")

    def test_check_and_submit_use_the_v1140_rest_api(self):
        sql = "ALTER TABLE t ADD COLUMN c INT;"
        check = self.client.check(sql, 6, "app_db")
        self.assertEqual(check["warning_count"], 0)
        self.assertEqual(check["error_count"], 0)
        self.assertEqual(
            FakeArcheryHandler.checks[0],
            {"instance_id": 6, "db_name": "app_db", "full_sql": sql},
        )
        workflow = self.client.submit(
            sql, "test workflow", 3, 6, "app_db"
        )
        self.assertEqual(workflow["workflow_id"], 42)
        self.assertTrue(workflow["url"].endswith("/detail/42/"))
        submitted = FakeArcheryHandler.submissions[0]
        self.assertEqual(submitted["sql_content"], sql)
        self.assertEqual(
            submitted["workflow"],
            {
                "workflow_name": "test workflow",
                "demand_url": "",
                "group_id": 3,
                "instance": 6,
                "db_name": "app_db",
                "is_backup": True,
                "run_date_start": "",
                "run_date_end": "",
                "is_offline_export": 0,
            },
        )

    def test_login_failure_does_not_expose_password(self):
        client = archery_client.ArcheryClient(self.base_url, "test-user", "wrong-secret")
        with self.assertRaises(archery_client.ArcheryError) as raised:
            client.login()
        self.assertNotIn("wrong-secret", str(raised.exception))

    def test_full_command_flow_checks_then_submits_matching_sql(self):
        sql = "ALTER TABLE t ADD COLUMN c INT;"
        with tempfile.TemporaryDirectory() as directory:
            directory = Path(directory)
            sql_path = directory / "change.sql"
            sql_path.write_text(sql, encoding="utf-8")
            config_path = directory / "config.json"
            config_path.write_text(
                json.dumps(
                    {
                        "base_url": self.base_url,
                        "username_env": "ARCHERY_USERNAME",
                        "password_env": "ARCHERY_PASSWORD",
                        "default_database": "app_db",
                        "instances": [
                            {
                                "id": 6,
                                "type": "master",
                                "db_type": "mysql",
                                "instance_name": "test-write-instance",
                            }
                        ],
                    },
                    ensure_ascii=False,
                ),
                encoding="utf-8",
            )
            environment = {
                "ARCHERY_USERNAME": "test-user",
                "ARCHERY_PASSWORD": "test-password",
            }
            with mock.patch.dict(os.environ, environment, clear=True):
                check_args = archery_client.parser().parse_args(
                    [
                        "--config",
                        str(config_path),
                        "check",
                        "--sql-file",
                        str(sql_path),
                        "--instance",
                        "6",
                    ]
                )
                checked = archery_client.run(check_args)
                self.assertTrue(checked["ok"])

                submit_args = archery_client.parser().parse_args(
                    [
                        "--config",
                        str(config_path),
                        "submit",
                        "--sql-file",
                        str(sql_path),
                        "--instance",
                        "6",
                        "--title",
                        "test workflow",
                        "--confirmed-sha256",
                        checked["sql_sha256"],
                    ]
                )
                submitted = archery_client.run(submit_args)
                self.assertEqual(submitted["workflow_id"], 42)


class DeterministicGateTests(unittest.TestCase):
    def test_loads_submit_section_from_shared_config(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "config.json"
            path.write_text(
                json.dumps(
                    {
                        "base_url": "https://archery.example.com",
                        "submit": {
                            "username_env": "ARCHERY_USERNAME",
                            "password_env": "ARCHERY_PASSWORD",
                            "instances": [],
                        },
                    }
                ),
                encoding="utf-8",
            )
            config = archery_client.load_config(path)
        self.assertEqual(config["base_url"], "https://archery.example.com")
        self.assertEqual(config["instances"], [])

    def test_submission_gate_requires_matching_hash(self):
        sql = "ALTER TABLE t ADD COLUMN c INT;"
        with self.assertRaises(archery_client.ArcheryError):
            archery_client.enforce_submission_gate(
                sql,
                "not-the-hash",
                {"warning_count": 0, "error_count": 0},
                False,
            )

    def test_submission_gate_blocks_errors_and_unaccepted_warnings(self):
        sql = "ALTER TABLE t ADD COLUMN c INT;"
        digest = archery_client.sql_sha256(sql)
        with self.assertRaises(archery_client.ArcheryError):
            archery_client.enforce_submission_gate(
                sql, digest, {"warning_count": 0, "error_count": 1}, True
            )
        with self.assertRaises(archery_client.ArcheryError):
            archery_client.enforce_submission_gate(
                sql, digest, {"warning_count": 1, "error_count": 0}, False
            )
        self.assertEqual(
            archery_client.enforce_submission_gate(
                sql, digest, {"warning_count": 1, "error_count": 0}, True
            ),
            digest,
        )

    def test_credentials_are_read_only_from_environment(self):
        config = {"username_env": "ARCHERY_USERNAME", "password_env": "ARCHERY_PASSWORD"}
        with mock.patch.dict(
            os.environ,
            {"ARCHERY_USERNAME": "env-user", "ARCHERY_PASSWORD": "env-password"},
            clear=True,
        ):
            self.assertEqual(
                archery_client.credentials(config), ("env-user", "env-password")
            )

    def test_credentials_fall_back_to_macos_login_environment(self):
        config = {"username_env": "ARCHERY_USERNAME", "password_env": "ARCHERY_PASSWORD"}
        values = {
            "ARCHERY_USERNAME": "session-user\n",
            "ARCHERY_PASSWORD": "session-password\n",
        }

        def launchctl(command, **_kwargs):
            return mock.Mock(returncode=0, stdout=values[command[-1]])

        with mock.patch.dict(os.environ, {}, clear=True), mock.patch.object(
            archery_client.sys, "platform", "darwin"
        ), mock.patch.object(archery_client.subprocess, "run", side_effect=launchctl):
            self.assertEqual(
                archery_client.credentials(config),
                ("session-user", "session-password"),
            )

    def test_read_sql_rejects_empty_file(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "empty.sql"
            path.touch()
            with self.assertRaises(archery_client.ArcheryError):
                archery_client.read_sql(path)

    def test_main_returns_nonzero_for_completed_check_with_sql_errors(self):
        with mock.patch.object(
            archery_client, "run", return_value={"ok": False, "action": "check"}
        ), mock.patch("sys.stdout", new=io.StringIO()):
            self.assertEqual(archery_client.main(["inspect"]), 3)


class RestContractTests(unittest.TestCase):
    """Lock the v1.14.0 REST API contract and the removed v1.8.x form endpoints."""

    def client(self):
        return archery_client.ArcheryClient(
            "http://archery.invalid", "test-user", "test-password"
        )

    def test_group_without_an_id_fails_closed(self):
        client = self.client()
        client.submit_page = (
            '<form id="form-submitsql"><select id="group_name">'
            '<option value="engineering">Engineering</option></select></form>'
        )
        with self.assertRaisesRegex(archery_client.ArcheryError, "resource group ID"):
            client.groups()

    def test_api_validation_error_is_surfaced_readably(self):
        client = self.client()
        error = urllib.error.HTTPError(
            "http://archery.invalid/api/v1/workflow/sqlcheck/",
            400,
            "Bad Request",
            {},
            io.BytesIO(
                json.dumps({"errors": "语法错误，请修改"}, ensure_ascii=False).encode("utf-8")
            ),
        )
        with mock.patch.object(client.opener, "open", side_effect=error):
            with self.assertRaises(archery_client.ArcheryError) as caught:
                client.check("UPDATE t SET a = 1;", 6, "app_db")
        self.assertIn("语法错误", str(caught.exception))
        self.assertIn("HTTP 400", str(caught.exception))

    def test_missing_rest_api_reports_the_minimum_version(self):
        client = self.client()
        error = urllib.error.HTTPError(
            "http://archery.invalid/api/v1/workflow/", 404, "Not Found", {}, io.BytesIO(b"")
        )
        with mock.patch.object(client.opener, "open", side_effect=error):
            with self.assertRaises(archery_client.ArcheryError) as caught:
                client.submit("UPDATE t SET a = 1;", "t", 3, 6, "app_db")
        self.assertIn("v1.9.0", str(caught.exception))

    def test_submission_without_a_workflow_id_fails_visible(self):
        client = self.client()
        response = mock.MagicMock()
        response.status = 201
        response.geturl.return_value = "http://archery.invalid/api/v1/workflow/"
        response.read.return_value = json.dumps({"id": 7}).encode("utf-8")
        response.__enter__ = mock.Mock(return_value=response)
        response.__exit__ = mock.Mock(return_value=False)
        with mock.patch.object(client.opener, "open", return_value=response):
            with self.assertRaisesRegex(archery_client.ArcheryError, "workflow ID"):
                client.submit("UPDATE t SET a = 1;", "t", 3, 6, "app_db")

    def test_login_two_factor_challenge_fails_closed(self):
        client = archery_client.ArcheryClient(
            "http://archery.invalid", "test-user", "test-password"
        )
        responses = {
            "/login/": (
                200,
                "http://archery.invalid/login/",
                '<input name="csrfmiddlewaretoken" value="login-csrf">',
            ),
            "/authenticate/": (
                200,
                "http://archery.invalid/authenticate/",
                json.dumps({"status": 0, "msg": "ok", "data": "twofa-session-key"}),
            ),
        }
        with mock.patch.object(
            client, "_request", side_effect=lambda path, **_kwargs: responses[path]
        ):
            with self.assertRaisesRegex(archery_client.ArcheryError, "two-factor") as caught:
                client.login()
        self.assertIn(archery_client.TWO_FACTOR_ROUTE, str(caught.exception))
        self.assertIn("enforce_2fa", str(caught.exception))

    def test_password_login_without_a_session_cookie_fails_closed(self):
        client = archery_client.ArcheryClient(
            "http://archery.invalid", "test-user", "test-password"
        )
        responses = {
            "/login/": (
                200,
                "http://archery.invalid/login/",
                '<input name="csrfmiddlewaretoken" value="login-csrf">',
            ),
            "/authenticate/": (
                200,
                "http://archery.invalid/authenticate/",
                json.dumps({"status": 0, "msg": "ok", "data": None}),
            ),
        }
        with mock.patch.object(
            client, "_request", side_effect=lambda path, **_kwargs: responses[path]
        ):
            with self.assertRaisesRegex(archery_client.ArcheryError, "no session cookie"):
                client.login()

    def test_locked_account_reports_the_server_message(self):
        client = archery_client.ArcheryClient(
            "http://archery.invalid", "test-user", "test-password"
        )
        responses = {
            "/login/": (
                200,
                "http://archery.invalid/login/",
                '<input name="csrfmiddlewaretoken" value="login-csrf">',
            ),
            "/authenticate/": (
                200,
                "http://archery.invalid/authenticate/",
                json.dumps(
                    {
                        "status": 3,
                        "msg": "登录失败超过限制，该账号已被锁定！请等候大约300秒再试",
                        "data": "",
                    },
                    ensure_ascii=False,
                ),
            ),
        }
        with mock.patch.object(
            client, "_request", side_effect=lambda path, **_kwargs: responses[path]
        ):
            with self.assertRaisesRegex(archery_client.ArcheryError, "锁定"):
                client.login()

    def test_detects_server_version_from_footer(self):
        self.assertEqual(
            archery_client.detect_version(
                "<p><strong>&copy; Archery</strong>&nbsp;(v1.14.0)</p>"
            ),
            "1.14.0",
        )
        self.assertIsNone(archery_client.detect_version("<p>no footer</p>"))


if __name__ == "__main__":
    unittest.main()
