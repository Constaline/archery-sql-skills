#!/usr/bin/env python3
"""Deterministic Archery v1.14.0 SQL check and workflow submission client."""

import argparse
import hashlib
import html
import http.cookiejar
import json
import os
import re
import ssl
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime
from html.parser import HTMLParser
from pathlib import Path


CONFIG_FILE_ENV = "ARCHERY_CONFIG_FILE"
DEFAULT_CONFIG = Path.home() / ".config" / "archery-sql-skills" / "config.json"
CONFIG_SECTIONS = ("query", "submit", "review", "execute")
MAX_SQL_BYTES = 10 * 1024 * 1024

# Archery moved SQL checking and workflow creation onto its REST API in v1.9.0.
# The v1.8.x form endpoints (/simplecheck/, /autoreview/) no longer exist.
SQL_CHECK_PATH = "/api/v1/workflow/sqlcheck/"
WORKFLOW_PATH = "/api/v1/workflow/"
VERSION_PATTERN = re.compile(r"\(v(\d+\.\d+\.\d+)\)")
REST_API_AVAILABLE_FROM = "1.9.0"

# Archery answers POST /authenticate/ with a 300-second challenge session key in
# "data" when the account has 2FA configured or the site enables enforce_2fa: the
# browser copies that key into the sessionid cookie and finishes OTP verification on
# /login/2fa/ and /api/v1/user/2fa/verify/. This client supports password-only login
# and stops at the challenge.
TWO_FACTOR_ROUTE = "/login/2fa/"
TWO_FACTOR_MESSAGE = (
    "Archery accepted the password but requires two-factor verification at {} "
    "(Google Authenticator TOTP or SMS); this skill only supports password-only "
    "login. Disable 2FA for this account or clear the site-wide enforce_2fa system "
    "parameter before using it."
).format(TWO_FACTOR_ROUTE)
NO_SESSION_MESSAGE = (
    "Archery accepted the password but issued no session cookie, so the login "
    "did not complete. Archery returns a two-factor challenge session instead of a "
    "login session when 2FA applies to the account."
)


class ArcheryError(RuntimeError):
    pass


class _PageParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.csrf_token = None
        self.groups = []
        self._in_group_select = False
        self._option_value = None
        self._option_group_id = None
        self._option_text = []

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "input" and attrs.get("name") == "csrfmiddlewaretoken":
            self.csrf_token = attrs.get("value")
        elif tag == "select" and attrs.get("id") == "group_name":
            self._in_group_select = True
        elif tag == "option" and self._in_group_select:
            self._option_value = attrs.get("value")
            self._option_group_id = attrs.get("group-id")
            self._option_text = []

    def handle_data(self, data):
        if self._option_value is not None:
            self._option_text.append(data)

    def handle_endtag(self, tag):
        if tag == "option" and self._option_value is not None:
            value = self._option_value.strip()
            label = "".join(self._option_text).strip()
            if value:
                self.groups.append(
                    {
                        "name": value,
                        "label": label or value,
                        "group_id": _integer(self._option_group_id),
                    }
                )
            self._option_value = None
            self._option_group_id = None
            self._option_text = []
        elif tag == "select" and self._in_group_select:
            self._in_group_select = False


def _integer(value):
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _compact_html(body):
    text = re.sub(r"<script\b[^>]*>.*?</script>", " ", body, flags=re.I | re.S)
    text = re.sub(r"<style\b[^>]*>.*?</style>", " ", text, flags=re.I | re.S)
    text = re.sub(r"<[^>]+>", " ", text)
    text = re.sub(r"\s+", " ", html.unescape(text)).strip()
    return text[:800] or "empty response"


def _api_error_detail(body):
    """Render a DRF error body as one readable line."""
    try:
        payload = json.loads(body)
    except json.JSONDecodeError:
        return _compact_html(body)
    if isinstance(payload, dict):
        details = []
        for key, value in payload.items():
            text = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False)
            details.append(text if key in ("detail", "errors") else "{}: {}".format(key, text))
        if details:
            return "; ".join(details)
    return json.dumps(payload, ensure_ascii=False)[:800]


def detect_version(body):
    """Return the Archery release from the page footer, or None when absent."""
    match = VERSION_PATTERN.search(body)
    return match.group(1) if match else None


def reject_two_factor_challenge(result):
    """Fail closed when /authenticate/ answered with a two-factor challenge.

    Archery returns the challenge session key in ``data`` and sets no session cookie;
    a complete password login answers ``data`` null and sets the cookie itself.
    """
    challenge = result.get("data")
    if isinstance(challenge, str) and challenge.strip():
        raise ArcheryError(TWO_FACTOR_MESSAGE)


def _verified_ssl_context():
    default_paths = ssl.get_default_verify_paths()
    if default_paths.cafile:
        return ssl.create_default_context()
    for path in (os.environ.get("SSL_CERT_FILE"), "/etc/ssl/cert.pem"):
        if path and Path(path).is_file():
            return ssl.create_default_context(cafile=path)
    return ssl.create_default_context()


class ArcheryClient:
    # Filled in by login() from the authenticated page footer.
    server_version = None

    def __init__(self, base_url, username, password, timeout=30):
        self.base_url = base_url.rstrip("/")
        self.username = username
        self.password = password
        self.timeout = timeout
        self.cookies = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(self.cookies),
            urllib.request.HTTPSHandler(context=_verified_ssl_context()),
        )
        self.csrf_token = None
        self.server_version = None
        self.submit_page = None

    def _cookie(self, name):
        for cookie in self.cookies:
            if cookie.name == name:
                return cookie.value
        return None

    def _request(self, path, method="GET", fields=None, json_payload=None):
        url = urllib.parse.urljoin(self.base_url + "/", path.lstrip("/"))
        data = None
        headers = {"Accept": "application/json, text/html;q=0.9"}
        if json_payload is not None:
            data = json.dumps(json_payload, ensure_ascii=False).encode("utf-8")
            headers["Content-Type"] = "application/json"
        elif fields is not None:
            data = urllib.parse.urlencode(fields, doseq=True).encode("utf-8")
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        if method != "GET" and self.csrf_token:
            headers["X-CSRFToken"] = self.csrf_token
            headers["Referer"] = self.base_url + "/"
        request = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with self.opener.open(request, timeout=self.timeout) as response:
                body = response.read().decode("utf-8", errors="replace")
                return response.status, response.geturl(), body
        except urllib.error.HTTPError as error:
            body = error.read().decode("utf-8", errors="replace")
            path_shown = urllib.parse.urlparse(url).path
            detail = (
                _api_error_detail(body)
                if json_payload is not None
                else _compact_html(body)
            )
            message = "Archery returned HTTP {} for {}: {}".format(
                error.code, path_shown, detail
            )
            if error.code == 404 and path_shown.startswith("/api/v1/"):
                message += (
                    "; Archery exposes these REST endpoints from v{} onwards, so this "
                    "server is most likely v1.8.x".format(REST_API_AVAILABLE_FROM)
                )
            if error.code == 403 and path_shown.startswith("/api/v1/"):
                message += (
                    "; Archery requires the sql.sql_submit permission on the submitting "
                    "account for both endpoints and rejects a missing or stale CSRF "
                    "token with the same status"
                )
            raise ArcheryError(message) from None
        except urllib.error.URLError as error:
            raise ArcheryError("Unable to reach Archery: {}".format(error.reason)) from None

    @staticmethod
    def _json(body, action):
        try:
            return json.loads(body)
        except json.JSONDecodeError:
            raise ArcheryError(
                "Archery returned non-JSON data during {}: {}".format(
                    action, _compact_html(body)
                )
            ) from None

    def _api(self, path, payload, action):
        """POST a JSON payload to the Archery REST API and return the decoded body."""
        _, _, body = self._request(path, method="POST", json_payload=payload)
        return self._json(body, action)

    def login(self):
        _, final_url, body = self._request("/login/")
        if urllib.parse.urlparse(final_url).path not in ("/login", "/login/"):
            raise ArcheryError("Unexpected login page redirect: {}".format(final_url))
        parser = _PageParser()
        parser.feed(body)
        self.csrf_token = self._cookie("csrftoken") or parser.csrf_token
        if not self.csrf_token:
            raise ArcheryError("Archery login page did not provide a CSRF token")

        _, _, body = self._request(
            "/authenticate/",
            method="POST",
            fields={"username": self.username, "password": self.password},
        )
        result = self._json(body, "login")
        if result.get("status") != 0:
            raise ArcheryError("Archery login failed: {}".format(result.get("msg", "unknown error")))
        reject_two_factor_challenge(result)
        if not self._cookie("sessionid"):
            raise ArcheryError(NO_SESSION_MESSAGE)
        self.csrf_token = self._cookie("csrftoken") or self.csrf_token

        _, final_url, self.submit_page = self._request("/submitsql/")
        if urllib.parse.urlparse(final_url).path not in ("/submitsql", "/submitsql/"):
            raise ArcheryError("SQL submission page is unavailable after login")
        if 'id="form-submitsql"' not in self.submit_page:
            raise ArcheryError("Authenticated page does not contain the SQL submission form")
        self.server_version = detect_version(self.submit_page)

    def groups(self):
        if self.submit_page is None:
            raise ArcheryError("Login is required before group discovery")
        parser = _PageParser()
        parser.feed(self.submit_page)
        if not parser.groups:
            raise ArcheryError("No writable Archery resource groups were found")
        missing = [group["name"] for group in parser.groups if not group.get("group_id")]
        if missing:
            raise ArcheryError(
                "Archery did not expose a resource group ID for: {}".format(
                    ", ".join(missing)
                )
            )
        return parser.groups

    def instances(self, group_name):
        _, _, body = self._request(
            "/group/instances/",
            method="POST",
            fields={"group_name": group_name, "tag_code": "can_write"},
        )
        result = self._json(body, "instance discovery")
        if result.get("status") != 0:
            raise ArcheryError("Instance discovery failed: {}".format(result.get("msg", "unknown error")))
        return result.get("data", [])

    def databases(self, instance_name):
        query = urllib.parse.urlencode(
            {"instance_name": instance_name, "resource_type": "database"}
        )
        _, _, body = self._request("/instance/instance_resource/?" + query)
        result = self._json(body, "database discovery")
        if result.get("status") != 0:
            raise ArcheryError("Database discovery failed: {}".format(result.get("msg", "unknown error")))
        return result.get("data", [])

    def check(self, sql, instance_id, database):
        """Run the server-side SQL check through the Archery REST API."""
        data = self._api(
            SQL_CHECK_PATH,
            {
                "instance_id": int(instance_id),
                "db_name": database,
                "full_sql": sql,
            },
            "SQL check",
        )
        return {
            "warning_count": int(data.get("warning_count") or 0),
            "error_count": int(data.get("error_count") or 0),
            "rows": data.get("rows") or [],
            "affected_rows": data.get("affected_rows"),
            "syntax_type": data.get("syntax_type"),
            "is_critical": bool(data.get("is_critical", False)),
        }

    def submit(
        self,
        sql,
        title,
        group_id,
        instance_id,
        database,
        demand_url="",
        backup=True,
        run_date_start="",
        run_date_end="",
    ):
        """Create the approval workflow through the Archery REST API."""
        data = self._api(
            WORKFLOW_PATH,
            {
                "workflow": {
                    "workflow_name": title,
                    "demand_url": demand_url,
                    "group_id": int(group_id),
                    "instance": int(instance_id),
                    "db_name": database,
                    "is_backup": bool(backup),
                    "run_date_start": run_date_start,
                    "run_date_end": run_date_end,
                    "is_offline_export": 0,
                },
                "sql_content": sql,
            },
            "workflow submission",
        )
        workflow_id = _integer(data.get("workflow_id"))
        if workflow_id is None or workflow_id < 1:
            raise ArcheryError(
                "Archery did not return a workflow ID: {}".format(
                    json.dumps(data, ensure_ascii=False)[:800]
                )
            )
        return {
            "workflow_id": workflow_id,
            "url": urllib.parse.urljoin(
                self.base_url + "/", "detail/{}/".format(workflow_id)
            ),
        }


def load_config(path):
    try:
        with Path(path).open(encoding="utf-8") as handle:
            raw_config = json.load(handle)
    except (OSError, json.JSONDecodeError) as error:
        raise ArcheryError("Unable to load config {}: {}".format(path, error)) from None
    if not isinstance(raw_config, dict):
        raise ArcheryError("Config root must be a JSON object")
    if any(key in raw_config for key in CONFIG_SECTIONS):
        config = raw_config.get("submit")
        if not isinstance(config, dict):
            raise ArcheryError("Shared config is missing object section: submit")
        config = dict(config)
        config.setdefault("base_url", raw_config.get("base_url"))
    else:
        config = raw_config
    for key in ("base_url", "username_env", "password_env"):
        if not config.get(key):
            raise ArcheryError("Config is missing required field: {}".format(key))
    if config.get("instances") is None:
        raise ArcheryError("Config is missing required field: instances")
    return config


def credentials(config):
    username_name = config["username_env"]
    password_name = config["password_env"]
    username = environment_value(username_name)
    password = environment_value(password_name)
    missing = [name for name, value in ((username_name, username), (password_name, password)) if not value]
    if missing:
        raise ArcheryError("Missing required environment variable(s): {}".format(", ".join(missing)))
    return username, password


def environment_value(name):
    value = os.environ.get(name)
    if value or sys.platform != "darwin":
        return value
    result = subprocess.run(
        ["launchctl", "getenv", name],
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
        check=False,
    )
    return result.stdout.rstrip("\r\n") or None


def read_sql(path):
    sql_path = Path(path)
    try:
        size = sql_path.stat().st_size
    except OSError as error:
        raise ArcheryError("Unable to read SQL file {}: {}".format(path, error)) from None
    if size == 0:
        raise ArcheryError("SQL file is empty: {}".format(path))
    if size > MAX_SQL_BYTES:
        raise ArcheryError("SQL file exceeds the Archery 10 MiB limit: {}".format(path))
    try:
        sql = sql_path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as error:
        raise ArcheryError("SQL file must be readable UTF-8: {}".format(error)) from None
    if not sql.strip():
        raise ArcheryError("SQL file contains only whitespace")
    return sql


def sql_sha256(sql):
    return hashlib.sha256(sql.encode("utf-8")).hexdigest()


def resolve_instance(config, selector):
    selector = str(selector)
    matches = [
        item
        for item in config["instances"]
        if str(item.get("id")) == selector or item.get("instance_name") == selector
    ]
    if len(matches) != 1:
        raise ArcheryError("Configured instance is missing or ambiguous: {}".format(selector))
    return matches[0]


def validate_window(start, end):
    if bool(start) != bool(end):
        raise ArcheryError("Both execution window start and end are required together")
    if not start:
        return
    try:
        start_value = datetime.strptime(start, "%Y-%m-%d %H:%M")
        end_value = datetime.strptime(end, "%Y-%m-%d %H:%M")
    except ValueError:
        raise ArcheryError("Execution window must use YYYY-MM-DD HH:MM") from None
    if end_value <= start_value:
        raise ArcheryError("Execution window end must be later than start")


def enforce_submission_gate(sql, confirmed_sha256, check_result, allow_warnings):
    digest = sql_sha256(sql)
    if confirmed_sha256 != digest:
        raise ArcheryError("Confirmed SQL SHA-256 does not match the current SQL file")
    if check_result["error_count"] > 0:
        raise ArcheryError("Submission blocked because the SQL check returned errors")
    if check_result["warning_count"] > 0 and not allow_warnings:
        raise ArcheryError("Submission blocked because warnings were not explicitly accepted")
    return digest


def target_context(client, config, instance, database, requested_group=None):
    groups = client.groups()
    available = []
    for group in groups:
        remote_instances = client.instances(group["name"])
        if any(
            str(item.get("id")) == str(instance["id"])
            and item.get("instance_name") == instance["instance_name"]
            for item in remote_instances
        ):
            available.append(group)
    if requested_group:
        matches = [group for group in available if group["name"] == requested_group]
        if not matches:
            raise ArcheryError("Instance is not writable in resource group: {}".format(requested_group))
        selected = matches[0]
    elif len(available) == 1:
        selected = available[0]
    elif not available:
        raise ArcheryError("Configured instance is not writable in any available resource group")
    else:
        raise ArcheryError(
            "Resource group is ambiguous; choose one of: {}".format(
                ", ".join(group["name"] for group in available)
            )
        )

    databases = client.databases(instance["instance_name"])
    if database not in databases:
        raise ArcheryError("Database is not available on the selected instance: {}".format(database))
    return selected, [group["name"] for group in available]


def parser():
    result = argparse.ArgumentParser(description=__doc__)
    result.add_argument(
        "--config", default=environment_value(CONFIG_FILE_ENV) or str(DEFAULT_CONFIG)
    )
    result.add_argument("--timeout", type=int, default=30)
    commands = result.add_subparsers(dest="command", required=True)

    commands.add_parser("inspect", help="List writable resource groups and instances")

    databases = commands.add_parser("databases", help="List databases for a configured instance")
    databases.add_argument("--instance", required=True)

    check = commands.add_parser("check", help="Run Archery server-side SQL checking")
    check.add_argument("--sql-file", required=True)
    check.add_argument("--instance", required=True)
    check.add_argument("--database")
    check.add_argument("--group")

    submit = commands.add_parser("submit", help="Recheck and submit an SQL approval workflow")
    submit.add_argument("--sql-file", required=True)
    submit.add_argument("--instance", required=True)
    submit.add_argument("--database")
    submit.add_argument("--group")
    submit.add_argument("--title", required=True)
    submit.add_argument("--demand-url", default="")
    submit.add_argument("--no-backup", action="store_true")
    submit.add_argument("--run-date-start", default="")
    submit.add_argument("--run-date-end", default="")
    submit.add_argument("--confirmed-sha256", required=True)
    submit.add_argument("--allow-warnings", action="store_true")
    return result


def run(args):
    config = load_config(args.config)
    username, password = credentials(config)
    client = ArcheryClient(config["base_url"], username, password, timeout=args.timeout)
    client.login()

    if args.command == "inspect":
        groups = []
        for group in client.groups():
            groups.append({**group, "instances": client.instances(group["name"])})
        return {
            "ok": True,
            "action": "inspect",
            "archery_version": client.server_version,
            "groups": groups,
        }

    instance = resolve_instance(config, args.instance)
    if args.command == "databases":
        return {
            "ok": True,
            "action": "databases",
            "archery_version": client.server_version,
            "instance": instance,
            "databases": client.databases(instance["instance_name"]),
        }

    sql = read_sql(args.sql_file)
    database = args.database or config.get("default_database")
    if not database:
        raise ArcheryError("Database is required")
    group, available_groups = target_context(client, config, instance, database, args.group)
    check_result = client.check(sql, instance["id"], database)
    digest = sql_sha256(sql)
    common = {
        "sql_sha256": digest,
        "instance": instance,
        "database": database,
        "resource_group": group["name"],
        "resource_group_id": group["group_id"],
        "available_resource_groups": available_groups,
        "check": check_result,
    }

    if args.command == "check":
        return {
            "ok": check_result["error_count"] == 0,
            "action": "check",
            "archery_version": client.server_version,
            **common,
        }

    if not args.title.strip():
        raise ArcheryError("Workflow title is required")
    if len(args.title) > 50:
        raise ArcheryError("Workflow title exceeds the Archery 50-character limit")
    if len(args.demand_url) > 500:
        raise ArcheryError("Demand URL exceeds the Archery 500-character limit")
    validate_window(args.run_date_start, args.run_date_end)
    enforce_submission_gate(sql, args.confirmed_sha256, check_result, args.allow_warnings)
    workflow = client.submit(
        sql=sql,
        title=args.title,
        group_id=group["group_id"],
        instance_id=instance["id"],
        database=database,
        demand_url=args.demand_url,
        backup=not args.no_backup,
        run_date_start=args.run_date_start,
        run_date_end=args.run_date_end,
    )
    return {
        "ok": True,
        "action": "submit",
        "archery_version": client.server_version,
        **common,
        **workflow,
    }


def main(argv=None):
    try:
        result = run(parser().parse_args(argv))
    except ArcheryError as error:
        print(json.dumps({"ok": False, "error": str(error)}, ensure_ascii=False), file=sys.stderr)
        return 2
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if result.get("ok") else 3


if __name__ == "__main__":
    raise SystemExit(main())
