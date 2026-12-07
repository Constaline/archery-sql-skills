#!/usr/bin/env python3
"""Review pending Archery v1.14.0 SQL workflows without executing them."""

import argparse
import hashlib
import hmac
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
from html.parser import HTMLParser
from pathlib import Path


CONFIG_FILE_ENV = "ARCHERY_CONFIG_FILE"
DEFAULT_CONFIG = Path.home() / ".config" / "archery-sql-skills" / "config.json"
CONFIG_SECTIONS = ("query", "submit", "review", "execute")
WORKFLOW_TYPE_SQL_REVIEW = 2
PENDING_STATUS = "workflow_manreviewing"
APPROVED_STATUS = "workflow_review_pass"
REJECTED_STATUS = "workflow_abort"
MAX_REMARK_CHARS = 1000

# Archery renamed the pass log entry from 审批通过 to 审核通过 in v1.9.0
# (WorkflowAction.PASS.label in common/utils/const.py). Accept both labels so one
# client verifies the audit log on every supported release.
APPROVAL_LOG_LABELS = ("审核通过", "审批通过")
REJECTION_LOG_LABEL = "审批不通过"

APPROVAL_SECTION_HEADING = "审批流"
VERSION_PATTERN = re.compile(r"\(v(\d+\.\d+\.\d+)\)")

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

# Column labels of the "其他信息" summary table. Resolving cells through the table
# header keeps one parser working across template revisions: Archery v1.8.0 renders
# 12 cells with the approval chain inline, v1.14.0 renders 10 cells and moves the
# approval chain above the table.
SUMMARY_LABELS = {
    "发起人": "submitter",
    "提交人": "submitter",
    "申请人": "submitter",
    "目标实例": "instance",
    "实例": "instance",
    "数据库": "database",
    "库": "database",
    "发起时间": "create_time",
    "创建时间": "create_time",
    "可执行时间范围": "execution_window",
    "执行时间范围": "execution_window",
    "结束时间": "finish_time",
    "备份": "backup",
    "当前状态": "status_display",
    "状态": "status_display",
    "组": "group",
    "资源组": "group",
    "类型": "syntax_type",
    "SQL类型": "syntax_type",
    "审批流": "approval_flow",
    "当前审批人": "current_approval",
}

# Fallback for deployments whose summary table has no <thead>, keyed by cell count.
POSITIONAL_LAYOUTS = {
    12: (
        "submitter",
        "approval_flow",
        "current_approval",
        "instance",
        "database",
        "create_time",
        "execution_window",
        "finish_time",
        "backup",
        "status_display",
        "group",
        "syntax_type",
    ),
    10: (
        "submitter",
        "instance",
        "database",
        "create_time",
        "execution_window",
        "finish_time",
        "backup",
        "status_display",
        "group",
        "syntax_type",
    ),
}

# The target instance and database decide which rows a workflow may touch, so a
# page that does not expose them must fail closed instead of guessing.
REQUIRED_SUMMARY_FIELDS = ("instance", "database")

SUMMARY_OUTPUT_FIELDS = (
    "submitter",
    "instance",
    "database",
    "create_time",
    "execution_window",
    "finish_time",
    "backup",
    "status_display",
    "group",
    "syntax_type",
)


class ReviewError(RuntimeError):
    pass


class ReviewOutcomeUnknown(ReviewError):
    pass


class _LoginPageParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.csrf_token = None

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "input" and attrs.get("name") == "csrfmiddlewaretoken":
            self.csrf_token = attrs.get("value")


class _WorkflowDetailParser(HTMLParser):
    """Read the workflow detail page without depending on a fixed cell count."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.workflow_id = None
        self.sql = None
        self.title_parts = []
        self.status_parts = []
        self.display_parts = []
        self.headers = []
        self.cells = []
        self.summary_headers = []
        self.flow_parts = []
        self.current_group_parts = []
        self.current_reviewer_parts = []
        self.can_review = False
        self.is_submitter = False
        self._title_seen = False
        self._in_heading = False
        self._heading_parts = []
        self._capture_flow = False
        self._in_thead = False
        self._in_header = False
        self._header_parts = []
        self._in_summary_row = False
        self._in_cell = False
        self._cell_parts = []
        self._in_status = False
        self._in_display = False
        self._in_current_node = False
        self._in_current_reviewers = False

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        element_id = attrs.get("id")
        classes = (attrs.get("class") or "").split()

        if tag == "h4" and "modal-title" not in classes:
            # Every content section starts with an <h4>, so this also ends the approval
            # block. Modal headings (base.html renders three before the content block)
            # must not be mistaken for the workflow title.
            self._capture_flow = False
            self._in_heading = True
            self._heading_parts = []
            return

        if tag == "input":
            if element_id == "editSqlContent":
                self.sql = attrs.get("value", "")
            elif attrs.get("name") == "workflow_id" and attrs.get("value"):
                self.workflow_id = attrs["value"]

        if element_id == "btnPass":
            self.can_review = True
        if element_id == "btnSubmitOtherCluster":
            self.is_submitter = True

        if tag == "thead":
            self._in_thead = True
        elif tag == "th" and self._in_thead:
            self._in_header = True
            self._header_parts = []
        elif tag == "tr" and "success" in classes:
            self._in_summary_row = True
            # Freeze the headings seen so far: the summary table is the only table above
            # this row, while detail.html renders another <thead> (操作信息) later that
            # must not be able to unmap the summary columns.
            self.summary_headers = list(self.headers)
        elif tag == "td" and self._in_summary_row:
            self._in_cell = True
            self._cell_parts = []

        if element_id == "workflow_detail_status":
            self._in_status = True
        if element_id == "workflow_detail_disaply":
            self._in_display = True

        if self._capture_flow:
            if tag == "u" and "text-danger" in classes:
                self._in_current_node = True
            elif self._in_current_node and tag == "span" and "text-primary" in classes:
                self._in_current_reviewers = True

    def handle_data(self, data):
        if self._in_heading:
            self._heading_parts.append(data)
        if self._in_header:
            self._header_parts.append(data)
        if self._in_cell:
            self._cell_parts.append(data)
        if self._in_status:
            self.status_parts.append(data)
        if self._in_display:
            self.display_parts.append(data)
        if self._capture_flow:
            self.flow_parts.append(data)
            if self._in_current_reviewers:
                self.current_reviewer_parts.append(data)
            elif self._in_current_node:
                self.current_group_parts.append(data)

    def handle_endtag(self, tag):
        if tag == "h4" and self._in_heading:
            self._in_heading = False
            heading = _clean_text("".join(self._heading_parts))
            self._heading_parts = []
            if not self._title_seen:
                self._title_seen = True
                self.title_parts.append(heading)
            elif heading == APPROVAL_SECTION_HEADING:
                self._capture_flow = True
        elif tag == "th" and self._in_header:
            self._in_header = False
            self.headers.append(_clean_text("".join(self._header_parts)))
            self._header_parts = []
        elif tag == "thead":
            self._in_thead = False
        elif tag == "td" and self._in_cell:
            self.cells.append(_clean_text("".join(self._cell_parts)))
            self._in_cell = False
            self._cell_parts = []
        elif tag == "tr" and self._in_summary_row:
            self._in_summary_row = False
        elif tag == "span" and self._in_current_reviewers:
            self._in_current_reviewers = False
        elif tag == "span" and self._in_status:
            self._in_status = False
        elif tag == "b" and self._in_display:
            self._in_display = False
        elif tag == "u" and self._in_current_node:
            self._in_current_node = False

    def result(self, expected_workflow_id):
        if self.workflow_id is not None and normalize_workflow_id(
            self.workflow_id
        ) != normalize_workflow_id(expected_workflow_id):
            raise ReviewError("Workflow detail page did not contain the expected workflow ID")
        if self.sql is None:
            raise ReviewError("Workflow detail page did not expose the reviewed SQL")
        status = _clean_text("".join(self.status_parts))
        if not status:
            raise ReviewError("Workflow detail page did not expose the workflow status")
        summary = _summary_fields(self.summary_headers or self.headers, self.cells)
        missing = [
            name for name in REQUIRED_SUMMARY_FIELDS if not summary.get(name)
        ]
        if missing:
            raise ReviewError(
                "Workflow detail page did not contain the expected summary fields: "
                "{}".format(", ".join(missing))
            )
        result = {name: summary.get(name, "") for name in SUMMARY_OUTPUT_FIELDS}
        result.update(
            {
                "workflow_id": int(expected_workflow_id),
                "title": _clean_text("".join(self.title_parts)),
                "sql": self.sql,
                "status": status,
                "status_display": _clean_text("".join(self.display_parts))
                or result["status_display"],
                "approval_flow": summary.get("approval_flow")
                or _clean_text("".join(self.flow_parts)),
                "current_approval": summary.get("current_approval")
                or _current_approval("".join(self.current_group_parts)),
                "current_reviewers": _clean_text("".join(self.current_reviewer_parts))
                or None,
                "can_review": self.can_review,
                "is_submitter": self.is_submitter,
            }
        )
        if result["current_approval"] in ("", "None"):
            result["current_approval"] = None
        return result


def _summary_fields(headers, cells):
    """Resolve summary cells through the table header, falling back to cell count."""
    layout = POSITIONAL_LAYOUTS.get(len(cells), ())
    fields = dict(zip(layout, cells))
    if headers and len(headers) == len(cells):
        mapped = {}
        for label, value in zip(headers, cells):
            key = SUMMARY_LABELS.get(_clean_text(label))
            if key and key not in mapped:
                mapped[key] = value
        if all(mapped.get(name) for name in REQUIRED_SUMMARY_FIELDS):
            fields = mapped
    return fields


def _current_approval(group_text):
    """Return the group name of the current approval node.

    v1.14.0 renders the chain as ``<u class="text-danger">group(<span>reviewers</span>)</u>``,
    so the group name is the text before the opening parenthesis.
    """
    return _clean_text(group_text).split("(")[0].strip()


def _clean_text(value):
    return re.sub(r"\s+", " ", value).strip()


def _compact_html(body):
    text = re.sub(r"<script\b[^>]*>.*?</script>", " ", body, flags=re.I | re.S)
    text = re.sub(r"<style\b[^>]*>.*?</style>", " ", text, flags=re.I | re.S)
    text = re.sub(r"<[^>]+>", " ", text)
    text = re.sub(r"\s+", " ", html.unescape(text)).strip()
    return text[:800] or "empty response"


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
        raise ReviewError(TWO_FACTOR_MESSAGE)


def _verified_ssl_context():
    default_paths = ssl.get_default_verify_paths()
    if default_paths.cafile:
        return ssl.create_default_context()
    for path in (os.environ.get("SSL_CERT_FILE"), "/etc/ssl/cert.pem"):
        if path and Path(path).is_file():
            return ssl.create_default_context(cafile=path)
    return ssl.create_default_context()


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


def credentials(config):
    username_name = config["username_env"]
    password_name = config["password_env"]
    username = environment_value(username_name)
    password = environment_value(password_name)
    missing = [
        name
        for name, value in ((username_name, username), (password_name, password))
        if not value
    ]
    if missing:
        raise ReviewError(
            "Missing required environment variable(s): {}".format(", ".join(missing))
        )
    return username, password


def load_config(path):
    try:
        with Path(path).open(encoding="utf-8") as handle:
            raw_config = json.load(handle)
    except (OSError, json.JSONDecodeError) as error:
        raise ReviewError("Unable to load config {}: {}".format(path, error)) from None
    if not isinstance(raw_config, dict):
        raise ReviewError("Config root must be a JSON object")
    if any(key in raw_config for key in CONFIG_SECTIONS):
        config = raw_config.get("review")
        if not isinstance(config, dict):
            raise ReviewError("Shared config is missing object section: review")
        config = dict(config)
        config.setdefault("base_url", raw_config.get("base_url"))
    else:
        config = raw_config
    for key in ("base_url", "username_env", "password_env"):
        if not config.get(key):
            raise ReviewError("Config is missing required field: {}".format(key))
    for key in ("default_limit", "max_limit"):
        if config.get(key) is None:
            raise ReviewError("Config is missing required field: {}".format(key))
    return config


def validate_pagination(config, limit, offset):
    if limit < 1 or limit > int(config["max_limit"]):
        raise ReviewError(
            "List limit must be between 1 and {}".format(config["max_limit"])
        )
    if offset < 0:
        raise ReviewError("List offset must not be negative")
    return limit, offset


def validate_remark(remark):
    value = (remark or "").strip()
    if not value:
        raise ReviewError("A nonempty review remark is required")
    if len(value) > MAX_REMARK_CHARS:
        raise ReviewError(
            "Review remark exceeds the {} character limit".format(MAX_REMARK_CHARS)
        )
    return value


def normalize_workflow_id(value):
    try:
        workflow_id = int(value)
    except (TypeError, ValueError):
        raise ReviewError("Workflow ID must be a positive integer") from None
    if workflow_id < 1:
        raise ReviewError("Workflow ID must be a positive integer")
    return workflow_id


def workflow_fingerprint(detail):
    protected = {
        key: detail.get(key)
        for key in (
            "workflow_id",
            "title",
            "instance",
            "database",
            "group",
            "status",
            "current_approval",
            "sql",
            "review_rows",
        )
    }
    canonical = json.dumps(
        protected, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class ArcheryReviewClient:
    # Filled in by login() from the authenticated page footer.
    server_version = None

    def __init__(self, base_url, username, password, timeout=30):
        self.base_url = base_url.rstrip("/")
        self.username = username
        self.password = password
        self.timeout = timeout
        self.cookies = http.cookiejar.CookieJar()
        self.csrf_token = None
        self.server_version = None
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(self.cookies),
            urllib.request.HTTPSHandler(context=_verified_ssl_context()),
        )

    def _cookie(self, name):
        for cookie in self.cookies:
            if cookie.name == name:
                return cookie.value
        return None

    def _request(self, path, method="GET", fields=None, mutation=False):
        url = urllib.parse.urljoin(self.base_url + "/", path.lstrip("/"))
        data = None
        headers = {"Accept": "application/json, text/html;q=0.9"}
        if fields is not None:
            data = urllib.parse.urlencode(fields, doseq=True).encode("utf-8")
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        if method != "GET" and self.csrf_token:
            headers["X-CSRFToken"] = self.csrf_token
            headers["Referer"] = self.base_url + "/"
        request = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with self.opener.open(request, timeout=self.timeout) as response:
                return (
                    response.status,
                    response.geturl(),
                    response.read().decode("utf-8", errors="replace"),
                )
        except urllib.error.HTTPError as error:
            body = error.read().decode("utf-8", errors="replace")
            message = "Archery returned HTTP {} for {}: {}".format(
                error.code, urllib.parse.urlparse(url).path, _compact_html(body)
            )
            if error.code == 403:
                message += (
                    "; Archery requires the sql.sql_review permission for the review "
                    "endpoints and rejects a missing or stale CSRF token with the same "
                    "status"
                )
            if mutation and error.code >= 500:
                raise ReviewOutcomeUnknown(
                    message + "; review outcome is unknown, do not retry automatically"
                ) from None
            raise ReviewError(message) from None
        except (urllib.error.URLError, TimeoutError) as error:
            reason = getattr(error, "reason", error)
            if mutation:
                raise ReviewOutcomeUnknown(
                    "Archery review request failed after dispatch: {}; outcome is unknown, "
                    "do not retry automatically; inspect the workflow state and log".format(reason)
                ) from None
            raise ReviewError("Unable to reach Archery: {}".format(reason)) from None

    @staticmethod
    def _json(body, action):
        try:
            return json.loads(body)
        except json.JSONDecodeError:
            raise ReviewError(
                "Archery returned non-JSON data during {}: {}".format(
                    action, _compact_html(body)
                )
            ) from None

    def login(self):
        _, final_url, body = self._request("/login/")
        if urllib.parse.urlparse(final_url).path not in ("/login", "/login/"):
            raise ReviewError("Unexpected login page redirect: {}".format(final_url))
        parser = _LoginPageParser()
        parser.feed(body)
        self.csrf_token = self._cookie("csrftoken") or parser.csrf_token
        if not self.csrf_token:
            raise ReviewError("Archery login page did not provide a CSRF token")
        _, _, body = self._request(
            "/authenticate/",
            method="POST",
            fields={"username": self.username, "password": self.password},
        )
        result = self._json(body, "login")
        if result.get("status") != 0:
            raise ReviewError(
                "Archery login failed: {}".format(result.get("msg", "unknown error"))
            )
        reject_two_factor_challenge(result)
        if not self._cookie("sessionid"):
            raise ReviewError(NO_SESSION_MESSAGE)
        self.csrf_token = self._cookie("csrftoken") or self.csrf_token
        _, final_url, body = self._request("/workflow/")
        if urllib.parse.urlparse(final_url).path not in ("/workflow", "/workflow/"):
            raise ReviewError("Archery review page is unavailable after login")
        if 'id="audit-list"' not in body:
            raise ReviewError("Authenticated account does not have the review page available")
        self.server_version = detect_version(body)

    def pending(self, limit, offset, search=""):
        _, _, body = self._request(
            "/workflow/list/",
            method="POST",
            fields={
                "limit": str(limit),
                "offset": str(offset),
                "workflow_type": str(WORKFLOW_TYPE_SQL_REVIEW),
                "search": search,
            },
        )
        result = self._json(body, "pending review discovery")
        rows = result.get("rows")
        if not isinstance(rows, list) or not isinstance(result.get("total"), int):
            raise ReviewError("Archery returned an invalid pending review list")
        resolved = []
        errors = []
        for row in rows:
            item = dict(row)
            audit_id = item.get("audit_id")
            try:
                if audit_id is None:
                    raise ReviewError("pending item has no audit_id")
                _, final_url, _ = self._request("/workflow/{}/".format(audit_id))
                match = re.fullmatch(
                    r"/detail/(\d+)/?", urllib.parse.urlparse(final_url).path
                )
                if not match:
                    raise ReviewError("pending item did not resolve to an SQL workflow")
                item["workflow_id"] = int(match.group(1))
                resolved.append(item)
            except ReviewError as error:
                errors.append({"audit_id": audit_id, "error": str(error)})
        return {
            "total": result["total"],
            "rows": resolved,
            "partial": bool(errors),
            "errors": errors,
        }

    def _review_rows(self, workflow_id):
        query = urllib.parse.urlencode({"workflow_id": str(workflow_id)})
        _, _, body = self._request("/sqlworkflow/detail_content/?" + query)
        result = self._json(body, "workflow review detail")
        rows = result.get("rows")
        if not isinstance(rows, list):
            raise ReviewError("Archery returned invalid workflow review rows")
        return rows

    def _status(self, workflow_id):
        _, _, body = self._request(
            "/getWorkflowStatus/",
            method="POST",
            fields={"workflow_id": str(workflow_id)},
        )
        result = self._json(body, "workflow status")
        status = result.get("status")
        if not isinstance(status, str) or not status:
            raise ReviewError("Archery returned an invalid workflow status")
        return status

    def _logs(self, workflow_id):
        _, _, body = self._request(
            "/workflow/log/",
            method="POST",
            fields={
                "workflow_id": str(workflow_id),
                "workflow_type": str(WORKFLOW_TYPE_SQL_REVIEW),
            },
        )
        result = self._json(body, "workflow log")
        rows = result.get("rows")
        if not isinstance(rows, list):
            raise ReviewError("Archery returned invalid workflow logs")
        return rows

    def inspect_workflow(self, workflow_id):
        workflow_id = normalize_workflow_id(workflow_id)
        _, final_url, body = self._request("/detail/{}/".format(workflow_id))
        if urllib.parse.urlparse(final_url).path.rstrip("/") != "/detail/{}".format(
            workflow_id
        ):
            raise ReviewError("Workflow detail is unavailable or not visible to this account")
        parser = _WorkflowDetailParser()
        parser.feed(body)
        detail = parser.result(workflow_id)
        detail["review_rows"] = self._review_rows(workflow_id)
        detail["logs"] = self._logs(workflow_id)
        server_status = self._status(workflow_id)
        if detail["status"] != server_status:
            raise ReviewError("Workflow status is inconsistent across Archery responses")
        levels = []
        affected_rows = 0
        for row in detail["review_rows"]:
            try:
                levels.append(int(row.get("errlevel") or 0))
            except (TypeError, ValueError):
                raise ReviewError("Workflow review contains an invalid error level") from None
            try:
                affected_rows += int(row.get("affected_rows") or 0)
            except (TypeError, ValueError):
                raise ReviewError("Workflow review contains an invalid affected row count") from None
        detail["warning_count"] = sum(level == 1 for level in levels)
        detail["error_count"] = sum(level >= 2 for level in levels)
        detail["affected_rows"] = affected_rows
        detail["fingerprint"] = workflow_fingerprint(detail)
        return detail

    def _preflight(
        self, workflow_id, remark, confirmed_fingerprint, allow_review_errors=False
    ):
        remark = validate_remark(remark)
        detail = self.inspect_workflow(workflow_id)
        if detail["status"] != PENDING_STATUS:
            raise ReviewError("Workflow is not pending review")
        if detail["is_submitter"]:
            raise ReviewError("Reviewing your own workflow is not allowed")
        if not detail["can_review"]:
            raise ReviewError("Authenticated account is not the current reviewer")
        if detail["error_count"] and not allow_review_errors:
            raise ReviewError("Workflow review contains errors and cannot be reviewed here")
        if not confirmed_fingerprint or not hmac.compare_digest(
            confirmed_fingerprint, detail["fingerprint"]
        ):
            raise ReviewError("Confirmed workflow fingerprint does not match current details")
        return detail, remark

    @staticmethod
    def _latest_log(detail):
        return detail["logs"][0] if detail["logs"] else None

    @staticmethod
    def _verify_log(detail, operation, remark):
        """Verify the newest audit log entry, accepting every label an Archery release writes."""
        latest = ArcheryReviewClient._latest_log(detail)
        expected = (operation,) if isinstance(operation, str) else tuple(operation)
        if not latest or latest.get("operation_type_desc") not in expected:
            raise ReviewError(
                "Archery did not record the expected review operation; expected log "
                "labels {} and received {!r}".format(
                    " or ".join(expected),
                    (latest or {}).get("operation_type_desc"),
                )
            )
        if remark not in str(latest.get("operation_info", "")):
            raise ReviewError("Archery review log does not contain the confirmed remark")
        return latest

    def approve(self, workflow_id, remark, confirmed_fingerprint):
        before, remark = self._preflight(workflow_id, remark, confirmed_fingerprint)
        _, final_url, body = self._request(
            "/passed/",
            method="POST",
            fields={"workflow_id": str(workflow_id), "audit_remark": remark},
            mutation=True,
        )
        expected_path = "/detail/{}".format(int(workflow_id))
        if urllib.parse.urlparse(final_url).path.rstrip("/") != expected_path:
            raise ReviewError("Archery approval failed: {}".format(_compact_html(body)))
        after = self.inspect_workflow(workflow_id)
        latest = self._verify_log(after, APPROVAL_LOG_LABELS, remark)
        if after["status"] == APPROVED_STATUS:
            progress = "final_approved"
        elif after["status"] == PENDING_STATUS:
            progress = "advanced_to_next_reviewer"
        else:
            raise ReviewError(
                "Archery recorded approval but returned unexpected status: {}".format(
                    after["status"]
                )
            )
        return {
            "ok": True,
            "action": "approve",
            "workflow_id": int(workflow_id),
            "previous_fingerprint": before["fingerprint"],
            "status": after["status"],
            "current_approval": after["current_approval"],
            "review_progress": progress,
            "latest_log": latest,
            "url": urllib.parse.urljoin(self.base_url + "/", expected_path.lstrip("/")) + "/",
        }

    def reject(self, workflow_id, remark, confirmed_fingerprint):
        before, remark = self._preflight(
            workflow_id, remark, confirmed_fingerprint, allow_review_errors=True
        )
        _, final_url, body = self._request(
            "/cancel/",
            method="POST",
            fields={"workflow_id": str(workflow_id), "cancel_remark": remark},
            mutation=True,
        )
        expected_path = "/detail/{}".format(int(workflow_id))
        if urllib.parse.urlparse(final_url).path.rstrip("/") != expected_path:
            raise ReviewError("Archery rejection failed: {}".format(_compact_html(body)))
        after = self.inspect_workflow(workflow_id)
        latest = self._verify_log(after, REJECTION_LOG_LABEL, remark)
        if after["status"] != REJECTED_STATUS:
            raise ReviewError(
                "Archery recorded rejection but returned unexpected status: {}".format(
                    after["status"]
                )
            )
        return {
            "ok": True,
            "action": "reject",
            "workflow_id": int(workflow_id),
            "previous_fingerprint": before["fingerprint"],
            "status": after["status"],
            "current_approval": after["current_approval"],
            "review_progress": "rejected",
            "latest_log": latest,
            "url": urllib.parse.urljoin(self.base_url + "/", expected_path.lstrip("/")) + "/",
        }


def parser():
    result = argparse.ArgumentParser(description=__doc__)
    result.add_argument(
        "--config", default=environment_value(CONFIG_FILE_ENV) or str(DEFAULT_CONFIG)
    )
    result.add_argument("--timeout", type=int, default=30)
    commands = result.add_subparsers(dest="command", required=True)
    pending = commands.add_parser("list", help="List SQL workflows pending this reviewer")
    pending.add_argument("--limit", type=int)
    pending.add_argument("--offset", type=int, default=0)
    pending.add_argument("--search", default="")
    show = commands.add_parser("show", help="Inspect one SQL workflow before review")
    show.add_argument("--workflow-id", type=int, required=True)
    for name in ("approve", "reject"):
        decision = commands.add_parser(name, help="{} one pending SQL workflow".format(name.title()))
        decision.add_argument("--workflow-id", type=int, required=True)
        decision.add_argument("--remark", required=True)
        decision.add_argument("--confirmed-fingerprint", required=True)
    return result


def run(args):
    config = load_config(args.config)
    username, password = credentials(config)
    client = ArcheryReviewClient(
        config["base_url"], username, password, timeout=args.timeout
    )
    client.login()
    if args.command == "list":
        limit, offset = validate_pagination(
            config,
            args.limit if args.limit is not None else int(config["default_limit"]),
            args.offset,
        )
        return {
            "ok": True,
            "action": "list",
            "archery_version": client.server_version,
            "limit": limit,
            "offset": offset,
            **client.pending(limit=limit, offset=offset, search=args.search),
        }
    if args.command == "show":
        return {
            "ok": True,
            "action": "show",
            "archery_version": client.server_version,
            **client.inspect_workflow(args.workflow_id),
        }
    if args.command == "approve":
        return client.approve(args.workflow_id, args.remark, args.confirmed_fingerprint)
    return client.reject(args.workflow_id, args.remark, args.confirmed_fingerprint)


def main(argv=None):
    try:
        result = run(parser().parse_args(argv))
    except ReviewOutcomeUnknown as error:
        print(
            json.dumps(
                {"ok": False, "outcome_unknown": True, "error": str(error)},
                ensure_ascii=False,
            ),
            file=sys.stderr,
        )
        return 3
    except ReviewError as error:
        print(json.dumps({"ok": False, "error": str(error)}, ensure_ascii=False), file=sys.stderr)
        return 2
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
