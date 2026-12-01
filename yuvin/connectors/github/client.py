"""GitHub real connector for Yuvin and closed-loop proof slices.

The connector intentionally exposes executor methods and independent
source-of-truth reader methods as separate surfaces. Readers query GitHub
fresh; they never receive or trust executor response objects.
"""
from __future__ import annotations

import json
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable, Mapping


GITHUB_API_VERSION = "2026-03-10"
GITHUB_ACCEPT = "application/vnd.github+json"
EFFECT_MARKER_PREFIX = "yuvin-effect:"


class GitHubAPIError(RuntimeError):
    def __init__(self, status: int, message: str, *, payload: Mapping[str, Any] | None = None) -> None:
        super().__init__(f"GitHub API error {status}: {message}")
        self.status = int(status)
        self.payload = dict(payload or {})


@dataclass(frozen=True)
class GitHubObservation:
    found: bool
    id: str = ""
    number: int = 0
    node_id: str = ""
    state: str = ""
    tag: str = ""
    html_url: str = ""
    effect_token: str = ""
    observed_at: str = ""
    raw: Mapping[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return dict(self.__dict__)


Transport = Callable[[str, str, Mapping[str, str], bytes | None, float], tuple[int, Mapping[str, str], bytes]]


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def effect_marker(effect_token: str) -> str:
    return f"{EFFECT_MARKER_PREFIX} {str(effect_token or '').strip()}"


def body_with_effect_marker(body: str, effect_token: str) -> str:
    marker = effect_marker(effect_token)
    text = str(body or "").rstrip()
    if marker in text:
        return text
    return f"{text}\n\n<!-- {marker} -->\n"


class GitHubConnector:
    def __init__(
        self,
        *,
        token: str,
        repo: str,
        base_url: str = "https://api.github.com",
        api_version: str = GITHUB_API_VERSION,
        timeout_seconds: float = 30.0,
        transport: Transport | None = None,
    ) -> None:
        if "/" not in str(repo or ""):
            raise ValueError("repo must be owner/name")
        owner, name = str(repo).split("/", 1)
        self.owner = owner.strip()
        self.repo = name.strip()
        self.token = str(token or "").strip()
        self.base_url = str(base_url or "https://api.github.com").rstrip("/")
        self.api_version = str(api_version or GITHUB_API_VERSION)
        self.timeout_seconds = float(timeout_seconds)
        self._transport = transport
        self.last_response_headers: dict[str, str] = {}

    @property
    def repo_full_name(self) -> str:
        return f"{self.owner}/{self.repo}"

    def _headers(self) -> dict[str, str]:
        return {
            "Accept": GITHUB_ACCEPT,
            "Authorization": f"Bearer {self.token}",
            "X-GitHub-Api-Version": self.api_version,
            "User-Agent": "yuvin-governance-github",
            "Content-Type": "application/json",
        }

    def _request(
        self,
        method: str,
        path: str,
        *,
        body: Mapping[str, Any] | None = None,
        query: Mapping[str, Any] | None = None,
        allow_404: bool = False,
        expected_empty: bool = False,
    ) -> Any:
        params = ""
        if query:
            params = "?" + urllib.parse.urlencode({str(k): str(v) for k, v in query.items() if v is not None})
        url = f"{self.base_url}{path}{params}"
        payload = json.dumps(dict(body or {})).encode("utf-8") if body is not None else None
        headers = self._headers()
        if self._transport is not None:
            status, _response_headers, data = self._transport(method.upper(), url, headers, payload, self.timeout_seconds)
            self.last_response_headers = {str(key): str(value) for key, value in dict(_response_headers or {}).items()}
            if status == 404 and allow_404:
                return None
            if status >= 400:
                parsed = _json_bytes(data)
                raise GitHubAPIError(status, str(parsed.get("message") or data.decode("utf-8", "replace")), payload=parsed)
            return {} if expected_empty or not data else _json_bytes(data)

        req = urllib.request.Request(url, data=payload, headers=headers, method=method.upper())
        try:
            with urllib.request.urlopen(req, timeout=self.timeout_seconds) as response:
                self.last_response_headers = {str(key): str(value) for key, value in response.headers.items()}
                data = response.read()
                return {} if expected_empty or not data else _json_bytes(data)
        except urllib.error.HTTPError as exc:
            data = exc.read()
            self.last_response_headers = {str(key): str(value) for key, value in exc.headers.items()}
            if exc.code == 404 and allow_404:
                return None
            parsed = _json_bytes(data)
            raise GitHubAPIError(exc.code, str(parsed.get("message") or data.decode("utf-8", "replace")), payload=parsed) from exc

    # Executor surface
    def create_issue(self, *, title: str, body: str, effect_token: str) -> dict[str, Any]:
        payload = self._request(
            "POST",
            f"/repos/{self.owner}/{self.repo}/issues",
            body={"title": title, "body": body_with_effect_marker(body, effect_token)},
        )
        return {
            "execution_status": "accepted",
            "accepted_write": True,
            "commit_token": str(payload.get("node_id") or payload.get("id") or payload.get("number") or ""),
            "github_issue_number": int(payload.get("number") or 0),
            "github_issue_id": str(payload.get("id") or ""),
            "github_node_id": str(payload.get("node_id") or ""),
            "html_url": str(payload.get("html_url") or ""),
            "effect_token": effect_token,
        }

    def read_repository(self) -> dict[str, Any] | None:
        payload = self._request("GET", f"/repos/{self.owner}/{self.repo}", allow_404=True)
        if payload is None:
            return None
        return {
            "id": str(payload.get("id") or ""),
            "node_id": str(payload.get("node_id") or ""),
            "full_name": str(payload.get("full_name") or self.repo_full_name),
            "private": bool(payload.get("private")),
            "archived": bool(payload.get("archived")),
            "disabled": bool(payload.get("disabled")),
            "raw": payload,
        }


    def close_issue(
        self,
        number: int,
        *,
        expected_node_id: str = "",
        closure_reason: str = "completed",
    ) -> dict[str, Any]:
        issue_number = int(number)
        node_id = str(expected_node_id or "").strip()
        reason = str(closure_reason or "").strip()
        if reason not in {"completed", "not_planned"}:
            raise ValueError("github_connector.closure_reason_invalid")
        if node_id:
            before = self.read_issue(issue_number)
            if not before.found:
                raise ValueError("github_connector.issue_not_found")
            if before.node_id != node_id:
                raise ValueError("github_connector.issue_node_identity_mismatch")
            if before.state != "open":
                raise ValueError("github_connector.issue_not_open")
        payload = self._request(
            "PATCH",
            f"/repos/{self.owner}/{self.repo}/issues/{issue_number}",
            body={"state": "closed", "state_reason": reason},
        )
        source_number = int(payload.get("number") or issue_number)
        source_node_id = str(payload.get("node_id") or node_id)
        state = str(payload.get("state") or "")
        if source_number != issue_number:
            raise ValueError("github_connector.issue_identity_mismatch")
        if node_id and source_node_id != node_id:
            raise ValueError("github_connector.issue_node_identity_mismatch")
        if state != "closed":
            raise ValueError("github_connector.close_state_mismatch")
        return {
            "execution_status": "accepted",
            "accepted_write": True,
            "github_issue_number": issue_number,
            "github_node_id": source_node_id,
            "state": state,
            "state_reason": str(payload.get("state_reason") or reason),
        }


    # Independent source-of-truth reader surface
    def search_issues_by_effect_token(self, effect_token: str) -> list[GitHubObservation]:
        marker = effect_marker(effect_token)
        query = f'repo:{self.repo_full_name} is:issue "{marker}" in:body'
        payload = self._request("GET", "/search/issues", query={"q": query})
        observations: list[GitHubObservation] = []
        for item in list((payload or {}).get("items") or []):
            number = int(item.get("number") or 0)
            issue = self.read_issue(number) if number else GitHubObservation(found=True, raw=item)
            if issue.found and issue.effect_token == effect_token:
                observations.append(issue)
        if observations:
            return observations
        observations.extend(self._scan_recent_issues_by_effect_token(effect_token))
        return observations

    def _scan_recent_issues_by_effect_token(self, effect_token: str) -> list[GitHubObservation]:
        payload = self._request(
            "GET",
            f"/repos/{self.owner}/{self.repo}/issues",
            query={
                "state": "all",
                "per_page": 100,
                "sort": "created",
                "direction": "desc",
            },
        )
        if isinstance(payload, Mapping):
            items = payload.get("value") if "value" in payload else payload.get("items")
        else:
            items = payload
        observations: list[GitHubObservation] = []
        for item in list(items or []):
            if not isinstance(item, Mapping):
                continue
            if item.get("pull_request"):
                continue
            observed = _observation_from_issue_payload(item)
            if observed.found and observed.effect_token == effect_token:
                observations.append(observed)
        return observations

    def read_issue_by_effect_token(self, effect_token: str) -> GitHubObservation:
        matches = self.search_issues_by_effect_token(effect_token)
        if not matches:
            return GitHubObservation(found=False, effect_token=effect_token, observed_at=_now_iso())
        return matches[0]

    def read_issue(self, number: int) -> GitHubObservation:
        payload = self._request("GET", f"/repos/{self.owner}/{self.repo}/issues/{int(number)}", allow_404=True)
        if payload is None:
            return GitHubObservation(found=False, number=int(number), observed_at=_now_iso())
        token = _extract_effect_token(str(payload.get("body") or ""))
        return GitHubObservation(
            found=True,
            id=str(payload.get("id") or ""),
            number=int(payload.get("number") or number),
            node_id=str(payload.get("node_id") or ""),
            state=str(payload.get("state") or ""),
            html_url=str(payload.get("html_url") or ""),
            effect_token=token,
            observed_at=_now_iso(),
            raw=payload,
        )


    def wait_issue_by_effect_token(self, effect_token: str, *, timeout_seconds: float = 20.0, poll_seconds: float = 1.0) -> tuple[GitHubObservation, int]:
        start = time.monotonic()
        attempts = 0
        while True:
            attempts += 1
            observation = self.read_issue_by_effect_token(effect_token)
            if observation.found:
                return observation, int((time.monotonic() - start) * 1000)
            if time.monotonic() - start >= timeout_seconds:
                return observation, int((time.monotonic() - start) * 1000)
            time.sleep(max(0.1, float(poll_seconds)))


def _json_bytes(data: bytes) -> dict[str, Any]:
    if not data:
        return {}
    decoded = json.loads(data.decode("utf-8"))
    return dict(decoded) if isinstance(decoded, Mapping) else {"value": decoded}


def _extract_effect_token(body: str) -> str:
    marker = EFFECT_MARKER_PREFIX
    for line in str(body or "").splitlines():
        if marker in line:
            after = line.split(marker, 1)[1]
            return after.replace("-->", "").strip()
    return ""


def _observation_from_issue_payload(payload: Mapping[str, Any]) -> GitHubObservation:
    token = _extract_effect_token(str(payload.get("body") or ""))
    return GitHubObservation(
        found=True,
        id=str(payload.get("id") or ""),
        number=int(payload.get("number") or 0),
        node_id=str(payload.get("node_id") or ""),
        state=str(payload.get("state") or ""),
        html_url=str(payload.get("html_url") or ""),
        effect_token=token,
        observed_at=_now_iso(),
        raw=payload,
    )


__all__ = [
    "EFFECT_MARKER_PREFIX",
    "GITHUB_ACCEPT",
    "GITHUB_API_VERSION",
    "GitHubAPIError",
    "GitHubConnector",
    "GitHubObservation",
    "body_with_effect_marker",
    "effect_marker",
]
