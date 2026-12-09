"""HTTP client for legacy or durable-session isolated execution broker."""
from __future__ import annotations

import json
import os
import secrets
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen


class BrokerError(RuntimeError):
    def __init__(self, code: str, status: int | None = None):
        super().__init__(code)
        self.code = code
        self.status = status


class BrokerClient:
    def __init__(self, base_url: str, timeout: float = 15.0, client_secret: str | None = None):
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        secret_path = os.environ.get("DS_BROKER_CLIENT_SECRET_FILE")
        self.client_secret = client_secret
        if self.client_secret is None and secret_path:
            self.client_secret = Path(secret_path).read_text(encoding="utf-8").strip()
        self.sessions: dict[str, dict[str, str]] = {}

    def _call(self, path: str, value: dict, *, token: str | None = None, request_id: str | None = None,
              client_auth: bool = False) -> dict:
        headers = {"Content-Type": "application/json"}
        if token is not None:
            headers["Authorization"] = "Bearer " + token
        if request_id is not None:
            headers["X-Request-ID"] = request_id
        if client_auth:
            if self.client_secret is None:
                raise BrokerError("BROKER_CLIENT_SECRET_UNAVAILABLE")
            headers["X-Broker-Client-Secret"] = self.client_secret
        request = Request(
            self.base_url + path, data=json.dumps(value).encode("utf-8"),
            headers=headers, method="POST",
        )
        try:
            with urlopen(request, timeout=self.timeout) as response:
                return json.loads(response.read().decode("utf-8"))
        except HTTPError as exc:
            payload = json.loads(exc.read().decode("utf-8"))
            raise BrokerError(payload.get("error", "HTTP_ERROR"), exc.code) from exc
        except URLError as exc:
            raise BrokerError("EXECUTION_UNAVAILABLE") from exc

    def open_session(self, incident_handle: str, *, force: bool = False) -> dict[str, str] | None:
        if self.client_secret is None:
            return None
        if not force and incident_handle in self.sessions:
            return self.sessions[incident_handle]
        value = self._call("/session", {"incident_handle": incident_handle}, client_auth=True)
        session = {"session_token": value["session_token"], "session_id": value["session_id"]}
        self.sessions[incident_handle] = session
        return session

    def _token(self, incident_handle: str) -> str | None:
        session = self.open_session(incident_handle)
        return None if session is None else session["session_token"]

    @staticmethod
    def _request_id(prefix: str) -> str:
        return prefix + "-" + secrets.token_hex(12)

    def execute_plan(self, incident_handle: str, candidate_id: str, *, request_id: str | None = None) -> dict:
        return self._call(
            "/execute-plan", {"incident_handle": incident_handle, "candidate_id": candidate_id},
            token=self._token(incident_handle), request_id=request_id or self._request_id("EXEC"),
        )

    def observe(self, incident_handle: str, *, request_id: str | None = None) -> dict:
        return self._call(
            "/observe", {"incident_handle": incident_handle}, token=self._token(incident_handle),
            request_id=request_id or self._request_id("OBS"),
        )

    def verify(self, receipts: list[dict]) -> set[str]:
        incident_handles = {row.get("incident_handle") for row in receipts}
        if len(incident_handles) != 1:
            raise BrokerError("VERIFY_RECEIPT_INCIDENT_INVENTORY_INVALID")
        incident_handle = next(iter(incident_handles))
        return set(self._call(
            "/verify", {"receipts": receipts}, token=self._token(incident_handle),
        )["verified_receipt_ids"])