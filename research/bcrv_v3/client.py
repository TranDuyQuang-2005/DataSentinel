"""Small HTTP client for the isolated Batch 08 broker."""
from __future__ import annotations

import json
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen


class BrokerError(RuntimeError):
    def __init__(self, code: str, status: int | None = None):
        super().__init__(code)
        self.code = code
        self.status = status


class BrokerClient:
    def __init__(self, base_url: str, timeout: float = 10.0):
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout

    def _call(self, path: str, value: dict) -> dict:
        request = Request(
            self.base_url + path,
            data=json.dumps(value).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urlopen(request, timeout=self.timeout) as response:
                return json.loads(response.read().decode("utf-8"))
        except HTTPError as exc:
            payload = json.loads(exc.read().decode("utf-8"))
            raise BrokerError(payload.get("error", "HTTP_ERROR"), exc.code) from exc
        except URLError as exc:
            raise BrokerError("EXECUTION_UNAVAILABLE") from exc

    def execute_plan(self, incident_handle: str, candidate_id: str) -> dict:
        return self._call("/execute-plan", {"incident_handle": incident_handle, "candidate_id": candidate_id})

    def verify(self, receipts: list[dict]) -> set[str]:
        result = self._call("/verify", {"receipts": receipts})
        return set(result["verified_receipt_ids"])
