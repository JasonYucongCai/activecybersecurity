"""HTTP client for the Kali WSL core service."""

from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request
from typing import Any


class CoreError(RuntimeError):
    """Raised when the Kali core service cannot be reached or returns an error."""


class CoreClient:
    def __init__(self, base_url: str = "http://127.0.0.1:8765", timeout: float = 10.0) -> None:
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout

    def _request(self, method: str, path: str, payload: dict[str, Any] | None = None, timeout: float | None = None) -> Any:
        url = f"{self.base_url}{path}"
        data = None
        headers = {"Accept": "application/json"}
        if payload is not None:
            data = json.dumps(payload).encode("utf-8")
            headers["Content-Type"] = "application/json"
        request = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(request, timeout=timeout or self.timeout) as response:
                body = response.read().decode("utf-8")
                return json.loads(body) if body else {}
        except urllib.error.HTTPError as exc:
            detail = ""
            try:
                detail = exc.read().decode("utf-8")
            except Exception:  # noqa: BLE001
                pass
            raise CoreError(f"HTTP {exc.code}: {detail or exc.reason}") from exc
        except urllib.error.URLError as exc:
            raise CoreError(f"Core service unreachable at {self.base_url}: {exc.reason}") from exc
        except (TimeoutError, OSError, json.JSONDecodeError) as exc:
            raise CoreError(f"Core request failed: {exc}") from exc

    def get(self, path: str, timeout: float | None = None) -> Any:
        return self._request("GET", path, timeout=timeout)

    def post(self, path: str, payload: dict[str, Any] | None = None, timeout: float | None = None) -> Any:
        return self._request("POST", path, payload=payload or {}, timeout=timeout)

    def health(self) -> dict[str, Any]:
        return self.get("/api/health", timeout=3.0)

    def status(self, refresh: bool = False) -> dict[str, Any]:
        suffix = "?refresh=1" if refresh else ""
        return self.get(f"/api/status{suffix}", timeout=30.0)

    def categories(self, refresh: bool = False) -> dict[str, Any]:
        suffix = "?refresh=1" if refresh else ""
        return self.get(f"/api/categories{suffix}", timeout=30.0)

    def tools(
        self,
        category: str | None = None,
        search: str | None = None,
        available_only: bool = False,
        refresh: bool = False,
    ) -> dict[str, Any]:
        query: dict[str, str] = {}
        if category:
            query["category"] = category
        if search:
            query["search"] = search
        if available_only:
            query["available"] = "1"
        if refresh:
            query["refresh"] = "1"
        suffix = f"?{urllib.parse.urlencode(query)}" if query else ""
        return self.get(f"/api/tools{suffix}", timeout=60.0)

    def refresh(self) -> dict[str, Any]:
        return self.post("/api/refresh", timeout=30.0)

    def start_wsl(self) -> dict[str, Any]:
        return self.post("/api/wsl/start", timeout=120.0)

    def run(self, command: str | list[str], timeout: float = 120.0) -> dict[str, Any]:
        return self.post("/api/run", {"command": command, "timeout": timeout}, timeout=timeout + 10.0)
