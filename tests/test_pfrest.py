from __future__ import annotations

import httpx

from mimosa.core.pfrest import PFSenseRestClient


class _RecordingClient:
    def __init__(self) -> None:
        self.calls: list[tuple[str, str, dict | None, dict | None]] = []

    def request(
        self,
        method: str,
        url: str,
        *,
        params: dict | None = None,
        json: dict | None = None,
    ) -> httpx.Response:
        self.calls.append((method, url, params, json))
        return httpx.Response(
            200,
            json={"data": []},
            request=httpx.Request(method, f"https://fw.local{url}"),
        )


def test_update_alias_does_not_apply_changes_twice() -> None:
    client = _RecordingClient()
    gateway = PFSenseRestClient(
        base_url="https://fw.local",
        api_key="token",
        api_secret="",
        verify_ssl=False,
        apply_changes=True,
        client=client,
    )

    gateway._update_alias({"id": "alias-1"}, addresses=["198.51.100.10"])

    assert client.calls == [
        (
            "PATCH",
            "/api/v2/firewall/alias",
            {"id": "alias-1", "apply": "true"},
            {
                "id": "alias-1",
                "address": ["198.51.100.10"],
                "detail": ["Mimosa"],
            },
        )
    ]
