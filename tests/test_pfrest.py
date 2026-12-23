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


def _make_gateway(client: _RecordingClient) -> PFSenseRestClient:
    return PFSenseRestClient(
        base_url="https://fw.local",
        api_key="token",
        api_secret="",
        verify_ssl=False,
        apply_changes=True,
        client=client,
    )


def test_update_alias_does_not_apply_changes_twice() -> None:
    client = _RecordingClient()
    gateway = _make_gateway(client)

    gateway._update_alias({"id": "alias-1"}, addresses=["198.51.100.10"])

    assert len(client.calls) == 1
    method, url, _params, _json = client.calls[0]
    assert (method, url) == ("PATCH", "/api/v2/firewall/alias")


def test_update_alias_sends_apply_in_json_body() -> None:
    """La API v2 de pfSense lee los parámetros de control (apply) del body,
    según el content-type; no admite mezclar body JSON y query string."""
    client = _RecordingClient()
    gateway = _make_gateway(client)

    gateway._update_alias({"id": "alias-1"}, addresses=["198.51.100.10"])

    method, url, params, json_body = client.calls[0]
    assert (method, url) == ("PATCH", "/api/v2/firewall/alias")
    assert json_body == {
        "id": "alias-1",
        "address": ["198.51.100.10"],
        "detail": ["Mimosa"],
        "apply": True,
    }
    assert not params


def test_create_alias_sends_apply_in_json_body() -> None:
    client = _RecordingClient()
    gateway = _make_gateway(client)

    created = gateway._ensure_alias_exists(
        "mimosa_test", "host", "Mimosa test", addresses=["198.51.100.10"]
    )

    assert created is True
    post_calls = [call for call in client.calls if call[0] == "POST"]
    assert len(post_calls) == 1
    _method, url, params, json_body = post_calls[0]
    assert url == "/api/v2/firewall/alias"
    assert json_body["apply"] is True
    assert not params


def test_update_alias_without_apply_changes_omits_apply() -> None:
    client = _RecordingClient()
    gateway = PFSenseRestClient(
        base_url="https://fw.local",
        api_key="token",
        api_secret="",
        verify_ssl=False,
        apply_changes=False,
        client=client,
    )

    gateway._update_alias({"id": "alias-1"}, addresses=["198.51.100.10"])

    _method, _url, params, json_body = client.calls[0]
    assert "apply" not in (json_body or {})
    assert "apply" not in (params or {})
