"""The one place the threat-intel layer touches the network.

Providers never call ``requests`` directly — they are handed an ``HttpClient`` (or,
in tests, a fake with the same ``request`` signature). That keeps the live path in a
single, mockable seam: no test ever makes a real call, and the conftest network guard
is only ever a backstop.
"""

from __future__ import annotations

from dataclasses import dataclass

import requests

_TIMEOUT = 15
_UA = {"User-Agent": "PacketIQ/1.0 (+threat-intel)"}


@dataclass
class HttpResponse:
    """A provider-friendly view of a response: status, parsed JSON (or None), text."""

    status_code: int
    json: dict | list | None
    text: str = ""

    @property
    def ok(self) -> bool:
        return 200 <= self.status_code < 300


class HttpClient:
    """A thin wrapper over ``requests`` returning ``HttpResponse``."""

    def request(self, method: str, url: str, *, headers: dict | None = None,
                params: dict | None = None, data: dict | None = None,
                timeout: int = _TIMEOUT) -> HttpResponse:
        hdrs = dict(_UA)
        if headers:
            hdrs.update(headers)
        resp = requests.request(method, url, headers=hdrs, params=params,
                                data=data, timeout=timeout)
        try:
            body = resp.json()
        except ValueError:
            body = None
        return HttpResponse(resp.status_code, body, resp.text)
