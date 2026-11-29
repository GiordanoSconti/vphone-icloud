"""Shared mint request schema (TCP today; vsock later)."""

from __future__ import annotations

import json
from typing import Any


def mint_request(fresh: bool = True) -> bytes:
    return json.dumps({"op": "mint", "fresh": bool(fresh)}).encode()


def parse_mint_response(raw: bytes) -> dict[str, Any]:
    data = json.loads(raw.decode())
    if not isinstance(data, dict):
        raise ValueError("mint response is not an object")
    return data
