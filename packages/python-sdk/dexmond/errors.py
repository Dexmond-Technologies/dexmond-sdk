"""Shared exception types for dexmond-sdk."""

from __future__ import annotations

from typing import Any


class DexmondAPIError(Exception):
    def __init__(self, message: str, status: int = 0, payload: Any = None) -> None:
        super().__init__(message)
        self.status = status
        self.payload = payload
