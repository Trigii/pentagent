"""API-spec ingestion (OpenAPI / Swagger) → graph endpoints."""
from __future__ import annotations

from .openapi import ApiEndpoint, parse_openapi, to_observation

__all__ = ["ApiEndpoint", "parse_openapi", "to_observation"]
