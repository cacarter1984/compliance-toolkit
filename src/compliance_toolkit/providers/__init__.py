from __future__ import annotations

import os

from .base import ComplianceProvider

__all__ = ["ComplianceProvider", "get_provider"]


def get_provider(name: str | None = None) -> ComplianceProvider:
    """Resolve a provider by name, falling back to $CTK_PROVIDER."""
    resolved = (name or os.environ.get("CTK_PROVIDER", "")).lower()
    if resolved == "vanta":
        from .vanta import VantaProvider

        return VantaProvider.from_env()
    if resolved == "drata":
        from .drata import DrataProvider

        return DrataProvider.from_env()
    raise SystemExit(
        f"Unknown provider {resolved!r}: pass --provider or set CTK_PROVIDER to 'vanta' or 'drata'."
    )
