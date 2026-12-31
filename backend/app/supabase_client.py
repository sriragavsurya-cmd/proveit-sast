"""ProveIt-SAST Supabase Client Integration."""

from typing import Any

import structlog
from app.config import settings

from supabase import Client, create_client

logger = structlog.get_logger("supabase")


class SupabaseClient:
    """Supabase client wrapper for ProveIt-SAST."""

    def __init__(self):
        self._client: Client | None = None
        self._admin_client: Client | None = None

    @property
    def client(self) -> Client:
        """Get the Supabase client (anon key, subject to RLS)."""
        if self._client is None:
            if not settings.supabase_url or not settings.supabase_anon_key:
                logger.warning(
                    "supabase_not_configured",
                    message="Supabase URL or anon key not set",
                )
                raise RuntimeError(
                    "Supabase not configured: set SUPABASE_URL and SUPABASE_ANON_KEY"
                )
            self._client = create_client(
                settings.supabase_url, settings.supabase_anon_key
            )
        return self._client

    @property
    def admin_client(self) -> Client:
        """Get the Supabase admin client (service role key, bypasses RLS)."""
        if self._admin_client is None:
            if not settings.supabase_url or not settings.supabase_service_role_key:
                logger.warning(
                    "supabase_admin_not_configured",
                    message="Supabase service role key not set",
                )
                raise RuntimeError(
                    "Supabase admin not configured: set SUPABASE_SERVICE_ROLE_KEY"
                )
            self._admin_client = create_client(
                settings.supabase_url, settings.supabase_service_role_key
            )
        return self._admin_client

    async def get_user(self, token: str) -> dict[str, Any] | None:
        """Get user from Supabase auth using a JWT token."""
        try:
            response = self.client.auth.get_user(token)
            return response.user.model_dump() if response.user else None
        except Exception as _e:  # noqa: BLE001 — Supabase auth failures return None
            return None

    async def is_configured(self) -> bool:
        """Check if Supabase is configured."""
        return bool(settings.supabase_url and settings.supabase_anon_key)


# Singleton instance
supabase = SupabaseClient()


def get_supabase() -> SupabaseClient:
    """Get the Supabase client instance."""
    return supabase
