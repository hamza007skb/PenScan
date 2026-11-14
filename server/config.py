"""
Server-side alias for the project-wide Settings in config.py (project
root). Kept as its own module so `from server.config import settings`
across server/routers/*.py doesn't need to change — it's now backed by
the single shared Settings instance Agents/*.py also use, instead of a
second copy of the same defaults that could drift out of sync with them.
"""
from config import settings

__all__ = ["settings"]
