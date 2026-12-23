"""
Postgres-backed operational state: engagements, users, the allowlist, and
deployed targets — what used to be scripts/engagements.json,
scripts/users.json, scripts/allowlist.json, and scripts/deployed_targets.json.

Deliberately NOT the audit trail (History/*.json) or generated reports —
those stay plain, append-only files on purpose (FR08-05's tamper-evident
design; converting them to mutable DB rows would work against that, not
improve it). This is only the "current state / config" side of the app.

A synchronous SQLAlchemy engine, not an async one, on purpose: every
module that reads/writes this data (engagements.py, auth.py,
Agents/deploy.py, server/routers/allowlist.py) has existing synchronous
function signatures that the rest of the app already calls as-is — this
file only replaces what's INSIDE their load/save helpers (json.load/dump
-> a SQL query), so nothing else in the codebase has to change at all.

First call to get_engine() creates the four tables if they don't exist
yet (idempotent — safe to call on every backend startup) and, the very
first time, migrates in whatever the four JSON files already had, so
existing engagements/users/allowlist entries/deployed targets aren't lost
when this lands on a machine that was still running on the old files.
"""
import datetime
import json
import os
from typing import Optional

from sqlalchemy import (
    JSON, Boolean, Column, Integer, MetaData, String, Table, create_engine, select, text,
)
from sqlalchemy.dialects.postgresql import insert as pg_insert

from config import settings

metadata = MetaData()

users_table = Table(
    "users", metadata,
    Column("username", String, primary_key=True),
    Column("password_hash", String, nullable=False),
    Column("role", String, nullable=False, default="user"),
    Column("created_at", String, nullable=True),
    Column("github_token", String, nullable=True),
    Column("github_username", String, nullable=True),
)

engagements_table = Table(
    "engagements", metadata,
    Column("id", String, primary_key=True),
    Column("name", String, nullable=True),
    Column("description", String, nullable=True),
    Column("target_environment", String, nullable=True),
    Column("allowed_hosts", JSON, nullable=False, default=list),
    Column("allowed_cidrs", JSON, nullable=False, default=list),
    Column("enabled_modules", JSON, nullable=False, default=list),
    Column("created_at", String, nullable=True),
    Column("status", String, nullable=True),
    Column("is_active", Boolean, nullable=False, default=False),
)

allowlist_table = Table(
    "allowlist_entries", metadata,
    Column("binary", String, primary_key=True),
    Column("allowed_flags", JSON, nullable=False, default=list),
    Column("max_args", Integer, nullable=False, default=16),
)

deployed_targets_table = Table(
    "deployed_targets", metadata,
    Column("slug", String, primary_key=True),
    Column("repo_url", String, nullable=True),
    Column("branch", String, nullable=True),
    Column("hostname", String, nullable=True),
    Column("port", Integer, nullable=True),
    Column("container_name", String, nullable=True),
    Column("build_method", String, nullable=True),
    Column("env", JSON, nullable=False, default=dict),
    Column("status", String, nullable=True),
    Column("created_at", String, nullable=True),
    Column("error", String, nullable=True),
)

_engine = None
_JSON_PATHS = {
    "users": lambda: os.getenv("USERS_PATH", "scripts/users.json"),
    "engagements": lambda: settings.ENGAGEMENTS_PATH,
    "allowlist": lambda: settings.ALLOWLIST_PATH,
    "deployed_targets": lambda: "scripts/deployed_targets.json",
}


def get_engine():
    global _engine
    if _engine is not None:
        return _engine
    _engine = create_engine(settings.DATABASE_URL, pool_pre_ping=True)
    metadata.create_all(_engine)
    _migrate_from_json_once()
    return _engine


def _table_is_empty(conn, table: Table) -> bool:
    return conn.execute(select(table.c[list(table.c.keys())[0]]).limit(1)).first() is None


def _migrate_from_json_once() -> None:
    """One-time, idempotent: only inserts into a table that's currently
    empty, so this never overwrites rows a user has already created in
    Postgres, and running it again (every backend restart calls
    get_engine()) after the first successful migration is a no-op."""
    with _engine.begin() as conn:
        if _table_is_empty(conn, users_table):
            path = _JSON_PATHS["users"]()
            if os.path.isfile(path):
                with open(path) as f:
                    users = json.load(f)
                rows = [
                    {"username": u, "password_hash": r["password_hash"], "role": r.get("role", "admin"),
                     "created_at": r.get("created_at"), "github_token": r.get("github_token"),
                     "github_username": r.get("github_username")}
                    for u, r in users.items()
                ]
                if rows:
                    conn.execute(users_table.insert(), rows)
                    print(f"[db] migrated {len(rows)} user(s) from {path} into Postgres.")

        if _table_is_empty(conn, engagements_table):
            path = _JSON_PATHS["engagements"]()
            if os.path.isfile(path):
                with open(path) as f:
                    data = json.load(f)
                active_id = data.get("active_id")
                rows = [
                    {"id": eid, "name": e.get("name"), "description": e.get("description"),
                     "target_environment": e.get("target_environment"),
                     "allowed_hosts": e.get("allowed_hosts", []), "allowed_cidrs": e.get("allowed_cidrs", []),
                     "enabled_modules": e.get("enabled_modules", []), "created_at": e.get("created_at"),
                     "status": e.get("status"), "is_active": (eid == active_id)}
                    for eid, e in data.get("engagements", {}).items()
                ]
                if rows:
                    conn.execute(engagements_table.insert(), rows)
                    print(f"[db] migrated {len(rows)} engagement(s) from {path} into Postgres.")

        if _table_is_empty(conn, allowlist_table):
            path = _JSON_PATHS["allowlist"]()
            if os.path.isfile(path):
                with open(path) as f:
                    data = json.load(f)
                rows = [
                    {"binary": k, "allowed_flags": v.get("allowed_flags", []), "max_args": v.get("max_args", 16)}
                    for k, v in data.items()
                    if k not in ("_comment", "_tool_catalog") and isinstance(v, dict) and "allowed_flags" in v
                ]
                if rows:
                    conn.execute(allowlist_table.insert(), rows)
                    print(f"[db] migrated {len(rows)} allowlist entr(y/ies) from {path} into Postgres.")

        if _table_is_empty(conn, deployed_targets_table):
            path = _JSON_PATHS["deployed_targets"]()
            if os.path.isfile(path):
                with open(path) as f:
                    data = json.load(f)
                rows = [
                    {"slug": slug, "repo_url": t.get("repo_url"), "branch": t.get("branch"),
                     "hostname": t.get("hostname"), "port": t.get("port"),
                     "container_name": t.get("container_name"), "build_method": t.get("build_method"),
                     "env": t.get("env", {}), "status": t.get("status"),
                     "created_at": t.get("created_at"), "error": t.get("error")}
                    for slug, t in data.get("targets", {}).items()
                ]
                if rows:
                    conn.execute(deployed_targets_table.insert(), rows)
                    print(f"[db] migrated {len(rows)} deployed target(s) from {path} into Postgres.")


# --- users ---

def load_users() -> dict:
    """Same shape _load_users() in auth.py used to return from the JSON
    file: {username: {password_hash, role, created_at, github_token,
    github_username}}."""
    with get_engine().connect() as conn:
        rows = conn.execute(select(users_table)).mappings().all()
    return {
        r["username"]: {
            "password_hash": r["password_hash"], "role": r["role"], "created_at": r["created_at"],
            **({"github_token": r["github_token"]} if r["github_token"] else {}),
            **({"github_username": r["github_username"]} if r["github_username"] else {}),
        }
        for r in rows
    }


def save_users(users: dict) -> None:
    """Same shape as load_users() returns — a full replace, same contract
    _save_users() always had (every auth.py function reads-modifies-the-
    whole-dict-writes-back already, so this preserves that behaviour
    exactly rather than trying to diff it)."""
    engine = get_engine()
    with engine.begin() as conn:
        conn.execute(users_table.delete())
        if users:
            rows = [
                {"username": u, "password_hash": r["password_hash"], "role": r.get("role", "user"),
                 "created_at": r.get("created_at"), "github_token": r.get("github_token"),
                 "github_username": r.get("github_username")}
                for u, r in users.items()
            ]
            conn.execute(users_table.insert(), rows)


# --- engagements ---

def load_engagements() -> dict:
    """Same shape _load() in engagements.py used to return:
    {"engagements": {id: {...}}, "active_id": "..." | None}."""
    with get_engine().connect() as conn:
        rows = conn.execute(select(engagements_table)).mappings().all()
    active_id = next((r["id"] for r in rows if r["is_active"]), None)
    return {
        "engagements": {
            r["id"]: {
                "id": r["id"], "name": r["name"], "description": r["description"],
                "target_environment": r["target_environment"], "allowed_hosts": r["allowed_hosts"],
                "allowed_cidrs": r["allowed_cidrs"], "enabled_modules": r["enabled_modules"],
                "created_at": r["created_at"], "status": r["status"],
            }
            for r in rows
        },
        "active_id": active_id,
    }


def save_engagements(data: dict) -> None:
    """Same shape load_engagements() returns — full replace, same
    read-modify-write contract _save() always had."""
    engine = get_engine()
    active_id = data.get("active_id")
    with engine.begin() as conn:
        conn.execute(engagements_table.delete())
        rows = [
            {"id": eid, "name": e.get("name"), "description": e.get("description"),
             "target_environment": e.get("target_environment"),
             "allowed_hosts": e.get("allowed_hosts", []), "allowed_cidrs": e.get("allowed_cidrs", []),
             "enabled_modules": e.get("enabled_modules", []), "created_at": e.get("created_at"),
             "status": e.get("status"), "is_active": (eid == active_id)}
            for eid, e in data.get("engagements", {}).items()
        ]
        if rows:
            conn.execute(engagements_table.insert(), rows)


# --- allowlist ---

def load_allowlist_entries() -> dict:
    """Just the real, enforced binary entries (nmap/sqlmap/hydra/...) —
    not the _comment/_tool_catalog display metadata, which stays a plain
    Python constant in server/routers/allowlist.py since it's reference
    text, not state anything ever writes to."""
    with get_engine().connect() as conn:
        rows = conn.execute(select(allowlist_table)).mappings().all()
    return {r["binary"]: {"allowed_flags": r["allowed_flags"], "max_args": r["max_args"]} for r in rows}


def save_allowlist_entry(binary: str, allowed_flags: list, max_args: int) -> None:
    engine = get_engine()
    with engine.begin() as conn:
        stmt = pg_insert(allowlist_table).values(binary=binary, allowed_flags=allowed_flags, max_args=max_args)
        stmt = stmt.on_conflict_do_update(
            index_elements=["binary"], set_={"allowed_flags": allowed_flags, "max_args": max_args},
        )
        conn.execute(stmt)


# --- deployed targets ---

def load_deployed_targets() -> dict:
    """Same shape _load_targets() in Agents/deploy.py used to return:
    {"targets": {slug: {...}}}."""
    with get_engine().connect() as conn:
        rows = conn.execute(select(deployed_targets_table)).mappings().all()
    return {
        "targets": {
            r["slug"]: {
                "slug": r["slug"], "repo_url": r["repo_url"], "branch": r["branch"],
                "hostname": r["hostname"], "port": r["port"], "container_name": r["container_name"],
                "build_method": r["build_method"], "env": r["env"], "status": r["status"],
                "created_at": r["created_at"], "error": r["error"],
            }
            for r in rows
        },
    }


def save_deployed_targets(data: dict) -> None:
    """Same shape load_deployed_targets() returns — full replace, same
    read-modify-write contract _save_targets() always had."""
    engine = get_engine()
    with engine.begin() as conn:
        conn.execute(deployed_targets_table.delete())
        rows = [
            {"slug": slug, "repo_url": t.get("repo_url"), "branch": t.get("branch"),
             "hostname": t.get("hostname"), "port": t.get("port"),
             "container_name": t.get("container_name"), "build_method": t.get("build_method"),
             "env": t.get("env", {}), "status": t.get("status"),
             "created_at": t.get("created_at"), "error": t.get("error")}
            for slug, t in data.get("targets", {}).items()
        ]
        if rows:
            conn.execute(deployed_targets_table.insert(), rows)
