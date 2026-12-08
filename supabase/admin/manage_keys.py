#!/usr/bin/env python3
"""
PDF Master — Secure Access Key Admin CLI

Manages access keys in Supabase PostgreSQL using the server-side
SUPABASE_SERVICE_ROLE_KEY. Plain-text access keys are generated locally,
hashed with SHA-256 (with optional ACCESS_KEY_PEPPER), and NEVER stored in
the database.

Required environment variables:
  SUPABASE_URL              e.g. https://<project-ref>.supabase.co
  SUPABASE_SERVICE_ROLE_KEY Supabase service_role key (KEEP SECRET!)

Optional environment variables:
  ACCESS_KEY_PEPPER         Must match the Edge Function's ACCESS_KEY_PEPPER

Examples:
  python3 supabase/admin/manage_keys.py create --label "Alice" --expires-days 365 --max-devices 2
  python3 supabase/admin/manage_keys.py list
  python3 supabase/admin/manage_keys.py inspect <key-id>
  python3 supabase/admin/manage_keys.py deactivate <key-id>
  python3 supabase/admin/manage_keys.py activate <key-id>
  python3 supabase/admin/manage_keys.py revoke <key-id>
"""

import argparse
import datetime
import hashlib
import json
import os
import secrets
import sys
import urllib.error
import urllib.parse
import urllib.request

def require_env(name: str) -> str:
    value = os.environ.get(name, "").strip()
    if not value:
        print(f"error: environment variable {name} is required", file=sys.stderr)
        sys.exit(2)
    return value


def generate_access_key() -> str:
    groups = [secrets.token_hex(2).upper() for _ in range(4)]
    return "BOSS-" + "-".join(groups)


def hash_access_key(raw_key: str, pepper: str) -> str:
    normalized = raw_key.strip().upper()
    payload = f"{pepper}:{normalized}" if pepper else normalized
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def supabase_request(method: str, path: str, body=None, prefer: str | None = None):
    base_url = require_env("SUPABASE_URL").rstrip("/")
    service_key = require_env("SUPABASE_SERVICE_ROLE_KEY")
    url = f"{base_url}/rest/v1/{path.lstrip('/')}"
    data = json.dumps(body).encode("utf-8") if body is not None else None
    headers = {
        "apikey": service_key,
        "Authorization": f"Bearer {service_key}",
        "Content-Type": "application/json",
    }
    if prefer:
        headers["Prefer"] = prefer
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            raw = resp.read().decode("utf-8")
            return json.loads(raw) if raw else None
    except urllib.error.HTTPError as err:
        detail = err.read().decode("utf-8", errors="replace")
        print(f"error: Supabase HTTP {err.code}: {detail}", file=sys.stderr)
        sys.exit(1)
    except urllib.error.URLError as err:
        print(f"error: network failure: {err.reason}", file=sys.stderr)
        sys.exit(1)


def log_audit(key_id: str, action: str, details: dict | None = None) -> None:
    supabase_request(
        "POST",
        "access_key_audit_log",
        body={
            "key_id": key_id,
            "action": action,
            "details": details or {},
        },
    )


def cmd_create(args: argparse.Namespace) -> None:
    pepper = os.environ.get("ACCESS_KEY_PEPPER", "")
    plain_key = generate_access_key()
    key_hash = hash_access_key(plain_key, pepper)
    key_prefix = plain_key[:9]  # e.g. PDFM-XXXX

    expires_at = None
    if args.expires_days is not None:
        dt = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=args.expires_days)
        expires_at = dt.isoformat()
    elif args.expires_at:
        # Validate ISO-8601 timestamp
        datetime.datetime.fromisoformat(args.expires_at.replace("Z", "+00:00"))
        expires_at = args.expires_at

    rows = supabase_request(
        "POST",
        "access_keys",
        body={
            "key_hash": key_hash,
            "key_prefix": key_prefix,
            "label": args.label,
            "status": "active",
            "expires_at": expires_at,
            "max_devices": args.max_devices,
        },
        prefer="return=representation",
    )
    row = rows[0]
    log_audit(row["id"], "admin_create", {"label": args.label, "expires_at": expires_at, "max_devices": args.max_devices})

    print("Access key created successfully.")
    print("IMPORTANT: Save this plain-text key now. It is NOT stored in the database and cannot be recovered.")
    print()
    print(f"  Access Key : {plain_key}")
    print(f"  Key ID     : {row['id']}")
    print(f"  Prefix     : {row['key_prefix']}")
    print(f"  Status     : {row['status']}")
    print(f"  Expires At : {row['expires_at'] or 'Never'}")
    print(f"  Max Devices: {row['max_devices']}")
    if row.get("label"):
        print(f"  Label      : {row['label']}")


def cmd_list(_args: argparse.Namespace) -> None:
    rows = supabase_request(
        "GET",
        "access_keys?select=id,key_prefix,label,status,expires_at,max_devices,device_activations,created_at,last_verified_at&order=created_at.desc",
    )
    if not rows:
        print("No access keys found.")
        return
    header = f"{'KEY ID':36}  {'PREFIX':9}  {'STATUS':8}  {'DEVICES':7}  {'EXPIRES AT':24}  {'LABEL'}"
    print(header)
    print("-" * len(header))
    for r in rows:
        devices = len(r.get("device_activations") or [])
        max_dev = r.get("max_devices", 1)
        exp = (r.get("expires_at") or "never")[:24]
        label = r.get("label") or ""
        print(f"{r['id']:36}  {r['key_prefix']:9}  {r['status']:8}  {devices}/{max_dev:<5}  {exp:24}  {label}")


def cmd_inspect(args: argparse.Namespace) -> None:
    key_id = urllib.parse.quote(args.key_id, safe="")
    rows = supabase_request("GET", f"access_keys?id=eq.{key_id}&select=*")
    if not rows:
        print(f"error: key {args.key_id} not found", file=sys.stderr)
        sys.exit(1)
    print(json.dumps(rows[0], indent=2))


def cmd_set_status(key_id: str, new_status: str, audit_action: str) -> None:
    encoded = urllib.parse.quote(key_id, safe="")
    rows = supabase_request(
        "PATCH",
        f"access_keys?id=eq.{encoded}",
        body={"status": new_status},
        prefer="return=representation",
    )
    if not rows:
        print(f"error: key {key_id} not found", file=sys.stderr)
        sys.exit(1)
    log_audit(key_id, audit_action, {"status": new_status})
    print(f"Updated key {key_id} -> status={new_status}")


def main() -> None:
    parser = argparse.ArgumentParser(description="PDF Master Access Key Admin CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    p_create = sub.add_parser("create", help="Generate and store a new hashed access key")
    p_create.add_argument("--label", default=None, help="Optional label/note for the key")
    p_create.add_argument("--expires-days", type=int, default=None, help="Expire N days from now")
    p_create.add_argument("--expires-at", default=None, help="Explicit ISO-8601 UTC expiration timestamp")
    p_create.add_argument("--max-devices", type=int, default=1, help="Max activated devices (default: 1)")
    p_create.set_defaults(func=cmd_create)

    p_list = sub.add_parser("list", help="List all access keys")
    p_list.set_defaults(func=cmd_list)

    p_inspect = sub.add_parser("inspect", help="Inspect full details and device activations for a key")
    p_inspect.add_argument("key_id", help="UUID of the key")
    p_inspect.set_defaults(func=cmd_inspect)

    p_act = sub.add_parser("activate", help="Set a key's status to active")
    p_act.add_argument("key_id", help="UUID of the key")
    p_act.set_defaults(func=lambda a: cmd_set_status(a.key_id, "active", "admin_activate"))

    p_deact = sub.add_parser("deactivate", help="Set a key's status to inactive")
    p_deact.add_argument("key_id", help="UUID of the key")
    p_deact.set_defaults(func=lambda a: cmd_set_status(a.key_id, "inactive", "admin_deactivate"))

    p_rev = sub.add_parser("revoke", help="Permanently revoke a key")
    p_rev.add_argument("key_id", help="UUID of the key")
    p_rev.set_defaults(func=lambda a: cmd_set_status(a.key_id, "revoked", "admin_revoke"))

    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
