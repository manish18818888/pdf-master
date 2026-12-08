# PDF Master — Supabase Access Key Backend & Admin Guide

## Architecture

1. **PostgreSQL (`supabase/migrations/001_access_keys.sql`)**
   - `public.access_keys` stores Key ID, SHA-256 `key_hash` (never plain text), `key_prefix`, `status` (`active` / `inactive` / `revoked`), `expires_at`, `created_at`, `max_devices`, and `device_activations` (`jsonb`).
   - `public.access_key_audit_log` records verification attempts and admin actions.
   - Row Level Security (RLS) is enabled and **all privileges are revoked from `anon` and `authenticated`**.

2. **Edge Function (`supabase/functions/verify-access-key/index.ts`)**
   - Runs on Supabase Edge Functions using `SUPABASE_SERVICE_ROLE_KEY` (server-side secret only).
   - Verifies incoming keys, checks `status`, `expires_at`, and `max_devices`, records device activation info, and returns structured error codes (`invalid`, `expired`, `revoked`, `inactive`, `device_limit`).

3. **Admin CLI (`supabase/admin/manage_keys.py`)**
   - Runs strictly on the administrator's machine using `SUPABASE_URL`, `SUPABASE_SERVICE_ROLE_KEY`, and optional `ACCESS_KEY_PEPPER`.
   - Never embedded in or shipped with the desktop app.

## Setup Steps

### 1. Apply the SQL Migration
Run `supabase/migrations/001_access_keys.sql` in your Supabase project's **SQL Editor** or via the Supabase CLI:
```bash
supabase db push
```

### 2. Deploy the Edge Function
```bash
# Optional but recommended: set a strong random pepper secret
supabase secrets set ACCESS_KEY_PEPPER="$(openssl rand -hex 32)"

# Deploy the verification function
supabase functions deploy verify-access-key --no-verify-jwt
```
*(If you keep JWT verification enabled on the Edge Function, pass your public Supabase `anon` key via `PDF_MASTER_SUPABASE_ANON_KEY`; never use `service_role` in the desktop app.)*

### 3. Create & Manage Access Keys (Admin Only)
```bash
export SUPABASE_URL="https://itippwrvsxdxqxhgdtlx.supabase.co"
export SUPABASE_SERVICE_ROLE_KEY="<your-service-role-key>"
export ACCESS_KEY_PEPPER="<same-pepper-as-edge-function>"

# Create a single-device key valid for 365 days (1 key = 1 device)
python3 supabase/admin/manage_keys.py create --label "User 1" --expires-days 365 --max-devices 1

# List all keys
python3 supabase/admin/manage_keys.py list

# Deactivate / Reactivate / Revoke
python3 supabase/admin/manage_keys.py deactivate <key-id>
python3 supabase/admin/manage_keys.py activate <key-id>
python3 supabase/admin/manage_keys.py revoke <key-id>
```

### 4. Configure & Build PDF Master
Set the public Edge Function URL (at build time or runtime):
```bash
export PDF_MASTER_VERIFY_URL="https://itippwrvsxdxqxhgdtlx.supabase.co/functions/v1/hyper-function"
# Optional if JWT verification is enabled on the function:
# export PDF_MASTER_SUPABASE_ANON_KEY="<your-public-anon-key>"

cargo build --release -p pdfcraft
```
