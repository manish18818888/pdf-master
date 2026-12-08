-- PDF Master Access Key System — Supabase PostgreSQL Schema & RLS
--
-- Security model:
--   * Plain-text access keys are NEVER stored in the database; only SHA-256
--     hashes (optionally peppered with ACCESS_KEY_PEPPER) are stored in `key_hash`.
--   * Row Level Security (RLS) is enabled and ALL privileges are revoked from
--     `anon` and `authenticated`. Neither desktop clients nor unauthenticated
--     users can read or mutate these tables directly.
--   * Only the Supabase Edge Function (`verify-access-key`) and the admin CLI
--     using the server-side `service_role` key may access these tables.

CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE TABLE IF NOT EXISTS public.access_keys (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    key_hash text NOT NULL UNIQUE,
    key_prefix text NOT NULL,
    label text,
    status text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'inactive', 'revoked')),
    expires_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    max_devices integer NOT NULL DEFAULT 1 CHECK (max_devices >= 1),
    device_activations jsonb NOT NULL DEFAULT '[]'::jsonb,
    last_verified_at timestamptz
);

CREATE INDEX IF NOT EXISTS idx_access_keys_key_hash ON public.access_keys (key_hash);
CREATE INDEX IF NOT EXISTS idx_access_keys_status ON public.access_keys (status);

CREATE TABLE IF NOT EXISTS public.access_key_audit_log (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    key_id uuid REFERENCES public.access_keys(id) ON DELETE SET NULL,
    action text NOT NULL,
    device_id text,
    details jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_access_key_audit_key_id ON public.access_key_audit_log (key_id);
CREATE INDEX IF NOT EXISTS idx_access_key_audit_created_at ON public.access_key_audit_log (created_at DESC);

-- Automatically maintain `updated_at` on `access_keys`.
CREATE OR REPLACE FUNCTION public.set_access_keys_updated_at()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
BEGIN
    NEW.updated_at = now();
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_access_keys_updated_at ON public.access_keys;
CREATE TRIGGER trg_access_keys_updated_at
    BEFORE UPDATE ON public.access_keys
    FOR EACH ROW
    EXECUTE FUNCTION public.set_access_keys_updated_at();

-- Enable Row Level Security and deny all direct client access.
ALTER TABLE public.access_keys ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.access_key_audit_log ENABLE ROW LEVEL SECURITY;

REVOKE ALL ON TABLE public.access_keys FROM PUBLIC, anon, authenticated;
REVOKE ALL ON TABLE public.access_key_audit_log FROM PUBLIC, anon, authenticated;

GRANT ALL ON TABLE public.access_keys TO service_role;
GRANT ALL ON TABLE public.access_key_audit_log TO service_role;
