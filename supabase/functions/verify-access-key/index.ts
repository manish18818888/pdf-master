// Supabase Edge Function: verify-access-key
//
// Verifies a PDF Master access key (or re-verifies a previously activated session
// using key_id + key_hash + device_id) against public.access_keys using the
// server-side SUPABASE_SERVICE_ROLE_KEY.
//
// Environment secrets (configured via `supabase secrets set`):
//   SUPABASE_URL              (provided automatically by Supabase)
//   SUPABASE_SERVICE_ROLE_KEY (provided automatically by Supabase)
//   ACCESS_KEY_PEPPER         (optional recommended server-side pepper; must match admin CLI)

import { createClient } from "https://esm.sh/@supabase/supabase-js@2";

interface DeviceInfo {
  device_id: string;
  device_name?: string;
  os?: string;
  arch?: string;
  app_version?: string;
}

interface VerifyRequest {
  access_key?: string;
  key_id?: string;
  key_hash?: string;
  device?: DeviceInfo;
}

interface DeviceActivation {
  device_id: string;
  device_name: string;
  os: string;
  arch: string;
  app_version: string;
  first_activated_at: string;
  last_verified_at: string;
}

const CORS_HEADERS = {
  "Content-Type": "application/json",
  "Cache-Control": "no-store",
};

function jsonResponse(status: number, body: Record<string, unknown>): Response {
  return new Response(JSON.stringify(body), { status, headers: CORS_HEADERS });
}

function normalizeKey(raw: string): string {
  return raw.trim().toUpperCase();
}

async function sha256Hex(input: string): Promise<string> {
  const bytes = new TextEncoder().encode(input);
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

async function hashAccessKey(normalizedKey: string, pepper: string): Promise<string> {
  const payload = pepper.length > 0 ? `${pepper}:${normalizedKey}` : normalizedKey;
  return await sha256Hex(payload);
}

Deno.serve(async (req: Request): Promise<Response> => {
  if (req.method !== "POST") {
    return jsonResponse(405, {
      valid: false,
      code: "method_not_allowed",
      message: "Only POST requests are supported.",
    });
  }

  const supabaseUrl = Deno.env.get("SUPABASE_URL");
  const serviceRoleKey = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");
  const pepper = Deno.env.get("ACCESS_KEY_PEPPER") ?? "";

  if (!supabaseUrl || !serviceRoleKey) {
    return jsonResponse(500, {
      valid: false,
      code: "server_misconfigured",
      message: "Access key verification service is not configured.",
    });
  }

  let body: VerifyRequest;
  try {
    body = await req.json();
  } catch {
    return jsonResponse(400, {
      valid: false,
      code: "bad_request",
      message: "Invalid JSON request body.",
    });
  }

  const deviceId = body.device?.device_id?.trim() ?? "";
  if (deviceId.length < 8 || deviceId.length > 128) {
    return jsonResponse(400, {
      valid: false,
      code: "bad_request",
      message: "Missing or invalid device identifier.",
    });
  }

  const supabase = createClient(supabaseUrl, serviceRoleKey, {
    auth: { persistSession: false, autoRefreshToken: false },
  });

  // Determine lookup hash: either from a newly entered access_key, or from a
  // previously stored key_hash + key_id during silent startup re-verification.
  let lookupHash = "";
  let expectedKeyId: string | null = null;

  if (typeof body.access_key === "string" && body.access_key.trim().length > 0) {
    const normalized = normalizeKey(body.access_key);
    lookupHash = await hashAccessKey(normalized, pepper);
  } else if (
    typeof body.key_hash === "string" &&
    /^[0-9a-f]{64}$/i.test(body.key_hash.trim()) &&
    typeof body.key_id === "string" &&
    body.key_id.trim().length > 0
  ) {
    lookupHash = body.key_hash.trim().toLowerCase();
    expectedKeyId = body.key_id.trim();
  } else {
    return jsonResponse(400, {
      valid: false,
      code: "invalid",
      message: "Please enter an access key.",
    });
  }

  const { data: row, error: lookupError } = await supabase
    .from("access_keys")
    .select("id, key_hash, status, expires_at, max_devices, device_activations")
    .eq("key_hash", lookupHash)
    .maybeSingle();

  if (lookupError) {
    return jsonResponse(500, {
      valid: false,
      code: "server_error",
      message: "Could not verify access key. Please try again.",
    });
  }

  if (!row || (expectedKeyId !== null && row.id !== expectedKeyId)) {
    await supabase.from("access_key_audit_log").insert({
      action: "verify_invalid",
      device_id: deviceId,
      details: { os: body.device?.os ?? null },
    });
    return jsonResponse(401, {
      valid: false,
      code: "invalid",
      message: "Invalid access key. Please check your key and try again.",
    });
  }

  if (row.status === "revoked") {
    await supabase.from("access_key_audit_log").insert({
      key_id: row.id,
      action: "verify_revoked",
      device_id: deviceId,
    });
    return jsonResponse(403, {
      valid: false,
      code: "revoked",
      message: "This access key has been revoked.",
    });
  }

  if (row.status !== "active") {
    await supabase.from("access_key_audit_log").insert({
      key_id: row.id,
      action: "verify_inactive",
      device_id: deviceId,
    });
    return jsonResponse(403, {
      valid: false,
      code: "inactive",
      message: "This access key is currently deactivated.",
    });
  }

  const now = new Date();
  const nowIso = now.toISOString();

  if (row.expires_at && new Date(row.expires_at) <= now) {
    await supabase.from("access_key_audit_log").insert({
      key_id: row.id,
      action: "verify_expired",
      device_id: deviceId,
      details: { expires_at: row.expires_at },
    });
    return jsonResponse(403, {
      valid: false,
      code: "expired",
      message: "This access key has expired.",
    });
  }

  // Track device activation info.
  const activations: DeviceActivation[] = Array.isArray(row.device_activations)
    ? [...row.device_activations]
    : [];
  const existingIdx = activations.findIndex((d) => d.device_id === deviceId);
  const deviceName = (body.device?.device_name ?? "unknown").slice(0, 128);
  const os = (body.device?.os ?? "unknown").slice(0, 64);
  const arch = (body.device?.arch ?? "unknown").slice(0, 64);
  const appVersion = (body.device?.app_version ?? "unknown").slice(0, 64);

  if (existingIdx >= 0) {
    activations[existingIdx] = {
      ...activations[existingIdx],
      device_name: deviceName,
      os,
      arch,
      app_version: appVersion,
      last_verified_at: nowIso,
    };
  } else {
    const maxDevices = typeof row.max_devices === "number" && row.max_devices >= 1 ? row.max_devices : 1;
    if (activations.length >= maxDevices) {
      await supabase.from("access_key_audit_log").insert({
        key_id: row.id,
        action: "verify_device_limit",
        device_id: deviceId,
        details: { max_devices: maxDevices, active_devices: activations.length },
      });
      return jsonResponse(403, {
        valid: false,
        code: "device_limit",
        message: "This access key has reached its maximum number of activated devices.",
      });
    }
    activations.push({
      device_id: deviceId,
      device_name: deviceName,
      os,
      arch,
      app_version: appVersion,
      first_activated_at: nowIso,
      last_verified_at: nowIso,
    });
  }

  const { error: updateError } = await supabase
    .from("access_keys")
    .update({
      device_activations: activations,
      last_verified_at: nowIso,
    })
    .eq("id", row.id);

  if (updateError) {
    return jsonResponse(500, {
      valid: false,
      code: "server_error",
      message: "Could not record device activation. Please try again.",
    });
  }

  await supabase.from("access_key_audit_log").insert({
    key_id: row.id,
    action: "verify_success",
    device_id: deviceId,
    details: { os, arch, app_version: appVersion },
  });

  return jsonResponse(200, {
    valid: true,
    code: "active",
    key_id: row.id,
    key_hash: row.key_hash,
    status: "active",
    expires_at: row.expires_at,
    verified_at: nowIso,
  });
});
