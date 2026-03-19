export interface JwtDecodeResult {
  header: Record<string, unknown>;
  payload: Record<string, unknown>;
  signature_present: boolean;
  issued_at: string | null;
  expires_at: string | null;
  not_before: string | null;
  is_expired: boolean;
  time_until_expiry: string | null;
}

function base64UrlDecode(input: string): string {
  let base64 = input.replace(/-/g, "+").replace(/_/g, "/");
  const padding = base64.length % 4;
  if (padding === 2) base64 += "==";
  else if (padding === 3) base64 += "=";

  return Buffer.from(base64, "base64").toString("utf-8");
}

function formatDuration(ms: number): string {
  if (ms <= 0) return "expired";
  const seconds = Math.floor(ms / 1000);
  const minutes = Math.floor(seconds / 60);
  const hours = Math.floor(minutes / 60);
  const days = Math.floor(hours / 24);

  const parts: string[] = [];
  if (days > 0) parts.push(`${days}d`);
  if (hours % 24 > 0) parts.push(`${hours % 24}h`);
  if (minutes % 60 > 0) parts.push(`${minutes % 60}m`);
  if (seconds % 60 > 0 && days === 0) parts.push(`${seconds % 60}s`);

  return parts.join(" ") || "0s";
}

function timestampToIso(ts: unknown): string | null {
  if (typeof ts !== "number") return null;
  return new Date(ts * 1000).toISOString();
}

export function jwtDecode(token: string): JwtDecodeResult {
  const trimmed = token.trim();
  const parts = trimmed.split(".");

  if (parts.length < 2 || parts.length > 3) {
    throw new Error(
      `Invalid JWT: expected 2 or 3 parts separated by dots, got ${parts.length}`
    );
  }

  let header: Record<string, unknown>;
  let payload: Record<string, unknown>;

  try {
    header = JSON.parse(base64UrlDecode(parts[0]));
  } catch {
    throw new Error("Invalid JWT: unable to decode header");
  }

  try {
    payload = JSON.parse(base64UrlDecode(parts[1]));
  } catch {
    throw new Error("Invalid JWT: unable to decode payload");
  }

  const now = Date.now();
  const exp = typeof payload.exp === "number" ? payload.exp * 1000 : null;
  const isExpired = exp !== null ? now > exp : false;
  const timeUntilExpiry = exp !== null ? formatDuration(exp - now) : null;

  return {
    header,
    payload,
    signature_present: parts.length === 3 && parts[2].length > 0,
    issued_at: timestampToIso(payload.iat),
    expires_at: timestampToIso(payload.exp),
    not_before: timestampToIso(payload.nbf),
    is_expired: isExpired,
    time_until_expiry: timeUntilExpiry,
  };
}
