export interface HeaderAnalysis {
  raw_headers: Record<string, string>;
  security: SecurityAnalysis;
  caching: CachingAnalysis;
  cors: CorsAnalysis;
  cookies: CookieAnalysis[];
  server_info: {
    server: string | null;
    powered_by: string | null;
  };
}

export interface SecurityAnalysis {
  score: number;
  max_score: number;
  grade: string;
  checks: SecurityCheck[];
}

export interface SecurityCheck {
  header: string;
  present: boolean;
  value: string | null;
  recommendation: string;
}

export interface CachingAnalysis {
  cache_control: string | null;
  etag: string | null;
  last_modified: string | null;
  expires: string | null;
  age: string | null;
  pragma: string | null;
  is_cacheable: boolean;
  summary: string;
}

export interface CorsAnalysis {
  allow_origin: string | null;
  allow_methods: string | null;
  allow_headers: string | null;
  allow_credentials: string | null;
  expose_headers: string | null;
  max_age: string | null;
  is_open: boolean;
  summary: string;
}

export interface CookieAnalysis {
  raw: string;
  name: string;
  secure: boolean;
  http_only: boolean;
  same_site: string | null;
  path: string | null;
  domain: string | null;
  expires: string | null;
  max_age: string | null;
}

function get(
  headers: Record<string, string>,
  key: string
): string | null {
  const lower = key.toLowerCase();
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() === lower) return v;
  }
  return null;
}

function analyzeSecurityHeaders(
  headers: Record<string, string>
): SecurityAnalysis {
  const checks: SecurityCheck[] = [];
  let score = 0;
  const maxScore = 7;

  const securityHeaders: { header: string; name: string; recommendation: string }[] = [
    {
      header: "strict-transport-security",
      name: "Strict-Transport-Security (HSTS)",
      recommendation: "Add HSTS header with max-age of at least 31536000",
    },
    {
      header: "content-security-policy",
      name: "Content-Security-Policy (CSP)",
      recommendation: "Define a Content-Security-Policy to prevent XSS attacks",
    },
    {
      header: "x-frame-options",
      name: "X-Frame-Options",
      recommendation: "Set to DENY or SAMEORIGIN to prevent clickjacking",
    },
    {
      header: "x-content-type-options",
      name: "X-Content-Type-Options",
      recommendation: "Set to nosniff to prevent MIME type sniffing",
    },
    {
      header: "referrer-policy",
      name: "Referrer-Policy",
      recommendation: "Set to strict-origin-when-cross-origin or no-referrer",
    },
    {
      header: "permissions-policy",
      name: "Permissions-Policy",
      recommendation: "Restrict browser features with Permissions-Policy",
    },
    {
      header: "x-xss-protection",
      name: "X-XSS-Protection",
      recommendation: "Set to 1; mode=block (legacy protection for older browsers)",
    },
  ];

  for (const sh of securityHeaders) {
    const value = get(headers, sh.header);
    const present = value !== null;
    if (present) score++;

    checks.push({
      header: sh.name,
      present,
      value,
      recommendation: present ? "Present" : sh.recommendation,
    });
  }

  const pct = (score / maxScore) * 100;
  let grade: string;
  if (pct >= 85) grade = "A";
  else if (pct >= 70) grade = "B";
  else if (pct >= 50) grade = "C";
  else if (pct >= 30) grade = "D";
  else grade = "F";

  return { score, max_score: maxScore, grade, checks };
}

function analyzeCaching(headers: Record<string, string>): CachingAnalysis {
  const cacheControl = get(headers, "cache-control");
  const etag = get(headers, "etag");
  const lastModified = get(headers, "last-modified");
  const expires = get(headers, "expires");
  const age = get(headers, "age");
  const pragma = get(headers, "pragma");

  const isNoCacheOrNoStore =
    cacheControl !== null &&
    (cacheControl.includes("no-store") || cacheControl.includes("no-cache"));

  const isCacheable = !isNoCacheOrNoStore && (cacheControl !== null || etag !== null || expires !== null);

  let summary: string;
  if (isNoCacheOrNoStore) {
    summary = "Response is explicitly not cached";
  } else if (isCacheable) {
    summary = "Response appears cacheable";
  } else {
    summary = "No explicit caching directives found";
  }

  return {
    cache_control: cacheControl,
    etag,
    last_modified: lastModified,
    expires,
    age,
    pragma,
    is_cacheable: isCacheable,
    summary,
  };
}

function analyzeCors(headers: Record<string, string>): CorsAnalysis {
  const origin = get(headers, "access-control-allow-origin");
  const methods = get(headers, "access-control-allow-methods");
  const allowHeaders = get(headers, "access-control-allow-headers");
  const credentials = get(headers, "access-control-allow-credentials");
  const expose = get(headers, "access-control-expose-headers");
  const maxAge = get(headers, "access-control-max-age");

  const isOpen = origin === "*";

  let summary: string;
  if (origin === null) {
    summary = "No CORS headers present";
  } else if (isOpen && credentials === "true") {
    summary = "WARNING: Open CORS with credentials allowed is a security risk";
  } else if (isOpen) {
    summary = "CORS is open to all origins";
  } else {
    summary = `CORS restricted to origin: ${origin}`;
  }

  return {
    allow_origin: origin,
    allow_methods: methods,
    allow_headers: allowHeaders,
    allow_credentials: credentials,
    expose_headers: expose,
    max_age: maxAge,
    is_open: isOpen,
    summary,
  };
}

function analyzeCookies(headers: Record<string, string>): CookieAnalysis[] {
  const cookies: CookieAnalysis[] = [];

  for (const [key, value] of Object.entries(headers)) {
    if (key.toLowerCase() !== "set-cookie") continue;

    const parts = value.split(";").map((p) => p.trim());
    const nameValue = parts[0];
    const eqIndex = nameValue.indexOf("=");
    const name = eqIndex >= 0 ? nameValue.slice(0, eqIndex) : nameValue;

    const flags = parts.slice(1).map((p) => p.toLowerCase());
    const getFlag = (prefix: string): string | null => {
      const f = flags.find((fl) => fl.startsWith(prefix));
      if (!f) return null;
      const idx = f.indexOf("=");
      return idx >= 0 ? f.slice(idx + 1).trim() : "";
    };

    cookies.push({
      raw: value,
      name,
      secure: flags.some((f) => f === "secure"),
      http_only: flags.some((f) => f === "httponly"),
      same_site: getFlag("samesite"),
      path: getFlag("path"),
      domain: getFlag("domain"),
      expires: getFlag("expires"),
      max_age: getFlag("max-age"),
    });
  }

  return cookies;
}

export function analyzeHeaders(
  headers: Record<string, string>
): HeaderAnalysis {
  if (!headers || Object.keys(headers).length === 0) {
    throw new Error("Provide a non-empty headers object to analyze");
  }

  return {
    raw_headers: headers,
    security: analyzeSecurityHeaders(headers),
    caching: analyzeCaching(headers),
    cors: analyzeCors(headers),
    cookies: analyzeCookies(headers),
    server_info: {
      server: get(headers, "server"),
      powered_by: get(headers, "x-powered-by"),
    },
  };
}
