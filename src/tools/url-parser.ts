export interface ParsedUrl {
  href: string;
  protocol: string;
  host: string;
  hostname: string;
  port: string;
  pathname: string;
  search: string;
  query_params: Record<string, string | string[]>;
  hash: string;
  origin: string;
  username: string;
  password: string;
}

export interface BuildUrlParams {
  protocol?: string;
  hostname: string;
  port?: string | number;
  pathname?: string;
  query_params?: Record<string, string | string[]>;
  hash?: string;
  username?: string;
  password?: string;
}

export function parseUrl(url: string): ParsedUrl {
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    throw new Error(`Invalid URL: ${url}`);
  }

  const queryParams: Record<string, string | string[]> = {};
  parsed.searchParams.forEach((value, key) => {
    const existing = queryParams[key];
    if (existing === undefined) {
      queryParams[key] = value;
    } else if (Array.isArray(existing)) {
      existing.push(value);
    } else {
      queryParams[key] = [existing, value];
    }
  });

  return {
    href: parsed.href,
    protocol: parsed.protocol,
    host: parsed.host,
    hostname: parsed.hostname,
    port: parsed.port,
    pathname: parsed.pathname,
    search: parsed.search,
    query_params: queryParams,
    hash: parsed.hash,
    origin: parsed.origin,
    username: parsed.username,
    password: parsed.password,
  };
}

export function buildUrl(params: BuildUrlParams): string {
  const {
    protocol = "https:",
    hostname,
    port,
    pathname = "/",
    query_params,
    hash,
    username,
    password,
  } = params;

  if (!hostname) {
    throw new Error("hostname is required to build a URL");
  }

  const proto = protocol.endsWith(":") ? protocol : protocol + ":";
  const url = new URL(`${proto}//${hostname}`);

  if (port !== undefined && port !== "") {
    url.port = String(port);
  }

  url.pathname = pathname;

  if (query_params) {
    for (const [key, value] of Object.entries(query_params)) {
      if (Array.isArray(value)) {
        for (const v of value) {
          url.searchParams.append(key, v);
        }
      } else {
        url.searchParams.set(key, value);
      }
    }
  }

  if (hash) {
    url.hash = hash.startsWith("#") ? hash : `#${hash}`;
  }

  if (username) url.username = username;
  if (password) url.password = password;

  return url.href;
}
