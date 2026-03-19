export interface HttpRequestParams {
  method: string;
  url: string;
  headers?: Record<string, string>;
  body?: string;
  timeout?: number;
  follow_redirects?: boolean;
  auth?: {
    type: "basic" | "bearer";
    username?: string;
    password?: string;
    token?: string;
  };
}

export interface HttpRequestResult {
  status: number;
  status_text: string;
  headers: Record<string, string>;
  body: string;
  timing: {
    start_ms: number;
    end_ms: number;
    duration_ms: number;
  };
  redirected: boolean;
  final_url: string;
}

export async function httpRequest(
  params: HttpRequestParams
): Promise<HttpRequestResult> {
  const {
    method,
    url,
    headers = {},
    body,
    timeout = 30000,
    follow_redirects = true,
    auth,
  } = params;

  const upperMethod = method.toUpperCase();
  const validMethods = ["GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"];
  if (!validMethods.includes(upperMethod)) {
    throw new Error(
      `Invalid HTTP method: ${method}. Supported: ${validMethods.join(", ")}`
    );
  }

  try {
    new URL(url);
  } catch {
    throw new Error(`Invalid URL: ${url}`);
  }

  const requestHeaders: Record<string, string> = { ...headers };

  if (auth) {
    if (auth.type === "basic" && auth.username && auth.password) {
      const encoded = Buffer.from(
        `${auth.username}:${auth.password}`
      ).toString("base64");
      requestHeaders["Authorization"] = `Basic ${encoded}`;
    } else if (auth.type === "bearer" && auth.token) {
      requestHeaders["Authorization"] = `Bearer ${auth.token}`;
    }
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeout);

  const startMs = Date.now();

  try {
    const response = await fetch(url, {
      method: upperMethod,
      headers: requestHeaders,
      body:
        upperMethod !== "GET" && upperMethod !== "HEAD" ? body : undefined,
      signal: controller.signal,
      redirect: follow_redirects ? "follow" : "manual",
    });

    const responseBody = await response.text();
    const endMs = Date.now();

    const responseHeaders: Record<string, string> = {};
    response.headers.forEach((value, key) => {
      responseHeaders[key] = value;
    });

    return {
      status: response.status,
      status_text: response.statusText,
      headers: responseHeaders,
      body:
        responseBody.length > 50000
          ? responseBody.slice(0, 50000) + "\n...[truncated]"
          : responseBody,
      timing: {
        start_ms: startMs,
        end_ms: endMs,
        duration_ms: endMs - startMs,
      },
      redirected: response.redirected,
      final_url: response.url,
    };
  } finally {
    clearTimeout(timer);
  }
}
