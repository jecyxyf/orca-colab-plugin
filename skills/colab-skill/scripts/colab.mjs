// skills/colab-skill/src/cli.mjs
import { readFile, stat as stat2, writeFile } from "node:fs/promises";
import { pathToFileURL } from "node:url";

// skills/colab-skill/src/auth.mjs
import { execFile } from "node:child_process";
import { promisify } from "node:util";

// src/colab-oauth.ts
import { createHash, randomBytes } from "node:crypto";
import http from "node:http";
var BUILTIN_OAUTH_CONFIG = {
  clientId: "764086051850-6qr4p6gpi6hn506pt8ejuq83di341hur.apps.googleusercontent.com",
  clientSecret: "d-FL95Q19q7MQmFpd7hHD0Ty"
};
var GOOGLE_AUTH_URI = "https://accounts.google.com/o/oauth2/v2/auth";
var GOOGLE_TOKEN_URI = "https://oauth2.googleapis.com/token";
var COLAB_CLIENT_AGENT = "colab-cli";
var BASE_COLAB_SCOPES = [
  "openid",
  "https://www.googleapis.com/auth/userinfo.profile",
  "https://www.googleapis.com/auth/userinfo.email",
  "https://www.googleapis.com/auth/colaboratory"
];
var DRIVE_FILE_SCOPE = "https://www.googleapis.com/auth/drive.file";
function getRequestedScopes(includeDrive) {
  const scopes = [...BASE_COLAB_SCOPES];
  if (includeDrive) {
    scopes.push(DRIVE_FILE_SCOPE);
  }
  return scopes;
}
function generatePkcePair() {
  const codeVerifier = randomBytes(32).toString("base64url");
  const codeChallenge = createHash("sha256").update(codeVerifier).digest("base64url");
  const state = randomBytes(16).toString("base64url");
  return { codeVerifier, codeChallenge, state };
}
function buildGoogleAuthUrl(params) {
  const url = new URL(GOOGLE_AUTH_URI);
  url.searchParams.set("client_id", params.clientId);
  url.searchParams.set("redirect_uri", params.redirectUri);
  url.searchParams.set("response_type", "code");
  url.searchParams.set("scope", params.scopes.join(" "));
  url.searchParams.set("state", params.state);
  url.searchParams.set("code_challenge", params.codeChallenge);
  url.searchParams.set("code_challenge_method", "S256");
  url.searchParams.set("access_type", "offline");
  url.searchParams.set("prompt", "consent");
  return url.toString();
}
function callbackHtml(ok, lang, detail) {
  const title = ok ? lang === "zh" ? "Google \u6388\u6743\u6210\u529F" : "Google Sign-in Complete" : lang === "zh" ? "Google \u6388\u6743\u672A\u5B8C\u6210" : "Google Sign-in Failed";
  const body = ok ? lang === "zh" ? "\u5DF2\u5B8C\u6210 Colab \u6388\u6743\uFF0C\u53EF\u4EE5\u5173\u95ED\u5F53\u524D\u6807\u7B7E\u9875\u5E76\u8FD4\u56DE Orca\u3002" : "Authorization finished. You may close this tab and return to Orca." : lang === "zh" ? `\u6388\u6743\u5931\u8D25\uFF1A${escapeHtml(detail || "\u672A\u77E5\u9519\u8BEF")}` : `Authorization failed: ${escapeHtml(detail || "Unknown error")}`;
  return `<!doctype html><html><head><meta charset="utf-8"><title>${title}</title><style>body{font-family:system-ui,sans-serif;background:#14161a;color:#f1f3f5;display:grid;place-items:center;min-height:100vh;margin:0;padding:24px}.box{max-width:420px;padding:24px;border-radius:12px;border:1px solid #2e3340;background:#1c1f26;text-align:center}h1{font-size:18px;margin:0 0 8px;color:${ok ? "#4ade80" : "#f87171"}}p{margin:0;font-size:14px;color:#98a1b2;line-height:1.5}</style></head><body><div class="box"><h1>${title}</h1><p>${body}</p></div></body></html>`;
}
function escapeHtml(text) {
  return text.replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;").replaceAll('"', "&quot;").replaceAll("'", "&#39;");
}
async function startLoopbackAuthServer(options) {
  const lang = options.lang === "en" ? "en" : "zh";
  const timeoutMs = options.timeoutMs ?? 18e4;
  let settle;
  let settled = false;
  const waitForCallback = new Promise((resolve, reject) => {
    settle = (result) => {
      if (settled) return;
      settled = true;
      if (result.ok) resolve({ code: result.code });
      else reject(result.error);
    };
  });
  const server = http.createServer((req, res) => {
    const reqUrl = new URL(req.url || "/", "http://127.0.0.1");
    if (reqUrl.pathname === "/favicon.ico") {
      res.writeHead(204);
      res.end();
      return;
    }
    const receivedState = reqUrl.searchParams.get("state");
    if (receivedState !== options.expectedState) {
      res.writeHead(400, { "Content-Type": "text/html; charset=utf-8" });
      res.end(callbackHtml(false, lang, "Invalid OAuth state"));
      return;
    }
    const oauthError = reqUrl.searchParams.get("error");
    const code = reqUrl.searchParams.get("code");
    if (oauthError) {
      const desc = reqUrl.searchParams.get("error_description") || oauthError;
      res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
      res.end(callbackHtml(false, lang, desc));
      settle({ ok: false, error: new Error(`OAuth denied: ${desc}`) });
      void close();
      return;
    }
    if (!code) {
      res.writeHead(400, { "Content-Type": "text/html; charset=utf-8" });
      res.end(callbackHtml(false, lang, "Missing authorization code"));
      settle({ ok: false, error: new Error("OAuth callback missing code") });
      void close();
      return;
    }
    res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
    res.end(callbackHtml(true, lang));
    settle({ ok: true, code });
    void close();
  });
  const timer = setTimeout(() => {
    settle({ ok: false, error: new Error("OAuth sign-in timed out") });
    void close();
  }, timeoutMs);
  let closed = false;
  const close = async () => {
    if (closed) return;
    closed = true;
    clearTimeout(timer);
    if (!settled) {
      settle({ ok: false, error: new Error("OAuth sign-in cancelled") });
    }
    await new Promise((resolve) => {
      server.close(() => resolve());
      server.closeAllConnections?.();
    });
  };
  await new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => {
      server.removeListener("error", reject);
      resolve();
    });
  });
  const addr = server.address();
  if (!addr || typeof addr === "string") {
    await close();
    throw new Error("Failed to bind local OAuth callback port");
  }
  return {
    port: addr.port,
    redirectUri: `http://127.0.0.1:${addr.port}`,
    waitForCallback,
    close
  };
}
async function exchangeCodeForTokens(params) {
  const fetchFn = params.fetchFn ?? fetch;
  const nowFn = params.nowFn ?? Date.now;
  const body = new URLSearchParams({
    client_id: params.config.clientId,
    client_secret: params.config.clientSecret,
    code: params.code,
    code_verifier: params.codeVerifier,
    redirect_uri: params.redirectUri,
    grant_type: "authorization_code"
  });
  const res = await fetchFn(GOOGLE_TOKEN_URI, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: body.toString(),
    signal: AbortSignal.timeout(15e3)
  });
  const json = await parseJsonSafe(res);
  if (!res.ok || typeof json?.access_token !== "string") {
    const detail = formatOAuthError(json, res.status);
    throw new Error(`Token exchange failed: ${detail}`);
  }
  const expiresInSec = typeof json.expires_in === "number" ? json.expires_in : 3600;
  return {
    accessToken: json.access_token,
    ...typeof json.refresh_token === "string" && json.refresh_token ? { refreshToken: json.refresh_token } : {},
    expiresAt: nowFn() + expiresInSec * 1e3,
    scope: typeof json.scope === "string" ? json.scope : "",
    authMode: params.authMode,
    clientId: params.config.clientId
  };
}
async function refreshOAuthToken(params) {
  if (!params.current.refreshToken) {
    throw new Error("Missing refresh token");
  }
  const fetchFn = params.fetchFn ?? fetch;
  const nowFn = params.nowFn ?? Date.now;
  const body = new URLSearchParams({
    client_id: params.config.clientId,
    client_secret: params.config.clientSecret,
    refresh_token: params.current.refreshToken,
    grant_type: "refresh_token"
  });
  const res = await fetchFn(GOOGLE_TOKEN_URI, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: body.toString(),
    signal: AbortSignal.timeout(15e3)
  });
  const json = await parseJsonSafe(res);
  if (!res.ok || typeof json?.access_token !== "string") {
    const detail = formatOAuthError(json, res.status);
    const err = new Error(`Token refresh failed: ${detail}`);
    if (json?.error === "invalid_grant" || res.status === 401) {
      err.invalidGrant = true;
    }
    throw err;
  }
  const expiresInSec = typeof json.expires_in === "number" ? json.expires_in : 3600;
  const refreshToken = typeof json.refresh_token === "string" && json.refresh_token ? json.refresh_token : params.current.refreshToken;
  return {
    ...params.current,
    accessToken: json.access_token,
    refreshToken,
    expiresAt: nowFn() + expiresInSec * 1e3,
    scope: typeof json.scope === "string" ? json.scope : params.current.scope
  };
}
function stripXssiPrefix(text) {
  return text.replace(/^\)\]\}'[,\s]*/, "");
}
async function parseColabJsonSafe(res) {
  try {
    const raw = await res.text();
    const cleaned = stripXssiPrefix(raw).trim();
    if (!cleaned) return null;
    const data = JSON.parse(cleaned);
    return data && typeof data === "object" && !Array.isArray(data) ? data : null;
  } catch {
    return null;
  }
}
function normalizeAcceleratorModel(raw) {
  if (typeof raw !== "string") return null;
  let norm = raw.trim().toUpperCase();
  if (!norm) return null;
  norm = norm.replace(/^NVIDIA_TESLA_/, "").replace(/^NVIDIA_/, "");
  if (norm === "V5E-1" || norm === "V5E") return "V5E1";
  if (norm === "V6E-1" || norm === "V6E") return "V6E1";
  return norm;
}
function readFiniteNumber(value) {
  return typeof value === "number" && Number.isFinite(value) ? value : null;
}
async function parseJsonSafe(res) {
  try {
    const data = await res.json();
    return data && typeof data === "object" ? data : null;
  } catch {
    return null;
  }
}
function formatOAuthError(json, status) {
  const err = typeof json?.error === "string" ? json.error : "";
  const desc = typeof json?.error_description === "string" ? json.error_description : "";
  if (err && desc) return `${err} (${desc})`;
  if (err) return err;
  return `HTTP ${status}`;
}

// skills/colab-skill/src/auth.mjs
async function openBrowser(url) {
  const [cmd, args] = process.platform === "win32" ? ["rundll32.exe", ["url.dll,FileProtocolHandler", url]] : [process.platform === "darwin" ? "open" : "xdg-open", [url]];
  try {
    await promisify(execFile)(cmd, args, { timeout: 15e3, windowsHide: true });
  } catch {
    throw new Error("\u65E0\u6CD5\u6253\u5F00\u9ED8\u8BA4\u6D4F\u89C8\u5668\u3002\u8BF7\u5728\u672C\u673A\u684C\u9762\u73AF\u5883\u4E2D\u91CD\u65B0\u8FD0\u884C login\u3002");
  }
}
async function login(session, { open = openBrowser, fetchFn = fetch, stderr = process.stderr } = {}) {
  const existing = await session.read();
  if (existing) {
    try {
      await session.valid(existing, fetchFn);
      return;
    } catch (error) {
      if (!error.invalidGrant) throw error;
    }
  }
  stderr.write("\u8BF7\u5728\u672C\u673A\u6D4F\u89C8\u5668\u4E2D\u4F7F\u7528\u5BB9\u5668\u6240\u5C5E\u7684 Google \u8D26\u53F7\u5B8C\u6210\u6388\u6743\u3002\n");
  const pkce = generatePkcePair();
  const server = await startLoopbackAuthServer({ expectedState: pkce.state });
  const { redirectUri } = server;
  try {
    const url = buildGoogleAuthUrl({
      clientId: BUILTIN_OAUTH_CONFIG.clientId,
      redirectUri,
      state: pkce.state,
      codeChallenge: pkce.codeChallenge,
      scopes: getRequestedScopes(false)
    });
    const [{ code }] = await Promise.all([server.waitForCallback, open(url)]);
    const tokens = await exchangeCodeForTokens({
      fetchFn,
      config: BUILTIN_OAUTH_CONFIG,
      authMode: "builtin",
      code,
      codeVerifier: pkce.codeVerifier,
      redirectUri
    });
    await session.signIn(tokens);
  } finally {
    await server.close();
  }
}

// skills/colab-skill/src/session.ts
import { mkdir, rmdir, stat } from "node:fs/promises";
import { homedir } from "node:os";
import { join } from "node:path";
import { setTimeout as delay } from "node:timers/promises";

// src/colab-session.ts
import { randomUUID } from "node:crypto";
var WINDOW = 3e5;
var LOGIN = "Google session expired. \u8BF7\u91CD\u65B0\u767B\u5F55\u3002";
function localSessionLock() {
  let tail = Promise.resolve();
  return (run) => {
    const result = tail.then(run);
    tail = result.then(() => {
    }, () => {
    });
    return result;
  };
}
function parseSession(raw) {
  if (!raw) return null;
  try {
    const value = JSON.parse(String(raw));
    if (typeof value?.accessToken === "string" && value.accessToken && Number.isFinite(value.expiresAt) && typeof value.clientId === "string" && (value.authMode === "custom" || value.clientId === BUILTIN_OAUTH_CONFIG.clientId)) {
      return value;
    }
  } catch {
  }
  throw new Error("\u65E0\u6CD5\u8BFB\u53D6 Colab \u6388\u6743\uFF0C\u8BF7\u68C0\u67E5\u51ED\u636E\u5B58\u50A8\u3002");
}
function createSessionStore(store, lock = localSessionLock()) {
  const read = async () => parseSession(await store("get"));
  async function save(session) {
    const raw = JSON.stringify(session);
    await store("set", raw);
    const saved = await store("get");
    if (saved !== raw) throw new Error("\u51ED\u636E\u5B58\u50A8\u4FDD\u5B58\u9A8C\u8BC1\u5931\u8D25\u3002");
    return JSON.parse(saved);
  }
  async function remove() {
    await store("delete");
    if (await store("get")) throw new Error("\u51ED\u636E\u5B58\u50A8\u672A\u80FD\u6E05\u9664\u6388\u6743\u3002");
  }
  function replace(tokens, customSecret) {
    if (tokens.authMode === "custom" && !customSecret) throw new Error("\u7F3A\u5C11\u81EA\u5B9A\u4E49 OAuth \u914D\u7F6E\u3002");
    return save({ ...tokens, sessionId: randomUUID(), ...customSecret ? { customSecret } : {} });
  }
  return {
    read,
    signIn: (tokens, customSecret) => lock(() => replace(tokens, customSecret)),
    signOut: () => lock(remove),
    // Adopt the active plugin account once. An already migrated entry wins on retry.
    migrate: (legacy, customSecret, now = Date.now()) => lock(async () => {
      const current = await read();
      if (current?.sessionId) return current;
      if (legacy && (legacy.expiresAt > now || legacy.refreshToken)) {
        return replace(legacy, customSecret);
      }
      return current ? replace(current, current.customSecret) : null;
    }),
    async valid(initial, fetchFn, now = Date.now, rejectedToken) {
      const needsRefresh = (item) => (rejectedToken ? item.accessToken === rejectedToken : now() + WINDOW >= item.expiresAt) && (Boolean(item.refreshToken) || now() >= item.expiresAt || Boolean(rejectedToken));
      if (!needsRefresh(initial)) return initial;
      return lock(async () => {
        const current = await read();
        if (!current || current.sessionId !== initial.sessionId) throw new Error("Google \u767B\u5F55\u5DF2\u53D8\u66F4\uFF0C\u8BF7\u91CD\u8BD5\u3002");
        if (!needsRefresh(current)) return current;
        if (!current.refreshToken) {
          await remove();
          throw Object.assign(new Error(LOGIN), { invalidGrant: true });
        }
        const config = current.authMode === "custom" ? { clientId: current.clientId, clientSecret: current.customSecret || "" } : BUILTIN_OAUTH_CONFIG;
        if (!config.clientSecret) throw new Error("\u7F3A\u5C11\u81EA\u5B9A\u4E49 OAuth \u914D\u7F6E\u3002");
        let fresh;
        try {
          fresh = await refreshOAuthToken({ fetchFn, config, current, nowFn: now });
        } catch (error) {
          if (error.invalidGrant) {
            await remove();
            throw Object.assign(new Error(LOGIN), { invalidGrant: true });
          }
          if (!rejectedToken && now() < current.expiresAt) return current;
          const status = error.message?.match(/HTTP \d{3}/)?.[0];
          throw new Error("Google token refresh failed" + (status ? " (" + status + ")" : "") + "\uFF0C\u8BF7\u7A0D\u540E\u91CD\u8BD5\u3002");
        }
        return save({ ...current, ...fresh });
      });
    }
  };
}

// skills/colab-skill/src/keyring.mjs
import { spawnSync } from "node:child_process";
var service = "org.orca.colab-skill";
var account = "default";
function keyring(action, value = "", platform = process.platform, run = spawnSync) {
  function invoke(command, args, input = "", missing = -1) {
    const result = run(command, args, { input, encoding: "utf8", timeout: 3e4, windowsHide: true });
    if (result.status === missing && (missing !== 1 || !result.stderr)) return "";
    if (result.error || result.status !== 0) {
      throw new Error(`\u7CFB\u7EDF\u5BC6\u94A5\u5E93\u4E0D\u53EF\u7528\uFF0C\u8BF7\u68C0\u67E5 ${command} \u5E76\u89E3\u9501\u5BC6\u94A5\u5E93\u3002`);
    }
    return result.stdout.trim();
  }
  if (platform === "linux") {
    const attrs = ["service", service, "account", account];
    if (action === "set") return invoke("/usr/bin/secret-tool", ["store", "--label=Orca Colab", ...attrs], value);
    return invoke("/usr/bin/secret-tool", [action === "get" ? "lookup" : "clear", ...attrs], "", 1);
  }
  if (platform === "darwin") {
    const attrs = ["-a", account, "-s", service];
    if (action === "set") {
      const data2 = Buffer.from(value).toString("base64");
      invoke("/usr/bin/security", ["-i"], `add-generic-password -U -a ${account} -s ${service} -w ${data2}
`);
      if (keyring("get", "", platform, run) !== value) throw new Error("\u94A5\u5319\u4E32\u5199\u5165\u5931\u8D25");
      return;
    }
    if (action === "delete") return invoke("/usr/bin/security", ["delete-generic-password", ...attrs], "", 44);
    const data = invoke("/usr/bin/security", ["find-generic-password", ...attrs, "-w"], "", 44);
    return Buffer.from(data, "base64").toString();
  }
  if (platform === "win32") {
    const task = {
      set: "$vault.Add([Windows.Security.Credentials.PasswordCredential]::new($service, $user, [Console]::In.ReadToEnd()))",
      get: "$item.RetrievePassword(); [Console]::Out.Write($item.Password)",
      delete: "$vault.Remove($item)"
    }[action];
    const script = `
      $ErrorActionPreference = 'Stop'
      $service = '${service}'; $user = '${account}'
      $vault = [Windows.Security.Credentials.PasswordVault,Windows.Security.Credentials,ContentType=WindowsRuntime]::new()
      ${action === "set" ? "" : "$item = $vault.RetrieveAll() | Where-Object { $_.Resource -eq $service -and $_.UserName -eq $user } | Select-Object -First 1; if (!$item) {exit 0}"}
      ${task}
    `;
    return invoke("powershell.exe", ["-NoProfile", "-NonInteractive", "-Command", script], value);
  }
  throw new Error("\u6B64\u7CFB\u7EDF\u6682\u65E0\u652F\u6301\u7684\u51ED\u636E\u5B58\u50A8\u3002");
}

// skills/colab-skill/src/session.ts
async function withAuthLock(run, home = homedir()) {
  const dir = join(home, ".orca", "orca-colab-plugin");
  await mkdir(dir, { recursive: true, mode: 448 });
  const path = join(dir, ".auth-lock");
  const deadline = Date.now() + 25e3;
  for (; ; ) {
    try {
      await mkdir(path, { mode: 448 });
      break;
    } catch (error) {
      if (error.code !== "EEXIST") throw error;
      const info = await stat(path).catch(() => null);
      if (info && Date.now() - info.mtimeMs > 18e4) await rmdir(path).catch(() => {
      });
      if (Date.now() >= deadline) throw new Error("Google \u6388\u6743\u6B63\u5728\u66F4\u65B0\uFF0C\u8BF7\u7A0D\u540E\u91CD\u8BD5\u3002");
      await delay(70);
    }
  }
  try {
    return await run();
  } finally {
    await rmdir(path);
  }
}
function createSessionStore2(store = keyring, lock = store === keyring ? withAuthLock : void 0) {
  return createSessionStore(store, lock);
}

// src/colab-runtime.ts
import { randomUUID as randomUUID2 } from "node:crypto";
var COLAB_ASSIGNMENTS_URL = "https://colab.research.google.com/tun/m/assignments?authuser=0";
var COLAB_TERMINAL_AGENT = "vscode";
var KERNEL_STREAM_MAX_CHARS = 16384;
var SAFE_ENDPOINT_RE = /^[A-Za-z0-9._:~-]+$/;
var PROXY_REFRESH_WINDOW_MS = 5 * 60 * 1e3;
function isValidEndpoint(endpoint) {
  if (!endpoint || endpoint === "." || endpoint === ".." || endpoint.includes("..")) {
    return false;
  }
  return SAFE_ENDPOINT_RE.test(endpoint);
}
function normalizeTrustedProxyBase(rawUrl) {
  try {
    const parsed = new URL(rawUrl);
    if (parsed.protocol !== "https:") return null;
    if (parsed.username || parsed.password) return null;
    const host = parsed.hostname.toLowerCase();
    const isColabDev = host.endsWith(".colab.dev") && host.length > ".colab.dev".length;
    const isGoogle = host.endsWith(".google.com") && host.length > ".google.com".length;
    if (!isColabDev && !isGoogle) return null;
    const pathname = parsed.pathname.replace(/\/+$/, "");
    return `${parsed.origin}${pathname}`;
  } catch {
    return null;
  }
}
function isTrustedProxyUrl(rawUrl) {
  return normalizeTrustedProxyBase(rawUrl) !== null;
}
function parseVariant(raw) {
  if (raw === void 0 || raw === null || raw === 0) return "DEFAULT";
  if (raw === 1) return "GPU";
  if (raw === 2) return "TPU";
  if (typeof raw === "string") {
    const norm = raw.trim().toUpperCase();
    if (norm === "1" || norm === "GPU" || norm === "ASSIGNMENT_VARIANT_GPU") return "GPU";
    if (norm === "2" || norm === "TPU" || norm === "ASSIGNMENT_VARIANT_TPU") return "TPU";
  }
  return "DEFAULT";
}
function parseMachineShape(raw) {
  if (raw === void 0 || raw === null || raw === 0) return 0;
  if (raw === 1) return 1;
  if (typeof raw === "boolean") return raw ? 1 : 0;
  if (typeof raw === "string") {
    const norm = raw.trim().toUpperCase();
    if (norm === "1" || norm === "HIGHMEM" || norm === "HIGH_MEM" || norm === "HIGH_RAM" || norm === "SHAPE_HIGHMEM") {
      return 1;
    }
  }
  return 0;
}
function parseAccelerator(raw) {
  return normalizeAcceleratorModel(raw) ?? "NONE";
}
async function parseColabJsonValueSafe(res) {
  try {
    const raw = await res.text();
    const cleaned = stripXssiPrefix(raw).trim();
    if (!cleaned) return null;
    return JSON.parse(cleaned);
  } catch {
    return null;
  }
}
function redactSensitiveText(text, secrets) {
  let safe = text.replace(/\bBearer\s+\S+/gi, "Bearer [redacted]").replace(/\b(X-Goog-Colab-Token|X-Colab-Runtime-Proxy-Token|Authorization)\s*[:=]\s*\S+/gi, "$1: [redacted]").replace(/([?&](?:nbh|token|access_token|refresh_token|client_secret|code|key|colab-runtime-proxy-token)=)[^&\s#]+/gi, "$1[redacted]").replace(/(https?:\/\/)([^:@\s/]+):([^@\s/]+)@/gi, "$1[redacted]@");
  if (secrets) {
    for (const secret of secrets) {
      if (secret && secret.length >= 6) {
        safe = safe.split(secret).join("[redacted]");
      }
    }
  }
  return safe;
}
function errorMessage(err, secrets) {
  let raw;
  if (err instanceof Error) {
    const trimmed = err.message.trim();
    if (trimmed) {
      raw = trimmed;
    } else if (err.name === "TimeoutError") {
      raw = "Request timed out";
    } else if (err.name === "AbortError") {
      raw = "Request was aborted";
    } else {
      raw = err.name || "Unknown error";
    }
  } else {
    raw = String(err);
  }
  return redactSensitiveText(raw, secrets);
}
function buildTunnelHeaders(accessToken) {
  return {
    Authorization: `Bearer ${accessToken}`,
    Accept: "application/json",
    "X-Colab-Client-Agent": COLAB_CLIENT_AGENT
  };
}
function buildProxyHeaders(proxyToken, accessToken) {
  const headers = {
    "X-Colab-Runtime-Proxy-Token": proxyToken,
    "X-Colab-Client-Agent": COLAB_CLIENT_AGENT,
    Accept: "application/json"
  };
  if (accessToken) {
    headers.Authorization = `Bearer ${accessToken}`;
  }
  return headers;
}
function parseProxyCredentials(raw, nowMs) {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
  const obj = raw;
  const url = typeof obj.url === "string" ? obj.url.trim() : "";
  const token = typeof obj.token === "string" ? obj.token.trim() : "";
  if (!url || !token) return null;
  const ttlSec = readFiniteNumber(obj.tokenExpiresInSeconds);
  const expiresInSec = ttlSec !== null && ttlSec >= 0 ? ttlSec : 3600;
  return {
    url,
    token,
    expiresAt: nowMs + expiresInSec * 1e3
  };
}
function parseListedAssignment(item, endpoint, nowMs) {
  const machineShape = parseMachineShape(item.machineShape);
  return {
    endpoint,
    accelerator: parseAccelerator(item.accelerator),
    variant: parseVariant(item.variant),
    machineShape,
    highRam: machineShape === 1,
    proxy: parseProxyCredentials(item.runtimeProxyInfo, nowMs)
  };
}
async function listAssignments(params) {
  const fetchFn = params.fetchFn ?? fetch;
  const timeoutMs = params.timeoutMs ?? 1e4;
  const nowFn = params.nowFn ?? Date.now;
  try {
    const res = await fetchFn(COLAB_ASSIGNMENTS_URL, {
      method: "GET",
      headers: buildTunnelHeaders(params.accessToken),
      signal: AbortSignal.timeout(timeoutMs)
    });
    if (!res.ok) {
      await res.body?.cancel().catch(() => {
      });
      return { ok: false, assignments: [], status: res.status, error: `HTTP ${res.status}` };
    }
    const json = await parseColabJsonSafe(res);
    if (!json) {
      return { ok: false, assignments: [], status: res.status, error: "Invalid JSON" };
    }
    const nowMs = nowFn();
    const rawList = Array.isArray(json.assignments) ? json.assignments : [];
    const assignments = [];
    for (const entry of rawList) {
      if (!entry || typeof entry !== "object" || Array.isArray(entry)) continue;
      const item = entry;
      const endpoint = typeof item.endpoint === "string" ? item.endpoint.trim() : "";
      if (!isValidEndpoint(endpoint)) continue;
      assignments.push(parseListedAssignment(item, endpoint, nowMs));
    }
    return { ok: true, assignments };
  } catch (err) {
    return { ok: false, assignments: [], error: errorMessage(err) };
  }
}
async function listKernels(params) {
  const base = normalizeTrustedProxyBase(params.proxyUrl);
  if (!base) {
    return { ok: false, kernels: [], error: "Untrusted runtime proxy URL" };
  }
  const fetchFn = params.fetchFn ?? fetch;
  const timeoutMs = params.timeoutMs ?? 1e4;
  try {
    const res = await fetchFn(`${base}/api/kernels`, {
      method: "GET",
      headers: buildProxyHeaders(params.proxyToken),
      signal: AbortSignal.timeout(timeoutMs)
    });
    if (!res.ok) {
      await res.body?.cancel().catch(() => {
      });
      return { ok: false, kernels: [], status: res.status, error: `HTTP ${res.status}` };
    }
    const data = await parseColabJsonValueSafe(res);
    if (!Array.isArray(data)) {
      return { ok: false, kernels: [], status: res.status, error: "Invalid kernels JSON" };
    }
    const kernels = [];
    for (const entry of data) {
      if (!entry || typeof entry !== "object" || Array.isArray(entry)) continue;
      const item = entry;
      const id = typeof item.id === "string" ? item.id.trim() : "";
      if (!id) continue;
      kernels.push({
        id,
        name: typeof item.name === "string" ? item.name : "",
        executionState: typeof item.execution_state === "string" ? item.execution_state : null,
        connections: readFiniteNumber(item.connections)
      });
    }
    return { ok: true, kernels };
  } catch (err) {
    return { ok: false, kernels: [], error: errorMessage(err) };
  }
}
async function ensureKernel(params) {
  const listed = await listKernels(params);
  if (!listed.ok) {
    return { ok: false, status: listed.status, error: listed.error ?? "Failed to list kernels" };
  }
  if (listed.ok && listed.kernels.length > 0) {
    return { ok: true, kernelId: listed.kernels[0].id, created: false };
  }
  const base = normalizeTrustedProxyBase(params.proxyUrl);
  if (!base) {
    return { ok: false, error: "Untrusted runtime proxy URL" };
  }
  const fetchFn = params.fetchFn ?? fetch;
  const timeoutMs = params.timeoutMs ?? 2e4;
  try {
    const res = await fetchFn(`${base}/api/kernels`, {
      method: "POST",
      headers: {
        ...buildProxyHeaders(params.proxyToken),
        "Content-Type": "application/json"
      },
      body: JSON.stringify({ name: "python3" }),
      signal: AbortSignal.timeout(timeoutMs)
    });
    if (!res.ok) {
      await res.body?.cancel().catch(() => {
      });
      return { ok: false, status: res.status, error: `HTTP ${res.status}` };
    }
    const json = await parseColabJsonSafe(res);
    const id = typeof json?.id === "string" ? json.id.trim() : "";
    if (!id) {
      return { ok: false, status: res.status, error: "Missing kernel ID" };
    }
    return { ok: true, kernelId: id, created: true };
  } catch (err) {
    return { ok: false, error: errorMessage(err, [params.proxyToken]) };
  }
}
var SCRIPT_PENDING = -2;
async function executeKernelCode(params) {
  const base = normalizeTrustedProxyBase(params.proxyUrl);
  if (!base) {
    return { ok: false, stdout: "", stderr: "", error: "Untrusted runtime proxy URL" };
  }
  const WsCtor = params.WebSocketImpl ?? globalThis.WebSocket;
  const url = new URL(base);
  url.protocol = url.protocol === "https:" ? "wss:" : "ws:";
  const sessionId = randomUUID2();
  let msgId = "";
  url.pathname = `${url.pathname.replace(/\/$/, "")}/api/kernels/${encodeURIComponent(params.kernelId)}/channels`;
  url.search = `?session_id=${encodeURIComponent(sessionId)}`;
  const timeoutMs = params.timeoutMs ?? 9e4;
  let stdout = "";
  let stderr = "";
  let execError = "";
  let settled = false;
  let idle = false;
  let reply;
  let exitCode;
  return await new Promise((resolve) => {
    let ws = null;
    const finish = (result) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (completionTimer) clearTimeout(completionTimer);
      if (pollTimer) clearTimeout(pollTimer);
      params.signal?.removeEventListener("abort", abort);
      if (ws) {
        try {
          if (ws.readyState === 0 || ws.readyState === 1) ws.close(1e3, "done");
        } catch {
        }
        ws = null;
      }
      resolve(result);
    };
    const abort = () => finish({ ok: false, stdout, stderr, error: "Kernel connection cancelled" });
    let completionTimer;
    let pollTimer;
    const timer = setTimeout(() => {
      finish({ ok: false, stdout, stderr, error: "Kernel execution timed out" });
    }, timeoutMs || 3e4);
    if (params.signal?.aborted) return abort();
    params.signal?.addEventListener("abort", abort, { once: true });
    if (typeof timer.unref === "function") {
      timer.unref();
    }
    try {
      ws = new WsCtor(url.toString(), {
        headers: {
          "X-Colab-Runtime-Proxy-Token": params.proxyToken,
          "X-Colab-Client-Agent": COLAB_TERMINAL_AGENT
        }
      });
    } catch (err) {
      finish({ ok: false, stdout, stderr, error: errorMessage(err, [params.proxyToken]) });
      return;
    }
    const sendRequest = (code) => {
      if (settled || !ws) return;
      msgId = randomUUID2();
      idle = false;
      reply = void 0;
      exitCode = void 0;
      execError = "";
      try {
        ws.send(JSON.stringify({
          header: {
            msg_id: msgId,
            username: "username",
            session: sessionId,
            date: (/* @__PURE__ */ new Date()).toISOString(),
            msg_type: "execute_request",
            version: "5.3"
          },
          parent_header: {},
          metadata: {},
          content: {
            code,
            silent: false,
            store_history: false,
            user_expressions: params.exitCodeVariable ? { exitCode: "globals().pop(" + JSON.stringify(params.exitCodeVariable) + ")" } : {},
            allow_stdin: Boolean(params.onAuthRequest),
            stop_on_error: true
          },
          channel: "shell"
        }));
      } catch (err) {
        finish({ ok: false, stdout, stderr, error: errorMessage(err, [params.proxyToken]) });
      }
    };
    ws.addEventListener("open", () => {
      if (timeoutMs === 0) clearTimeout(timer);
      sendRequest(params.code);
    });
    ws.addEventListener("message", (ev) => {
      if (settled || !ws) return;
      const raw = ev?.data;
      const text = typeof raw === "string" ? raw : ArrayBuffer.isView(raw) ? Buffer.from(raw.buffer, raw.byteOffset, raw.byteLength).toString("utf8") : String(raw ?? "");
      let msg;
      try {
        msg = JSON.parse(text);
      } catch {
        return;
      }
      if (params.exitCodeVariable && (!msgId || msg.parent_header?.msg_id !== msgId)) return;
      if (msg.header?.msg_type === "colab_request" && msg.metadata?.colab_request_type === "request_auth") {
        const colabMsgId = msg.metadata.colab_msg_id;
        const reqObj = msg.content?.request;
        const authType = reqObj?.authType === "auth_user_ephemeral" ? "auth_user_ephemeral" : "dfs_ephemeral";
        const sendReply = (err) => {
          if (settled || !ws || ws.readyState !== 1) return;
          ws.send(JSON.stringify({
            header: {
              msg_id: randomUUID2(),
              msg_type: "input_reply",
              session: sessionId,
              date: (/* @__PURE__ */ new Date()).toISOString(),
              username: "username",
              version: "5.0"
            },
            parent_header: msg.header && typeof msg.header === "object" ? msg.header : {},
            metadata: {},
            channel: "stdin",
            content: {
              value: {
                type: "colab_reply",
                colab_msg_id: colabMsgId,
                ...err ? { error: err instanceof Error ? err.message : String(err) } : {}
              }
            }
          }));
        };
        if (!params.onAuthRequest) {
          sendReply(new Error("No auth handler registered"));
          return;
        }
        Promise.resolve(params.onAuthRequest(authType)).then(
          () => sendReply(),
          (err) => sendReply(err)
        );
        return;
      }
      if (msg.parent_header?.msg_id !== msgId) return;
      const msgType = msg.header?.msg_type;
      if (msgType === "stream") {
        const chunk = typeof msg.content?.text === "string" ? msg.content.text : "";
        params.onStream?.(msg.content?.name === "stderr" ? "stderr" : "stdout", chunk);
        if (msg.content?.name === "stderr") {
          if (stderr.length < KERNEL_STREAM_MAX_CHARS) stderr += chunk.slice(0, KERNEL_STREAM_MAX_CHARS - stderr.length);
        } else if (stdout.length < KERNEL_STREAM_MAX_CHARS) {
          stdout += chunk.slice(0, KERNEL_STREAM_MAX_CHARS - stdout.length);
        }
      } else if (msgType === "error") {
        const ename = typeof msg.content?.ename === "string" ? msg.content.ename : "Error";
        const evalue = typeof msg.content?.evalue === "string" ? msg.content.evalue : "";
        execError = evalue ? `${ename}: ${evalue}` : ename;
      } else if (msgType === "status" && msg.content?.execution_state === "idle") {
        idle = true;
      } else if (msgType === "execute_reply") {
        reply = msg.content?.status === "ok";
        if (params.exitCodeVariable) {
          const expressions = msg.content?.user_expressions;
          const value = expressions?.exitCode;
          const rawCode = value?.data?.["text/plain"];
          if (reply && value?.status === "ok" && rawCode === String(SCRIPT_PENDING) && params.pollCode) {
            exitCode = SCRIPT_PENDING;
          } else if (reply && value?.status === "ok" && typeof rawCode === "string" && /^(?:-1|0|[1-9]\d{0,2})$/.test(rawCode) && Number(rawCode) <= 255) {
            exitCode = Number(rawCode);
          } else {
            finish({ ok: false, stdout, stderr, error: execError || "Missing script exit code" });
            return;
          }
        }
        if (!reply && !execError && typeof msg.content?.evalue === "string") {
          execError = String(msg.content.ename ?? "Error") + ": " + msg.content.evalue;
        }
      }
      if (reply !== void 0 && (idle || !params.onStream && !params.exitCodeVariable)) {
        const pollCode = params.pollCode;
        if (exitCode === SCRIPT_PENDING && pollCode) {
          msgId = "";
          if (completionTimer) clearTimeout(completionTimer);
          completionTimer = void 0;
          pollTimer = setTimeout(() => sendRequest(pollCode), 350);
          return;
        }
        finish({
          ok: reply,
          stdout,
          stderr,
          ...exitCode !== void 0 ? { exitCode } : {},
          ...!reply ? { error: execError || "Kernel execution failed" } : {}
        });
      } else if (params.exitCodeVariable && (idle || reply !== void 0) && !completionTimer) {
        completionTimer = setTimeout(() => {
          finish({ ok: false, stdout, stderr, error: "Incomplete kernel response" });
        }, 3e4);
        completionTimer.unref?.();
      }
    });
    ws.addEventListener("error", (ev) => {
      if (settled) return;
      const msg = ev?.message || ev?.error?.message || "Kernel WebSocket error";
      execError = redactSensitiveText(msg, [params.proxyToken]);
      if (params.exitCodeVariable) finish({ ok: false, stdout, stderr, error: execError });
    });
    ws.addEventListener("close", () => {
      if (!settled) {
        finish({ ok: false, stdout, stderr, error: execError || "Kernel WebSocket closed before completion" });
      }
    });
  });
}
var FILE_TEXT_MAX_BYTES = 30 * 1024 * 1024;
var FILE_BINARY_MAX_BYTES = 30 * 1024 * 1024;
var FILE_TRANSFER_DEFAULT_TIMEOUT_MS = 12e4;
var FILE_PROGRESS_THROTTLE_MS = 80;
var FILE_BINARY_MAX_BASE64_CHARS = Math.ceil(FILE_BINARY_MAX_BYTES / 3) * 4;
var FILE_BINARY_MAX_RAW_BASE64_CHARS = FILE_BINARY_MAX_BASE64_CHARS * 2;
var FILE_PATH_FORBIDDEN_RE = /[\u0000-\u001F\u007F\\]/;
var BASE64_PADDED_RE = /^[A-Za-z0-9+/]*={0,2}$/;
function splitColabFilePath(raw) {
  if (typeof raw !== "string") return null;
  if (FILE_PATH_FORBIDDEN_RE.test(raw)) return null;
  const trimmed = raw.replace(/^\/+|\/+$/g, "");
  if (!trimmed) return [];
  const segments = trimmed.split("/").filter(Boolean);
  for (const seg of segments) {
    if (seg === "." || seg === "..") return null;
  }
  return segments;
}
function sanitizeColabFilePath(raw) {
  const segments = splitColabFilePath(raw);
  if (segments === null) return null;
  return segments.join("/");
}
function buildContentsUrl(base, encodedPath, query) {
  const params = new URLSearchParams({ authuser: "0", ...query ?? {} });
  return `${base}/api/contents/${encodedPath}?${params.toString()}`;
}
function inspectBase64Content(raw) {
  if (raw.length > FILE_BINARY_MAX_RAW_BASE64_CHARS) {
    return { ok: false, code: "too_large", error: `File exceeds ${FILE_BINARY_MAX_BYTES} bytes limit` };
  }
  const hasWhitespace = /\s/.test(raw);
  if (!hasWhitespace && raw.length > FILE_BINARY_MAX_BASE64_CHARS) {
    return { ok: false, code: "too_large", error: `File exceeds ${FILE_BINARY_MAX_BYTES} bytes limit` };
  }
  const cleaned = hasWhitespace ? raw.replace(/\s+/g, "") : raw;
  if (cleaned.length > FILE_BINARY_MAX_BASE64_CHARS) {
    return { ok: false, code: "too_large", error: `File exceeds ${FILE_BINARY_MAX_BYTES} bytes limit` };
  }
  if (cleaned.length % 4 !== 0 || !BASE64_PADDED_RE.test(cleaned)) {
    return { ok: false, code: "invalid_content", error: "Invalid base64 content" };
  }
  const padding = cleaned.endsWith("==") ? 2 : cleaned.endsWith("=") ? 1 : 0;
  const byteLength = cleaned.length / 4 * 3 - padding;
  if (byteLength > FILE_BINARY_MAX_BYTES) {
    return { ok: false, code: "too_large", error: `File exceeds ${FILE_BINARY_MAX_BYTES} bytes limit` };
  }
  return { ok: true, content: cleaned, byteLength };
}
async function contentsHttpFailure(res, proxyToken) {
  const data = await parseColabJsonSafe(res);
  const detail = typeof data?.message === "string" && data.message.trim() || typeof data?.reason === "string" && data.reason.trim() || typeof data?.error === "string" && data.error.trim() || "";
  const msg = detail ? `HTTP ${res.status}: ${detail.slice(0, 200)}` : `HTTP ${res.status}`;
  return {
    ok: false,
    status: res.status,
    ...res.status === 404 ? { code: "not_found" } : {},
    error: redactSensitiveText(msg, [proxyToken])
  };
}
function prepareColabFileWrite(params) {
  const segments = splitColabFilePath(params.path);
  if (segments === null || segments.length === 0) {
    return { ok: false, code: "invalid_path", error: "Invalid or empty file path" };
  }
  if (typeof params.content !== "string") {
    return { ok: false, code: "invalid_content", error: "File content must be a string" };
  }
  const format = params.format ?? "text";
  if (format !== "text" && format !== "base64") {
    return { ok: false, code: "invalid_content", error: "Invalid file format" };
  }
  const cleanPath = segments.join("/");
  const encodedPath = segments.map(encodeURIComponent).join("/");
  const name = segments[segments.length - 1];
  if (format === "base64") {
    const checked2 = inspectBase64Content(params.content);
    if (!checked2.ok) {
      return checked2;
    }
    return {
      ok: true,
      path: cleanPath,
      encodedPath,
      format,
      payload: { name, path: cleanPath, type: "file", format: "base64", content: checked2.content }
    };
  }
  if (Buffer.byteLength(params.content, "utf8") > FILE_TEXT_MAX_BYTES) {
    return { ok: false, code: "too_large", error: `File exceeds ${FILE_TEXT_MAX_BYTES} bytes text limit` };
  }
  if (params.isNotebook || cleanPath.endsWith(".ipynb")) {
    try {
      const parsed = JSON.parse(params.content);
      if (parsed !== null && typeof parsed === "object") {
        return {
          ok: true,
          path: cleanPath,
          encodedPath,
          format,
          payload: { name, path: cleanPath, type: "notebook", format: "json", content: parsed }
        };
      }
    } catch {
    }
  }
  return {
    ok: true,
    path: cleanPath,
    encodedPath,
    format,
    payload: { name, path: cleanPath, type: "file", format: "text", content: params.content }
  };
}
async function listColabFiles(params) {
  const base = normalizeTrustedProxyBase(params.proxyUrl);
  if (!base) {
    return { ok: false, error: "Untrusted runtime proxy URL" };
  }
  const segments = splitColabFilePath(params.path ?? "");
  if (segments === null) {
    return { ok: false, code: "invalid_path", error: "Invalid file path" };
  }
  const cleanPath = segments.join("/");
  const encodedPath = segments.map(encodeURIComponent).join("/");
  const fetchFn = params.fetchFn ?? fetch;
  const timeoutMs = params.timeoutMs ?? 15e3;
  try {
    const res = await fetchFn(buildContentsUrl(base, encodedPath, { content: "1" }), {
      method: "GET",
      headers: buildProxyHeaders(params.proxyToken),
      signal: AbortSignal.timeout(timeoutMs)
    });
    if (!res.ok) {
      return await contentsHttpFailure(res, params.proxyToken);
    }
    const data = await parseColabJsonSafe(res);
    if (!data) {
      return { ok: false, status: res.status, error: "Invalid contents response JSON" };
    }
    if (data.type !== "directory") {
      return { ok: false, error: "Path is not a directory" };
    }
    const rawItems = Array.isArray(data.content) ? data.content : [];
    const items = [];
    for (const entry of rawItems) {
      if (!entry || typeof entry !== "object" || Array.isArray(entry)) continue;
      const item = entry;
      const name = typeof item.name === "string" ? item.name : "";
      if (!name || name === "." || name === ".." || name.includes("/") || FILE_PATH_FORBIDDEN_RE.test(name)) {
        continue;
      }
      const rawItemPath = typeof item.path === "string" ? item.path : cleanPath ? `${cleanPath}/${name}` : name;
      const itemPath = sanitizeColabFilePath(rawItemPath);
      if (!itemPath) continue;
      const rawSize = readFiniteNumber(item.size);
      items.push({
        name,
        path: itemPath,
        type: item.type === "directory" ? "directory" : "file",
        size: rawSize !== null && rawSize >= 0 ? rawSize : null,
        lastModified: typeof item.last_modified === "string" && item.last_modified ? item.last_modified : null
      });
    }
    items.sort((a, b) => {
      if (a.type !== b.type) return a.type === "directory" ? -1 : 1;
      const cmp = a.name.toLowerCase().localeCompare(b.name.toLowerCase());
      return cmp !== 0 ? cmp : a.name.localeCompare(b.name);
    });
    return { ok: true, path: cleanPath, items };
  } catch (err) {
    return { ok: false, error: errorMessage(err, [params.proxyToken]) };
  }
}
function createLinkedAbortSignal(timeoutMs, external) {
  const controller = new AbortController();
  const timer = setTimeout(() => {
    const err = new Error("Request timed out");
    err.name = "TimeoutError";
    controller.abort(err);
  }, timeoutMs);
  if (typeof timer.unref === "function") {
    timer.unref();
  }
  const onExternalAbort = () => controller.abort(external?.reason);
  if (external) {
    if (external.aborted) {
      controller.abort(external.reason);
    } else {
      external.addEventListener("abort", onExternalAbort, { once: true });
    }
  }
  return {
    signal: controller.signal,
    cleanup: () => {
      clearTimeout(timer);
      external?.removeEventListener("abort", onExternalAbort);
    }
  };
}
async function readColabFile(params) {
  const cancelledFailure = () => ({
    ok: false,
    code: "cancelled",
    error: "File read cancelled"
  });
  if (params.signal?.aborted) {
    return cancelledFailure();
  }
  const base = normalizeTrustedProxyBase(params.proxyUrl);
  if (!base) {
    return { ok: false, error: "Untrusted runtime proxy URL" };
  }
  const segments = splitColabFilePath(params.path);
  if (segments === null || segments.length === 0) {
    return { ok: false, code: "invalid_path", error: "Invalid or empty file path" };
  }
  const mode = params.mode ?? "text";
  const cleanPath = segments.join("/");
  const encodedPath = segments.map(encodeURIComponent).join("/");
  const fallbackName = segments[segments.length - 1];
  const fetchFn = params.fetchFn ?? fetch;
  const timeoutMs = params.timeoutMs ?? FILE_TRANSFER_DEFAULT_TIMEOUT_MS;
  const maxBytes = mode === "base64" ? FILE_BINARY_MAX_BYTES : FILE_TEXT_MAX_BYTES;
  const headers = buildProxyHeaders(params.proxyToken);
  try {
    let meta = null;
    const metaSig = createLinkedAbortSignal(Math.min(timeoutMs, 15e3), params.signal);
    try {
      const metaRes = await fetchFn(buildContentsUrl(base, encodedPath, { content: "0" }), {
        method: "GET",
        headers,
        signal: metaSig.signal
      });
      if (params.signal?.aborted) return cancelledFailure();
      if (!metaRes.ok) {
        return await contentsHttpFailure(metaRes, params.proxyToken);
      }
      meta = await parseColabJsonSafe(metaRes);
      if (params.signal?.aborted) return cancelledFailure();
      if (!meta) {
        return { ok: false, status: metaRes.status, error: "Invalid contents response JSON" };
      }
    } finally {
      metaSig.cleanup();
    }
    if (meta.type === "directory") {
      return { ok: false, code: "is_directory", error: "Path is a directory" };
    }
    const metaSize = readFiniteNumber(meta.size);
    if (metaSize !== null && metaSize > maxBytes) {
      return {
        ok: false,
        code: "too_large",
        error: mode === "base64" ? `File exceeds ${FILE_BINARY_MAX_BYTES} bytes limit` : `File exceeds ${FILE_TEXT_MAX_BYTES} bytes text limit`
      };
    }
    let data = null;
    let dataStatus = 200;
    const dataSig = createLinkedAbortSignal(timeoutMs, params.signal);
    try {
      const query = mode === "base64" ? { type: "file", format: "base64", content: "1" } : { content: "1" };
      const dataRes = await fetchFn(buildContentsUrl(base, encodedPath, query), {
        method: "GET",
        headers,
        signal: dataSig.signal
      });
      dataStatus = dataRes.status;
      if (params.signal?.aborted) return cancelledFailure();
      if (!dataRes.ok) {
        return await contentsHttpFailure(dataRes, params.proxyToken);
      }
      const encoding = dataRes.headers?.get("content-encoding")?.trim().toLowerCase() ?? "";
      const rawLen = dataRes.headers?.get("content-length")?.trim() ?? "";
      const parsedLen = /^\d+$/.test(rawLen) ? Number(rawLen) : NaN;
      const hasTrustedLen = (!encoding || encoding === "identity") && Number.isFinite(parsedLen) && parsedLen > 0;
      const estimatedTotal = hasTrustedLen ? parsedLen : metaSize !== null && metaSize > 0 ? mode === "base64" ? Math.ceil(metaSize / 3) * 4 : metaSize : null;
      let lastEmittedLoaded = -1;
      const emitProgress = (loaded) => {
        if (!params.onProgress || params.signal?.aborted) return;
        lastEmittedLoaded = loaded;
        const total = estimatedTotal !== null && loaded > estimatedTotal ? null : estimatedTotal;
        params.onProgress({ loaded, total });
      };
      emitProgress(0);
      if (typeof dataRes.body?.getReader === "function") {
        const reader = dataRes.body.getReader();
        const maxWireBytes = FILE_BINARY_MAX_BYTES * 2;
        const chunks = [];
        let loaded = 0;
        let lastEmitAt = Date.now();
        const onReaderAbort = () => {
          void reader.cancel().catch(() => {
          });
        };
        if (dataSig.signal.aborted) {
          onReaderAbort();
        } else {
          dataSig.signal.addEventListener("abort", onReaderAbort, { once: true });
        }
        try {
          while (true) {
            if (params.signal?.aborted) {
              await reader.cancel().catch(() => {
              });
              return cancelledFailure();
            }
            if (dataSig.signal.aborted) {
              await reader.cancel().catch(() => {
              });
              throw dataSig.signal.reason ?? Object.assign(new Error("Request timed out"), { name: "TimeoutError" });
            }
            const step = await reader.read();
            if (step.done) break;
            const value = step.value;
            if (value && value.byteLength > 0) {
              loaded += value.byteLength;
              if (loaded > maxWireBytes) {
                await reader.cancel().catch(() => {
                });
                return { ok: false, code: "too_large", error: `File exceeds ${maxBytes} bytes limit` };
              }
              chunks.push(value);
              const now = Date.now();
              if (now - lastEmitAt >= FILE_PROGRESS_THROTTLE_MS) {
                lastEmitAt = now;
                emitProgress(loaded);
              }
            }
          }
        } finally {
          dataSig.signal.removeEventListener("abort", onReaderAbort);
          try {
            reader.releaseLock();
          } catch {
          }
        }
        if (params.signal?.aborted) return cancelledFailure();
        if (dataSig.signal.aborted) {
          throw dataSig.signal.reason ?? Object.assign(new Error("Request timed out"), { name: "TimeoutError" });
        }
        if (loaded !== lastEmittedLoaded) {
          emitProgress(loaded);
        }
        try {
          const cleaned = stripXssiPrefix(Buffer.concat(chunks).toString("utf8")).trim();
          const parsed = cleaned ? JSON.parse(cleaned) : null;
          data = parsed && typeof parsed === "object" && !Array.isArray(parsed) ? parsed : null;
        } catch {
          data = null;
        }
      } else {
        data = await parseColabJsonSafe(dataRes);
        if (params.signal?.aborted) return cancelledFailure();
      }
    } finally {
      dataSig.cleanup();
    }
    if (!data) {
      return { ok: false, status: dataStatus, error: "Invalid contents response JSON" };
    }
    if (data.type === "directory") {
      return { ok: false, code: "is_directory", error: "Path is a directory" };
    }
    const name = typeof data.name === "string" && data.name || typeof meta.name === "string" && meta.name || fallbackName;
    const mimeType = typeof data.mimetype === "string" && data.mimetype || typeof meta.mimetype === "string" && meta.mimetype || null;
    if (mode === "base64") {
      if (data.format !== "base64" || typeof data.content !== "string") {
        return { ok: false, error: "Runtime did not return base64 file content" };
      }
      const checked2 = inspectBase64Content(data.content);
      if (!checked2.ok) {
        return checked2.code === "too_large" ? { ok: false, code: "too_large", error: checked2.error } : { ok: false, error: "Runtime returned invalid base64 content" };
      }
      return {
        ok: true,
        path: cleanPath,
        name,
        format: "base64",
        mimeType,
        size: checked2.byteLength,
        content: checked2.content
      };
    }
    const reportedSize = readFiniteNumber(data.size);
    if (reportedSize !== null && reportedSize > FILE_TEXT_MAX_BYTES) {
      return { ok: false, code: "too_large", error: `File exceeds ${FILE_TEXT_MAX_BYTES} bytes text limit` };
    }
    if (data.format === "base64") {
      return { ok: false, code: "binary", error: "Binary files cannot be opened as text" };
    }
    const content = data.format === "json" ? JSON.stringify(data.content ?? null, null, 2) : String(data.content ?? "");
    if (content.includes("\0")) {
      return { ok: false, code: "binary", error: "Binary files cannot be opened as text" };
    }
    const byteLength = Buffer.byteLength(content, "utf8");
    if (byteLength > FILE_TEXT_MAX_BYTES) {
      return { ok: false, code: "too_large", error: `File exceeds ${FILE_TEXT_MAX_BYTES} bytes text limit` };
    }
    const isNotebook = data.type === "notebook" || cleanPath.endsWith(".ipynb");
    const resolvedSize = reportedSize !== null && reportedSize >= 0 ? reportedSize : metaSize !== null && metaSize >= 0 ? metaSize : byteLength;
    return {
      ok: true,
      path: cleanPath,
      name,
      format: "text",
      mimeType,
      size: resolvedSize,
      content,
      isNotebook
    };
  } catch (err) {
    if (params.signal?.aborted) {
      return cancelledFailure();
    }
    return { ok: false, error: errorMessage(err, [params.proxyToken]) };
  }
}
async function writeColabFile(params) {
  const base = normalizeTrustedProxyBase(params.proxyUrl);
  if (!base) {
    return { ok: false, error: "Untrusted runtime proxy URL" };
  }
  const prepared = prepareColabFileWrite(params);
  if (!prepared.ok) {
    return prepared;
  }
  const fetchFn = params.fetchFn ?? fetch;
  const timeoutMs = params.timeoutMs ?? FILE_TRANSFER_DEFAULT_TIMEOUT_MS;
  try {
    const res = await fetchFn(buildContentsUrl(base, prepared.encodedPath), {
      method: "PUT",
      headers: {
        ...buildProxyHeaders(params.proxyToken),
        "Content-Type": "application/json"
      },
      body: JSON.stringify(prepared.payload),
      signal: AbortSignal.timeout(timeoutMs)
    });
    if (!res.ok) {
      return await contentsHttpFailure(res, params.proxyToken);
    }
    await res.body?.cancel().catch(() => {
    });
    return { ok: true, path: prepared.path };
  } catch (err) {
    return { ok: false, error: errorMessage(err, [params.proxyToken]) };
  }
}
async function mkdirColab(params) {
  const base = normalizeTrustedProxyBase(params.proxyUrl);
  if (!base) {
    return { ok: false, error: "Untrusted runtime proxy URL" };
  }
  const segments = splitColabFilePath(params.path);
  if (segments === null || segments.length === 0) {
    return { ok: false, code: "invalid_path", error: "Invalid or empty directory path" };
  }
  const cleanPath = segments.join("/");
  const encodedPath = segments.map(encodeURIComponent).join("/");
  const fetchFn = params.fetchFn ?? fetch;
  const timeoutMs = params.timeoutMs ?? 15e3;
  try {
    const res = await fetchFn(buildContentsUrl(base, encodedPath), {
      method: "PUT",
      headers: {
        ...buildProxyHeaders(params.proxyToken),
        "Content-Type": "application/json"
      },
      body: JSON.stringify({ type: "directory" }),
      signal: AbortSignal.timeout(timeoutMs)
    });
    if (!res.ok) {
      return await contentsHttpFailure(res, params.proxyToken);
    }
    await res.body?.cancel().catch(() => {
    });
    return { ok: true, path: cleanPath };
  } catch (err) {
    return { ok: false, error: errorMessage(err, [params.proxyToken]) };
  }
}
async function renameColabFile(params) {
  const base = normalizeTrustedProxyBase(params.proxyUrl);
  if (!base) {
    return { ok: false, error: "Untrusted runtime proxy URL" };
  }
  const segments = splitColabFilePath(params.path);
  const newSegments = splitColabFilePath(params.newPath);
  if (segments === null || segments.length === 0 || newSegments === null || newSegments.length === 0) {
    return { ok: false, code: "invalid_path", error: "Invalid or empty file path" };
  }
  const encodedPath = segments.map(encodeURIComponent).join("/");
  const cleanNewPath = newSegments.join("/");
  const fetchFn = params.fetchFn ?? fetch;
  const timeoutMs = params.timeoutMs ?? 15e3;
  try {
    const res = await fetchFn(buildContentsUrl(base, encodedPath), {
      method: "PATCH",
      headers: {
        ...buildProxyHeaders(params.proxyToken),
        "Content-Type": "application/json"
      },
      body: JSON.stringify({ path: cleanNewPath }),
      signal: AbortSignal.timeout(timeoutMs)
    });
    if (!res.ok) {
      return await contentsHttpFailure(res, params.proxyToken);
    }
    await res.body?.cancel().catch(() => {
    });
    return { ok: true, path: cleanNewPath };
  } catch (err) {
    return { ok: false, error: errorMessage(err, [params.proxyToken]) };
  }
}
async function deleteColabFile(params) {
  const base = normalizeTrustedProxyBase(params.proxyUrl);
  if (!base) {
    return { ok: false, error: "Untrusted runtime proxy URL" };
  }
  const segments = splitColabFilePath(params.path);
  if (segments === null || segments.length === 0) {
    return { ok: false, code: "invalid_path", error: "Invalid or empty file path" };
  }
  const cleanPath = segments.join("/");
  const encodedPath = segments.map(encodeURIComponent).join("/");
  const fetchFn = params.fetchFn ?? fetch;
  const timeoutMs = params.timeoutMs ?? 15e3;
  try {
    const res = await fetchFn(buildContentsUrl(base, encodedPath), {
      method: "DELETE",
      headers: buildProxyHeaders(params.proxyToken),
      signal: AbortSignal.timeout(timeoutMs)
    });
    if (!res.ok) {
      return await contentsHttpFailure(res, params.proxyToken);
    }
    await res.body?.cancel().catch(() => {
    });
    return { ok: true, path: cleanPath };
  } catch (err) {
    return { ok: false, error: errorMessage(err, [params.proxyToken]) };
  }
}

// skills/colab-skill/src/workdir.ts
function normalizeWorkdir(input = "") {
  if (typeof input !== "string" || /[\u0000-\u001f\u007f\u2028\u2029]/.test(input)) return null;
  const path = input.trim() || "/content";
  if (!path.startsWith("/")) return null;
  const clean = sanitizeColabFilePath(path);
  return clean === null ? null : "/" + clean;
}

// skills/colab-skill/src/cli.mjs
var help = `Colab Skill \xB7 Node.js 22.18+
node colab.mjs login | logout | list
node colab.mjs ID [--cwd \u8FDC\u7AEF\u7EDD\u5BF9\u8DEF\u5F84] status
node colab.mjs ID [--cwd \u76EE\u5F55] exec "Bash \u547D\u4EE4" | python "Python \u4EE3\u7801" | run \u672C\u5730\u811A\u672C.py
node colab.mjs ID [--cwd \u76EE\u5F55] ls [\u76EE\u5F55] | read \u6587\u4EF6 | write \u6587\u4EF6 \u6587\u672C | mkdir \u76EE\u5F55 | mv \u6E90 \u76EE\u6807 | rm \u8DEF\u5F84
node colab.mjs ID [--cwd \u76EE\u5F55] upload \u672C\u5730\u6587\u4EF6 \u8FDC\u7AEF\u8DEF\u5F84 | download \u8FDC\u7AEF\u8DEF\u5F84 \u672C\u5730\u6587\u4EF6
--cwd \u6307\u5B9A\u8FDC\u7AEF\u5DE5\u4F5C\u76EE\u5F55\u548C\u76F8\u5BF9\u8DEF\u5F84\u7684\u8D77\u70B9\uFF0C\u9ED8\u8BA4 /content\u3002\u5E26 --cwd \u7684 status \u4F1A\u6838\u5BF9\u76EE\u5F55\u3002
exec\u3001python\u3001write \u7684\u5185\u5BB9\u53EF\u7528 - \u4ECE\u6807\u51C6\u8F93\u5165\u8BFB\u53D6\u3002
\u6BCF\u6B21\u4EC5\u4F7F\u7528\u5DF2\u6709 ID\uFF0C\u4E0D\u4F1A\u521B\u5EFA\u6216\u91CA\u653E\u5BB9\u5668\u3002\u6280\u80FD\u72EC\u7ACB\u767B\u5F55\uFF0Clogout \u53EA\u9000\u51FA\u6280\u80FD\u3002`;
function checked(result) {
  if (!result.ok) throw new Error(result.error || "Colab \u8BF7\u6C42\u5931\u8D25");
  return result;
}
function remotePath(input, cwd) {
  const path = sanitizeColabFilePath(input.startsWith("/") ? input : cwd + "/" + input);
  if (path === null || !input.trim()) throw new Error("\u65E0\u6548\u7684\u8FDC\u7AEF\u8DEF\u5F84");
  return path;
}
async function localBytes(path) {
  const meta = await stat2(path);
  if (!meta.isFile() || meta.size > FILE_BINARY_MAX_BYTES) throw new Error("\u4EC5\u652F\u6301\u4E0D\u8D85\u8FC7 30 MiB \u7684\u666E\u901A\u6587\u4EF6");
  return readFile(path);
}
async function readInput(arg, stdin) {
  if (arg !== "-") return arg;
  if (stdin.isTTY) throw new Error("\u8BF7\u901A\u8FC7\u7BA1\u9053\u6216\u91CD\u5B9A\u5411\u63D0\u4F9B\u6807\u51C6\u8F93\u5165");
  const chunks = [];
  let size = 0;
  for await (const chunk of stdin) {
    size += Buffer.byteLength(chunk);
    if (size > FILE_BINARY_MAX_BYTES) throw new Error("\u6807\u51C6\u8F93\u5165\u8FC7\u5927");
    chunks.push(Buffer.from(chunk));
  }
  return Buffer.concat(chunks).toString("utf8");
}
function remoteProgram(command, content, cwd = "/content") {
  if (!content.trim() || content.includes("\0") || Buffer.byteLength(content) > 96 * 1024) {
    throw new Error("\u547D\u4EE4\u4E3A\u7A7A\u3001\u542B NUL \u6216\u8D85\u8FC7 96 KiB\u3002\u5927\u811A\u672C\u8BF7\u5148 upload \u518D exec\u3002");
  }
  const executable = command === "exec" ? "['/bin/bash', '-c', source]" : "[sys.executable, '-u', '-c', source]";
  const program = `import base64, os, subprocess, sys, threading
source = base64.b64decode('${Buffer.from(content).toString("base64")}').decode()
cwd = base64.b64decode('${Buffer.from(cwd).toString("base64")}').decode()
if not os.path.isdir(cwd):
    raise NotADirectoryError('\u5DE5\u4F5C\u76EE\u5F55\u4E0D\u5B58\u5728\u6216\u4E0D\u53EF\u8BBF\u95EE: ' + cwd)
def pump(pipe, stream):
    for line in pipe:
        stream.write(line)
        stream.flush()
with subprocess.Popen(${executable}, cwd=cwd, stdin=subprocess.DEVNULL,
                      stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                      encoding='utf-8', errors='replace') as proc:
    err = threading.Thread(target=pump, args=(proc.stderr, sys.stderr))
    err.start()
    pump(proc.stdout, sys.stdout)
    err.join()
    rc = proc.wait()
    if rc:
        raise RuntimeError('COLAB_EXIT_' + str(rc if rc > 0 else 128 - rc))`;
  return `exec(${JSON.stringify(program)}, {})`;
}
var argumentsNeeded = new Map(Object.entries({
  status: 0,
  ls: 1,
  read: 1,
  write: 2,
  mkdir: 1,
  mv: 2,
  rm: 1,
  upload: 2,
  download: 2,
  exec: 1,
  python: 1,
  run: 1
}));
async function main(argv, options = {}) {
  const session = createSessionStore2(options.store);
  const { stdin = process.stdin, stdout = process.stdout, stderr = process.stderr } = options;
  const output = (data) => stdout.write(JSON.stringify(data) + "\n");
  if (!argv.length || argv[0] === "--help" || argv[0] === "-h") {
    stdout.write(help + "\n");
    return 0;
  }
  const [id, ...rest] = argv;
  const hasCwd = rest[0] === "--cwd";
  const cwd = normalizeWorkdir(hasCwd ? rest[1] : void 0);
  if (!cwd || hasCwd && !rest[1]?.trim()) throw new Error("--cwd \u9700\u8981\u6709\u6548\u7684\u8FDC\u7AEF\u7EDD\u5BF9\u8DEF\u5F84\u3002");
  const [cmd, ...args] = hasCwd ? rest.slice(2) : rest;
  if (argv.length === 1 && id === "login") {
    await login(session, options);
    output({ signedIn: true });
    return 0;
  }
  if (argv.length === 1 && id === "logout") {
    await session.signOut();
    output({ signedIn: false });
    return 0;
  }
  const listOnly = argv.length === 1 && id === "list";
  if (cmd === "ls" && !args.length) args.push(cwd);
  if (!listOnly && (!isValidEndpoint(id) || argumentsNeeded.get(cmd) !== args.length)) {
    throw new Error("\u8BF7\u6307\u5B9A\u5B8C\u6574\u5BB9\u5668 ID \u548C\u6B63\u786E\u7684\u53C2\u6570\u3002\u8FD0\u884C --help \u67E5\u770B\u7528\u6CD5\u3002");
  }
  const fetchFn = (url, init) => (options.fetchFn ?? fetch)(url, { ...init, redirect: "error" });
  const existing = await session.read();
  if (!existing) throw new Error("\u6280\u80FD\u672A\u767B\u5F55\u3002\u8BF7\u8FD0\u884C colab.mjs login\uFF0C\u9009\u62E9\u5BB9\u5668\u6240\u5C5E\u7684\u8D26\u53F7\u3002");
  let current = await session.valid(existing, fetchFn);
  let bearer = current.accessToken;
  let proxy;
  try {
    const assignments = () => listAssignments({ accessToken: bearer, fetchFn });
    let result = await assignments();
    if (!result.ok && result.status === 401) {
      current = await session.valid(current, fetchFn, Date.now, bearer);
      bearer = current.accessToken;
      result = await assignments();
    }
    const rows = checked(result).assignments;
    const summary = (row2) => ({ id: row2.endpoint, accelerator: row2.accelerator, highRam: row2.highRam });
    if (listOnly) {
      output(rows.map(summary));
      return 0;
    }
    const row = rows.find((item) => item.endpoint === id);
    if (!row) throw new Error("\u6307\u5B9A\u5BB9\u5668\u4E0D\u5B58\u5728\u6216\u5DF2\u91CA\u653E\uFF0C\u8BF7\u6838\u5BF9\u8D26\u53F7\u548C\u5BB9\u5668 ID\u3002\u672A\u9009\u62E9\u5176\u4ED6\u5BB9\u5668\u3002");
    proxy = row.proxy;
    if (!proxy || proxy.expiresAt <= Date.now() || !isTrustedProxyUrl(proxy.url)) {
      throw new Error("\u6307\u5B9A\u5BB9\u5668\u7684\u4EE3\u7406\u5730\u5740\u65E0\u6548\u6216\u6388\u6743\u5DF2\u8FC7\u671F\u3002");
    }
    const target = { proxyUrl: proxy.url, proxyToken: proxy.token, fetchFn };
    const [a, b] = args;
    const pathOf = (input) => remotePath(input, cwd);
    const listDirectory = async (input) => {
      const result2 = await listColabFiles({ ...target, path: pathOf(input) });
      if (result2.code === "not_found") throw new Error("\u8FDC\u7AEF\u76EE\u5F55\u4E0D\u5B58\u5728\uFF0C\u8BF7\u68C0\u67E5\u8DEF\u5F84\u6216\u6302\u8F7D\u72B6\u6001\u3002");
      return checked(result2).items;
    };
    if (cmd === "status") {
      if (hasCwd) await listDirectory(cwd);
      output({ ...summary(row), active: true, ...hasCwd ? { cwd } : {} });
    } else if (cmd === "exec" || cmd === "python" || cmd === "run") {
      const source = cmd === "run" ? (await localBytes(a)).toString("utf8") : await readInput(a, stdin);
      const code = remoteProgram(cmd, source, cwd);
      const { kernelId } = checked(await ensureKernel(target));
      const reply = await executeKernelCode({
        ...target,
        kernelId,
        code,
        WebSocketImpl: options.WebSocketImpl,
        timeoutMs: 30 * 6e4,
        onStream: (name, chunk) => (name === "stderr" ? stderr : stdout).write(chunk)
      });
      if (!reply.ok) {
        const match = /^RuntimeError: COLAB_EXIT_(\d+)$/.exec(reply.error || "");
        if (match) return Number(match[1]);
        throw new Error(`${reply.error}\u3002\u8BF7\u5148\u6838\u5BF9\u8FDC\u7AEF\u4EFB\u52A1\u72B6\u6001\uFF0C\u907F\u514D\u91CD\u590D\u6267\u884C\u3002`);
      }
    } else if (cmd === "ls") {
      output(await listDirectory(a));
    } else if (cmd === "read" || cmd === "download") {
      const mode = cmd === "read" ? "text" : "base64";
      const file = checked(await readColabFile({ ...target, path: pathOf(a), mode }));
      if (cmd === "read") {
        if (file.format !== "text") throw new Error("\u4E8C\u8FDB\u5236\u6587\u4EF6\u8BF7\u4F7F\u7528 download");
        stdout.write(file.content);
      } else {
        const content = Buffer.from(file.content, file.format === "base64" ? "base64" : "utf8");
        await writeFile(b, content, { flag: "wx", mode: 384 });
        output({ bytes: content.length });
      }
    } else if (cmd === "upload" || cmd === "write") {
      const upload = cmd === "upload";
      const path = pathOf(upload ? b : a);
      const content = upload ? (await localBytes(a)).toString("base64") : await readInput(b, stdin);
      output(checked(await writeColabFile({ ...target, path, format: upload ? "base64" : "text", content })));
    } else {
      const params = { ...target, path: pathOf(a) };
      if (cmd === "mkdir") output(checked(await mkdirColab(params)));
      if (cmd === "mv") output(checked(await renameColabFile({ ...params, newPath: pathOf(b) })));
      if (cmd === "rm") output(checked(await deleteColabFile(params)));
    }
    return 0;
  } catch (err) {
    throw new Error(redactSensitiveText(err.message, [bearer, proxy?.token]));
  }
}
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main(process.argv.slice(2)).then((code) => {
    process.exitCode = code;
  }).catch((err) => {
    console.error(redactSensitiveText(err.message));
    process.exitCode = 1;
  });
}
export {
  main,
  remoteProgram
};
