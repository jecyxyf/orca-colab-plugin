#!/usr/bin/env node
/**
 * Lightweight standalone terminal client for Google Colab `/colab/tty` WebSocket.
 * Follows googlecolab/colab-vscode protocol:
 *   - Endpoint: wss://<proxy-host>/colab/tty
 *   - Headers:  X-Colab-Runtime-Proxy-Token, X-Colab-Client-Agent
 *   - Send:     {"data": string} | {"cols": number, "rows": number}
 *   - Receive:  {"data": string}
 *
 * Script tickets use a one-way worker output stream instead of a remote TTY.
 * Zero external dependencies (requires Node.js 22+/24 built-in WebSocket & fetch).
 * Credentials are never passed on CLI or env; they are claimed once from the
 * plugin worker's 127.0.0.1 loopback server using a short-lived ticket.
 */
import { writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { translator } from './locales.mjs';

const REFRESH_BUFFER_MS = 5 * 60 * 1000;
const REFRESH_RETRY_MS = 30 * 1000;
const MAX_TIMEOUT_MS = 60 * 1000;
const MAX_PENDING_MESSAGES = 64;
const MAX_RECONNECT_ATTEMPTS = 10;

const ANSI_RESET = '\x1b[0m';
const ANSI_INFO = '\x1b[36m';
const ANSI_WARN = '\x1b[33m';
const ANSI_ERR = '\x1b[31m';

function parseArgs(argv) {
  let port = 0;
  let ticket = '';
  let lang = 'en';
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--port' && i + 1 < argv.length) {
      port = Number.parseInt(argv[++i], 10);
    } else if (arg === '--lang' && i + 1 < argv.length) {
      lang = argv[++i];
    } else if (arg === '--ticket' && i + 1 < argv.length) {
      ticket = String(argv[++i] ?? '').trim();
    }
  }
  return { port, ticket, lang };
}

function redact(text, secrets) {
  let out = String(text ?? '');
  for (const s of secrets) {
    if (s && s.length >= 6) {
      out = out.split(s).join('[redacted]');
    }
  }
  out = out.replace(/wss?:\/\/[^\s/]+/gi, '[redacted-host]');
  return out;
}

async function decodeWsData(data) {
  if (typeof data === 'string') return data;
  if (data instanceof ArrayBuffer) return Buffer.from(data).toString('utf8');
  if (ArrayBuffer.isView(data)) return Buffer.from(data.buffer, data.byteOffset, data.byteLength).toString('utf8');
  if (data && typeof data.text === 'function') return await data.text();
  return String(data ?? '');
}

export async function runTerminalClient(options) {
  const {
    port,
    ticket,
    terminalExitDir = tmpdir(),
    stdin = process.stdin,
    stdout = process.stdout,
    fetchFn = globalThis.fetch,
    WebSocketImpl = globalThis.WebSocket,
    nowFn = Date.now,
    setTimeoutFn = (fn, ms) => setTimeout(fn, ms),
    clearTimeoutFn = h => clearTimeout(h),
    // Let libuv finish pending fetch/console work on Windows before Node exits.
    onExit = code => { process.exitCode = code; },
    registerSignals = true,
  } = options;

  const t = translator(options.lang);
  const writeLine = (color, text) => {
    try {
      stdout.write(`${color}${text}${ANSI_RESET}\r\n`);
    } catch {
      // Ignore write errors on closed stdout.
    }
  };

  if (!Number.isInteger(port) || port <= 0 || port > 65535 || !ticket) {
    writeLine(ANSI_ERR, '[Colab] ' + t('terminal-args'));
    onExit(1);
    return;
  }

  const baseUrl = `http://127.0.0.1:${port}`;
  let wsUrl = '';
  let proxyToken = '';
  let expiresAt = 0;
  let refreshSecret = '';
  let exitMarker = '';
  let clientAgent = 'vscode';
  let label = 'Colab';
  let ws = null;
  let hasConnectedOnce = false;
  let closing = false;
  let readingStdin = false;
  let rawModeEnabled = false;
  let refreshTimer = null;
  let reconnectTimer = null;
  let refreshInFlight = null;
  let refreshRevoked = false;
  let runtimeGone = false;
  let reconnectAttempts = 0;
  const pendingMessages = [];
  async function showScriptOutput(response) {
    const decoder = new TextDecoder();
    const running = new Set();
    let pending = '';
    let lastCode = null;
    let shared = false;
    let lineOwner = null;
    writeLine(ANSI_INFO, '[Colab] ' + t('terminal-wait'));
    for await (const chunk of response.body) {
      const lines = (pending + decoder.decode(chunk, { stream: true })).split('\n');
      pending = lines.pop();
      for (const line of lines) {
        if (!line) continue; // Keepalive during silent training.
        const event = JSON.parse(line);
        const run = event.run ?? 1;
        if (event.started) {
          running.add(run);
          if (run > 1) {
            shared = true;
            writeLine(ANSI_INFO, '\r\n[Colab] ' + t('terminal-start', run));
            lineOwner = null;
          }
          continue;
        }
        const label = shared ? '[' + t('terminal-run', run) + '] ' : '';
        if (typeof event.text === 'string') {
          if (!shared) {
            stdout.write(event.text);
          } else if (event.text) {
            // Label each line, keeping fragments of the same line together.
            if (lineOwner !== null && lineOwner !== run) stdout.write('\r\n');
            const prefix = lineOwner === run ? '' : label;
            stdout.write(prefix + event.text.replace(/(\r\n|\n|\r)(?=[^\r\n])/g, '$1' + label));
            lineOwner = /[\r\n]$/.test(event.text) ? null : run;
          }
          continue;
        }
        if (!Object.hasOwn(event, 'exitCode')) continue;
        running.delete(run);
        lastCode = Number.isInteger(event.exitCode) ? event.exitCode : null;
        const heading = '\r\n[Colab] ' + label;
        if (lastCode === null) {
          writeLine(ANSI_WARN, heading + t('terminal-unknown'));
        } else if (lastCode === -1) {
          writeLine(ANSI_ERR, heading + t('terminal-no-script'));
        } else {
          writeLine(lastCode === 0 ? ANSI_INFO : ANSI_ERR, heading + t('terminal-exit', lastCode));
        }
        lineOwner = null;
      }
    }
    if (running.size) {
      writeLine(ANSI_WARN, '\r\n[Colab] ' + t('terminal-lost'));
      return 1;
    }
    return lastCode !== null && lastCode >= 0 ? lastCode : 1;
  }

  const secrets = () => [ticket, proxyToken, refreshSecret];

  const clearTimers = () => {
    if (refreshTimer !== null) {
      clearTimeoutFn(refreshTimer);
      refreshTimer = null;
    }
    if (reconnectTimer !== null) {
      clearTimeoutFn(reconnectTimer);
      reconnectTimer = null;
    }
  };

  const notifyExit = async () => {
    if (!refreshRevoked) {
      const res = await fetchFn(baseUrl + '/terminal-ended', {
        method: 'POST',
        headers: { Authorization: 'Bearer ' + refreshSecret },
        signal: AbortSignal.timeout(2000),
        redirect: 'error',
      }).catch(() => null);
      void res?.body?.cancel().catch(() => {});
      if (res?.ok) return;
    }
    // A reload closes the old worker's bridge. Leave only an empty, exclusive
    // marker for this launch, after stdin has been returned to the shell.
    if (/^[\w-]{32}$/.test(exitMarker)) {
      const path = resolve(terminalExitDir, 'orca-colab-plugin-' + exitMarker + '.exit');
      await writeFile(path, '', { flag: 'wx', mode: 0o600 });
    }
  };

  const cleanup = (exitCode = 0) => {
    if (closing) return;
    closing = true;
    clearTimers();
    if (stdin && typeof stdin.off === 'function') {
      stdin.off('data', onStdinData);
      stdin.off('end', onStdinEnd);
      if (readingStdin) stdin.pause?.();
    }
    if (stdout && typeof stdout.off === 'function') {
      stdout.off('resize', onResize);
    }
    if (registerSignals) {
      process.off('SIGINT', onSignal);
      process.off('SIGTERM', onSignal);
      process.off('SIGHUP', onSignal);
    }
    if (rawModeEnabled && stdin && typeof stdin.setRawMode === 'function') {
      try { stdin.setRawMode(false); } catch {}
      rawModeEnabled = false;
    }
    if (ws) {
      try {
        if (ws.readyState === 0 || ws.readyState === 1) {
          ws.close(1000, 'client exit');
        }
      } catch {}
      ws = null;
    }
    if (refreshSecret && !runtimeGone) void notifyExit().catch(() => {});
    onExit(exitCode);
  };

  const sendJson = obj => {
    const payload = JSON.stringify(obj);
    if (ws && ws.readyState === 1) {
      try { ws.send(payload); } catch {}
      return;
    }
    if (ws && ws.readyState === 0 && pendingMessages.length < MAX_PENDING_MESSAGES) {
      pendingMessages.push(payload);
    }
  };

  const sendCurrentSize = () => {
    const cols = Number(stdout?.columns);
    const rows = Number(stdout?.rows);
    if (Number.isInteger(cols) && cols > 0 && Number.isInteger(rows) && rows > 0) {
      sendJson({ cols, rows });
    }
  };

  const onStdinData = chunk => {
    if (closing) return;
    const data = typeof chunk === 'string' ? chunk : chunk.toString('utf8');
    if (data) sendJson({ data });
  };

  const onStdinEnd = () => cleanup(0);
  const onResize = () => sendCurrentSize();
  const onSignal = () => cleanup(0);

  const armRefreshTimer = (refreshAt) => {
    if (refreshTimer !== null) {
      clearTimeoutFn(refreshTimer);
      refreshTimer = null;
    }
    if (closing || refreshRevoked || runtimeGone || !refreshSecret) return;
    const now = nowFn();
    const ttl = expiresAt - now;
    const target = Number.isFinite(refreshAt) && refreshAt > now
      ? refreshAt : now + Math.max(10_000, ttl / 2, ttl - REFRESH_BUFFER_MS);
    refreshTimer = setTimeoutFn(() => {
      refreshTimer = null;
      if (closing || refreshRevoked || runtimeGone) return;
      if (target > nowFn()) armRefreshTimer(target);
      else void refreshCredentials(false);
    }, Math.min(target - now, MAX_TIMEOUT_MS));
  };

  const refreshCredentials = async (force = false) => {
    if (closing || refreshRevoked || runtimeGone || !refreshSecret) return false;
    if (refreshInFlight) return await refreshInFlight;
    const run = (async () => {
      try {
        const res = await fetchFn(`${baseUrl}/refresh`, {
          method: 'POST',
          headers: {
            Authorization: `Bearer ${refreshSecret}`,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({ force }),
        });
        if (closing) return false;
        if (res.status === 404) {
          runtimeGone = true;
          return false;
        }
        if (res.status === 401) {
          refreshRevoked = true;
          writeLine(ANSI_WARN, '\r\n[Colab] ' + t('terminal-restarted'));
          return false;
        }
        if (!res.ok) {
          armRefreshTimer(nowFn() + REFRESH_RETRY_MS);
          return false;
        }
        const data = await res.json();
        if (closing) return false;
        if (typeof data?.wsUrl === 'string' && data.wsUrl) wsUrl = data.wsUrl;
        if (typeof data?.proxyToken === 'string' && data.proxyToken) proxyToken = data.proxyToken;
        if (typeof data?.expiresAt === 'number' && Number.isFinite(data.expiresAt)) expiresAt = data.expiresAt;
        if (typeof data?.clientAgent === 'string' && data.clientAgent) clientAgent = data.clientAgent;
        armRefreshTimer(data?.refreshAt);
        return true;
      } catch {
        if (!closing) armRefreshTimer(nowFn() + REFRESH_RETRY_MS);
        return false;
      }
    })();
    refreshInFlight = run;
    try {
      return await run;
    } finally {
      if (refreshInFlight === run) refreshInFlight = null;
    }
  };

  const scheduleReconnect = () => {
    if (closing || reconnectTimer !== null) return;
    if (runtimeGone) {
      writeLine(ANSI_WARN, '\r\n[Colab] ' + t('terminal-gone'));
      cleanup(0);
      return;
    }
    if (refreshRevoked) {
      writeLine(ANSI_ERR, '\r\n[Colab] ' + t('terminal-renew'));
      cleanup(1);
      return;
    }
    reconnectAttempts += 1;
    if (reconnectAttempts > MAX_RECONNECT_ATTEMPTS) {
      writeLine(ANSI_ERR, '\r\n[Colab] ' + t('terminal-retry-failed'));
      cleanup(1);
      return;
    }
    const delayMs = Math.min(1000 * Math.pow(2, reconnectAttempts - 1), 15_000);
    writeLine(ANSI_WARN, '\r\n[Colab] ' + t('terminal-retry', Math.round(delayMs / 1000), reconnectAttempts, MAX_RECONNECT_ATTEMPTS));
    reconnectTimer = setTimeoutFn(async () => {
      reconnectTimer = null;
      if (closing) return;
      await refreshCredentials(true);
      if (closing) return;
      if (runtimeGone) {
        writeLine(ANSI_WARN, '[Colab] ' + t('terminal-gone'));
        cleanup(0);
        return;
      }
      if (refreshRevoked) {
        writeLine(ANSI_ERR, '[Colab] ' + t('terminal-renew'));
        cleanup(1);
        return;
      }
      connectWs();
    }, delayMs);
  };

  const connectWs = () => {
    if (closing) return;
    let socket;
    try {
      socket = new WebSocketImpl(wsUrl, {
        headers: {
          'X-Colab-Runtime-Proxy-Token': proxyToken,
          'X-Colab-Client-Agent': clientAgent,
        },
      });
    } catch (err) {
      writeLine(ANSI_ERR, '[Colab] ' + t('terminal-failed', redact(err instanceof Error ? err.message : err, secrets())));
      scheduleReconnect();
      return;
    }
    ws = socket;

    socket.addEventListener('open', () => {
      if (closing || ws !== socket) {
        try { socket.close(1000); } catch {}
        return;
      }
      reconnectAttempts = 0;
      writeLine(ANSI_INFO, '[Colab] ' + t(hasConnectedOnce ? 'terminal-back' : 'terminal-ready', label));
      sendCurrentSize();
      hasConnectedOnce = true;
      while (pendingMessages.length > 0 && socket.readyState === 1) {
        const msg = pendingMessages.shift();
        try { socket.send(msg); } catch {}
      }
    });

    socket.addEventListener('message', async ev => {
      if (closing || ws !== socket) return;
      try {
        const raw = await decodeWsData(ev.data);
        const parsed = JSON.parse(raw);
        if (parsed && typeof parsed === 'object' && typeof parsed.data === 'string') {
          stdout.write(parsed.data);
        }
      } catch {
        // Ignore malformed frames matching colab-vscode behavior.
      }
    });

    socket.addEventListener('error', ev => {
      if (closing || ws !== socket) return;
      const msg = ev?.message || ev?.error?.message || '';
      if (msg) {
        writeLine(ANSI_ERR, '\r\n[Colab] ' + t('terminal-error', redact(msg, secrets())));
      }
    });

    socket.addEventListener('close', ev => {
      if (ws === socket) ws = null;
      if (closing) return;
      const code = typeof ev?.code === 'number' ? ev.code : 1006;
      if (code === 1000) {
        writeLine(ANSI_INFO, '\r\n[Colab] ' + t('terminal-closed'));
        cleanup(0);
        return;
      }
      scheduleReconnect();
    });
  };

  // 1. Claim one-time launch ticket from local plugin worker.
  try {
    const res = await fetchFn(`${baseUrl}/claim`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ticket }),
    });
    if (!res.ok) {
      writeLine(ANSI_ERR, '[Colab] ' + t('terminal-ticket', res.status));
      cleanup(1);
      return;
    }
    if (res.headers?.get('content-type')?.startsWith('application/x-ndjson')) {
      cleanup(await showScriptOutput(res));
      return;
    }
    const info = await res.json();
    wsUrl = String(info?.wsUrl ?? '');
    proxyToken = String(info?.proxyToken ?? '');
    expiresAt = Number(info?.expiresAt ?? 0);
    refreshSecret = String(info?.refreshSecret ?? '');
    exitMarker = String(info?.exitMarker ?? '');
    clientAgent = typeof info?.clientAgent === 'string' && info.clientAgent ? info.clientAgent : 'vscode';
    label = typeof info?.label === 'string' && info.label ? info.label : 'Colab';
    if (!wsUrl || !proxyToken || !refreshSecret || !Number.isFinite(expiresAt)) {
      writeLine(ANSI_ERR, '[Colab] ' + t('terminal-incomplete'));
      cleanup(1);
      return;
    }
  } catch (err) {
    writeLine(ANSI_ERR, '[Colab] ' + t('terminal-local', redact(err instanceof Error ? err.message : err, secrets())));
    cleanup(1);
    return;
  }

  writeLine(ANSI_INFO, '[Colab] ' + t('terminal-connecting', label));
  if (stdin && stdin.isTTY && typeof stdin.setRawMode === 'function') {
    try {
      stdin.setRawMode(true);
      rawModeEnabled = true;
    } catch {}
  }
  if (stdin && typeof stdin.resume === 'function') {
    readingStdin = true;
    stdin.resume();
  }
  if (stdin && typeof stdin.on === 'function') {
    stdin.on('data', onStdinData);
    stdin.on('end', onStdinEnd);
  }
  if (stdout && typeof stdout.on === 'function') {
    stdout.on('resize', onResize);
  }
  if (registerSignals) {
    process.on('SIGINT', onSignal);
    process.on('SIGTERM', onSignal);
    process.on('SIGHUP', onSignal);
  }

  armRefreshTimer();
  connectWs();
}

if (import.meta.main ?? (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url)) {
  void runTerminalClient(parseArgs(process.argv.slice(2)));
}
