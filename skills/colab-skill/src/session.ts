import { randomUUID } from 'node:crypto';
import { mkdir, rmdir, stat } from 'node:fs/promises';
import { homedir } from 'node:os';
import { join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { BUILTIN_OAUTH_CONFIG, refreshOAuthToken, type FetchLike, type TokenPayload } from '../../../src/colab-oauth.ts';
// @ts-expect-error -- native OS keyring adapter, shared with the JS CLI.
import { keyring } from './keyring.mjs';

export type Session = TokenPayload & { sessionId?: string; customSecret?: string };
export type CredentialStore = (action: 'get' | 'set' | 'delete', value?: string) => unknown;
const WINDOW = 300_000;
const LOGIN = 'Google session expired. 请在插件中登录，或执行 colab.mjs login。';

// No tokens in the filesystem. mkdir serializes rotations, interactive sign-in
// completion and sign-out even when the CLI and the worker are separate processes.
export async function withAuthLock<T>(run: () => Promise<T>, home = homedir()): Promise<T> {
  const dir = join(home, '.orca', 'orca-colab-plugin');
  await mkdir(dir, { recursive: true, mode: 0o700 });
  const path = join(dir, '.auth-lock');
  const deadline = Date.now() + 25_000;
  for (;;) {
    try {
      await mkdir(path, { mode: 0o700 });
      break;
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== 'EEXIST') throw error;
      const info = await stat(path).catch(() => null);
      if (info && Date.now() - info.mtimeMs > 180_000) await rmdir(path).catch(() => {});
      if (Date.now() >= deadline) throw new Error('Google 授权正在更新，请稍后重试。');
      await delay(70);
    }
  }
  try { return await run(); }
  finally { await rmdir(path); }
}

export function parseSession(raw: unknown): Session | null {
  if (!raw) return null;
  try {
    const value = JSON.parse(String(raw));
    if (typeof value?.accessToken === 'string' && value.accessToken &&
        Number.isFinite(value.expiresAt) && typeof value.clientId === 'string' &&
        (value.authMode === 'custom' || value.clientId === BUILTIN_OAUTH_CONFIG.clientId)) {
      return value;
    }
  } catch { /* Never surface a credential in a parse error. */ }
  throw new Error('无法读取 Colab 授权，请检查系统密钥库。');
}

export function createSessionStore(
  store: CredentialStore = keyring,
  lock: typeof withAuthLock = store === keyring ? withAuthLock : async run => run(),
) {
  const read = async () => parseSession(await store('get'));
  async function save(session: Session) {
    const raw = JSON.stringify(session);
    await store('set', raw);
    const saved = await store('get');
    if (saved !== raw) throw new Error('系统密钥库保存验证失败。');
    // Return exactly what the next client will read, including omitted optional fields.
    return JSON.parse(saved) as Session;
  }
  async function remove() {
    await store('delete');
    if (await store('get')) throw new Error('系统密钥库未能清除授权。');
  }
  function replace(tokens: TokenPayload, customSecret?: string) {
    if (tokens.authMode === 'custom' && !customSecret) throw new Error('缺少自定义 OAuth 配置。');
    return save({ ...tokens, sessionId: randomUUID(), ...(customSecret ? { customSecret } : {}) });
  }

  return {
    read,
    signIn: (tokens: TokenPayload, customSecret?: string) => lock(() => replace(tokens, customSecret)),
    signOut: () => lock(remove),
    // Adopt the active plugin account once. An already migrated entry wins on retry.
    migrate: (legacy: Session | null, customSecret?: string, now = Date.now()) => lock(async () => {
      const current = await read();
      if (current?.sessionId) return current;
      if (legacy && (legacy.expiresAt > now || legacy.refreshToken)) {
        return replace(legacy, customSecret);
      }
      return current ? replace(current, current.customSecret) : null;
    }),
    async valid(initial: Session, fetchFn: FetchLike, now = Date.now, rejectedToken?: string) {
      const needsRefresh = (item: Session) =>
        (rejectedToken ? item.accessToken === rejectedToken : now() + WINDOW >= item.expiresAt)
        && (Boolean(item.refreshToken) || now() >= item.expiresAt || Boolean(rejectedToken));
      if (!needsRefresh(initial)) return initial;
      return lock(async () => {
        const current = await read();
        if (!current || current.sessionId !== initial.sessionId) throw new Error('Google 登录已变更，请重试。');
        if (!needsRefresh(current)) return current;
        if (!current.refreshToken) {
          await remove();
          throw Object.assign(new Error(LOGIN), { invalidGrant: true });
        }
        const config = current.authMode === 'custom'
          ? { clientId: current.clientId, clientSecret: current.customSecret || '' }
          : BUILTIN_OAUTH_CONFIG;
        if (!config.clientSecret) throw new Error('缺少自定义 OAuth 配置。');
        let fresh: TokenPayload;
        try {
          fresh = await refreshOAuthToken({ fetchFn, config, current, nowFn: now });
        } catch (error) {
          if ((error as { invalidGrant?: boolean }).invalidGrant) {
            await remove();
            throw Object.assign(new Error(LOGIN), { invalidGrant: true });
          }
          if (!rejectedToken && now() < current.expiresAt) return current;
          const status = (error as Error).message?.match(/HTTP \d{3}/)?.[0];
          throw new Error('Google token refresh failed' + (status ? ' (' + status + ')' : '') + '，请稍后重试。');
        }
        return save({ ...current, ...fresh });
      });
    },
  };
}

export type SessionStore = ReturnType<typeof createSessionStore>;
