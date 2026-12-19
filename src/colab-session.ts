import { randomUUID } from 'node:crypto';
import { BUILTIN_OAUTH_CONFIG, refreshOAuthToken, type FetchLike, type TokenPayload } from './colab-oauth.ts';

export type Session = TokenPayload & { sessionId?: string; customSecret?: string };
export type CredentialStore = (action: 'get' | 'set' | 'delete', value?: string) => unknown;
const WINDOW = 300_000;
const LOGIN = 'Google session expired. 请重新登录。';

type SessionLock = <T>(run: () => Promise<T>) => Promise<T>;

// Serialize token rotation, sign-in and sign-out in a single plugin worker.
// The independent CLI supplies its own cross-process lock.
function localSessionLock(): SessionLock {
  let tail = Promise.resolve();
  return run => {
    const result = tail.then(run);
    tail = result.then(() => {}, () => {});
    return result;
  };
}

type Translate = (key: string) => string;

export function parseSession(raw: unknown, t?: Translate): Session | null {
  if (!raw) return null;
  try {
    const value = JSON.parse(String(raw));
    if (typeof value?.accessToken === 'string' && value.accessToken &&
        Number.isFinite(value.expiresAt) && typeof value.clientId === 'string' &&
        (value.authMode === 'custom' || value.clientId === BUILTIN_OAUTH_CONFIG.clientId)) {
      return value;
    }
  } catch { /* Never surface a credential in a parse error. */ }
  throw new Error(t?.('session-read') ?? '无法读取 Colab 授权，请检查凭据存储。');
}

export function createSessionStore(store: CredentialStore, lock: SessionLock = localSessionLock(), t?: Translate) {
  const read = async () => parseSession(await store('get'), t);
  async function save(session: Session) {
    const raw = JSON.stringify(session);
    await store('set', raw);
    const saved = await store('get');
    if (saved !== raw) throw new Error(t?.('session-save') ?? '凭据存储保存验证失败。');
    // Return exactly what the next client will read, including omitted optional fields.
    return JSON.parse(saved) as Session;
  }
  async function remove() {
    await store('delete');
    if (await store('get')) throw new Error(t?.('session-clear') ?? '凭据存储未能清除授权。');
  }
  function replace(tokens: TokenPayload, customSecret?: string) {
    if (tokens.authMode === 'custom' && !customSecret) throw new Error(t?.('session-custom') ?? '缺少自定义 OAuth 配置。');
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
        if (!current || current.sessionId !== initial.sessionId) throw new Error(t?.('session-changed') ?? 'Google 登录已变更，请重试。');
        if (!needsRefresh(current)) return current;
        if (!current.refreshToken) {
          await remove();
          throw Object.assign(new Error(t?.('session-expired') ?? LOGIN), { invalidGrant: true });
        }
        const config = current.authMode === 'custom'
          ? { clientId: current.clientId, clientSecret: current.customSecret || '' }
          : BUILTIN_OAUTH_CONFIG;
        if (!config.clientSecret) throw new Error(t?.('session-custom') ?? '缺少自定义 OAuth 配置。');
        let fresh: TokenPayload;
        try {
          fresh = await refreshOAuthToken({ fetchFn, config, current, nowFn: now });
        } catch (error) {
          if ((error as { invalidGrant?: boolean }).invalidGrant) {
            await remove();
            throw Object.assign(new Error(t?.('session-expired') ?? LOGIN), { invalidGrant: true });
          }
          if (!rejectedToken && now() < current.expiresAt) return current;
          const status = (error as Error).message?.match(/HTTP \d{3}/)?.[0];
          throw new Error((t?.('session-refresh') ?? 'Google token refresh failed，请稍后重试。') + (status ? ' (' + status + ')' : ''));
        }
        return save({ ...current, ...fresh });
      });
    },
  };
}

export type SessionStore = ReturnType<typeof createSessionStore>;
