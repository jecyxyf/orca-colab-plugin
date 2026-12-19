import { mkdir, rmdir, stat } from 'node:fs/promises';
import { homedir } from 'node:os';
import { join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { createSessionStore as makeSessionStore, type CredentialStore } from '../../../src/colab-session.ts';
// @ts-expect-error -- only the standalone CLI uses the native keyring.
import { keyring } from './keyring.mjs';

export { parseSession, type Session, type SessionStore, type CredentialStore } from '../../../src/colab-session.ts';

// Only the independent CLI processes need a shared filesystem lock.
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

export function createSessionStore(
  store: CredentialStore = keyring,
  lock = store === keyring ? withAuthLock : undefined,
) {
  return makeSessionStore(store, lock);
}
