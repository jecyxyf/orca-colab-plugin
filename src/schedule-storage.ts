import type { JsonValue, OrcaWorkerApi } from 'orca/worker';

// Preserve the order of snapshots even if one write fails. A rejected write
// still reaches its caller, so execution can stop before a destructive action.
export function scheduleWriter(
  key: string,
  snapshot: () => JsonValue,
  retry: (save: (orca: OrcaWorkerApi) => Promise<void>) => void,
) {
  let tail = Promise.resolve();
  function save(orca: OrcaWorkerApi, edit?: (write: (value: JsonValue) => Promise<void>) => Promise<void>) {
    const write = async (next: JsonValue) => {
      if (next !== null) return orca.storage.set(key, next);
      // Some hosts can replace a value even when deletion is unavailable.
      try { await orca.storage.delete(key); }
      catch { await orca.storage.set(key, null); }
    };
    const result = tail.then(() => edit ? edit(write) : write(snapshot()));
    tail = result.catch(() => {
      orca.log(`Colab: could not persist ${key}`);
      retry(save);
    });
    return result;
  }
  return save;
}
