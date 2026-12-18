import { createHash, randomUUID } from 'node:crypto';
import { lstat, mkdir, readFile, rename, unlink, writeFile } from 'node:fs/promises';
import { homedir } from 'node:os';
import { join } from 'node:path';

const hash = bytes => createHash('sha256').update(bytes).digest('hex');
const files = ['SKILL.md', 'scripts/colab.mjs'];

async function inspect(path) {
  try { return await lstat(path); }
  catch (err) { if (err.code !== 'ENOENT') throw err; }
}

// Only install the two public resources, never user credentials, tests or source trees.
// A new plugin version may update an unmodified installation, not local customizations.
export async function deploySkill(previous = {}, home = homedir()) {
  const base = join(home, '.orca', 'orca-colab-plugin');
  const root = join(base, 'colab-skill');
  for (const dir of [base, root, join(root, 'scripts')]) {
    await mkdir(dir, { recursive: true, mode: 0o700 });
    if (!(await lstat(dir)).isDirectory()) throw new Error('Unsafe skill directory');
  }
  const hashes = {};
  const updates = [];
  for (const name of files) {
    const data = await readFile(new URL(name, import.meta.url));
    const path = join(root, name);
    hashes[name] = hash(data);
    const info = await inspect(path);
    if (info) {
      if (!info.isFile()) throw new Error('Unsafe skill file');
      const existing = hash(await readFile(path));
      if (existing === hashes[name]) continue;
      if (existing !== previous?.[name]) throw new Error('Local skill has been modified');
    }
    updates.push({ path, data });
  }
  for (const { path, data } of updates) {
    const temp = path + '.' + randomUUID() + '.tmp';
    try {
      await writeFile(temp, data, { flag: 'wx', mode: 0o600 });
      await rename(temp, path);
    } finally {
      await unlink(temp).catch(() => {});
    }
  }
  return hashes;
}
