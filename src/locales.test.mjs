import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import test from 'node:test';
import { createLocalePreferences, localeCode, translator } from './locales.mjs';

const codes = ['en', 'zh-CN', 'de', 'ja', 'hi', 'fr', 'ru', 'it', 'pt-BR', 'es', 'ko', 'id', 'zh-TW', 'ar', 'bn', 'ur', 'pt-PT'];
const read = name => readFileSync(new URL(name, import.meta.url), 'utf8');
const dictionary = code => JSON.parse(read('./locales/' + code + '.json'));
const placeholders = text => (text.match(/\{\d+\}/g) ?? []).sort();

test('every menu option has a PNG flag and a complete dictionary with matching arguments', async () => {
  const en = dictionary('en');
  const preferences = await createLocalePreferences({ get: async () => null });
  const { code, options } = preferences.response(true);
  assert.equal(code, 'en');
  assert.deepEqual(options.map(option => option.code), codes);
  const files = readdirSync(new URL('./locales/', import.meta.url)).filter(name => name.endsWith('.json'));
  assert.deepEqual(files.sort(), codes.map(code => code + '.json').sort());
  for (const { code, name, flag } of options) {
    const messages = dictionary(code);
    assert.equal(messages['language-name'], name);
    assert.match(flag, /^data:image\/png;base64,iVBORw0KGgo/);
    assert.deepEqual(Object.keys(messages).sort(), Object.keys(en).sort(), code);
    for (const [key, value] of Object.entries(messages)) {
      assert.ok(typeof value === 'string' && value.trim(), code + ' ' + key);
      assert.deepEqual(placeholders(value), placeholders(en[key]), code + ' ' + key);
    }
    assert.ok(messages['job-path'].includes('/content/test.py'), code);
    assert.ok(messages['toast-drive-mounted'].includes('/content/drive'), code);
  }
});

test('the connection prompt controls and copy messages name the Harness or Agent in every language', () => {
  for (const code of codes) {
    const messages = dictionary(code);
    const name = code.startsWith('zh-') ? /\bHarness\b/ : /\bAgent\b/;
    for (const key of ['btn-harness', 'harness-cwd', 'harness-copied', 'harness-manual']) {
      assert.match(messages[key], name, code + ' ' + key);
    }
  }
});

test('GPU activity and VRAM usage have separate labels in every language', () => {
  for (const code of codes) {
    const messages = dictionary(code);
    assert.ok(messages['stat-gpu-usage'] && messages['stat-vram-usage'], code);
    assert.notEqual(messages['stat-gpu-usage'], messages['stat-vram-usage'], code);
  }
});

test('panel and worker have messages for literal translation keys', () => {
  const en = dictionary('en');
  for (const file of ['panel.html', 'worker.ts', 'terminal-client.mjs', 'colab-oauth.ts', 'colab-session.ts']) {
    const source = read('./' + file);
    for (const [, key] of source.matchAll(/(?:data-i18n(?:-[\w-]+)?=|\b(?:t|text|translate)(?:\?\.)?\()["']([\w.-]+)["'](?!\s*\+)/g)) {
      assert.ok(Object.hasOwn(en, key), file + ' ' + key);
    }
  }
  assert.ok(en['opt-highram']);
  assert.equal(en['opt-highram-desc'], undefined);
  assert.ok(en['hw-multi-hint']);
  assert.equal(en['opt-allow-mismatch'], undefined);
  assert.doesNotMatch(read('./panel.html'), /allow-mismatch|allowSpecMismatch/);
});

test('old preferences, invalid languages and failed or overlapping writes', async () => {
  const values = new Map([['colab.settings', { lang: 'zh' }]]);
  const storage = {
    get: async key => values.get(key),
    async set(key, code) {
      if (code === 'de') throw new Error('write failed');
      values.set(key, code);
    },
  };
  const prefs = await createLocalePreferences(storage);
  assert.equal(prefs.code, 'zh-CN');
  assert.equal(prefs.t('btn-signin'), translator('zh')('btn-signin'));
  for (const code of ['../en', '__proto__', 'constructor', '', null, ['en']]) {
    assert.equal(localeCode(code), null);
    await assert.rejects(prefs.select(code), /Unsupported locale/);
  }
  await assert.rejects(prefs.select('de'), /write failed/);
  assert.equal(prefs.code, 'zh-CN');
  const [first, last] = await Promise.all([prefs.select('fr'), prefs.select('ar')]);
  assert.equal(first.code, 'fr');
  assert.equal(last.code, 'ar');
  assert.equal((await createLocalePreferences(storage)).code, 'ar');
  assert.equal(prefs.t('choose-language', '$&'), last.strings['choose-language'].replace('{0}', () => '$&'));
});
