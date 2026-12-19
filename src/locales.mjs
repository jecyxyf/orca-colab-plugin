import { readFileSync } from 'node:fs';

// Keep the TPS menu order. Only these codes can be used to look up files.
const flags = {
  en: 'us', 'zh-CN': 'cn', de: 'de', ja: 'jp', hi: 'in', fr: 'fr', ru: 'ru', it: 'it',
  'pt-BR': 'br', es: 'es', ko: 'kr', id: 'id', 'zh-TW': 'tw', ar: 'sa', bn: 'bd', ur: 'pk', 'pt-PT': 'pt',
};
const preferencesKey = 'panel-language';
const dictionaries = new Map();

export function localeCode(value) {
  if (value === 'zh') return 'zh-CN';
  return typeof value === 'string' && Object.hasOwn(flags, value) ? value : null;
}

function dictionary(code) {
  if (!dictionaries.has(code)) {
    const url = new URL('./locales/' + code + '.json', import.meta.url);
    const messages = JSON.parse(readFileSync(url, 'utf8'));
    dictionaries.set(code, Object.assign(Object.create(null), messages));
  }
  return dictionaries.get(code);
}

export function translator(language) {
  const messages = dictionary(localeCode(language) ?? 'en');
  const english = dictionary('en');
  return (key, ...args) => (messages[key] ?? english[key] ?? key)
    .replace(/\{(\d+)\}/g, (_, index) => args[index] ?? '');
}

let options;
function languageOptions() {
  options ??= Object.entries(flags).map(([code, flag]) => ({
    code, name: dictionary(code)['language-name'],
    flag: 'data:image/png;base64,' + readFileSync(new URL('./locales/flags/' + flag + '.png', import.meta.url), 'base64'),
  }));
  return options;
}

export async function createLocalePreferences(storage) {
  const saved = await storage.get(preferencesKey).catch(() => null);
  const legacy = saved == null ? await storage.get('colab.settings').catch(() => null) : null;
  let code = localeCode(saved ?? legacy?.lang) ?? 'en';
  let translate = translator(code);
  let writing = Promise.resolve();

  function response(includeOptions = false) {
    const result = { code, strings: { ...dictionary('en'), ...dictionary(code) } };
    if (includeOptions) result.options = languageOptions();
    return result;
  }

  function select(requested, onChange) {
    const next = localeCode(requested);
    if (!next) return Promise.reject(new Error('Unsupported locale'));
    const selected = writing.then(async () => {
      if (code !== next) {
        const t = translator(next);
        await storage.set(preferencesKey, next);
        code = next;
        translate = t;
        onChange?.();
      }
      return response();
    });
    writing = selected.catch(() => {});
    return selected;
  }

  return { get code() { return code; }, t: (...args) => translate(...args), response, select };
}
