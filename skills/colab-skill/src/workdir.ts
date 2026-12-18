import { sanitizeColabFilePath } from '../../../src/colab-runtime.ts';

// Use the same absolute Linux path for the prompt, Jupyter Contents and Popen,
// even when the Harness runs on Windows. Only an empty field means /content.
export function normalizeWorkdir(input: unknown = ''): string | null {
  if (typeof input !== 'string' || /[\u0000-\u001f\u007f\u2028\u2029]/.test(input)) return null;
  const path = input.trim() || '/content';
  if (!path.startsWith('/')) return null;
  const clean = sanitizeColabFilePath(path);
  return clean === null ? null : '/' + clean;
}
