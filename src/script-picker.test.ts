import assert from 'node:assert/strict';
import test from 'node:test';
import { openPythonDialog } from './script-picker.ts';

test('system dialogs keep the translated title and the working directory out of executable code', async () => {
  const title = '选择脚本 "Python"';
  const directory = "/tmp/demo's data; $HOME";
  const picked = directory + '/test script.py';
  for (const platform of ['linux', 'darwin', 'win32'] as const) {
    const result = await openPythonDialog(title, directory, platform, async (file, args, env) => {
      if (platform === 'linux') {
        assert.equal(file, '/usr/bin/zenity');
        assert.ok(args.includes('--title=' + title));
        assert.ok(args.includes('--filename=' + directory + '/*.py'));
      } else {
        const script = args[args.indexOf(platform === 'win32' ? '-Command' : '-e') + 1];
        assert.ok(!script.includes(directory) && !script.includes(title));
        if (platform === 'darwin') {
          assert.equal(file, '/usr/bin/osascript');
          assert.deepEqual(args.slice(-2), [title, directory]);
        } else {
          assert.ok(file.endsWith('powershell.exe'));
          assert.equal(env.ORCA_COLAB_TITLE, title);
          assert.equal(env.ORCA_COLAB_DIR, directory);
        }
      }
      return picked + (platform === 'win32' ? '' : '\n');
    });
    assert.equal(result, picked);
  }
});

test('cancellation is distinct from a missing or broken file picker', async () => {
  const fail = (code: string | number) => async () => { throw Object.assign(new Error('failed'), { code }); };
  assert.equal(await openPythonDialog('', '', 'linux', fail(1)), null);
  assert.equal(await openPythonDialog('', '', 'darwin', async () => '\n'), null);
  assert.equal(await openPythonDialog('', '', 'win32', async () => ''), null);
  await assert.rejects(openPythonDialog('', '', 'linux', fail('ENOENT')));
  await assert.rejects(openPythonDialog('', '', 'win32', fail(1)));
  await assert.rejects(openPythonDialog('', '', 'linux', async () => {
    throw Object.assign(new Error('cannot open display'), { code: 1 });
  }));
});
