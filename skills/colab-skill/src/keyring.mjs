import { spawnSync } from 'node:child_process';

const service = 'org.orca.colab-skill';
const account = 'default';

// Use stdin for writes. No token is placed in argv, env, the skill folder or logs.
export function keyring(action, value = '', platform = process.platform, run = spawnSync) {
  function invoke(command, args, input = '', missing = -1) {
    const result = run(command, args, { input, encoding: 'utf8', timeout: 30_000, windowsHide: true });
    if (result.status === missing && (missing !== 1 || !result.stderr)) return '';
    if (result.error || result.status !== 0) {
      throw new Error(`系统密钥库不可用，请检查 ${command} 并解锁密钥库。`);
    }
    return result.stdout.trim();
  }
  if (platform === 'linux') {
    const attrs = ['service', service, 'account', account];
    if (action === 'set') return invoke('/usr/bin/secret-tool', ['store', '--label=Orca Colab', ...attrs], value);
    return invoke('/usr/bin/secret-tool', [action === 'get' ? 'lookup' : 'clear', ...attrs], '', 1);
  }
  if (platform === 'darwin') {
    const attrs = ['-a', account, '-s', service];
    if (action === 'set') {
      // Only base64, never server-supplied text, enters the security command language.
      const data = Buffer.from(value).toString('base64');
      invoke('/usr/bin/security', ['-i'], `add-generic-password -U -a ${account} -s ${service} -w ${data}\n`);
      if (keyring('get', '', platform, run) !== value) throw new Error('钥匙串写入失败');
      return;
    }
    if (action === 'delete') return invoke('/usr/bin/security', ['delete-generic-password', ...attrs], '', 44);
    const data = invoke('/usr/bin/security', ['find-generic-password', ...attrs, '-w'], '', 44);
    return Buffer.from(data, 'base64').toString();
  }
  if (platform === 'win32') {
    const task = {
      set: '$vault.Add([Windows.Security.Credentials.PasswordCredential]::new($service, $user, [Console]::In.ReadToEnd()))',
      get: '$item.RetrievePassword(); [Console]::Out.Write($item.Password)',
      delete: '$vault.Remove($item)',
    }[action];
    const script = `
      $ErrorActionPreference = 'Stop'
      $service = '${service}'; $user = '${account}'
      $vault = [Windows.Security.Credentials.PasswordVault,Windows.Security.Credentials,ContentType=WindowsRuntime]::new()
      ${action === 'set' ? '' : '$item = $vault.RetrieveAll() | Where-Object { $_.Resource -eq $service -and $_.UserName -eq $user } | Select-Object -First 1; if (!$item) {exit 0}'}
      ${task}
    `;
    return invoke('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', script], value);
  }
  throw new Error('此系统暂无支持的凭据存储。');
}
