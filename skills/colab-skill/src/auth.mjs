import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import {
  BUILTIN_OAUTH_CONFIG as client, buildGoogleAuthUrl, exchangeCodeForTokens,
  generatePkcePair, getRequestedScopes, startLoopbackAuthServer,
} from '../../../src/colab-oauth.ts';

async function openBrowser(url) {
  const [cmd, args] = process.platform === 'win32'
    ? ['rundll32.exe', ['url.dll,FileProtocolHandler', url]]
    : [process.platform === 'darwin' ? 'open' : 'xdg-open', [url]];
  try {
    await promisify(execFile)(cmd, args, { timeout: 15_000, windowsHide: true });
  } catch {
    throw new Error('无法打开默认浏览器。请在本机桌面环境中重新运行 login。');
  }
}

export async function login(session, { open = openBrowser, fetchFn = fetch, stderr = process.stderr } = {}) {
  const existing = await session.read();
  if (existing) {
    try {
      await session.valid(existing, fetchFn);
      return;
    } catch (error) {
      if (!error.invalidGrant) throw error;
    }
  }
  stderr.write('请在本机浏览器中使用容器所属的 Google 账号完成授权。\n');
  const pkce = generatePkcePair();
  const server = await startLoopbackAuthServer({ expectedState: pkce.state });
  const { redirectUri } = server;
  try {
    const url = buildGoogleAuthUrl({
      clientId: client.clientId, redirectUri, state: pkce.state,
      codeChallenge: pkce.codeChallenge, scopes: getRequestedScopes(false),
    });
    const [{ code }] = await Promise.all([server.waitForCallback, open(url)]);
    const tokens = await exchangeCodeForTokens({
      fetchFn, config: client, authMode: 'builtin', code,
      codeVerifier: pkce.codeVerifier, redirectUri,
    });
    await session.signIn(tokens);
  } finally {
    await server.close();
  }
}
