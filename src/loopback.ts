import { once } from 'node:events';
import type { Server } from 'node:http';

// OAuth opens in a browser. The terminal uses Node fetch. Both reject ports
// listed at https://fetch.spec.whatwg.org/#port-blocking, even on loopback.
const BLOCKED_PORTS = new Set([1719, 1720, 1723, 2049, 3659, 4045, 4190, 5060, 5061, 6000, 6566,
  6665, 6666, 6667, 6668, 6669, 6679, 6697, 10080]);

export async function listenLoopback(server: Server): Promise<number> {
  for (let attempt = 0; attempt < 8; attempt++) {
    server.listen(0, '127.0.0.1');
    await once(server, 'listening');
    const addr = server.address();
    if (addr && typeof addr !== 'string' && addr.port >= 1024 && !BLOCKED_PORTS.has(addr.port)) return addr.port;
    await new Promise<void>(done => server.close(() => done()));
  }
  throw new Error('Failed to bind a fetch-compatible loopback port');
}
