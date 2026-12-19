#!/usr/bin/env node
// Browser end-to-end test for the proxyfor WebUI.
//
// Usage:
//   cargo build
//   node tests/e2e-webui.mjs
//
// Optional env vars:
//   CHROME_PATH          Path to a Chrome/Chromium executable
//   PROXYFOR_BIN         Path to the proxyfor binary (default: target/debug/proxyfor)
//   E2E_ALLOW_NETWORK=1  Load the real CDN assets instead of local stubs

import assert from 'node:assert/strict';
import { spawn, execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';

const require = createRequire(import.meta.url);
const scriptDir = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(scriptDir, '..');

function loadPlaywright() {
  try {
    return require('playwright');
  } catch {
    const globalRoot = execFileSync('npm', ['root', '-g'], { encoding: 'utf8' }).trim();
    return require(path.join(globalRoot, 'playwright'));
  }
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function waitFor(fn, label, timeout = 10000, interval = 100) {
  const deadline = Date.now() + timeout;
  let lastError;
  while (Date.now() < deadline) {
    try {
      const value = await fn();
      if (value) return value;
    } catch (error) {
      lastError = error;
    }
    await sleep(interval);
  }
  throw new Error(`Timed out waiting for ${label}${lastError ? `: ${lastError.message}` : ''}`);
}

function getFreePort() {
  return new Promise((resolve, reject) => {
    const server = net.createServer();
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const { port } = server.address();
      server.close(() => resolve(port));
    });
  });
}

function requestViaProxy(proxyPort, targetUrl, { method = 'GET', headers = {}, body } = {}) {
  return new Promise((resolve, reject) => {
    const target = new URL(targetUrl);
    const req = http.request(
      {
        host: '127.0.0.1',
        port: proxyPort,
        method,
        path: targetUrl,
        headers: { Host: target.host, ...headers },
      },
      (res) => {
        const chunks = [];
        res.on('data', (chunk) => chunks.push(chunk));
        res.on('end', () => {
          resolve({
            status: res.statusCode,
            headers: res.headers,
            body: Buffer.concat(chunks),
          });
        });
      },
    );
    req.on('error', reject);
    if (body) req.write(body);
    req.end();
  });
}

function attachWebSocket(server) {
  server.on('upgrade', (req, socket) => {
    if (!req.url || !req.url.startsWith('/ws')) {
      socket.destroy();
      return;
    }
    const key = req.headers['sec-websocket-key'];
    const accept = createHash('sha1')
      .update(`${key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11`)
      .digest('base64');
    socket.write(
      'HTTP/1.1 101 Switching Protocols\r\n' +
        'Upgrade: websocket\r\n' +
        'Connection: Upgrade\r\n' +
        `Sec-WebSocket-Accept: ${accept}\r\n\r\n`,
    );

    const sendText = (text) => {
      const payload = Buffer.from(text, 'utf8');
      let header;
      if (payload.length < 126) {
        header = Buffer.from([0x81, payload.length]);
      } else if (payload.length < 65536) {
        header = Buffer.alloc(4);
        header[0] = 0x81;
        header[1] = 126;
        header.writeUInt16BE(payload.length, 2);
      } else {
        header = Buffer.alloc(10);
        header[0] = 0x81;
        header[1] = 127;
        header.writeBigUInt64BE(BigInt(payload.length), 2);
      }
      socket.write(Buffer.concat([header, payload]));
    };

    let buffer = Buffer.alloc(0);
    socket.on('error', () => {});
    socket.on('data', (chunk) => {
      buffer = Buffer.concat([buffer, chunk]);
      while (buffer.length >= 2) {
        const first = buffer[0];
        const second = buffer[1];
        const opcode = first & 0x0f;
        const masked = (second & 0x80) !== 0;
        let length = second & 0x7f;
        let offset = 2;
        if (length === 126) {
          if (buffer.length < 4) return;
          length = buffer.readUInt16BE(2);
          offset = 4;
        } else if (length === 127) {
          if (buffer.length < 10) return;
          length = Number(buffer.readBigUInt64BE(2));
          offset = 10;
        }
        const maskSize = masked ? 4 : 0;
        if (buffer.length < offset + maskSize + length) return;
        let payload = buffer.subarray(offset + maskSize, offset + maskSize + length);
        if (masked) {
          const mask = buffer.subarray(offset, offset + 4);
          const decoded = Buffer.alloc(length);
          for (let i = 0; i < length; i += 1) {
            decoded[i] = payload[i] ^ mask[i % 4];
          }
          payload = decoded;
        } else {
          payload = Buffer.from(payload);
        }
        buffer = buffer.subarray(offset + maskSize + length);

        if (opcode === 0x1) {
          sendText(`echo:${payload.toString('utf8')}`);
        } else if (opcode === 0x8) {
          if (!socket.destroyed) socket.end(Buffer.from([0x88, 0x00]));
          return;
        } else if (opcode === 0x9) {
          const pong = Buffer.alloc(2 + payload.length);
          pong[0] = 0x8a;
          pong[1] = payload.length;
          payload.copy(pong, 2);
          socket.write(pong);
        }
      }
    });
  });
}

function startOrigin() {
  return new Promise((resolve, reject) => {
    const sockets = new Set();
    const server = http.createServer(async (req, res) => {
      try {
        const url = new URL(req.url, 'http://127.0.0.1');
        if (req.method === 'GET' && url.pathname === '/page') {
          res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
          res.end(
            '<!doctype html><html><head><title>origin</title>' +
              '<link rel="icon" href="data:,"></head>' +
              '<body><h1>origin</h1><a href="/api">api</a></body></html>',
          );
          return;
        }
        if (req.method === 'GET' && url.pathname === '/api') {
          res.writeHead(200, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ message: 'hello-e2e', items: [1, 2, 3] }));
          return;
        }
        if (req.method === 'POST' && url.pathname === '/echo') {
          const chunks = [];
          for await (const chunk of req) chunks.push(chunk);
          res.writeHead(200, {
            'content-type': req.headers['content-type'] || 'application/octet-stream',
          });
          res.end(Buffer.concat(chunks));
          return;
        }
        if (req.method === 'GET' && url.pathname === '/xss') {
          res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
          res.end(
            '<!doctype html><link rel="icon" href="data:,">' +
              '<img src=x onerror="window.__xss=\'executed\'">',
          );
          return;
        }
        if (req.method === 'GET' && url.pathname === '/binary') {
          res.writeHead(200, { 'content-type': 'application/octet-stream' });
          res.end(Buffer.from([0, 1, 2, 3, 254, 255]));
          return;
        }
        res.writeHead(404, { 'content-type': 'text/plain' });
        res.end('not found');
      } catch (error) {
        res.writeHead(500, { 'content-type': 'text/plain' });
        res.end(String(error));
      }
    });
    server.on('connection', (socket) => {
      sockets.add(socket);
      socket.on('close', () => sockets.delete(socket));
    });
    attachWebSocket(server);
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const port = server.address().port;
      resolve({
        port,
        async close() {
          for (const socket of sockets) socket.destroy();
          await new Promise((done) => server.close(() => done()));
        },
      });
    });
  });
}

function cdnStubs() {
  return {
    'highlight.min.js': `(function () {
      function esc(value) {
        return String(value ?? '').replace(/[&<>"']/g, (ch) => ({
          '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;',
        }[ch]));
      }
      window.hljs = {
        getLanguage: function () { return true; },
        highlight: function (value) { return { value: esc(value) }; },
        highlightAuto: function (value) { return { value: esc(value) }; },
      };
    })();`,
    'clipboard.min.js': `(function () {
      window.ClipboardJS = {
        copy: function (text) {
          window.__copied = text;
          if (navigator.clipboard && navigator.clipboard.writeText) {
            navigator.clipboard.writeText(text).catch(function () {});
          }
        },
      };
    })();`,
    'beautify.js': 'window.js_beautify = function (value) { return value; };',
    'beautify-css.js': 'window.css_beautify = function (value) { return value; };',
    'beautify-html.js': 'window.html_beautify = function (value) { return value; };',
  };
}

async function installCdnRoute(context) {
  if (process.env.E2E_ALLOW_NETWORK === '1') return;
  const stubs = cdnStubs();
  await context.route('https://unpkg.com/**', async (route) => {
    const url = route.request().url();
    if (url.endsWith('.css')) {
      await route.fulfill({
        status: 200,
        contentType: 'text/css; charset=utf-8',
        body: '',
      });
      return;
    }
    const key = Object.keys(stubs).find((name) => url.includes(name));
    if (!key) {
      await route.abort();
      return;
    }
    await route.fulfill({
      status: 200,
      contentType: 'application/javascript; charset=utf-8',
      body: stubs[key],
    });
  });
}

async function startProxyfor(binary, port, homeDir) {
  const stdoutPath = path.join(homeDir, 'proxyfor.stdout.log');
  const stderrPath = path.join(homeDir, 'proxyfor.stderr.log');
  const stdoutFd = fs.openSync(stdoutPath, 'w');
  const stderrFd = fs.openSync(stderrPath, 'w');
  const child = spawn(binary, ['-l', `127.0.0.1:${port}`, '--web'], {
    env: { ...process.env, HOME: homeDir, USERPROFILE: homeDir, PROXYFOR_HOME: homeDir },
    stdio: ['ignore', stdoutFd, stderrFd],
  });
  fs.closeSync(stdoutFd);
  fs.closeSync(stderrFd);

  const deadline = Date.now() + 10000;
  while (Date.now() < deadline) {
    if (child.exitCode !== null) {
      throw new Error(
        `proxyfor exited early with ${child.exitCode}\n${fs.readFileSync(stderrPath, 'utf8')}`,
      );
    }
    const connected = await new Promise((resolve) => {
      const socket = net.connect(port, '127.0.0.1');
      socket.once('connect', () => {
        socket.destroy();
        resolve(true);
      });
      socket.once('error', () => {
        socket.destroy();
        resolve(false);
      });
    });
    if (connected) {
      return { child, stdoutPath, stderrPath };
    }
    await sleep(50);
  }
  child.kill('SIGKILL');
  throw new Error(`Timed out waiting for proxyfor\n${fs.readFileSync(stderrPath, 'utf8')}`);
}

async function stopProxyfor(proc) {
  if (!proc) return { stdout: '', stderr: '' };
  const { child } = proc;
  if (child.exitCode === null && child.signalCode === null) {
    const exited = new Promise((resolve) => child.once('exit', resolve));
    child.kill('SIGINT');
    await Promise.race([exited, sleep(2000)]);
    if (child.exitCode === null && child.signalCode === null) {
      const killed = new Promise((resolve) => child.once('exit', resolve));
      child.kill('SIGKILL');
      await Promise.race([killed, sleep(2000)]);
    }
  }
  return {
    stdout: fs.existsSync(proc.stdoutPath) ? fs.readFileSync(proc.stdoutPath, 'utf8') : '',
    stderr: fs.existsSync(proc.stderrPath) ? fs.readFileSync(proc.stderrPath, 'utf8') : '',
  };
}

async function launchBrowser(chromium) {
  const candidates = [
    process.env.CHROME_PATH,
    '/usr/bin/google-chrome',
    '/usr/bin/chromium',
    '/usr/bin/chromium-browser',
  ].filter(Boolean);
  const executablePath = candidates.find((candidate) => fs.existsSync(candidate));
  return chromium.launch({
    headless: true,
    ...(executablePath ? { executablePath } : {}),
    args: ['--no-sandbox'],
  });
}

async function main() {
  const { chromium } = loadPlaywright();
  const binary =
    process.env.PROXYFOR_BIN ||
    path.join(repoRoot, 'target', 'debug', process.platform === 'win32' ? 'proxyfor.exe' : 'proxyfor');
  assert.ok(fs.existsSync(binary), `proxyfor binary not found at ${binary}; run \`cargo build\` first`);

  const homeDir = fs.mkdtempSync(path.join(os.tmpdir(), 'proxyfor-webui-e2e-'));
  let origin;
  let proxyProc;
  let browser;

  try {
    origin = await startOrigin();
    const proxyPort = await getFreePort();
    proxyProc = await startProxyfor(binary, proxyPort, homeDir);
    browser = await launchBrowser(chromium);

    const webuiContext = await browser.newContext();
    await installCdnRoute(webuiContext);
    const webPage = await webuiContext.newPage();
    const pageErrors = [];
    webPage.on('pageerror', (error) => pageErrors.push(error.message));
    webPage.on('console', (message) => {
      if (message.type() === 'error') pageErrors.push(message.text());
    });

    await webPage.goto(`http://127.0.0.1:${proxyPort}/__proxyfor__/`);
    assert.equal(await webPage.title(), 'proxyfor');
    assert.equal(await webPage.locator('tr[data-traffic-id]').count(), 0);

    const proxiedContext = await browser.newContext({
      proxy: { server: `http://127.0.0.1:${proxyPort}`, bypass: '<-loopback>' },
      ignoreHTTPSErrors: true,
    });
    const proxiedPage = await proxiedContext.newPage();
    const originUrl = `http://127.0.0.1:${origin.port}`;

    const response = await proxiedPage.goto(`${originUrl}/page`);
    assert.equal(response.status(), 200);
    assert.ok((await proxiedPage.textContent('h1')).includes('origin'));

    const apiRes = await requestViaProxy(proxyPort, `${originUrl}/api`);
    assert.equal(apiRes.status, 200);
    assert.equal(JSON.parse(apiRes.body.toString()).message, 'hello-e2e');

    const payload = `<img src=x onerror="window.__xss='executed'">`;
    const echoRes = await requestViaProxy(proxyPort, `${originUrl}/echo`, {
      method: 'POST',
      headers: {
        'content-type': 'text/plain',
        'content-length': Buffer.byteLength(payload),
      },
      body: payload,
    });
    assert.equal(echoRes.status, 200);
    assert.equal(echoRes.body.toString(), payload);

    const xssRes = await requestViaProxy(proxyPort, `${originUrl}/xss`);
    assert.equal(xssRes.status, 200);
    assert.ok(xssRes.body.toString().includes('onerror'));

    const binaryRes = await requestViaProxy(proxyPort, `${originUrl}/binary`);
    assert.equal(binaryRes.status, 200);
    assert.deepEqual([...binaryRes.body], [0, 1, 2, 3, 254, 255]);

    const wsMessage = await proxiedPage.evaluate(
      (port) =>
        new Promise((resolve, reject) => {
          const ws = new WebSocket(`ws://127.0.0.1:${port}/ws`);
          const timeout = setTimeout(() => reject(new Error('websocket timeout')), 5000);
          ws.onopen = () => ws.send('hello');
          ws.onmessage = (event) => {
            clearTimeout(timeout);
            const value = event.data;
            ws.close();
            resolve(value);
          };
          ws.onerror = () => {
            clearTimeout(timeout);
            reject(new Error('websocket error'));
          };
        }),
      origin.port,
    );
    assert.equal(wsMessage, 'echo:hello');

    const rows = webPage.locator('tr[data-traffic-id]');
    await waitFor(async () => (await rows.count()) === 6, '6 traffic rows');
    const rowTexts = await rows.allTextContents();
    assert.ok(
      rowTexts.some(
        (text) => text.includes(`/page`) && text.includes('GET') && text.includes('200'),
      ),
      `missing /page row: ${JSON.stringify(rowTexts)}`,
    );
    assert.ok(rowTexts.some((text) => text.includes('/echo') && text.includes('POST')));
    assert.ok(rowTexts.some((text) => text.includes('/xss')));
    assert.ok(rowTexts.some((text) => text.includes('/binary')));
    assert.ok(
      rowTexts.some((text) => text.includes('/ws') && text.includes('101') && text.includes('WEBSOCKET')),
      `missing websocket row: ${JSON.stringify(rowTexts)}`,
    );

    // Live search filter.
    await webPage.fill('#search', 'echo');
    assert.equal(await webPage.locator('tr[data-traffic-id]:not(.hidden)').count(), 1);
    assert.ok(
      (await webPage.locator('tr[data-traffic-id]:not(.hidden)').first().innerText()).includes(
        '/echo',
      ),
    );
    await webPage.fill('#search', '');
    assert.equal(await webPage.locator('tr[data-traffic-id]:not(.hidden)').count(), 6);

    // Response body with HTML payload must be escaped, not executed.
    await webPage.locator('tr[data-traffic-id]', { hasText: '/xss' }).click();
    await webPage.locator('div.tab[data-tab="res"]').click();
    await waitFor(
      async () => {
        const text = await webPage.locator('.main-view').innerText();
        return text.includes('<img src=x onerror=');
      },
      'xss response body',
    );
    assert.equal(await webPage.evaluate(() => window.__xss), undefined);
    assert.equal(await webPage.locator('.main-view img[src="x"]').count(), 0);

    // Request body with HTML payload must also be escaped.
    await webPage.locator('tr[data-traffic-id]', { hasText: '/echo' }).click();
    await webPage.locator('div.tab[data-tab="req"]').click();
    await waitFor(
      async () => (await webPage.locator('.main-view').innerText()).includes('<img src=x onerror='),
      'echo request body',
    );
    assert.equal(await webPage.evaluate(() => window.__xss), undefined);
    assert.equal(await webPage.locator('.main-view img[src="x"]').count(), 0);

    // Binary response shows a download link.
    await webPage.locator('tr[data-traffic-id]', { hasText: '/binary' }).click();
    await webPage.locator('div.tab[data-tab="res"]').click();
    await waitFor(
      async () => (await webPage.locator('.main-view .media-view a[download]').count()) > 0,
      'binary download link',
    );
    assert.ok(
      (await webPage.locator('.main-view .media-view a[download]').innerText()).includes(
        'Download the binary data',
      ),
    );

    // Copy as cURL.
    await webPage.locator('tr[data-traffic-id]', { hasText: '/echo' }).click();
    await webPage.locator('div.tab[data-tab="req"]').click();
    await waitFor(
      async () => (await webPage.locator('.main-view .firstline').innerText()).includes('/echo'),
      'echo details',
    );
    await webPage.locator('.copy-dropdown .dropbtn').click();
    await webPage.locator('.copy-dropdown .dropdown-content a[data-kind="curl"]').click();
    const copied = await waitFor(
      async () => {
        const value = await webPage.evaluate(() => window.__copied || '');
        return value.includes('/echo') ? value : '';
      },
      'copied curl command',
    );
    assert.ok(copied.includes(`curl ${originUrl}/echo`));
    assert.ok(copied.includes('-X POST'));

    // Export all traffics.
    const exports = [
      ['markdown', '.md', `# GET ${originUrl}/page 200`],
      ['curl', '.sh', `curl ${originUrl}/echo`],
      ['har', '.har', `"url": "${originUrl}/echo"`],
    ];
    for (const [kind, ext, needle] of exports) {
      await webPage.locator('.export-dropdown .dropbtn').click();
      const [download] = await Promise.all([
        webPage.waitForEvent('download', { timeout: 5000 }),
        webPage.locator(`.export-dropdown .dropdown-content a[data-kind="${kind}"]`).click(),
      ]);
      assert.equal(download.suggestedFilename(), `proxyfor_all_traffics${ext}`);
      const downloadPath = await download.path();
      const content = fs.readFileSync(downloadPath, 'utf8');
      assert.ok(content.includes(needle), `${kind} export missing ${needle}`);
      if (kind === 'har') {
        const har = JSON.parse(content);
        assert.equal(har.log.entries.length, 6);
      }
    }

    // WebSocket detail view renders sent and received messages.
    await webPage.locator('tr[data-traffic-id]', { hasText: '/ws' }).click();
    await webPage.waitForSelector('.tab[data-tab="ws"]:not(.hidden)');
    await webPage.locator('div.tab[data-tab="ws"]').click();
    await waitFor(
      async () => (await webPage.locator('.main-view .ws-msg').count()) >= 2,
      'websocket messages',
    );
    const wsView = await webPage.locator('.main-view').innerText();
    assert.ok(wsView.includes('hello'));
    assert.ok(wsView.includes('echo:hello'));
    assert.ok((await webPage.locator('.main-view .ws-send').count()) >= 1);
    assert.ok((await webPage.locator('.main-view .ws-recv').count()) >= 1);

    await webPage.waitForTimeout(200);
    assert.deepEqual(pageErrors, []);

    const logs = await stopProxyfor(proxyProc);
    proxyProc = null;
    assert.ok(logs.stderr.includes(`HTTP(S) proxy listening at 127.0.0.1:${proxyPort}`));
    assert.ok(!logs.stderr.includes('panicked at'));

    await proxiedContext.close();
    await webuiContext.close();
    console.log('WebUI e2e passed: traffic list, live updates, filter, details, WebSocket, XSS escaping, copy and export');
  } finally {
    if (browser) await browser.close().catch(() => {});
    await stopProxyfor(proxyProc).catch(() => {});
    if (origin) await origin.close().catch(() => {});
    fs.rmSync(homeDir, { recursive: true, force: true });
  }
}

main().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
