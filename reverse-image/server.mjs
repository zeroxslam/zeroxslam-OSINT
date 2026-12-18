// Local server for the zeroxslam OSINT reverse-image page.
// Binds to 127.0.0.1 only. The image is written to a temp file, handed to the
// engines, and deleted. Nothing is stored on any server of ours.
import http from 'node:http';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawn } from 'node:child_process';
import { search } from './runner.mjs';
import { resolveOwners } from './resolve.mjs';
import { launchBrowser } from './engines/util.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PORT = Number(process.env.PORT || 8765);
const HOST = '127.0.0.1';

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.svg': 'image/svg+xml',
};

function serveFile(res, file) {
  fs.readFile(file, (err, buf) => {
    if (err) {
      res.writeHead(404).end('not found');
      return;
    }
    res.writeHead(200, { 'content-type': MIME[path.extname(file)] || 'application/octet-stream' });
    res.end(buf);
  });
}

async function readBody(req, limit = 25 * 1024 * 1024) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on('data', (c) => {
      size += c.length;
      if (size > limit) {
        reject(new Error('الصورة أكبر من 25 ميجا'));
        req.destroy();
        return;
      }
      chunks.push(c);
    });
    req.on('end', () => resolve(Buffer.concat(chunks)));
    req.on('error', reject);
  });
}

/** The avatar sits on a CDN that may refuse a hotlink from another origin, so
 *  we fetch it once and hand the bytes to the page. */
async function proxyAvatar(res, url) {
  try {
    const r = await fetch(url, { headers: { 'user-agent': 'Mozilla/5.0', accept: 'image/*' } });
    if (!r.ok) {
      res.writeHead(404).end('no avatar');
      return;
    }
    const buf = Buffer.from(await r.arrayBuffer());
    res.writeHead(200, { 'content-type': r.headers.get('content-type') || 'image/jpeg', 'cache-control': 'max-age=3600' });
    res.end(buf);
  } catch {
    res.writeHead(502).end('avatar failed');
  }
}

/** Open a link in whatever browser the machine has set as its default. The
 *  response waits only for the process to start, never for the browser to close. */
function openInDefaultBrowser(target) {
  const attempts = process.platform === 'darwin'
    ? [['open', [target]]]
    : process.platform === 'win32'
      ? [['cmd', ['/c', 'start', '', target]]]
      : [['xdg-open', [target]], ['firefox', [target]], ['firefox-esr', [target]]];
  return new Promise((resolve) => {
    const tryFrom = (i) => {
      if (i >= attempts.length) {
        resolve({ ok: false, error: 'مفيش متصفح افتراضي ولا xdg-open على الجهاز' });
        return;
      }
      const [cmd, args] = attempts[i];
      let done = false;
      const child = spawn(cmd, args, { detached: true, stdio: 'ignore' });
      child.on('error', () => {
        if (done) return;
        done = true;
        tryFrom(i + 1);
      });
      child.on('spawn', () => {
        if (done) return;
        done = true;
        child.unref();
        resolve({ ok: true, via: 'default' });
      });
    };
    tryFrom(0);
  });
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, `http://${HOST}:${PORT}`);

  if (req.method === 'GET' && (url.pathname === '/' || url.pathname === '/index.html')) {
    return serveFile(res, path.join(__dirname, 'ui', 'index.html'));
  }
  if (req.method === 'GET' && /^\/(app\.js|style\.css)$/.test(url.pathname)) {
    return serveFile(res, path.join(__dirname, 'ui', url.pathname.slice(1)));
  }
  if (req.method === 'GET' && url.pathname === '/api/avatar') {
    const u = url.searchParams.get('u');
    if (!u) return res.writeHead(400).end('missing u');
    return proxyAvatar(res, u);
  }
  if (req.method === 'POST' && url.pathname === '/api/search') {
    let tmp = null;
    try {
      const buf = await readBody(req);
      if (!buf.length) throw new Error('مفيش صورة');
      const name = (req.headers['x-filename'] || 'image.jpg').toString().replace(/[^\w.\-]/g, '_');
      tmp = path.join(os.tmpdir(), `zx-osint-${Date.now()}-${name}`);
      fs.writeFileSync(tmp, buf);

      const wantResolve = url.searchParams.get('resolve') !== '0';
      const only = url.searchParams.get('engines');
      const result = await search(tmp, {
        engines: only ? only.split(',') : undefined,
        headless: process.env.HEADLESS === '1' ? true : process.env.HEADLESS === '0' ? false : !process.env.DISPLAY,
      });

      if (wantResolve && result.merged.length) {
        const browser = await launchBrowser({ headless: process.env.HEADLESS === '1' ? true : process.env.HEADLESS === '0' ? false : !process.env.DISPLAY });
        try {
          const info = await resolveOwners(browser, result.merged, {
            limit: Number(url.searchParams.get('owners') || 8),
          });
          result.owners = info;
        } finally {
          await browser.close().catch(() => {});
        }
      }
      result.summary.withAccount = result.merged.filter((m) => m.owner?.handle || m.account).length;
      res.writeHead(200, { 'content-type': 'application/json; charset=utf-8' });
      res.end(JSON.stringify(result));
    } catch (e) {
      res.writeHead(500, { 'content-type': 'application/json; charset=utf-8' });
      res.end(JSON.stringify({ error: e.message }));
    } finally {
      if (tmp) fs.rm(tmp, { force: true }, () => {});
    }
    return;
  }
  if (req.method === 'POST' && url.pathname === '/api/open') {
    // A result link must open in the default browser, not in whatever browser shows this page.
    let body = null;
    try {
      const raw = await readBody(req, 8 * 1024);
      body = JSON.parse(raw.toString('utf8') || '{}');
    } catch {
      body = null;
    }
    let target = null;
    try {
      target = new URL(String((body && body.url) || ''));
    } catch {
      target = null;
    }
    if (!target || (target.protocol !== 'http:' && target.protocol !== 'https:')) {
      res.writeHead(400, { 'content-type': 'application/json; charset=utf-8' });
      res.end(JSON.stringify({ ok: false, error: 'اللينك لازم يبدأ بـ http أو https' }));
      return;
    }
    const opened = await openInDefaultBrowser(target.toString());
    res.writeHead(200, { 'content-type': 'application/json; charset=utf-8' });
    res.end(JSON.stringify(opened));
    return;
  }
  if (req.method === 'GET' && url.pathname === '/api/engines') {
    res.writeHead(200, { 'content-type': 'application/json; charset=utf-8' });
    res.end(
      JSON.stringify([
        { id: 'google', label: 'Google Lens' },
        { id: 'yandex', label: 'Yandex' },
        { id: 'tineye', label: 'TinEye' },
        { id: 'bing', label: 'Bing' },
        { id: 'baidu', label: 'Baidu' },
        { id: 'sogou', label: 'Sogou' },
        { id: 'saucenao', label: 'SauceNAO' },
      ])
    );
    return;
  }
  res.writeHead(404).end('not found');
});

server.listen(PORT, HOST, () => {
  console.log(`zeroxslam OSINT reverse image search: http://${HOST}:${PORT}`);
  console.log('محلي بس. الصورة بتتبعت للمحركات، ومش بتتحفظ عندنا.');
});
