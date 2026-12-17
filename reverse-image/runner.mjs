// Runs the engines against one image and merges what they returned.
import fs from 'node:fs';
import crypto from 'node:crypto';
import path from 'node:path';
import { launchBrowser } from './engines/util.mjs';
import { ENGINES } from './engines/index.mjs';

const KIND_RANK = { exact: 3, copy: 2, claim: 2, similar: 1 };

function imageMeta(file) {
  const buf = fs.readFileSync(file);
  const sha256 = crypto.createHash('sha256').update(buf).digest('hex');
  let width = null;
  let height = null;
  let type = 'unknown';
  if (buf.length > 24 && buf.toString('ascii', 1, 4) === 'PNG') {
    type = 'png';
    width = buf.readUInt32BE(16);
    height = buf.readUInt32BE(20);
  } else if (buf[0] === 0xff && buf[1] === 0xd8) {
    type = 'jpeg';
    let i = 2;
    while (i < buf.length - 9) {
      if (buf[i] !== 0xff) {
        i++;
        continue;
      }
      const marker = buf[i + 1];
      const len = buf.readUInt16BE(i + 2);
      if (marker >= 0xc0 && marker <= 0xcf && ![0xc4, 0xc8, 0xcc].includes(marker)) {
        height = buf.readUInt16BE(i + 5);
        width = buf.readUInt16BE(i + 7);
        break;
      }
      i += 2 + len;
    }
  } else if (buf.toString('ascii', 0, 4) === 'RIFF' && buf.toString('ascii', 8, 12) === 'WEBP') {
    type = 'webp';
  } else if (buf.toString('ascii', 0, 3) === 'GIF') {
    type = 'gif';
  }
  return { name: path.basename(file), bytes: buf.length, sha256, width, height, type };
}

function merge(engineResults) {
  const byUrl = new Map();
  for (const r of engineResults) {
    for (const m of r.matches || []) {
      const key = m.url;
      if (!byUrl.has(key)) {
        byUrl.set(key, { ...m, engines: [r.label], kinds: { [r.label]: m.kind } });
      } else {
        const prev = byUrl.get(key);
        if (!prev.engines.includes(r.label)) prev.engines.push(r.label);
        prev.kinds[r.label] = m.kind;
        prev.date = prev.date || m.date;
        prev.size = prev.size || m.size;
        prev.account = prev.account || m.account;
        if ((KIND_RANK[m.kind] || 0) > (KIND_RANK[prev.kind] || 0)) prev.kind = m.kind;
      }
    }
  }
  const list = [...byUrl.values()].map((m) => ({ ...m, engineCount: m.engines.length }));
  list.sort(
    (a, b) =>
      (KIND_RANK[b.kind] || 0) - (KIND_RANK[a.kind] || 0) ||
      b.engineCount - a.engineCount ||
      (b.date || '').localeCompare(a.date || '')
  );
  return list;
}

/**
 * @param {string} imagePath  absolute path to the image on this machine
 * @param {{engines?:string[], headless?:boolean, onEvent?:(e:object)=>void}} opts
 */
export async function search(imagePath, opts = {}) {
  const wanted = opts.engines?.length ? opts.engines : Object.keys(ENGINES);
  const emit = opts.onEvent || (() => {});
  const started = Date.now();
  const meta = imageMeta(imagePath);
  const browser = await launchBrowser({ headless: opts.headless ?? false });
  const results = [];
  try {
    const jobs = wanted.map((name, i) => {
      const fn = ENGINES[name];
      if (!fn) return null;
      return (async () => {
        await new Promise((r) => setTimeout(r, i * 900));
        emit({ type: 'engine_start', engine: name });
        let res;
        try {
          res = await fn(browser, imagePath);
        } catch (e) {
          res = { engine: name, label: name, status: 'error', ms: 0, matches: [], note: e.message };
        }
        emit({ type: 'engine_done', engine: name, status: res.status, count: (res.matches || []).length, ms: res.ms });
        emit({ type: 'engine_result', result: res });
        return res;
      })();
    });
    for (const r of await Promise.all(jobs.filter(Boolean))) results.push(r);
  } finally {
    await browser.close().catch(() => {});
  }
  const merged = merge(results);
  const summary = {
    totalMs: Date.now() - started,
    enginesAsked: results.length,
    enginesAnswered: results.filter((r) => r.status === 'ok').length,
    enginesBlocked: results.filter((r) => String(r.status).startsWith('blocked')).length,
    enginesEmpty: results.filter((r) => r.status === 'empty').length,
    enginesError: results.filter((r) => r.status === 'error').length,
    matches: merged.length,
    exact: merged.filter((m) => m.kind === 'exact').length,
    copy: merged.filter((m) => m.kind === 'copy').length,
    similar: merged.filter((m) => m.kind === 'similar').length,
    withAccount: merged.filter((m) => m.account).length,
  };
  return { image: meta, engines: results, merged, summary };
}
