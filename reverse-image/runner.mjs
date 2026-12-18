// Runs the engines against one image and merges what they returned.
import fs from 'node:fs';
import os from 'node:os';
import crypto from 'node:crypto';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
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

// ── find the face before asking the engines ──
// Reverse image search matches whatever fills the frame. On a campaign photo
// that is the sunglasses, the jacket or the shop page, so the engines come back
// with eyewear and product links instead of the person. Cropping to the biggest
// face first gives them the only part that identifies who this is. If no face is
// found the whole photo is searched, and the page says so instead of pretending.
function faceCrop(imagePath) {
  const out = path.join(os.tmpdir(), `checklink-face-${process.pid}-${Date.now()}.jpg`);
  const script = path.join(path.dirname(new URL(import.meta.url).pathname), 'face_crop.py');
  const python = process.env.PYTHON || process.env.PYTHON_BIN || 'python3';
  const run = spawnSync(python, [script, imagePath, out], { encoding: 'utf8', timeout: 90000 });
  if (run.error) return { found: false, error: run.error.message };
  const line = String(run.stdout || '').trim().split('\n').filter(Boolean).pop() || '';
  let info;
  try {
    info = JSON.parse(line);
  } catch {
    return { found: false, error: String(run.stderr || 'face_crop failed').trim().slice(0, 200) || 'face_crop failed' };
  }
  if (!info.found) {
    try { fs.rmSync(out, { force: true }); } catch {}
    return info;
  }
  return info;
}

// ── keep the results about the person, not the things around them ──
// A photo of a person returns a lot of eyewear, product and drawing hits: the
// engines match the glasses, the jacket or the artwork. Those are real links
// but they answer a different question, so they are separated out and counted
// instead of being shown as if they were her.
const PRODUCT_RE = /(sunglass|eyewear|eyeglass|glasses|optical|frames|prescription|lens|specs?\b|shop|store|buy|sale|cheap|price|amazon|ebay|aliexpress|walmart|farfetch|etsy|product)/i;
const ART_RE = /(deviantart|danbooru|pixiv|artstation|gelbooru|yande\.re|safebooru|konachan|drawing|fanart|illustration|anime)/i;
const PERSON_RE = /(instagram|facebook|vk\.(com|ru)|pinterest|twitter|x\.com|tiktok|imdb|wikipedia|vogue|elle|harpersbazaar|cosmopolitan|people\.com|elle\.com|marieclaire|allure|who\.what\.wear|famousbirthdays|wiki|biography|profile)/i;

export function personScore(m) {
  const text = `${m.title || ''} ${m.url || ''}`;
  let s = 0;
  if (PRODUCT_RE.test(text)) s -= 3;
  if (ART_RE.test(text)) s -= 2;
  if (PERSON_RE.test(text)) s += 2;
  return s;
}

export function splitPersonResults(list) {
  const keep = [];
  const dropped = [];
  for (const m of list) (personScore(m) >= 0 ? keep : dropped).push(m);
  keep.sort((a, b) => personScore(b) - personScore(a));
  return { keep, dropped };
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
  const face = opts.face === false ? { found: false, skipped: true } : faceCrop(imagePath);
  const engineImage = face.found && face.crop ? face.crop : imagePath;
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
          res = await fn(browser, engineImage);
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
    if (face.found && face.crop) {
      try { fs.rmSync(face.crop, { force: true }); } catch {}
    }
  }
  const mergedAll = merge(results);
  const { keep: merged, dropped } = splitPersonResults(mergedAll);
  const summary = {
    matchesAll: mergedAll.length,
    droppedNotPerson: dropped.length,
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
    faceFound: !!face.found,
    faceCrop: face.found ? face.crop_size || null : null,
    faceError: face.found ? null : face.error || (face.skipped ? 'skipped' : 'none'),
  };
  return { image: { ...meta, face }, engines: results, merged, dropped, summary };
}
