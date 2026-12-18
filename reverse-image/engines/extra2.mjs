// Two more free indexes that take an upload with no account:
// trace.moe (anime scenes, a plain JSON API) and IQDB (anime/illustration).
// Neither invents anything: trace.moe's own similarity score decides whether a
// hit is worth showing, and IQDB is read from its result table.
import fs from 'node:fs';
import { sleep, newPage, makeMatch, pickSize, domainOf, blockState } from './util.mjs';

const ANIME_MIN_SIMILARITY = 0.85;

// ─────────────────────────────── trace.moe ───────────────────────────────
export async function tracemoe(browser, imagePath) {
  const t0 = Date.now();
  try {
    const buf = fs.readFileSync(imagePath);
    const form = new FormData();
    form.append('image', new Blob([buf]), 'image.jpg');
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), 30000);
    const res = await fetch('https://api.trace.moe/search?anilistInfo=false', {
      method: 'POST',
      body: form,
      signal: ctrl.signal,
    }).finally(() => clearTimeout(timer));
    if (!res.ok) {
      return { engine: 'tracemoe', label: 'trace.moe', status: 'error', ms: Date.now() - t0, matches: [], note: `trace.moe رجع HTTP ${res.status}.` };
    }
    const data = await res.json();
    if (data.error) {
      return { engine: 'tracemoe', label: 'trace.moe', status: 'error', ms: Date.now() - t0, matches: [], note: data.error };
    }
    const matches = [];
    for (const r of data.result || []) {
      if (!r || (r.similarity ?? 0) < ANIME_MIN_SIMILARITY) continue;
      const title = (r.anilist && (r.anilist.title?.romaji || r.anilist.title?.native)) || r.filename || 'anime scene';
      const url = r.anilist && r.anilist.id ? `https://anilist.co/anime/${r.anilist.id}` : r.video || null;
      if (!url) continue;
      matches.push(makeMatch({
        url,
        title: `${title}${r.episode ? ` — حلقة ${r.episode}` : ''}`,
        kind: 'exact',
        date: r.from ? new Date(r.from * 1000).toISOString().slice(0, 10) : null,
      }));
    }
    return {
      engine: 'tracemoe',
      label: 'trace.moe',
      status: matches.length ? 'ok' : 'empty',
      ms: Date.now() - t0,
      matches,
      note: matches.length ? null : 'trace.moe فهرسه أفلام أنيمي بس، ومفيش مشهد فيه الصورة دي بدرجة تشابه كافية.',
    };
  } catch (e) {
    return { engine: 'tracemoe', label: 'trace.moe', status: 'error', ms: Date.now() - t0, matches: [], note: e.message };
  }
}

// ──────────────────────────────── IQDB ────────────────────────────────
export async function iqdb(browser, imagePath) {
  const page = await newPage(browser, 45000);
  const t0 = Date.now();
  try {
    await page.goto('https://iqdb.org/', { waitUntil: 'domcontentloaded' });
    await sleep(1200);
    const blocked0 = blockState(await page.evaluate(() => document.body.innerText));
    if (blocked0) return { engine: 'iqdb', label: 'IQDB', status: blocked0, ms: Date.now() - t0, matches: [], note: 'IQDB عرض تحقق بدل الصفحة.' };
    const input = await page.$('input[type=file]');
    if (!input) return { engine: 'iqdb', label: 'IQDB', status: 'error', ms: Date.now() - t0, matches: [], note: 'مفيش مكان لرفع الصورة في IQDB.' };
    await input.uploadFile(imagePath);
    await page.evaluate(() => {
      const form = document.querySelector('input[type=file]')?.closest('form');
      if (form) form.submit();
    }).catch(() => {});
    await page.waitForFunction(() => /\/result|iqdb\.org\/$/i.test(location.href) && document.querySelector('table, .pages, #pages'), { timeout: 45000 }).catch(() => {});
    await sleep(2500);
    const engineUrl = page.url();
    const text = await page.evaluate(() => document.body.innerText);
    const blocked = blockState(text);
    if (blocked) return { engine: 'iqdb', label: 'IQDB', status: blocked, ms: Date.now() - t0, matches: [], engineUrl, note: 'IQDB عرض تحقق بعد الرفع.' };
    const noMatch = /no relevant matches|No match/i.test(text);
    const rows = await page.evaluate(() => {
      const out = [];
      for (const a of document.querySelectorAll('a[href^="http"]')) {
        if (/iqdb\.org/.test(a.href)) continue;
        const box = a.closest('tr,li,div') || a.parentElement;
        out.push({ href: a.href, text: (a.innerText || '').trim(), block: (box?.innerText || '').trim().slice(0, 300) });
      }
      return out;
    });
    const matches = [];
    const seen = new Set();
    for (const r of rows) {
      const dom = domainOf(r.href);
      if (!dom || /iqdb\.org/.test(dom)) continue;
      if (seen.has(r.href)) continue;
      seen.add(r.href);
      matches.push(makeMatch({ url: r.href, title: r.text || dom, kind: 'exact', size: pickSize(r.block) }));
    }
    return {
      engine: 'iqdb',
      label: 'IQDB',
      status: matches.length ? 'ok' : 'empty',
      ms: Date.now() - t0,
      matches,
      engineUrl,
      note: matches.length ? null : noMatch ? 'IQDB: مفيش تطابق.' : 'IQDB رجع صفحة من غير نتايج.',
    };
  } catch (e) {
    return { engine: 'iqdb', label: 'IQDB', status: 'error', ms: Date.now() - t0, matches: [], note: e.message };
  } finally {
    await page.close().catch(() => {});
  }
}
