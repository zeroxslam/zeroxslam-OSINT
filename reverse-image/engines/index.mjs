// The four engine adapters. Each one drives the engine's own upload flow in a
// real browser and reads what the results page actually shows. Nothing is
// invented: a blocked page, an empty page and a match are three different
// states and each is reported as itself.
import {
  sleep,
  newPage,
  makeMatch,
  pickDate,
  pickSize,
  domainOf,
  SIZE_RE,
  DATE_RE,
  BLOCK_PATTERNS,
  isGoogleHost,
  isImageUrl,
} from './util.mjs';

const DOMAIN_RE = /^(?!www\.)[a-z0-9][a-z0-9-]*(?:\.[a-z0-9-]+)+$/i;

async function clickByText(page, selector, source, timeout = 15000) {
  const start = Date.now();
  while (Date.now() - start < timeout) {
    const handle = await page.evaluateHandle(
      (sel, src) => {
        const rx = new RegExp(src, 'i');
        return [...document.querySelectorAll(sel)].find((e) => rx.test((e.innerText || '').trim())) || null;
      },
      selector,
      source
    );
    const el = handle.asElement();
    if (el) {
      try {
        await el.click();
        return true;
      } catch {}
    }
    await sleep(500);
  }
  return false;
}

function blockState(text) {
  for (const [re, state] of BLOCK_PATTERNS) if (re.test(text)) return state;
  return null;
}

/** Anchors on the page together with the text of their nearest container, so
 *  a result row's size/date can be read even when the anchor text is short. */
async function anchorsWithBlocks(page, excludeRe) {
  return page.evaluate((excludeSrc) => {
    const rx = excludeSrc ? new RegExp(excludeSrc, 'i') : null;
    const seen = new Set();
    const out = [];
    for (const a of document.querySelectorAll('a[href^="http"]')) {
      if (rx && rx.test(a.href)) continue;
      if (seen.has(a.href)) continue;
      seen.add(a.href);
      const box = a.closest('li,article,div[class]') || a.parentElement;
      out.push({ href: a.href, text: (a.innerText || '').trim(), block: (box?.innerText || '').trim().slice(0, 600) });
    }
    return out;
  }, excludeRe || '');
}


/** Bing wraps result links in bing.com/ck/a?u=a1<base64url of the real URL>. */
function decodeBingHref(href) {
  try {
    const u = new URL(href);
    if (!/(^|\.)bing\.com$/.test(u.hostname) || !u.pathname.startsWith('/ck/a')) return href;
    const p = u.searchParams.get('u');
    if (!p) return null;
    const b64 = p.startsWith('a1') ? p.slice(2) : p;
    const s = Buffer.from(b64.replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString('utf8');
    return /^https?:\/\//.test(s) ? s : null;
  } catch {
    return null;
  }
}

function dedupe(matches) {
  const map = new Map();
  for (const m of matches) {
    const key = m.url;
    if (map.has(key)) {
      const prev = map.get(key);
      prev.date = prev.date || m.date;
      prev.size = prev.size || m.size;
      if (prev.kind !== 'exact' && m.kind === 'exact') prev.kind = 'exact';
      continue;
    }
    map.set(key, m);
  }
  return [...map.values()];
}

// ───────────────────────────── Google Lens ─────────────────────────────
async function lensRows(page) {
  const anchors = await page.evaluate(() => {
    const out = [];
    for (const a of document.querySelectorAll('a[href^="http"]')) {
      const text = (a.innerText || '').trim();
      if (text.length < 4) continue;
      out.push({ href: a.href, text });
    }
    return out;
  });
  const rows = [];
  for (const a of anchors) {
    if (isGoogleHost(a.href) || isImageUrl(a.href)) continue;
    const text = a.text;
    const size = pickSize(text);
    const date = pickDate(text);
    if (!size && !date) continue;
    const lines = text.split('\n').map((l) => l.trim()).filter((l) => l && l !== '·');
    const title = lines.find((l) => !SIZE_RE.test(l) && !DATE_RE.test(l) && l.length > 2) || a.href;
    const source = lines.filter((l) => !SIZE_RE.test(l) && !DATE_RE.test(l) && l !== title).pop() || null;
    rows.push(makeMatch({ url: a.href, title, kind: 'exact', size, date, source }));
  }
  return dedupe(rows);
}

export async function google(browser, imagePath) {
  const page = await newPage(browser, 45000);
  const t0 = Date.now();
  try {
    await page.goto('https://www.google.com/?hl=en', { waitUntil: 'domcontentloaded' });
    await sleep(800);
    if (/sorry\/index/.test(page.url())) {
      return { engine: 'google', label: 'Google Lens', status: 'blocked_ip', ms: Date.now() - t0, matches: [], note: 'جوجل رفض الطلب من الشبكة دي (صفحة unusual traffic).' };
    }
    const cam =
      (await page.$('[aria-label="Search by image"]')) ||
      (await page.$('[aria-label="بحث بالصور"]')) ||
      (await page.$('[aria-label*="Search by image" i]'));
    if (!cam) throw new Error('زر البحث بالصورة مش موجود');
    await cam.click();
    await page.waitForSelector('input[name=encoded_image]', { timeout: 20000 });
    await (await page.$('input[name=encoded_image]')).uploadFile(imagePath);
    await page.waitForFunction(() => /\/search\?|sorry\/index/.test(location.href), { timeout: 60000 });
    await sleep(2500);
    if (/sorry\/index/.test(page.url())) {
      return { engine: 'google', label: 'Google Lens', status: 'blocked_ip', ms: Date.now() - t0, matches: [], note: 'جوجل رفض الطلب من الشبكة دي (صفحة unusual traffic).' };
    }
    const engineUrl = page.url();

    const similar = (await lensRows(page)).map((m) => ({ ...m, kind: 'similar' }));

    let exact = [];
    let noExact = false;
    const clicked = await clickByText(page, 'a', '^Exact matches$');
    if (clicked) {
      await page.waitForFunction(() => /udm=48/.test(location.href), { timeout: 20000 }).catch(() => {});
      await sleep(3000);
      const body = await page.evaluate(() => document.body.innerText);
      noExact = /No exact matches found/i.test(body);
      if (!noExact) exact = await lensRows(page);
    }
    const blocked = blockState(await page.evaluate(() => document.body.innerText));
    if (blocked) return { engine: 'google', label: 'Google Lens', status: blocked, ms: Date.now() - t0, matches: [], note: 'جوجل عرض تحقق/رفض بدل النتايج.', engineUrl };

    const matches = dedupe([...exact, ...similar]);
    return {
      engine: 'google',
      label: 'Google Lens',
      status: matches.length || noExact ? 'ok' : 'empty',
      ms: Date.now() - t0,
      matches,
      exactCount: exact.length,
      similarCount: similar.length,
      noExact,
      engineUrl,
      note: noExact ? 'لينس: مفيش تطابق تام للصورة. اللي تحت ده صور شبهها.' : null,
    };
  } catch (e) {
    return { engine: 'google', label: 'Google Lens', status: 'error', ms: Date.now() - t0, matches: [], note: e.message };
  } finally {
    await page.close().catch(() => {});
  }
}

// ─────────────────────────────── Yandex ───────────────────────────────
export async function yandex(browser, imagePath) {
  const page = await newPage(browser, 45000);
  const t0 = Date.now();
  try {
    await page.goto('https://yandex.com/images/', { waitUntil: 'domcontentloaded' });
    const cam =
      (await page.$('button[aria-label="Image search"]')) ||
      (await page.$('[aria-label="Image search"]')) ||
      (await page.$('[class*="input__button"]'));
    if (!cam) throw new Error('زر البحث بالصورة مش موجود في ياندكس');
    const chooserPromise = page.waitForFileChooser({ timeout: 20000 }).catch(() => null);
    await cam.click();
    await sleep(1800);
    let sent = false;
    const dialogInput = await page.$('input[type=file]');
    if (dialogInput) {
      try {
        await dialogInput.uploadFile(imagePath);
        sent = true;
      } catch {}
    }
    if (!sent) {
      const opened = await clickByText(page, 'button', 'Select file|Выберите файл|اختيار ملف');
      const chooser = await chooserPromise;
      if (!opened || !chooser) throw new Error('ياندكس مفتحش مكان اختيار الملف');
      await chooser.accept([imagePath]);
    } else {
      await chooserPromise;
    }
    await page.waitForFunction(() => /rpt=imageview/.test(location.href), { timeout: 70000 });
    await sleep(3500);
    const engineUrl = page.url();

    const subject = await page.evaluate(() => {
      const el = document.querySelector('.CbirObjectResponse, [class*="ObjectResponse"]');
      if (!el) return null;
      const t = el.innerText.trim();
      return /^Sites\b/i.test(t) ? null : t.slice(0, 300);
    });

    // "Sites" tab = pages holding the image
    await clickByText(page, 'a,button,[role=tab]', '^Sites$|^Сайты$');
    await sleep(4000);

    // read only Yandex's own site list, so image thumbnails can never pass as pages
    const siteRows = await page.evaluate(() => {
      const root = document.querySelector('.CbirSites-Items');
      if (!root) return [];
      const CDN = /cdn|telesco|googleusercontent|bp\.blogspot|mzstatic|ggpht|akamai|cloudfront/i;
      return [...root.children]
        .map((row) => {
          const links = [...row.querySelectorAll('a[href^="http"]')].filter(
            (x) => !/yandex\./.test(x.hostname) && !CDN.test(x.hostname) && !/\.(jpe?g|png|webp|gif)$/i.test(x.pathname)
          );
          return { href: links[0] ? links[0].href : null, text: (row.innerText || '').trim().slice(0, 300) };
        })
        .filter((r) => r.href);
    });
    const matches = [];
    for (const row of siteRows) {
      const lines = row.text.split('\n').map((l) => l.trim()).filter(Boolean);
      const size = pickSize(row.text);
      const date = pickDate(row.text);
      const title = lines.find((l) => !/^\d{2,5}\s*[×x]\s*\d{2,5}$/.test(l) && !/^[a-z0-9.-]+\.[a-z]{2,}$/i.test(l) && l.length > 3) || row.href;
      matches.push(makeMatch({ url: row.href, title, kind: 'claim', size, date }));
    }
    const anchors = siteRows.length ? [] : await anchorsWithBlocks(page, 'yandex\\.');
    for (const a of anchors) {
      const block = a.block;
      const size = pickSize(block);
      const date = pickDate(block);
      const dom = domainOf(a.href);
      if (!dom || dom.includes('yandex')) continue;
      if (isImageUrl(a.href)) continue; // a CDN file, not a page
      if (!block.includes(dom)) continue; // the site list labels each row with its domain
      if (!size && !date) continue;
      const lines = block.split('\n').map((l) => l.trim()).filter(Boolean);
      const title = lines.find((l) => !DOMAIN_RE.test(l) && !SIZE_RE.test(l) && !DATE_RE.test(l) && l.length > 3) || a.text || a.href;
      matches.push(makeMatch({ url: a.href, title, kind: 'copy', size, date }));
    }

    let text = await page.evaluate(() => document.body.innerText);
    if (!matches.length) {
      // text fallback: size line, title line, domain line
      const lines = text.split('\n').map((l) => l.trim()).filter(Boolean);
      for (let i = 0; i < lines.length - 2; i++) {
        if (/^\d{2,5}\s*[×x]\s*\d{2,5}$/.test(lines[i])) {
          const title = lines[i + 1];
          const dom = lines[i + 2];
          if (DOMAIN_RE.test(dom)) {
            matches.push(
              makeMatch({ url: `https://${dom}`, title, kind: 'copy', size: lines[i].replace('×', 'x') })
            );
          }
        }
      }
    }
    const blocked = blockState(text);
    if (blocked) return { engine: 'yandex', label: 'Yandex', status: blocked, ms: Date.now() - t0, matches: [], note: 'ياندكس عرض تحقق بدل النتايج.', engineUrl };

    const sizesLine = (text.match(/In other sizes[\s\S]{0,400}/) || [''])[0];
    const otherSizes = (sizesLine.match(/\d{2,5}\s*[×x]\s*\d{2,5}/g) || []).length;
    const out = dedupe(matches);
    return {
      engine: 'yandex',
      label: 'Yandex',
      status: out.length ? 'ok' : 'empty',
      ms: Date.now() - t0,
      matches: out,
      subject,
      otherSizes,
      engineUrl,
      note: out.length ? null : 'ياندكس ملقاش صفحات فيها الصورة دي.',
    };
  } catch (e) {
    return { engine: 'yandex', label: 'Yandex', status: 'error', ms: Date.now() - t0, matches: [], note: e.message };
  } finally {
    await page.close().catch(() => {});
  }
}

// ─────────────────────────────── TinEye ───────────────────────────────
export async function tineye(browser, imagePath) {
  const page = await newPage(browser, 45000);
  const t0 = Date.now();
  try {
    await page.goto('https://tineye.com/', { waitUntil: 'domcontentloaded' });
    try {
      await page.waitForSelector('input[type=file]', { timeout: 25000 });
    } catch {
      const title = await page.title();
      const state = blockState(title + ' ' + (await page.evaluate(() => document.body.innerText.slice(0, 300))));
      return {
        engine: 'tineye',
        label: 'TinEye',
        status: state || 'error',
        ms: Date.now() - t0,
        matches: [],
        note: 'تين آي واقف على فحص الحماية (Cloudflare) ومبعتش الصفحة.',
      };
    }
    await (await page.$('input[type=file]')).uploadFile(imagePath);
    await page.waitForFunction(() => location.pathname.startsWith('/search'), { timeout: 70000 });
    await sleep(4500);
    const engineUrl = page.url();
    const text = await page.evaluate(() => document.body.innerText);
    const blocked = blockState(text);
    if (blocked) return { engine: 'tineye', label: 'TinEye', status: blocked, ms: Date.now() - t0, matches: [], note: 'تين آي عرض تحقق بدل النتايج.', engineUrl };

    const countMatch = text.match(/([\d,]+)\s+results?/i);
    const zero = /0 matches/i.test(text);
    const total = countMatch ? Number(countMatch[1].replace(/,/g, '')) : zero ? 0 : null;
    const firstIndexed = (text.match(/First indexed by TinEye on ([^\n]+)/i) || [])[1] || null;

    const anchors = await anchorsWithBlocks(page, 'tineye\\.com');
    const matches = [];
    for (const a of anchors) {
      const dom = domainOf(a.href);
      if (!dom || dom.includes('tineye')) continue;
      const block = a.block;
      if (!/Filename:|kB/i.test(block)) continue;
      const size = pickSize(block);
      const date = pickDate(block);
      const file = (block.match(/Filename:\s*([^\n]+)/i) || [])[1] || null;
      matches.push(makeMatch({ url: a.href, title: file ? `${dom} — ${file.trim()}` : a.text || dom, kind: 'exact', size, date }));
    }
    const out = dedupe(matches);
    return {
      engine: 'tineye',
      label: 'TinEye',
      status: zero ? 'empty' : out.length ? 'ok' : total === 0 ? 'empty' : out.length ? 'ok' : 'empty',
      ms: Date.now() - t0,
      matches: out,
      total,
      firstIndexed,
      engineUrl,
      note: zero ? 'تين آي: صفر نتايج. الصورة مش في فهرسه.' : null,
    };
  } catch (e) {
    return { engine: 'tineye', label: 'TinEye', status: 'error', ms: Date.now() - t0, matches: [], note: e.message };
  } finally {
    await page.close().catch(() => {});
  }
}

// ──────────────────────────────── Bing ────────────────────────────────
export async function bing(browser, imagePath) {
  const page = await newPage(browser, 45000);
  const t0 = Date.now();
  // Bing's own upload endpoint answers 400 when it will not take the file.
  // Watching it turns a 70 second wait into a straight answer.
  let uploadRefused = null;
  page.on('response', (r) => {
    if (/images\/kblob|searchbyimage\/upload/i.test(r.url()) && r.status() >= 400) uploadRefused = r.status();
  });
  try {
    await page.goto('https://www.bing.com/images', { waitUntil: 'domcontentloaded' });
    await sleep(1500);
    let input = await page.$('#sb_fileinput');
    if (!input) {
      const cam = await page.$('[aria-label="Search using an image"]');
      if (cam) {
        await cam.click();
        await sleep(2000);
        input = await page.$('input[type=file]');
      }
    }
    if (!input) throw new Error('مفيش مكان لرفع الصورة في بينج');
    await input.uploadFile(imagePath);
    const navigated = await page.waitForFunction(() => /bcid=|insights|images\/search/.test(location.href), { timeout: 25000 }).then(() => true).catch(() => false);
    if (!navigated && uploadRefused) {
      return {
        engine: 'bing',
        label: 'Bing',
        status: 'blocked_access',
        ms: Date.now() - t0,
        matches: [],
        note: `بينج رفض رفع الصورة (HTTP ${uploadRefused}) فمفيش نتايج.`,
      };
    }
    await sleep(3000);
    const engineUrl = page.url();
    let body = await page.evaluate(() => document.body.innerText);
    const blocked = blockState(body);
    if (blocked) return { engine: 'bing', label: 'Bing', status: blocked, ms: Date.now() - t0, matches: [], note: 'بينج عرض تحقق بدل النتايج.', engineUrl };

    const guessedQuery = (new URL(engineUrl).searchParams.get('q') || '').replace(/\+/g, ' ');
    const ocr = (body.match(/Text in image\n([\s\S]{0,600}?)\n\n/) || [])[1] || null;

    // "Pages with this image" tab
    const clicked = await clickByText(page, 'a,button,[role=tab]', '^Pages with this image$');
    if (clicked) {
      await sleep(5000);
      body = await page.evaluate(() => document.body.innerText);
    }
    const unable = /Unable to find pages with this image/i.test(body);
    const declared = Number((body.match(/([\d,]+)\s+Pages with this image/i) || [])[1]?.replace(/,/g, '') || 0);

    const anchors = await page.evaluate(() => {
      const out = [];
      for (const a of document.querySelectorAll('a[href]')) {
        const box = a.closest('li,article,div[class]') || a.parentElement;
        out.push({ href: a.href, text: (a.innerText || '').trim(), block: (box?.innerText || '').slice(0, 500) });
      }
      return out;
    });
    const matches = [];
    for (const a of anchors) {
      const real = decodeBingHref(a.href);
      if (!real) continue;
      const dom = domainOf(real);
      if (!dom || /bing\.com|microsoft\.com|msn\.com/.test(dom)) continue;
      const block = a.block;
      if (!/Size:/i.test(block)) continue;
      const size = pickSize(block);
      const date = pickDate(block);
      const lines = block.split('\n').map((l) => l.trim()).filter((l) => l && l !== '·');
      const title = lines.find((l) => !DOMAIN_RE.test(l) && !/^Size:/i.test(l) && !DATE_RE.test(l) && !/^\d+(\.\d+)?\s*KB$/i.test(l)) || a.text || dom;
      matches.push(makeMatch({ url: real, title, kind: 'exact', size, date }));
    }
    const out = dedupe(matches);
    return {
      engine: 'bing',
      label: 'Bing',
      status: unable ? 'empty' : out.length ? 'ok' : 'empty',
      ms: Date.now() - t0,
      matches: out,
      declared,
      guessedQuery: guessedQuery || null,
      ocr,
      engineUrl,
      note: unable ? 'بينج: "Unable to find pages with this image".' : null,
    };
  } catch (e) {
    return { engine: 'bing', label: 'Bing', status: 'error', ms: Date.now() - t0, matches: [], note: e.message };
  } finally {
    await page.close().catch(() => {});
  }
}

import { baidu, sogou, saucenao } from './extra.mjs';
import { ascii2d, copyseeker } from './more.mjs';
import { tracemoe } from './extra2.mjs';

export const ENGINES = { google, yandex, tineye, bing, baidu, sogou, saucenao, ascii2d, copyseeker, tracemoe };
