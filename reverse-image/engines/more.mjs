// Two more free reverse-image engines that take an upload without an account:
// ASCII2D and Copyseeker. Same rule as the rest: whatever the page actually
// shows is what gets reported - a block, an empty result and a match are three
// different states and none of them is guessed.
import { sleep, newPage, makeMatch, pickDate, pickSize, domainOf, blockState, isImageUrl } from './util.mjs';

const SELF = /ascii2d\.net|copyseeker\.net|google\.com|gstatic|googleusercontent/;

/** Every anchor on the page with the text of the block it sits in. */
async function anchorsWithBlocks(page, excludeSrc) {
  return page.evaluate((src) => {
    const rx = src ? new RegExp(src, 'i') : null;
    const seen = new Set();
    const out = [];
    for (const a of document.querySelectorAll('a[href^="http"]')) {
      if (rx && rx.test(a.href)) continue;
      if (seen.has(a.href)) continue;
      seen.add(a.href);
      const box = a.closest('li,article,tr,div[class]') || a.parentElement;
      out.push({ href: a.href, text: (a.innerText || '').trim(), block: (box?.innerText || '').trim().slice(0, 600) });
    }
    return out;
  }, excludeSrc || '');
}


/** ASCII2D puts every hit in a div.item-box; nothing else on the page is a hit. */
async function ascii2dRows(page) {
  return page.evaluate(() => {
    const out = [];
    for (const box of document.querySelectorAll('.item-box')) {
      const a = [...box.querySelectorAll('a[href^="http"]')].find((x) => !/ascii2d\.net/.test(x.href));
      if (!a) continue;
      out.push({ href: a.href, text: (a.innerText || '').trim(), block: (box.innerText || '').trim().slice(0, 600) });
    }
    return out;
  });
}

function rowsFromAnchors(anchors, kind) {
  const rows = [];
  for (const a of anchors) {
    const dom = domainOf(a.href);
    if (!dom || SELF.test(dom)) continue;
    if (isImageUrl(a.href)) continue;                 // a picture, not a page
    const block = a.block || a.text;
    const lines = block.split('\n').map((l) => l.trim()).filter((l) => l && l !== '·');
    const title = a.text || lines.find((l) => l.length > 4) || dom;
    rows.push(makeMatch({ url: a.href, title, kind, size: pickSize(block), date: pickDate(block) }));
  }
  const map = new Map();
  for (const r of rows) if (!map.has(r.url)) map.set(r.url, r);
  return [...map.values()];
}

// ─────────────────────────────── ASCII2D ───────────────────────────────
// Accepts a file at /search/file and answers with two lists: the colour search
// and the feature search. Both are read; the page links are the sources.
export async function ascii2d(browser, imagePath) {
  const page = await newPage(browser, 45000);
  const t0 = Date.now();
  try {
    await page.goto('https://ascii2d.net/', { waitUntil: 'domcontentloaded' });
    await sleep(1200);
    const body0 = await page.evaluate(() => document.body.innerText);
    const blocked0 = blockState(body0);
    if (blocked0) {
      return { engine: 'ascii2d', label: 'ASCII2D', status: blocked0, ms: Date.now() - t0, matches: [], note: 'ASCII2D عرض تحقق بدل الصفحة.' };
    }
    const input = await page.$('input[type=file]');
    if (!input) {
      return { engine: 'ascii2d', label: 'ASCII2D', status: 'error', ms: Date.now() - t0, matches: [], note: 'مفيش مكان لرفع الصورة في ASCII2D.' };
    }
    await input.uploadFile(imagePath);
    await page.waitForFunction(() => /\/search\/(file|uri)/.test(location.pathname), { timeout: 45000 }).catch(() => {});
    await sleep(2500);
    const engineUrl = page.url();
    const text = await page.evaluate(() => document.body.innerText);
    const blocked = blockState(text);
    if (blocked) {
      return { engine: 'ascii2d', label: 'ASCII2D', status: blocked, ms: Date.now() - t0, matches: [], engineUrl, note: 'ASCII2D عرض تحقق بعد الرفع.' };
    }
    // only the result boxes count: the page furniture (add-on links, the
    // board link) sat in the footer and looked like results when the whole
    // page was scraped
    let anchors = await ascii2dRows(page);
    let matches = rowsFromAnchors(anchors, 'claim');
    if (!matches.length) {
      // the feature-search tab holds a second list
      const tab = await page.$('a[href*="bovw"]');
      if (tab) {
        await tab.click().catch(() => {});
        await sleep(3000);
        anchors = await ascii2dRows(page);
        matches = rowsFromAnchors(anchors, 'claim');
      }
    }
    const noHit = /no hit|0 hit|見つかりません|Not Found/i.test(text);
    return {
      engine: 'ascii2d',
      label: 'ASCII2D',
      status: matches.length ? 'ok' : 'empty',
      ms: Date.now() - t0,
      matches,
      engineUrl,
      note: matches.length ? null : 'ASCII2D: مفيش صفحات فيها الصورة دي.',
    };
  } catch (e) {
    return { engine: 'ascii2d', label: 'ASCII2D', status: 'error', ms: Date.now() - t0, matches: [], note: e.message };
  } finally {
    await page.close().catch(() => {});
  }
}

// ────────────────────────────── Copyseeker ──────────────────────────────
// The tool page at /reverse-image-search takes the file and moves itself to a
// /discovery#<id> page, which then fills in a grid of hits. Each tile is the
// matched picture itself plus the site it sits on, so the row records that
// picture URL and the site - never a page address the tile did not give.
export async function copyseeker(browser, imagePath) {
  const page = await newPage(browser, 60000);
  const t0 = Date.now();
  try {
    await page.goto('https://copyseeker.net/reverse-image-search', { waitUntil: 'domcontentloaded' });
    await sleep(3000);
    const body0 = await page.evaluate(() => document.body.innerText);
    const blocked0 = blockState(body0);
    if (blocked0) {
      return { engine: 'copyseeker', label: 'Copyseeker', status: blocked0, ms: Date.now() - t0, matches: [], note: 'Copyseeker عرض تحقق بدل الصفحة.' };
    }
    const inputs = await page.$$('input[type=file]');
    if (!inputs.length) {
      return { engine: 'copyseeker', label: 'Copyseeker', status: 'error', ms: Date.now() - t0, matches: [], note: 'مفيش مكان لرفع الصورة في Copyseeker من غير حساب.' };
    }
    await inputs[inputs.length - 1].uploadFile(imagePath);
    await page.waitForFunction(() => /discovery/.test(location.href), { timeout: 70000 }).catch(() => {});
    await sleep(20000);   // the grid fills in after the search id comes back
    const engineUrl = page.url();
    const text = await page.evaluate(() => document.body.innerText);
    const blocked = blockState(text);
    if (blocked) {
      return { engine: 'copyseeker', label: 'Copyseeker', status: blocked, ms: Date.now() - t0, matches: [], engineUrl, note: 'Copyseeker عرض تحقق بعد الرفع.' };
    }
    const found = Number((text.match(/RESULTS FOUND[\s\S]{0,30}?\n\s*(\d+)/) || [])[1] || 0);
    const tiles = await page.evaluate(() => {
      const DOMAIN = /^(?:www\.)?[a-z0-9][a-z0-9-]*(?:\.[a-z0-9-]+)+$/i;
      const out = [];
      for (const img of document.querySelectorAll('img')) {
        const src = img.currentSrc || img.src || '';
        if (!/^https?:/.test(src)) continue;
        if (/images\.copyseeker\.net\/search|_next\/image|\/assets\/|logo/i.test(src)) continue;
        if (img.width < 60) continue;
        let el = img.parentElement;
        let site = null;
        for (let i = 0; i < 4 && el; i++, el = el.parentElement) {
          const lines = (el.innerText || '').split('\n').map((l) => l.trim()).filter(Boolean);
          const hit = lines.find((l) => DOMAIN.test(l) && !/copyseeker/i.test(l));
          if (hit) { site = hit; break; }
        }
        out.push({ src, site, alt: (img.alt || '').trim().slice(0, 80) });
      }
      return out;
    });
    const matches = [];
    const seen = new Set();
    for (const t of tiles) {
      if (seen.has(t.src)) continue;
      seen.add(t.src);
      const dom = domainOf(t.src);
      matches.push(makeMatch({
        url: t.src,
        title: `${t.site || dom} — the picture itself${t.alt && t.alt !== 'Search result' ? ` (${t.alt})` : ''}`,
        kind: 'copy',
        source: t.site || dom,
      }));
    }
    return {
      engine: 'copyseeker',
      label: 'Copyseeker',
      status: matches.length ? 'ok' : 'empty',
      ms: Date.now() - t0,
      matches,
      declared: found || null,
      engineUrl,
      note: matches.length ? null : found ? `Copyseeker قال ${found} نتيجة لكن مفيش بلاطات اتقريت.` : 'Copyseeker رجع صفحة من غير نتايج.',
    };
  } catch (e) {
    return { engine: 'copyseeker', label: 'Copyseeker', status: 'error', ms: Date.now() - t0, matches: [], note: e.message };
  } finally {
    await page.close().catch(() => {});
  }
}

// ─────────────────────────────── Lenso.ai ───────────────────────────────
// Free tier, no account for the first search. The results page is a grid of
// cards; each card links out to the page the picture was found on.
export async function lenso(browser, imagePath) {
  const page = await newPage(browser, 60000);
  const t0 = Date.now();
  try {
    await page.goto('https://lenso.ai/en', { waitUntil: 'domcontentloaded' });
    await sleep(2500);
    await page.evaluate(() => {
      const btn = [...document.querySelectorAll('button,a')].find((e) => /^(accept|agree|ok|got it|allow all)$/i.test((e.innerText || '').trim()));
      if (btn) btn.click();
    }).catch(() => {});
    await sleep(1200);
    const body0 = await page.evaluate(() => document.body.innerText);
    const blocked0 = blockState(body0);
    if (blocked0) {
      return { engine: 'lenso', label: 'Lenso.ai', status: blocked0, ms: Date.now() - t0, matches: [], note: 'Lenso عرض تحقق بدل الصفحة.' };
    }
    const input = await page.$('input[type=file]');
    if (!input) {
      return { engine: 'lenso', label: 'Lenso.ai', status: 'error', ms: Date.now() - t0, matches: [], note: 'مفيش مكان لرفع الصورة في Lenso.' };
    }
    await input.uploadFile(imagePath);
    await page.waitForFunction(() => /search|result/i.test(location.pathname + location.search), { timeout: 90000 }).catch(() => {});
    await sleep(8000);
    const engineUrl = page.url();
    const text = await page.evaluate(() => document.body.innerText);
    const blocked = blockState(text);
    if (blocked) {
      return { engine: 'lenso', label: 'Lenso.ai', status: blocked, ms: Date.now() - t0, matches: [], engineUrl, note: 'Lenso عرض تحقق بعد الرفع.' };
    }
    const anchors = await page.evaluate(() => {
      const out = [];
      for (const a of document.querySelectorAll('a[href^="http"]')) {
        if (/lenso\.ai/.test(a.href)) continue;
        const card = a.closest('article,li,div[class]') || a.parentElement;
        out.push({ href: a.href, text: (a.innerText || '').trim(), block: (card?.innerText || '').trim().slice(0, 400) });
      }
      return out;
    });
    const matches = rowsFromAnchors(anchors, 'similar');
    const signupWall = /sign up to (see|unlock)|create a free account|log ?in to see/i.test(text);
    return {
      engine: 'lenso',
      label: 'Lenso.ai',
      status: matches.length ? 'ok' : 'empty',
      ms: Date.now() - t0,
      matches,
      engineUrl,
      note: matches.length ? null : signupWall ? 'Lenso وقف على تسجيل حساب قبل النتايج.' : 'Lenso رجع صفحة من غير نتايج.',
    };
  } catch (e) {
    return { engine: 'lenso', label: 'Lenso.ai', status: 'error', ms: Date.now() - t0, matches: [], note: e.message };
  } finally {
    await page.close().catch(() => {});
  }
}
