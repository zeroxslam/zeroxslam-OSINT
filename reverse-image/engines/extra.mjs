// Three more free engines: Baidu, Sogou, SauceNAO.
// Each one is written to fail loudly and cheaply: if the site will not give us
// an upload control or the results page, the engine reports that and the run
// carries on with the others.
import { sleep, newPage, makeMatch, pickDate, pickSize, domainOf, blockState, isImageUrl } from './util.mjs';

const EXCLUDE = /baidu\.com|sogou\.com|saucenao\.com|google\.com|gstatic/;

async function uploadFirst(page, imagePath) {
  const input = await page.$('input[type=file]');
  if (!input) return false;
  await input.uploadFile(imagePath);
  return true;
}

async function genericRows(page, { kind = 'similar', needSizeOrDate = false } = {}) {
  const anchors = await page.evaluate(() => {
    const out = [];
    for (const a of document.querySelectorAll('a[href^="http"]')) {
      const box = a.closest('li,tr,article,div[class]') || a.parentElement;
      out.push({ href: a.href, text: (a.innerText || '').trim(), block: (box?.innerText || '').slice(0, 400) });
    }
    return out;
  });
  const rows = [];
  for (const a of anchors) {
    if (EXCLUDE.test(a.href) || isImageUrl(a.href)) continue;
    const block = a.block || a.text;
    const size = pickSize(block);
    const date = pickDate(block);
    if (needSizeOrDate && !size && !date) continue;
    const lines = block.split('\n').map((l) => l.trim()).filter((l) => l && l !== '·');
    const title = a.text || lines.find((l) => l.length > 4) || a.href;
    rows.push(makeMatch({ url: a.href, title, kind, size, date }));
  }
  const map = new Map();
  for (const r of rows) if (!map.has(r.url)) map.set(r.url, r);
  return [...map.values()];
}

// ─────────────────────────────── Baidu ───────────────────────────────
export async function baidu(browser, imagePath) {
  const page = await newPage(browser, 45000);
  const t0 = Date.now();
  try {
    await page.goto('https://graph.baidu.com/pcpage/index?tpl_from=pc', { waitUntil: 'domcontentloaded' });
    await sleep(2000);
    const body = await page.evaluate(() => document.body.innerText);
    const st = blockState(body);
    if (st) return { engine: 'baidu', label: 'Baidu', status: st, ms: Date.now() - t0, matches: [], note: 'بايدو عرض تحقق بدل الصفحة.' };
    if (!(await uploadFirst(page, imagePath))) {
      return { engine: 'baidu', label: 'Baidu', status: 'error', ms: Date.now() - t0, matches: [], note: 'مفيش مكان لرفع الصورة في بايدو.' };
    }
    await page.waitForFunction(() => /graph\.baidu\.com\/s\?|image\.baidu\.com\/search/i.test(location.href), { timeout: 45000 }).catch(() => {});
    await sleep(4000);
    const url = page.url();
    const text = await page.evaluate(() => document.body.innerText);
    const st2 = blockState(text);
    if (st2) return { engine: 'baidu', label: 'Baidu', status: st2, ms: Date.now() - t0, matches: [], engineUrl: url, note: 'بايدو عرض تحقق بعد الرفع.' };
    const matches = await genericRows(page, { kind: 'similar', needSizeOrDate: false });
    return {
      engine: 'baidu',
      label: 'Baidu',
      status: matches.length ? 'ok' : 'empty',
      ms: Date.now() - t0,
      matches: matches.slice(0, 40),
      engineUrl: url,
      note: matches.length ? null : 'بايدو ملقاش صفحات فيها الصورة.',
    };
  } catch (e) {
    return { engine: 'baidu', label: 'Baidu', status: 'error', ms: Date.now() - t0, matches: [], note: e.message };
  } finally {
    await page.close().catch(() => {});
  }
}

// ─────────────────────────────── Sogou ───────────────────────────────
export async function sogou(browser, imagePath) {
  const page = await newPage(browser, 45000);
  const t0 = Date.now();
  try {
    await page.goto('https://pic.sogou.com/', { waitUntil: 'domcontentloaded' });
    await sleep(2000);
    if (!(await uploadFirst(page, imagePath))) {
      const cam = await page.$('[class*="camera"], [aria-label*="图"], [title*="图"]');
      if (cam) {
        await cam.click();
        await sleep(1500);
      }
    }
    if (!(await uploadFirst(page, imagePath))) {
      return { engine: 'sogou', label: 'Sogou', status: 'error', ms: Date.now() - t0, matches: [], note: 'مفيش مكان لرفع الصورة في سوجو.' };
    }
    await page.waitForFunction(() => /pic\.sogou\.com\/(img|nimage|search)/i.test(location.href), { timeout: 45000 }).catch(() => {});
    await sleep(4000);
    const url = page.url();
    const text = await page.evaluate(() => document.body.innerText);
    const st = blockState(text);
    if (st) return { engine: 'sogou', label: 'Sogou', status: st, ms: Date.now() - t0, matches: [], engineUrl: url, note: 'سوجو عرض تحقق.' };
    const matches = await genericRows(page, { kind: 'similar' });
    return {
      engine: 'sogou',
      label: 'Sogou',
      status: matches.length ? 'ok' : 'empty',
      ms: Date.now() - t0,
      matches: matches.slice(0, 40),
      engineUrl: url,
      note: matches.length ? null : 'سوجو ملقاش صفحات فيها الصورة.',
    };
  } catch (e) {
    return { engine: 'sogou', label: 'Sogou', status: 'error', ms: Date.now() - t0, matches: [], note: e.message };
  } finally {
    await page.close().catch(() => {});
  }
}

// ────────────────────────────── SauceNAO ──────────────────────────────
export async function saucenao(browser, imagePath) {
  const page = await newPage(browser, 45000);
  const t0 = Date.now();
  try {
    await page.goto('https://saucenao.com/', { waitUntil: 'domcontentloaded' });
    await sleep(1500);
    const input = (await page.$('input[type=file][name=file]')) || (await page.$('input[type=file]'));
    if (!input) return { engine: 'saucenao', label: 'SauceNAO', status: 'error', ms: Date.now() - t0, matches: [], note: 'مفيش مكان لرفع الصورة في SauceNAO.' };
    await input.uploadFile(imagePath);
    // SauceNAO does not post on file choice: the form needs its submit button
    await sleep(800);
    const submit = (await page.$('input[type=submit]')) || (await page.$('button[type=submit]'));
    if (submit) await submit.click().catch(() => {});
    await page.waitForFunction(() => /search\.php|similarity/i.test(location.href + document.body.innerText.slice(0, 2000)), { timeout: 60000 }).catch(() => {});
    await sleep(3500);
    const url = page.url();
    const text = await page.evaluate(() => document.body.innerText);
    const st = blockState(text);
    if (st) return { engine: 'saucenao', label: 'SauceNAO', status: st, ms: Date.now() - t0, matches: [], engineUrl: url, note: 'SauceNAO عرض تحقق.' };
    const lowAcc = /No results|could not find|0 results/i.test(text);

    // result rows: thumbnail + "NN.N% similarity" + site + title/author links
    const rows = await page.evaluate(() => {
      const out = [];
      for (const a of document.querySelectorAll('a[href^="http"]')) {
        if (/saucenao\.com/.test(a.href)) continue;
        const box = a.closest('tr,li,div[class]') || a.parentElement;
        out.push({ href: a.href, text: (a.innerText || '').trim(), block: (box?.innerText || '').slice(0, 300) });
      }
      return out;
    });
    const matches = [];
    for (const r of rows) {
      const sim = (r.block.match(/(\d{1,3}(?:\.\d+)?)\s*%/) || [])[1];
      if (!sim && !/pixiv|twitter|danbooru|deviantart|yande|gelbooru|anime/i.test(r.href)) continue;
      if (!domainOf(r.href)) continue;
      const lines = r.block.split('\n').map((l) => l.trim()).filter(Boolean);
      matches.push(
        makeMatch({
          url: r.href,
          title: r.text || lines[0] || r.href,
          kind: 'exact',
          extra: { similarity: sim ? Number(sim) : null },
        })
      );
    }
    const map = new Map();
    for (const m of matches) if (!map.has(m.url)) map.set(m.url, m);
    const out = [...map.values()].sort((a, b) => (b.similarity || 0) - (a.similarity || 0));
    return {
      engine: 'saucenao',
      label: 'SauceNAO',
      status: out.length ? 'ok' : 'empty',
      ms: Date.now() - t0,
      matches: out.slice(0, 30),
      engineUrl: url,
      note: out.length ? null : lowAcc ? 'SauceNAO: مفيش نتايج للصورة دي.' : 'SauceNAO مرجّعش نتايج مفهومة.',
    };
  } catch (e) {
    return { engine: 'saucenao', label: 'SauceNAO', status: 'error', ms: Date.now() - t0, matches: [], note: e.message };
  } finally {
    await page.close().catch(() => {});
  }
}
