import puppeteer from 'puppeteer-core';
import fs from 'node:fs';

const mode = process.argv[2];
const b = await puppeteer.connect({ browserURL: 'http://127.0.0.1:9333', defaultViewport: null });
const pages = await b.pages();
const p = pages.find((x) => x.url().includes('8765'));
if (!p) { console.log('NO PAGE'); process.exit(1); }

if (mode === 'upload') {
  const el = await p.$('#file');
  await el.uploadFile(process.argv[3]);
  await new Promise((r) => setTimeout(r, 1200));
  const has = await p.evaluate(() => {
    const img = document.querySelector('img.preview, .preview img, #preview img, img');
    return { imgs: Array.from(document.images).map((i) => ({ src: i.src.slice(0, 60), w: i.naturalWidth })), dropHidden: getComputedStyle(document.getElementById('drop')).display };
  });
  console.log(JSON.stringify(has));
  await b.disconnect();
  process.exit(0);
}

if (mode === 'reload') {
  await p.reload({ waitUntil: 'domcontentloaded' });
  await new Promise((r) => setTimeout(r, 1500));
  console.log('RELOADED');
  await b.disconnect();
  process.exit(0);
}

if (mode === 'text') {
  const t = await p.evaluate(() => document.body.innerText);
  console.log(t);
  await b.disconnect();
  process.exit(0);
}

if (mode === 'dump') {
  const t = await p.evaluate(() => document.body.innerText);
  fs.writeFileSync(process.argv[3], t);
  console.log('DUMP', t.length);
  await b.disconnect();
  process.exit(0);
}

if (mode === 'capture') {
  const out = process.argv[3];
  p.on('response', async (res) => {
    if (res.url().includes('/api/search') && res.request().method() === 'POST') {
      try {
        const j = await res.json();
        fs.writeFileSync(out, JSON.stringify(j, null, 1));
        console.log('SAVED', out);
      } catch (e) { console.log('ERR', e.message); }
    }
  });
  console.log('LISTENING');
  setInterval(() => {}, 1000);
}
