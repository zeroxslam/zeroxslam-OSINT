// Does a result carry the same picture, or just something that looks like it?
//
// Every result that has a picture behind it - its own image URL, or the
// og:image of the page it points at - is downloaded and reduced to a 64-bit
// dHash inside the browser (canvas, so no image library is needed). The hash is
// compared with the input picture's hash by Hamming distance and the row is
// labelled from that distance. A row whose picture could not be fetched keeps
// no label: silence is honest, a guess is not.
import fs from 'node:fs';
import { isImageUrl } from './engines/util.mjs';

const MAX_BYTES = 8 * 1024 * 1024;
const FETCH_TIMEOUT = 9000;

export const SIM_LABEL = {
  exact: 'نفس الصورة',
  near: 'قريبة جدًا',
  similar: 'صورة شبه',
};

/** dHash of an image buffer: 9x8 grayscale, each pixel compared with its right neighbour. */
export async function openHasher(browser) {
  const page = await browser.newPage();
  await page.setContent('<!doctype html><html><body></body></html>');
  const hash = (buffer) =>
    page.evaluate(async (b64) => {
      const bin = atob(b64);
      const bytes = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
      const bmp = await createImageBitmap(new Blob([bytes]));
      const canvas = document.createElement('canvas');
      canvas.width = 9;
      canvas.height = 8;
      const ctx = canvas.getContext('2d', { willReadFrequently: true });
      ctx.drawImage(bmp, 0, 0, 9, 8);
      const px = ctx.getImageData(0, 0, 9, 8).data;
      const lum = (i) => px[i] * 0.299 + px[i + 1] * 0.587 + px[i + 2] * 0.114;
      let bits = '';
      let sum = 0;
      for (let y = 0; y < 8; y++) {
        for (let x = 0; x < 8; x++) {
          const left = lum((y * 9 + x) * 4);
          const right = lum((y * 9 + x + 1) * 4);
          bits += left > right ? '1' : '0';
          sum += left;
        }
      }
      // aHash: each pixel against the mean of the whole grid, a second opinion
      const mean = sum / 64;
      let abits = '';
      for (let y = 0; y < 8; y++) {
        for (let x = 0; x < 8; x++) abits += lum((y * 9 + x) * 4) > mean ? '1' : '0';
      }
      return { dhash: bits, ahash: abits, w: bmp.width, h: bmp.height };
    }, buffer.toString('base64'));
  return {
    hashBuffer: (buf) => hash(buf).catch(() => null),
    close: () => page.close().catch(() => {}),
  };
}

export function hamming(a, b) {
  if (!a || !b || a.length !== b.length) return null;
  let d = 0;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) d++;
  return d;
}

/**
 * Strict on purpose: "same picture" needs the edge hash, the brightness hash
 * AND the shape to agree. One hash alone happily calls two different photos of
 * the same person the same picture.
 */
export function similarityFor(distance, aDistance, shape) {
  if (distance === null || distance === undefined) return null;
  const a = aDistance === null || aDistance === undefined ? 99 : aDistance;
  const sameShape = shape === null || shape === undefined ? true : shape <= 0.05;
  const closeShape = shape === null || shape === undefined ? true : shape <= 0.12;
  if (distance <= 4 && a <= 6 && sameShape) return 'exact';
  if (distance <= 12 && a <= 14 && closeShape) return 'near';
  return 'similar';
}

async function get(url, { asText = false } = {}) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), FETCH_TIMEOUT);
  try {
    const res = await fetch(url, {
      signal: ctrl.signal,
      redirect: 'follow',
      headers: {
        'user-agent':
          'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120 Safari/537.36',
        accept: asText ? 'text/html,*/*' : 'image/*,*/*',
      },
    });
    if (!res.ok) return null;
    const type = res.headers.get('content-type') || '';
    const buf = Buffer.from(await res.arrayBuffer());
    if (buf.length > MAX_BYTES) return null;
    if (asText) return { buf, type };
    if (!/^image\//i.test(type)) return null;
    return { buf, type };
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

/** The picture behind a result: its own image URL, or the page's og:image. */
async function pictureFor(match) {
  if (match.url && isImageUrl(match.url)) return match.url;
  if (match.image && /^https?:/.test(match.image)) return match.image;
  if (!match.url || !/^https?:/.test(match.url)) return null;
  const page = await get(match.url, { asText: true });
  if (!page) return null;
  const html = page.buf.toString('utf8', 0, 300000);
  const meta =
    (html.match(/<meta[^>]+property=["']og:image(?::secure_url)?["'][^>]+content=["']([^"']+)["']/i) || [])[1] ||
    (html.match(/<meta[^>]+content=["']([^"']+)["'][^>]+property=["']og:image["']/i) || [])[1] ||
    (html.match(/<meta[^>]+name=["']twitter:image["'][^>]+content=["']([^"']+)["']/i) || [])[1];
  if (!meta) return null;
  try {
    return new URL(meta.replace(/&amp;/g, '&'), match.url).href;
  } catch {
    return null;
  }
}

/**
 * Labels every result with how close its picture is to the input.
 * Exact matches move to the front; the rest keep the order they arrived in.
 */
export async function labelByPicture(browser, inputPath, matches, opts = {}) {
  const limit = opts.limit || 40;
  const concurrency = opts.concurrency || 4;
  const out = { labelled: 0, exact: 0, near: 0, similar: 0, unreadable: 0, inputHash: null };
  if (!matches.length) return out;

  const inputBuf = fs.existsSync(inputPath) ? fs.readFileSync(inputPath) : null;
  if (!inputBuf) return out;

  const hasher = await openHasher(browser);
  try {
    const inputH = await hasher.hashBuffer(inputBuf);
    out.inputHash = inputH && inputH.dhash;
    if (!inputH) return out;
    const inputAspect = inputH.w && inputH.h ? inputH.w / inputH.h : null;

    const queue = matches.slice(0, limit);
    let cursor = 0;
    await Promise.all(
      Array.from({ length: Math.min(concurrency, queue.length) }, async () => {
        while (cursor < queue.length) {
          const m = queue[cursor++];
          const pic = await pictureFor(m);
          if (!pic) {
            out.unreadable++;
            continue;
          }
          const got = await get(pic);
          if (!got) {
            out.unreadable++;
            continue;
          }
          const h = await hasher.hashBuffer(got.buf);
          if (!h) {
            out.unreadable++;
            continue;
          }
          const d = hamming(inputH.dhash, h.dhash);
          const ad = hamming(inputH.ahash, h.ahash);
          if (d === null) {
            out.unreadable++;
            continue;
          }
          // a different crop of the same picture keeps a similar shape; a
          // different picture rarely does
          const aspect = inputAspect && h.w && h.h ? Math.abs(inputAspect - h.w / h.h) / inputAspect : null;
          m.picture = pic;
          m.distance = d;
          m.aDistance = ad;
          m.shape = aspect;
          m.similarity = similarityFor(d, ad, aspect);
          m.similarityLabel = SIM_LABEL[m.similarity];
          out.labelled++;
          out[m.similarity]++;
        }
      })
    );
  } finally {
    await hasher.close().catch(() => {});
  }

  const rank = { exact: 0, near: 1, similar: 2 };
  matches.sort((a, b) => {
    const ra = a.similarity ? rank[a.similarity] : 3;
    const rb = b.similarity ? rank[b.similarity] : 3;
    if (ra !== rb) return ra - rb;
    return (a.distance ?? 999) - (b.distance ?? 999);
  });
  return out;
}
