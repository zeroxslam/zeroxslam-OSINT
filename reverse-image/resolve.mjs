// Opens each matched page and reads who posted it: account name, handle,
// profile picture. Engines give a post link; this turns it into a person.
// Kept sequential and capped on purpose: opening pages in bulk is what gets
// an account rate-limited.
import { newPage, sleep, domainOf, accountOf } from './engines/util.mjs';

const SOCIAL = /instagram\.com|facebook\.com|fb\.com|^x\.com|twitter\.com|tiktok\.com|t\.me|telegram|youtube\.com|youtu\.be|pinterest\.|reddit\.com|linkedin\.com|threads\.net|flickr\.com|behance\.net|tumblr\.com|vk\.com|imgur\.com/i;

function cleanPic(u) {
  if (!u) return null;
  return u.replace(/\\u0026/g, '&').replace(/\\\//g, '/').replace(/&amp;/g, '&');
}

function handleFromOgUrl(ogUrl) {
  if (!ogUrl) return null;
  try {
    const u = new URL(ogUrl);
    const parts = u.pathname.split('/').filter(Boolean);
    if (/instagram\.com$/.test(u.hostname)) {
      if (['p', 'reel', 'tv'].includes(parts[0])) return null;
      return parts[0] || null;
    }
    return accountOf(ogUrl);
  } catch {
    return null;
  }
}

/** YouTube's public oEmbed endpoint gives the channel name and channel URL
 *  without a key, which the watch page itself will not give a headless browser. */
async function youtubeOwner(url) {
  try {
    const r = await fetch(`https://www.youtube.com/oembed?url=${encodeURIComponent(url)}&format=json`);
    if (!r.ok) return null;
    const j = await r.json();
    return { name: j.author_name || null, profileUrl: j.author_url || null };
  } catch {
    return null;
  }
}

/** "Display Name (@handle) on Instagram: ..." -> {name, handle} */
function fromInstagramTitle(title) {
  if (!title) return {};
  const t = title.replace(/[\u200e\u200f\u202a-\u202e]/g, '');
  const m = t.match(/^(.*?)\s*\(@([A-Za-z0-9_.]+)\)\s+on Instagram/i);
  if (m) return { name: m[1].trim() || null, handle: m[2] };
  const m2 = t.match(/^@([A-Za-z0-9_.]+)\s+on Instagram/i);
  if (m2) return { handle: m2[1] };
  return {};
}

async function readPage(page) {
  return page.evaluate(() => {
    const meta = (p) =>
      (document.querySelector(`meta[property="${p}"]`) || document.querySelector(`meta[name="${p}"]`) || {}).content || null;
    const html = document.documentElement.innerHTML;
    const avImgs = [...document.querySelectorAll('img')].filter(
      (i) => /profile picture|صورة الملف|avatar|profile photo/i.test(i.alt || '') || /avatar|profile/i.test(String(i.className || ''))
    );
    const icon = document.querySelector('link[rel="apple-touch-icon"], link[rel="icon"]');
    return {
      title: meta('og:title') || document.title || null,
      site: meta('og:site_name') || null,
      ogUrl: meta('og:url') || null,
      desc: (meta('og:description') || meta('description') || '').slice(0, 200) || null,
      avatar: avImgs.length ? avImgs[0].src || avImgs[0].getAttribute('data-src') || null : null,
      avatarAlt: avImgs.length ? avImgs[0].alt || null : null,
      pic: (html.match(/"profile_pic_url(?:_hd)?":"([^"]{20,400})"/) || [])[1] || null,
      user: (html.match(/"username":"([A-Za-z0-9_.]{2,40})"/) || [])[1] || null,
      fullName: (html.match(/"full_name":"([^"]{1,80})"/) || [])[1] || null,
      favicon: icon ? icon.href : null,
      ownerLinks: [...document.querySelectorAll('a[href]')]
        .map((a) => a.href)
        .filter((h) =>
          /youtube\.com\/(@|channel\/|c\/|user\/)|t\.me\/|instagram\.com\/[A-Za-z0-9_.]+\/?$|flickr\.com\/photos\/|(^https:\/\/x\.com\/[A-Za-z0-9_]+\/?$)|facebook\.com\/[A-Za-z0-9_.]+\/?$/i.test(h)
        )
        .slice(0, 4),
      bodyStart: document.body.innerText.slice(0, 200),
    };
  });
}

/**
 * @param {import('puppeteer-core').Browser} browser
 * @param {Array} matches  merged matches (mutated: adds .owner)
 * @param {{limit?:number, perPlatform?:number, onEvent?:Function}} opts
 */
export async function resolveOwners(browser, matches, opts = {}) {
  const limit = opts.limit ?? 8;
  const perPlatform = opts.perPlatform ?? 4;
  const emit = opts.onEvent || (() => {});

  const order = [...matches].sort((a, b) => {
    const social = (m) => (SOCIAL.test(m.domain) ? 1 : 0);
    return social(b) - social(a);
  });
  const picked = [];
  const perCount = {};
  for (const m of order) {
    if (picked.length >= limit) break;
    const key = m.platform;
    if ((perCount[key] || 0) >= perPlatform) continue;
    perCount[key] = (perCount[key] || 0) + 1;
    picked.push(m);
  }

  const page = await newPage(browser, 30000);
  let blocked = 0;
  try {
    for (const m of picked) {
      const t0 = Date.now();
      if (/youtube\.com|youtu\.be/.test(m.domain)) {
        const yt = await youtubeOwner(m.url);
        if (yt) {
          const h = yt.profileUrl ? accountOf(yt.profileUrl) : null;
          m.owner = {
            status: 'ok',
            handle: h ? (h.startsWith('@') ? h : '@' + h) : null,
            name: yt.name,
            avatar: null,
            profileUrl: yt.profileUrl,
            ms: Date.now() - t0,
            note: null,
          };
          emit({ type: 'owner_done', url: m.url, status: 'ok', handle: m.owner.handle });
          continue;
        }
      }
      try {
        await page.goto(m.url, { waitUntil: 'domcontentloaded', timeout: 25000 });
        await sleep(1200);
        const info = await readPage(page);
        const igTitle = fromInstagramTitle(info.title);
        const fromLinks = (info.ownerLinks || []).map((l) => accountOf(l)).find(Boolean) || null;
        const handle = igTitle.handle || info.user || handleFromOgUrl(info.ogUrl) || accountOf(m.url) || fromLinks || null;
        const name =
          igTitle.name ||
          (info.fullName && info.fullName.trim()) ||
          (info.site && info.site.trim()) ||
          (info.title ? info.title.replace(/[\u200e\u200f]/g, '').split(/[|·:—]/)[0].trim().slice(0, 60) : null);
        const avatar = cleanPic(info.pic) || info.avatar || null;
        const wall = /log in to continue|sign up to|تسجيل الدخول للمتابعة|Something went wrong|Try again later/i.test(info.bodyStart || '');
        if (wall) blocked++;
        m.owner = {
          status: wall ? 'gated' : 'ok',
          handle: handle ? (handle.startsWith('@') ? handle : '@' + handle) : null,
          name: name || null,
          avatar,
          avatarAlt: info.avatarAlt || null,
          profileUrl: handle ? profileUrlFor(m.domain, handle) : null,
          ms: Date.now() - t0,
          note: wall ? 'الصفحة طلبت تسجيل دخول بدل المحتوى.' : null,
        };
      } catch (e) {
        m.owner = { status: 'error', ms: Date.now() - t0, note: e.message };
      }
      emit({ type: 'owner_done', url: m.url, status: m.owner.status, handle: m.owner.handle });
      await sleep(900 + Math.random() * 600);
    }
  } finally {
    await page.close().catch(() => {});
  }
  return { resolved: picked.length, gated: blocked };
}

function profileUrlFor(domain, handle) {
  const h = handle.replace(/^@/, '');
  if (/instagram\.com$/.test(domain)) return `https://www.instagram.com/${h}/`;
  if (/facebook\.com$/.test(domain)) return `https://www.facebook.com/${h}`;
  if (h.startsWith('groups/')) return `https://www.facebook.com/${h}`;
  if (/^(x|twitter)\.com$/.test(domain)) return `https://x.com/${h}`;
  if (/tiktok\.com$/.test(domain)) return `https://www.tiktok.com/@${h}`;
  if (/t\.me$/.test(domain)) return `https://t.me/${h}`;
  if (/youtube\.com$/.test(domain)) return `https://www.youtube.com/@${h}`;
  if (/pinterest\./.test(domain)) return `https://www.pinterest.com/${h}/`;
  if (/reddit\.com$/.test(domain)) return `https://www.reddit.com/${h}`;
  if (/linkedin\.com$/.test(domain)) return `https://www.linkedin.com/${h}`;
  if (/flickr\.com$/.test(domain)) return `https://www.flickr.com/photos/${h}/`;
  if (/threads\.net$/.test(domain)) return `https://www.threads.net/@${h}`;
  if (/behance\.net$/.test(domain)) return `https://www.behance.net/${h}`;
  if (/github\.com$/.test(domain)) return `https://github.com/${h}`;
  return null;
}
