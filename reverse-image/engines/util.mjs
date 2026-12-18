// zeroxslam OSINT Reverse Image Search — shared helpers
// Local-only runner. No server of ours ever stores the image.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import puppeteer from 'puppeteer-core';

export const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

export const UA =
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';

/** Find an installed Chrome. The engines bot-wall headless/datacenter runs,
 *  so we drive the user's real browser on their own connection. */
export function findChrome() {
  if (process.env.CHROME_PATH && fs.existsSync(process.env.CHROME_PATH)) return process.env.CHROME_PATH;
  const candidates = [
    '/usr/bin/google-chrome',
    '/usr/bin/google-chrome-stable',
    '/usr/bin/chromium',
    '/usr/bin/chromium-browser',
    '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
    'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe',
    'C:\\Program Files (x86)\\Google\\Chrome\\Application\\chrome.exe',
    path.join(os.homedir(), 'AppData/Local/Google/Chrome/Application/chrome.exe'),
  ];
  for (const c of candidates) if (c && fs.existsSync(c)) return c;
  throw new Error(
    'مفيش Chrome متثبت. ثبّت Google Chrome أو حدّد مساره في CHROME_PATH.'
  );
}

// Headless, always. No environment variable and no code path opens a visible
// window: a browser that can be seen can also steal focus, and this runs beside
// the app on the person's own desktop.
export const HEADLESS = true;

let launchCounter = 0;

/** Total RAM in MB, read from the kernel - no library needed. */
export function totalRamMb() {
  try {
    const line = fs.readFileSync('/proc/meminfo', 'utf8').split('\n').find((l) => l.startsWith('MemTotal:'));
    return line ? Math.round(Number(line.replace(/[^0-9]/g, '')) / 1024) : null;
  } catch {
    return null;
  }
}

/** True on a small machine, where one engine at a time is the only safe way. */
export function isLowMemory() {
  const mb = totalRamMb();
  return mb !== null && mb < 4096;
}


export async function launchBrowser({ headless = HEADLESS, profileDir } = {}) {
  // one profile directory per browser, so a browser can be found and killed by
  // its own directory when it has to be taken down
  launchCounter += 1;
  const userDataDir =
    profileDir ||
    process.env.PROFILE_DIR ||
    path.join(os.tmpdir(), 'zx-osint-chrome', `${process.pid}-${launchCounter}`);
  fs.mkdirSync(userDataDir, { recursive: true });
  // a crashed earlier run leaves a lock behind and Chrome refuses to start
  for (const f of ['SingletonLock', 'SingletonSocket', 'SingletonCookie']) {
    try {
      fs.rmSync(path.join(userDataDir, f), { force: true });
    } catch {}
  }
  const browserPromise = puppeteer.launch({
    executablePath: findChrome(),
    headless: HEADLESS ? 'new' : false,
    userDataDir,
    // Puppeteer's default CDP ceiling is 180s, which killed slow engines
    // (Yandex, Google Lens) mid-run with "Runtime.callFunctionOn timed out".
    protocolTimeout: 600000,
    // a small page keeps every renderer small: this has to run on 2 GB
    defaultViewport: { width: 1024, height: 768 },
    args: [
      '--no-sandbox',
      '--disable-gpu',
      '--disable-dev-shm-usage',
      '--disable-blink-features=AutomationControlled',
      '--no-first-run',
      '--no-default-browser-check',
      '--lang=ar,en-US',
      '--window-size=1024,768',
      // memory: one renderer, a small heap, no extension or background work
      '--renderer-process-limit=1',
      '--js-flags=--max-old-space-size=256',
      '--disable-extensions',
      '--disable-background-networking',
      '--disable-backgrounding-occluded-windows',
      '--disable-renderer-backgrounding',
      '--disable-features=Translate,MediaRouter,OptimizationHints',
      '--mute-audio',
      '--no-zygote',
    ],
  });
  const browser = await browserPromise;
  browser.zxProfileDir = userDataDir;
  return browser;
}

export async function newPage(browser, timeout = 30000) {
  const page = await browser.newPage();
  await page.setUserAgent(UA);
  page.setDefaultTimeout(timeout);
  page.setDefaultNavigationTimeout(timeout);
  return page;
}

const TRACKING = /^(utm_|fbclid|gclid|igshid|mc_|ref|ref_src|si)$/i;
export function cleanUrl(u) {
  try {
    const url = new URL(u);
    const keep = [];
    for (const [k, v] of url.searchParams) if (!TRACKING.test(k)) keep.push([k, v]);
    url.search = '';
    for (const [k, v] of keep) url.searchParams.append(k, v);
    url.hash = '';
    return url.toString().replace(/\/$/, '');
  } catch {
    return u;
  }
}

export function domainOf(u) {
  try {
    return new URL(u).hostname.replace(/^www\./, '');
  } catch {
    return '';
  }
}

const PLATFORMS = [
  [/instagram\.com$/i, 'Instagram'],
  [/facebook\.com$|fb\.com$/i, 'Facebook'],
  [/twitter\.com$|^x\.com$/i, 'X (تويتر)'],
  [/t\.me$|telegram\.(me|dog)$/i, 'Telegram'],
  [/tiktok\.com$/i, 'TikTok'],
  [/youtube\.com$|youtu\.be$/i, 'YouTube'],
  [/pinterest\.[a-z.]+$/i, 'Pinterest'],
  [/reddit\.com$/i, 'Reddit'],
  [/linkedin\.com$/i, 'LinkedIn'],
  [/medium\.com$/i, 'Medium'],
  [/github\.com$/i, 'GitHub'],
  [/behance\.net$/i, 'Behance'],
  [/flickr\.com$/i, 'Flickr'],
  [/imgur\.com$/i, 'Imgur'],
  [/tumblr\.com$/i, 'Tumblr'],
  [/vk\.com$/i, 'VK'],
  [/threads\.net$/i, 'Threads'],
  [/snapchat\.com$/i, 'Snapchat'],
  [/discord\.(com|gg)$/i, 'Discord'],
  [/whatsapp\.com$/i, 'WhatsApp'],
  [/blogspot\.com$/i, 'Blogger'],
  [/wordpress\.com$/i, 'WordPress'],
  [/stackoverflow\.com$/i, 'Stack Overflow'],
  [/researchgate\.net$/i, 'ResearchGate'],
  [/wikipedia\.org$|wikimedia\.org$|wikiwand\.com$/i, 'Wikipedia'],
  [/etsy\.com$/i, 'Etsy'],
  [/amazon\.[a-z.]+$/i, 'Amazon'],
  [/google\.[a-z.]+$/i, 'Google'],
  [/apkpure\.[a-z.]+$/i, 'APKPure'],
  [/play\.google\.com$/i, 'Google Play'],
];

export function platformOf(u) {
  const d = domainOf(u);
  for (const [re, name] of PLATFORMS) if (re.test(d)) return name;
  return d || 'موقع';
}

/** Pull an account handle out of the URL when the URL itself carries it.
 *  Instagram post URLs (instagram.com/p/<shortcode>) do NOT contain the handle,
 *  so this returns null and the UI says the post must be opened. */
export function accountOf(u) {
  let url;
  try {
    url = new URL(u);
  } catch {
    return null;
  }
  const host = url.hostname.replace(/^www\./, '');
  const p = url.pathname.split('/').filter(Boolean);
  const first = p[0] || '';
  if (/instagram\.com$/.test(host)) {
    if (first === 'p' || first === 'reel' || first === 'tv') return null;
    return first.startsWith('@') ? first : first || null;
  }
  if (/^(x|twitter)\.com$/.test(host)) return first && !['i', 'intent', 'home'].includes(first) ? '@' + first : null;
  if (/tiktok\.com$/.test(host)) return first.startsWith('@') ? first : null;
  if (/t\.me$/.test(host)) return first ? '@' + first : null;
  if (/youtube\.com$/.test(host)) {
    if (first.startsWith('@')) return first;
    if (first === 'channel' || first === 'c' || first === 'user') return p[1] ? first + '/' + p[1] : null;
    return null;
  }
  if (/flickr\.com$/.test(host) && first === 'photos' && p[1]) return p[1];
  if (/pinterest\.[a-z.]+$/.test(host) && first && !['pin'].includes(first)) return first;
  if (/reddit\.com$/.test(host) && (first === 'r' || first === 'user' || first === 'u')) return first + '/' + (p[1] || '');
  if (/linkedin\.com$/.test(host) && ['in', 'company', 'school'].includes(first)) return p[1] || null;
  if (/facebook\.com$|fb\.com$/.test(host)) {
    if (first === 'groups' && p[1]) return 'groups/' + p[1];
    if (first === 'photo.php' || first === 'permalink.php') return null;
    return first && !['posts', 'photo', 'watch', 'share', 'login'].includes(first) ? first : null;
  }
  if (/medium\.com$/.test(host)) return first.startsWith('@') ? first : null;
  if (/github\.com$/.test(host)) return first || null;
  if (/behance\.net$/.test(host)) return first || null;
  if (/threads\.net$/.test(host)) return first.startsWith('@') ? first : first || null;
  return null;
}

export const SIZE_RE = /\b(\d{2,5})\s*[x×]\s*(\d{2,5})\b/;
const MONTHS = 'Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec|يناير|فبراير|مارس|أبريل|مايو|يونيو|يوليو|أغسطس|سبتمبر|أكتوبر|نوفمبر|ديسمبر';
export const DATE_RE = new RegExp(
  `\\b(?:(${MONTHS})\\s+\\d{1,2},?\\s+\\d{4}|\\d{1,2}\\s+(${MONTHS})\\s+\\d{4}|\\d{4}-\\d{2}-\\d{2}|\\d{1,2}/\\d{1,2}/\\d{4})\\b`,
  'i'
);

export function pickDate(text) {
  const m = String(text || '').match(DATE_RE);
  return m ? m[0].trim() : null;
}
export function pickSize(text) {
  const m = String(text || '').match(SIZE_RE);
  return m ? `${m[1]}x${m[2]}` : null;
}

/** Build one match record. `kind` is 'exact' (the same image), 'copy'
 *  (same image at another size, engine groups it that way) or 'similar'. */
export function makeMatch({ url, title, kind, size, date, source, extra }) {
  const clean = cleanUrl(url);
  return {
    url: clean,
    title: (title || '').trim().replace(/\s+/g, ' ').slice(0, 220) || clean,
    domain: domainOf(clean),
    platform: platformOf(clean),
    account: accountOf(clean),
    kind,
    size: size || null,
    date: date || null,
    source: source || null,
    ...(extra || {}),
  };
}

export function isGoogleHost(u) {
  return /(^|\.)google\.[a-z.]+$/.test(domainOf(u)) || /gstatic|googleusercontent/.test(domainOf(u));
}

/** The page said something we must not paper over. */
export const BLOCK_PATTERNS = [
  [/unusual traffic|before you continue|recaptcha|are you a robot|verify you are human/i, 'blocked_captcha'],
  [/access denied|you have been blocked|too many requests|forbidden/i, 'blocked_access'],
  [/just a moment|checking your browser|cf-browser-verification/i, 'blocked_captcha'],
];

/** Returns the block/captcha state for a page body, or null when the page is real. */
export function blockState(text) {
  for (const [re, state] of BLOCK_PATTERNS) if (re.test(text || '')) return state;
  return null;
}

/** A direct image file is not a page someone posted it on. */
export function isImageUrl(u) {
  try {
    const p = new URL(u).pathname.toLowerCase();
    return /\.(jpe?g|png|gif|webp|bmp|svg|avif|heic)$/.test(p);
  } catch {
    return false;
  }
}
