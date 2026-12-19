/* CheckLink certificate-watch store (2026-12-19)
   GET  /            -> the dataset the OSINT tool last pushed (JSON, no-store)
   GET  /?meta=1     -> just {generated_at, stored_at, counts, entries}
   POST /            -> replace the dataset; needs header X-Watch-Token matching the WATCH_TOKEN secret
   GET  /?names=1    -> the accumulated certificate-name store {name: [first_seen, last_seen]}; needs the token
   POST /?names=1    -> replace that store; needs the token
   Storage: Workers KV, keys "latest" and "names". Nothing else lives here. */

const ALLOWED_ORIGINS = new Set([
  'https://zeroxslam.github.io',
  'https://appassets.androidplatform.net',
  'http://localhost:8080',
  'http://127.0.0.1:8080',
  'null'
]);
const LOCAL_ORIGIN = /^http:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/;

const MAX_ENTRIES = 5000;
const MAX_BYTES = 8 * 1024 * 1024;
const RATE_WINDOW_MS = 60000;
const RATE_GET = 120;
const RATE_POST = 20;
const hits = new Map();

function corsHeaders(origin) {
  const allow = (ALLOWED_ORIGINS.has(origin) || LOCAL_ORIGIN.test(origin)) ? origin : 'https://zeroxslam.github.io';
  return {
    'Access-Control-Allow-Origin': allow,
    'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type, X-Watch-Token',
    'Access-Control-Max-Age': '86400',
    'Vary': 'Origin'
  };
}

function json(obj, status, cors) {
  return new Response(JSON.stringify(obj), {
    status: status || 200,
    headers: Object.assign({ 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' }, cors)
  });
}

function limited(ip, kind) {
  const now = Date.now();
  const key = kind + '|' + ip;
  const rec = hits.get(key);
  const cap = kind === 'post' ? RATE_POST : RATE_GET;
  if (!rec || now - rec.start > RATE_WINDOW_MS) {
    hits.set(key, { start: now, count: 1 });
    if (hits.size > 5000) hits.clear();
    return false;
  }
  rec.count += 1;
  return rec.count > cap;
}

/* مقارنة ثابتة الوقت، عشان التوكين ما يتسربش بالفرق في وقت الرد */
function sameToken(a, b) {
  const x = String(a || ''), y = String(b || '');
  if (!x || !y || x.length !== y.length) return false;
  let out = 0;
  for (let i = 0; i < x.length; i++) out |= x.charCodeAt(i) ^ y.charCodeAt(i);
  return out === 0;
}

function isDate(s) {
  if (typeof s !== 'string' || !s.trim()) return false;
  const t = Date.parse(s);
  return Number.isFinite(t);
}

/* الشكل المتوقع: نفس اللي بيولّده tool الـOSINT. أي حاجة تانية بترجع بسبب واضح. */
function shapeError(d) {
  if (!d || typeof d !== 'object' || Array.isArray(d)) return 'body must be a JSON object';
  if (d.version !== 1) return 'version must be 1';
  if (!isDate(d.generated_at)) return 'generated_at must be an ISO date string';
  if (!Array.isArray(d.entries)) return 'entries must be an array';
  if (d.entries.length > MAX_ENTRIES) return 'too many entries (max ' + MAX_ENTRIES + ')';
  for (let i = 0; i < d.entries.length; i++) {
    const e = d.entries[i];
    if (!e || typeof e !== 'object' || Array.isArray(e)) return 'entries[' + i + '] must be an object';
    if (typeof e.domain !== 'string' || !e.domain.trim()) return 'entries[' + i + '].domain must be a non-empty string';
    if (e.state != null && e.state !== 'listed' && e.state !== 'review') return 'entries[' + i + '].state must be listed or review';
  }
  if (d.counts != null) {
    if (typeof d.counts !== 'object' || Array.isArray(d.counts)) return 'counts must be an object';
    for (const k of ['listed', 'review']) {
      if (d.counts[k] != null && typeof d.counts[k] !== 'number') return 'counts.' + k + ' must be a number';
    }
  }
  return '';
}

export default {
  async fetch(request, env, ctx) {
    const origin = request.headers.get('Origin') || '';
    const cors = corsHeaders(origin);
    const url = new URL(request.url);
    const ip = request.headers.get('CF-Connecting-IP') || 'unknown';

    if (request.method === 'OPTIONS') return new Response(null, { status: 204, headers: cors });

    if (request.method === 'GET' || request.method === 'HEAD') {
      if (limited(ip, 'get')) return json({ ok: false, error: 'rate limited, try again in a minute' }, 429, cors);
      if (url.searchParams.get('names') === '1') {
        const nameSecret = env.WATCH_TOKEN || '';
        if (!nameSecret) return json({ ok: false, error: 'WATCH_TOKEN secret is not set on this Worker' }, 500, cors);
        if (!sameToken(request.headers.get('X-Watch-Token'), nameSecret)) {
          return json({ ok: false, error: 'unauthorized' }, 401, cors);
        }
        let names = null;
        try { names = await env.WATCH.get('names', { type: 'json' }); } catch (e) { names = null; }
        if (!names || typeof names !== 'object') names = {};
        return json({ ok: true, count: Object.keys(names).length, names: names }, 200, cors);
      }
      let rec = null;
      try { rec = await env.WATCH.get('latest', { type: 'json' }); } catch (e) { rec = null; }
      if (!rec || !rec.data) return json({ ok: false, error: 'no dataset stored yet' }, 404, cors);
      if (url.searchParams.get('meta') === '1') {
        return json({ ok: true, generated_at: rec.data.generated_at, stored_at: rec.stored_at, counts: rec.data.counts || null, entries: (rec.data.entries || []).length }, 200, cors);
      }
      return new Response(JSON.stringify(rec.data), {
        status: 200,
        headers: Object.assign({ 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', 'X-Generated-At': String(rec.data.generated_at || ''), 'X-Stored-At': String(rec.stored_at || '') }, cors)
      });
    }

    if (request.method !== 'POST') return json({ ok: false, error: 'GET or POST only' }, 405, cors);

    const secret = env.WATCH_TOKEN || '';
    if (!secret) return json({ ok: false, error: 'WATCH_TOKEN secret is not set on this Worker' }, 500, cors);
    if (!sameToken(request.headers.get('X-Watch-Token'), secret)) {
      return json({ ok: false, error: 'unauthorized' }, 401, cors);
    }
    if (limited(ip, 'post')) return json({ ok: false, error: 'rate limited, try again in a minute' }, 429, cors);

    if (url.searchParams.get('names') === '1') {
      const nlen = Number(request.headers.get('Content-Length') || 0);
      if (nlen && nlen > MAX_BYTES) return json({ ok: false, error: 'body too large (max ' + MAX_BYTES + ' bytes)' }, 413, cors);
      let nraw;
      try { nraw = await request.text(); } catch (e) { return json({ ok: false, error: 'could not read the body' }, 400, cors); }
      if (nraw.length > MAX_BYTES) return json({ ok: false, error: 'body too large (max ' + MAX_BYTES + ' bytes)' }, 413, cors);
      let nbody;
      try { nbody = JSON.parse(nraw); } catch (e) { return json({ ok: false, error: 'body is not valid JSON' }, 400, cors); }
      const store = (nbody && nbody.names) || null;
      if (!store || typeof store !== 'object' || Array.isArray(store)) {
        return json({ ok: false, error: 'body must be {"names": {name: [first_seen, last_seen]}}' }, 422, cors);
      }
      const keys = Object.keys(store);
      if (keys.length > 200000) return json({ ok: false, error: 'too many names (max 200000)' }, 422, cors);
      for (let i = 0; i < keys.length; i++) {
        const v = store[keys[i]];
        if (!Array.isArray(v) || v.length !== 2) {
          return json({ ok: false, error: 'names[' + keys[i] + '] must be [first_seen, last_seen]' }, 422, cors);
        }
      }
      const nrec = { stored_at: new Date().toISOString(), count: keys.length };
      try { await env.WATCH.put('names', JSON.stringify(store)); }
      catch (e) { return json({ ok: false, error: 'could not save: ' + String((e && e.message) || e).slice(0, 80) }, 500, cors); }
      return json({ ok: true, stored_at: nrec.stored_at, count: keys.length }, 200, cors);
    }

    const len = Number(request.headers.get('Content-Length') || 0);
    if (len && len > MAX_BYTES) return json({ ok: false, error: 'body too large (max ' + MAX_BYTES + ' bytes)' }, 413, cors);

    let raw;
    try { raw = await request.text(); } catch (e) { return json({ ok: false, error: 'could not read the body' }, 400, cors); }
    if (raw.length > MAX_BYTES) return json({ ok: false, error: 'body too large (max ' + MAX_BYTES + ' bytes)' }, 413, cors);

    let body;
    try { body = JSON.parse(raw); } catch (e) { return json({ ok: false, error: 'body is not valid JSON' }, 400, cors); }

    const bad = shapeError(body);
    if (bad) return json({ ok: false, error: bad }, 422, cors);

    const rec = { stored_at: new Date().toISOString(), data: body };
    try { await env.WATCH.put('latest', JSON.stringify(rec)); }
    catch (e) { return json({ ok: false, error: 'could not save: ' + String((e && e.message) || e).slice(0, 80) }, 500, cors); }

    return json({ ok: true, generated_at: body.generated_at, stored_at: rec.stored_at, entries: body.entries.length, counts: body.counts || null }, 200, cors);
  }
};
