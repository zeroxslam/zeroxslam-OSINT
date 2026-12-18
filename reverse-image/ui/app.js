const $ = (s) => document.querySelector(s);
const state = { file: null, data: null, filter: 'all' };

const ENGINE_LABEL = {
  google: 'Google Lens',
  yandex: 'Yandex',
  tineye: 'TinEye',
  bing: 'Bing',
  baidu: 'Baidu',
  sogou: 'Sogou',
  saucenao: 'SauceNAO',
};

const KIND_LABEL = {
  exact: 'تطابق',
  copy: 'نسخة',
  claim: 'ياندكس',
  similar: 'شبيه',
};

const STATUS_TEXT = {
  ok: (n) => `${n} نتيجة`,
  empty: () => 'مفيش نتيجة',
  blocked_ip: () => 'مرفوض من الشبكة',
  blocked_captcha: () => 'تحقق/كابتشا',
  blocked_access: () => 'مرفوض',
  login_required: () => 'محتاج حساب',
  error: () => 'خطأ',
};

function bytes(n) {
  if (n > 1024 * 1024) return (n / 1024 / 1024).toFixed(1) + ' ميجا';
  return Math.round(n / 1024) + ' كيلو';
}

function pickFile(file) {
  if (!file || !file.type.startsWith('image/')) return;
  state.file = file;
  $('#preview').classList.remove('hidden');
  $('#preview-img').src = URL.createObjectURL(file);
  $('#m-name').textContent = file.name;
  $('#m-bytes').textContent = bytes(file.size);
  const img = new Image();
  img.onload = () => ($('#m-size').textContent = `${img.naturalWidth} × ${img.naturalHeight}`);
  img.src = URL.createObjectURL(file);
  $('#m-sha').textContent = 'بيتحسب بعد الرفع';
}

$('#file').addEventListener('change', (e) => pickFile(e.target.files[0]));
const drop = $('#drop');
['dragover', 'dragenter'].forEach((ev) => drop.addEventListener(ev, (e) => { e.preventDefault(); drop.classList.add('over'); }));
['dragleave', 'drop'].forEach((ev) => drop.addEventListener(ev, (e) => { e.preventDefault(); drop.classList.remove('over'); }));
drop.addEventListener('drop', (e) => pickFile(e.dataTransfer.files[0]));

function setEngineChip(id, status, text) {
  const el = document.querySelector(`.engine[data-engine="${id}"]`);
  if (!el) return;
  el.classList.remove('running', 'ok', 'empty', 'blocked', 'error');
  el.classList.add(status);
  el.querySelector('small').textContent = '— ' + text;
}

function resetChips() {
  Object.keys(ENGINE_LABEL).forEach((id) => setEngineChip(id, 'running', 'جاري'));
  $('#engines').classList.remove('hidden');
}

async function run() {
  if (!state.file) return;
  const btn = $('#go');
  btn.disabled = true;
  btn.textContent = 'بيسأل المحركات… (دقيقة تقريبًا)';
  $('#results').classList.add('hidden');
  $('#summary').classList.add('hidden');
  $('#notes').classList.add('hidden');
  $('#empty').classList.add('hidden');
  resetChips();

  try {
    const extra = new URLSearchParams(location.search).get('engines');
    const res = await fetch('/api/search' + (extra ? '?engines=' + encodeURIComponent(extra) : ''), {
      method: 'POST',
      headers: { 'content-type': state.file.type || 'application/octet-stream', 'x-filename': state.file.name },
      body: state.file,
    });
    const data = await res.json();
    if (!res.ok || data.error) throw new Error(data.error || 'فشل البحث');
    state.data = data;
    render(data);
  } catch (e) {
    $('#notes').classList.remove('hidden');
    $('#notes').innerHTML = `<div class="note">حصل خطأ: ${e.message}</div>`;
  } finally {
    btn.disabled = false;
    btn.textContent = 'ابحث في 7 محركات';
  }
}

function render(data) {
  $('#m-sha').textContent = data.image.sha256.slice(0, 32) + '…';

  const ran = new Set(data.engines.map((e) => e.engine));
  for (const id of Object.keys(ENGINE_LABEL)) {
    if (!ran.has(id)) setEngineChip(id, 'empty', 'متخطى');
  }
  for (const e of data.engines) {
    const n = (e.matches || []).length;
    let status = e.status;
    if (status === 'ok' && n === 0) status = 'empty';
    const text = (STATUS_TEXT[status] || (() => status))(n);
    setEngineChip(e.engine, String(status).startsWith('blocked') ? 'blocked' : status, text);
  }

  const s = data.summary;
  $('#s-total').textContent = s.matches;
  $('#s-same').textContent = s.samePicture || 0;
  $('#s-exact').textContent = s.exact;
  $('#s-accounts').textContent = s.withAccount;
  $('#s-engines').textContent = s.enginesAnswered;
  $('#s-time').textContent = Math.round(s.totalMs / 1000);
  $('#summary').classList.remove('hidden');

  const notes = [];
  if (s.faceFound) {
    notes.push(`<div class="note"><b>قصّة الوجه:</b> المحركات اشتغلت على الوش بعد القص، مش على الصورة كلها، علشان النتيجة تبقى عن الشخص مش عن الهدوم أو النظارة.</div>`);
  } else if (s.faceError === 'no-cv2') {
    notes.push(`<div class="note"><b>مفيش كشف وش:</b> مكتبة OpenCV مش متثبتة على الجهاز، فالبحث اتعمل على الصورة كلها. ثبّتها بـ <code>pip install "opencv-python-headless&lt;5"</code>.</div>`);
  } else {
    notes.push(`<div class="note"><b>مفيش وش في الصورة:</b> البحث اتعمل على الصورة كلها زي ما هي.</div>`);
  }
  for (const e of data.engines) {
    if (e.note) notes.push(`<div class="note"><b>${e.label}:</b> ${e.note}</div>`);
    if (e.status === 'blocked_ip') notes.push(`<div class="note"><b>${e.label}</b> رفض الطلب من الشبكة الحالية. شغّله من جهازك أو من شبكة تانية.</div>`);
  }
  if (data.merged.some((m) => m.kind === 'claim')) {
    notes.push(`<div class="note"><b>ياندكس</b> بيعتبر الصفحات دي فيها نفس الصورة، لكن على الصور المكتوبة (سكرين شوت) بيرجّع صور شبهها. راجعها قبل ما تعتمدها.</div>`);
  }
  if (notes.length) {
    $('#notes').innerHTML = notes.join('');
    $('#notes').classList.remove('hidden');
  }

  if (!data.merged.length) {
    $('#results').classList.add('hidden');
    $('#empty').classList.remove('hidden');
    return;
  }
  $('#empty').classList.add('hidden');
  $('#results').classList.remove('hidden');
  paintRows();
}

function ownerCell(m) {
  const o = m.owner || {};
  const handle = o.handle || m.account || null;
  const avatar = o.avatar
    ? `<img class="avatar" src="/api/avatar?u=${encodeURIComponent(o.avatar)}" alt="" onerror="this.replaceWith(Object.assign(document.createElement('span'),{className:'avatar ph',textContent:'؟'}))" />`
    : `<span class="avatar ph">؟</span>`;
  return `<div class="who">${avatar}<span class="name">${handle ? `<b>${handle}</b>` : '<b>—</b><small>افتح البوست</small>'}</span></div>`;
}

function paintRows() {
  const list = state.data.merged.filter((m) => state.filter === 'all' || m.kind === state.filter);
  $('#rows').innerHTML = list
    .map(
      (m) => `<tr>
      <td>${ownerCell(m)}</td>
      <td>${m.platform}</td>
      <td>${m.owner?.profileUrl ? `<a class="link" href="${m.owner.profileUrl}" target="_blank" rel="noreferrer">${m.owner.profileUrl.replace('https://', '').slice(0, 34)}</a>` : '<span class="muted">—</span>'}</td>
      <td><a class="link" href="${m.url}" target="_blank" rel="noreferrer">${m.title || m.domain}</a>
          ${m.size ? `<div class="muted">${m.size}</div>` : ''}</td>
      <td>${m.date || '—'}</td>
      <td><span class="badge ${m.kind}">${KIND_LABEL[m.kind] || m.kind}</span>
          ${m.similarityLabel ? `<div><span class="badge sim-${m.similarity}">${m.similarityLabel}</span></div>` : ''}</td>
      <td><div class="engs">${m.engines.map((e) => `<span>${e}</span>`).join('')}</div></td>
    </tr>`
    )
    .join('');
}

document.querySelectorAll('.chip[data-filter]').forEach((b) =>
  b.addEventListener('click', () => {
    document.querySelectorAll('.chip[data-filter]').forEach((x) => x.classList.remove('active'));
    b.classList.add('active');
    state.filter = b.dataset.filter;
    paintRows();
  })
);

$('#go').addEventListener('click', run);
$('#export').addEventListener('click', () => {
  const blob = new Blob([JSON.stringify(state.data, null, 2)], { type: 'application/json' });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = 'zeroxslam-osint-reverse-' + Date.now() + '.json';
  a.click();
});

// Result links open in the default browser, whatever browser shows this page.
async function openInDefaultBrowser(href) {
  try {
    const r = await fetch('/api/open', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ url: href }),
    });
    const j = await r.json().catch(() => ({}));
    if (j && j.ok) return;
    throw new Error(j && j.error ? j.error : 'open failed');
  } catch (e) {
    $('#notes').innerHTML = `<div class="note">مش قادر يفتح اللينك في المتصفح الافتراضي (${e.message}). اللينك اتفتح في المتصفح الحالي.</div>`;
    $('#notes').classList.remove('hidden');
    window.open(href, '_blank', 'noopener');
  }
}

document.addEventListener('click', (e) => {
  const a = e.target.closest('a.link');
  if (!a) return;
  const href = a.getAttribute('href');
  if (!href) return;
  e.preventDefault();
  openInDefaultBrowser(href);
});
