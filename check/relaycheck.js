// Движок проверки релеев доски объявлений. Работает и в браузере (relay-check.html), и в Node 20+ (relay-watch.js).
// Тестовые записи невидимы на доске: это «удаления» случайных id от одноразового ключа. Единственное исключение — тест фото:
// ему нужно объявление, и оно живёт ~2 минуты (дата выставлена так, что срок почти истёк) и называется «relay-check».
(function (root) {
const cr = globalThis.crypto || require('crypto').webcrypto, S = cr.subtle, enc = new TextEncoder();
const DAY = 864e5, BITS = 16, FBITS = 20;
const MAX_BODY = 5000, IMG_MAX = 120000; // лимиты релея: MAX_BODY и IMG_MAX в relay.php
const JPG = '/9j/4AAQSkZJRgABAQAAAQABAAD/2wBDAA0JCgsKCA0LCgsODg0PEyAVExISEyccHhcgLikxMC4pLSwzOko+MzZGNywtQFdBRkxOUlNSMj5aYVpQYEpRUk//2wBDAQ4ODhMREyYVFSZPNS01T09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT0//wAARCAAQABADASIAAhEBAxEB/8QAHwAAAQUBAQEBAQEAAAAAAAAAAAECAwQFBgcICQoL/8QAtRAAAgEDAwIEAwUFBAQAAAF9AQIDAAQRBRIhMUEGE1FhByJxFDKBkaEII0KxwRVS0fAkM2JyggkKFhcYGRolJicoKSo0NTY3ODk6Q0RFRkdISUpTVFVWV1hZWmNkZWZnaGlqc3R1dnd4eXqDhIWGh4iJipKTlJWWl5iZmqKjpKWmp6ipqrKztLW2t7i5usLDxMXGx8jJytLT1NXW19jZ2uHi4+Tl5ufo6erx8vP09fb3+Pn6/8QAHwEAAwEBAQEBAQEBAQAAAAAAAAECAwQFBgcICQoL/8QAtREAAgECBAQDBAcFBAQAAQJ3AAECAxEEBSExBhJBUQdhcRMiMoEIFEKRobHBCSMzUvAVYnLRChYkNOEl8RcYGRomJygpKjU2Nzg5OkNERUZHSElKU1RVVldYWVpjZGVmZ2hpanN0dXZ3eHl6goOEhYaHiImKkpOUlZaXmJmaoqOkpaanqKmqsrO0tba3uLm6wsPExcbHyMnK0tPU1dbX2Nna4uPk5ebn6Onq8vP09fb3+Pn6/9oADAMBAAIRAxEAPwAm8vylhIDR5ARdpAAEh+Y57ZXBIyfbsHXDyGGQ2Uj4cHd5zsckgD+PliOccYxjniqsYkiutsEMVxayRuGZGVl5wj5bI647YxkeuK0VJSTZ5kjebuYyMD8y5bI+58vUfrSa5dU7v1X+W/l92xDcU7N762/O/wDwOp//2Q==';
const b64 = u => btoa(String.fromCharCode(...u)), unb64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
const rnd = n => { const u = new Uint8Array(n); for (let i = 0; i < n; i += 65536) cr.getRandomValues(u.subarray(i, Math.min(n, i + 65536))); return u }, hex = u => [...u].map(x => x.toString(16).padStart(2, '0')).join('');
const sha = async s => new Uint8Array(await S.digest('SHA-256', typeof s === 'string' ? enc.encode(s) : s));
const bits = u => { let n = 0; for (const x of u) { if (!x) { n += 8; continue } return n + Math.clz32(x) - 24 } return n };
const sleep = ms => new Promise(r => setTimeout(r, ms)), EC = { name: 'ECDSA', namedCurve: 'P-256' }, SG = { name: 'ECDSA', hash: 'SHA-256' };

async function newKey(ed) {
  const k = await S.generateKey(ed ? 'Ed25519' : EC, true, ['sign', 'verify']);
  return { ed, priv: k.privateKey, pk: b64(new Uint8Array(await S.exportKey('raw', k.publicKey))) };
}
const sign = async (k, s) => b64(new Uint8Array(await S.sign(k.ed ? 'Ed25519' : SG, k.priv, enc.encode(s))));
// Запись как в клиенте: {b: строка JSON с nonce, s: подпись}. opts: need/max — диапазон бит пропуска, low — пропуск заведомо ниже нормы, sig — готовая подпись
async function make(k, f, o = {}) {
  const need = o.need ?? BITS, max = o.max ?? 999, base = JSON.stringify({ v: 1, pk: k.pk, t: o.t ?? Date.now(), ...f }).slice(0, -1);
  for (let n = (Math.random() * 1e9) | 0, c = 0; ; n++) {
    const b = base + ',"n":' + n + '}', d = await sha(b), z = bits(d);
    if (o.low ? z < BITS : z >= need && z <= max) return { b, s: o.sig ?? await sign(k, b), id: hex(d) };
    if (++c % 2000 === 0) await sleep(0);
  }
}
// --- Блоклист: те же правила нормализации, что norm_text() в relay.php ---
const LOOK = { 'а': 'a', 'с': 'c', 'е': 'e', 'о': 'o', 'р': 'p', 'х': 'x', 'у': 'y', 'к': 'k', 'м': 'm', 'т': 't', 'н': 'h', 'в': 'b' }; // кириллица → латинский двойник
function blockWords(text) { // файл blocklist.txt: по одной основе в строке, # — комментарий; берём слова разумной длины
  return [...new Set(String(text || '').split(/\r?\n/).map(l => l.trim().toLowerCase()).filter(l => l && l[0] !== '#' && [...l].length >= 3 && [...l].length <= 30))];
}
function censorVariants(w) { // варианты написания, которые релей обязан ловить: [код, текст]
  const ch = [...w], v = [['plain', w]];
  if (ch.some(c => LOOK[c])) v.push(['look', ch.map(c => (LOOK[c] || c).toUpperCase()).join('')]);
  v.push(['zw', ch.join('\u200b')]);
  if (ch.length >= 6 && !/\s/.test(w)) v.push(['dots', ch.join('.')]); // склеенный текст релей проверяет только для основ от 6 букв
  return v;
}
async function nonce(h) { for (let n = 0, c = 0; ; n++) { if (bits(await sha(h + ':' + n)) >= BITS) return n; if (++c % 2000 === 0) await sleep(0) } }
function newJpeg() { // настоящий мини-JPEG; случайный комментарий делает каждый файл уникальным
  const a = unb64(JPG), out = new Uint8Array(a.length + 20);
  out.set(a.slice(0, 2)); out.set([0xff, 0xfe, 0, 18], 2); out.set(rnd(16), 6); out.set(a.slice(2), 22); return out;
}
async function verifyRec(r) { // то же, что делает клиент при приёме записи
  try {
    const o = JSON.parse(r.b); if (o.v !== 1 || typeof o.pk !== 'string' || typeof r.s !== 'string') return false;
    if (bits(await sha(r.b)) < (o.flag !== undefined ? FBITS : BITS)) return false;
    const raw = unb64(o.pk), ed = raw.length === 32, pub = await S.importKey('raw', raw, ed ? 'Ed25519' : EC, false, ['verify']);
    return await S.verify(ed ? 'Ed25519' : SG, pub, unb64(r.s), enc.encode(r.b));
  } catch { return false }
}
async function req(url, init = {}, retry = true) {
  const t0 = Date.now(), r = await fetch(url, { ...init, signal: AbortSignal.timeout(25000) });
  if (r.status === 429 && retry) { await sleep(31000); return req(url, init, false) }
  r.ms = Date.now() - t0; return r;
}

async function run(base, opts = {}, log = () => {}) {
  const sep = base.includes('?') ? '&' : '?', U = a => base + sep + 'a=' + a, C = [], t0 = Date.now(), rid = hex(rnd(6));
  const add = (id, name, level, ok, detail = '', fix = '', en = null) => { // en: [название, подробности, что делать] по-английски; интерфейс выбирает язык сам
    const c = { id, name, level, ok: !!ok, detail, fix, en: en ? { name: en[0], detail: en[1] || '', fix: en[2] || '' } : null }; C.push(c); log(c) };
  const end = () => {
    const v = C.some(c => !c.ok && c.level === 'crit') ? 'bad' : C.some(c => !c.ok) ? 'warn' : 'good';
    return { url: base, verdict: v, checks: C, ms: Date.now() - t0, at: new Date().toISOString() };
  };
  const J = async r => { try { return await r.json() } catch { return null } };
  const upd = 'Обновите relay.php до последней версии.', updE = 'Update relay.php to the latest version.';
  try {
    const r = await req(base), i = await J(r);
    add('reach', 'Релей отвечает и доступен с других сайтов (CORS)', 'crit', i && i.relay === 'ok', 'Ответ не похож на релей этой доски.', 'Проверьте адрес: он должен вести на relay.php, а PHP должен выполняться.', ['Relay responds and is reachable from other sites (CORS)', 'The response does not look like a relay of this board.', 'Check the address: it must point to relay.php, and PHP must be executed.']);
  } catch (e) {
    add('reach', 'Релей отвечает и доступен с других сайтов (CORS)', 'crit', false, 'Нет ответа: ' + e.message, 'Это может быть выключенный сервер, неверный адрес, просроченный сертификат, http на https-странице или отсутствие заголовка Access-Control-Allow-Origin.', ['Relay responds and is reachable from other sites (CORS)', 'No response: ' + e.message, 'The server may be down, the address wrong, the certificate expired, http used on an https page, or the Access-Control-Allow-Origin header missing.']);
    return end();
  }
  add('https', 'Адрес начинается с https://', 'warn', /^https:/i.test(base), 'Страницы по https не могут обращаться к релею по http, а трафик виден всем по пути.', 'Включите https (например, бесплатный сертификат Let’s Encrypt).', ['Address starts with https://', 'Pages served over https cannot reach a relay over http, and the traffic is visible to everyone on the way.', 'Enable https (for example, a free Let’s Encrypt certificate).']);
  try {
    const ms = []; for (let i = 0; i < 3; i++) ms.push((await req(U('get') + '&since=1000000000000')).ms);
    ms.sort((a, b) => a - b); add('lat', 'Отвечает быстро (до 2 секунд)', 'warn', ms[1] < 2000, 'Медиана ' + ms[1] + ' мс.', 'Релей на слабом хостинге или далеко от пользователей; клиенты будут ждать его на каждой синхронизации.', ['Responds fast (under 2 seconds)', 'Median ' + ms[1] + ' ms.', 'The relay is on weak hosting or far from users; clients will wait for it on every sync.']);
    const e = await J(await req(U('get') + '&since=1000000000000')), cur0 = Number.isSafeInteger(e?.cur) ? e.cur : 0;
    const g = await J(await req(U('get') + '&since=0')), recs = g?.recs;
    add('schema', 'Формат выдачи (recs, cur, не больше 500 записей)', 'crit', g && Array.isArray(recs) && recs.length <= 500 && Number.isSafeInteger(g.cur) && recs.every(x => typeof x?.b === 'string' && typeof x?.s === 'string'), 'Клиенты отбрасывают такой ответ целиком.', upd, ['Response format (recs, cur, at most 500 records)', 'Clients discard such a response entirely.', updE]);
    add('epoch', 'Сообщает «эпоху» базы (ep)', 'warn', typeof g?.ep === 'string', 'Если релей пересоздадут с нуля, клиенты не заметят этого и перестанут получать новые записи.', upd, ['Reports the database “epoch” (ep)', 'If the relay is recreated from scratch, clients will not notice and will stop receiving new records.', updE]);
    const own = x => { try { const o = JSON.parse(x.b); return /^rc-/.test(o.del ?? o.flag ?? '') } catch { return false } }; // остатки прошлых запусков этого чекера не считаем
    const smp = (recs || []).filter(x => !own(x)).slice(0, 200); let bad = 0; for (const x of smp) if (!await verifyRec(x)) bad++;
    add('sample', 'В выдаче только записи с верной подписью и пропуском', 'warn', bad === 0, bad + ' из ' + smp.length + ' проверенных записей неверные: релей хранит мусор, а клиенты тратят время на его проверку.', upd, ['Output contains only records with a valid signature and proof of work', bad + ' of ' + smp.length + ' checked records are invalid: the relay stores junk, and clients waste time verifying it.', updE]);

    const ed = await newKey(true), ec = await newKey(false), other = await newKey(true), T = { ttl: 1 };
    const A = await make(ed, { ...T, del: 'rc-' + rid + 'a' }), B = await make(ec, { ...T, del: 'rc-' + rid + 'b' });
    const Cc = await make(ed, { ...T, del: 'rc-' + rid + 'c' }, { sig: b64(rnd(64)) });
    const D = await make(ed, { ...T, del: 'rc-' + rid + 'd' }); D.s = await sign(other, D.b);
    const E = await make(ed, { ...T, del: 'rc-' + rid + 'e' }, { low: true });
    const F = await make(ed, { ...T, del: 5 }), G = await make(ed, { ...T, flag: 'rc-' + rid }, { need: BITS, max: FBITS - 1 });
    const H = await make(ed, { ...T, del: 'x'.repeat(MAX_BODY) }), I = await make(ed, { ...T, del: 'x'.repeat(MAX_BODY - 600) }); // H заведомо больше лимита, I заведомо меньше
    const Pb = await make(ed, { ...T, del: 'rc-' + rid + 'p' }, { sig: b64(rnd(64)) }), Pg = { b: Pb.b, s: await sign(ed, Pb.b), id: Pb.id };
    const put = async a => (await req(U('put'), { method: 'POST', body: JSON.stringify(a.map(x => ({ b: x.b, s: x.s }))) })).status;
    const st = [await put([Pb]), await put([Pg]), await put([A, B, Cc, D, E, F, G, H, I])];
    const m = new Map(); let since = cur0;
    for (let p = 0; p < 4; p++) { const j = await J(await req(U('get') + '&since=' + since)); for (const x of j?.recs || []) m.set(hex(await sha(x.b)), x.s); if (!j?.recs || j.recs.length < 500) break; since = j.cur }
    const lim = st.some(s => s === 429 || s === 507) ? ' Релей ответил «лимит/нет места» (' + st.join(', ') + '); повторите проверку через минуту.' : ' Коды ответов: ' + st.join(', ') + '.';
    const limE = st.some(s => s === 429 || s === 507) ? ' The relay answered “rate limit / no space” (' + st.join(', ') + '); repeat the check in a minute.' : ' Response codes: ' + st.join(', ') + '.';
    add('ed', 'Принимает и отдаёт записи с подписью Ed25519', 'crit', m.get(A.id) === A.s, 'Корректная запись не появилась в выдаче.' + lim, 'Релей отвергает нормальные записи: проверьте версию PHP (нужен sodium) и что relay.php не изменён.', ['Accepts and serves records signed with Ed25519', 'A valid record did not appear in the output.' + limE, 'The relay rejects normal records: check the PHP version (sodium is required) and that relay.php is unmodified.']);
    add('p256', 'Принимает и отдаёт записи с подписью P-256 (старые браузеры)', 'crit', m.get(B.id) === B.s, 'Запись с подписью P-256 не появилась.' + lim, 'Включите расширение PHP openssl; без него пользователи без Ed25519 не смогут публиковать.', ['Accepts and serves records signed with P-256 (older browsers)', 'A record signed with P-256 did not appear.' + limE, 'Enable the PHP openssl extension; without it, users lacking Ed25519 cannot publish.']);
    add('sig', 'Не принимает записи с поддельной подписью', 'crit', !m.has(Cc.id) && !m.has(D.id), 'Релей хранит записи с неверной подписью.', 'Любой может засорять релей мусором и подменять подписи. ' + upd, ['Rejects records with a forged signature', 'The relay stores records with an invalid signature.', 'Anyone can flood the relay with junk and forge signatures. ' + updE]);
    add('poison', 'Не даёт «подсадить» запись с испорченной подписью', 'crit', m.get(Pb.id) === Pg.s, m.has(Pb.id) ? 'Релей сохранил испорченную версию и игнорирует настоящую: объявление можно заблокировать, опередив автора.' : 'Настоящая запись после испорченной не появилась.', upd, ['Cannot be “poisoned” with a record carrying a corrupted signature', m.has(Pb.id) ? 'The relay kept the corrupted version and ignores the genuine one: a listing can be blocked by front-running its author.' : 'The genuine record did not appear after the corrupted one.', updE]);
    add('pow', 'Требует пропуск (hashcash)', 'crit', !m.has(E.id), 'Релей принял запись без пропуска: спам ничего не стоит.', 'Проверьте константу BITS в relay.php. ' + upd, ['Requires proof of work (hashcash)', 'The relay accepted a record without proof of work: spam costs nothing.', 'Check the BITS constant in relay.php. ' + updE]);
    add('struct', 'Отбрасывает записи неверной формы', 'warn', !m.has(F.id), 'Релей хранит записи, которые клиенты всё равно выбросят.', upd, ['Drops malformed records', 'The relay stores records that clients will discard anyway.', updE]);
    add('flag', 'Требует усиленный пропуск для жалоб (20 бит)', 'warn', !m.has(G.id), 'Дешёвые жалобы позволяют массово скрывать чужие объявления.', upd, ['Requires stronger proof of work for flags (20 bits)', 'Cheap flags allow mass-hiding of other people’s listings.', updE]);
    add('size', 'Ограничивает размер записи (' + MAX_BODY + ' байт)', 'warn', !m.has(H.id), 'Запись на ' + (H.b.length / 1000).toFixed(1) + ' КБ принята без ограничений.', 'Проверьте MAX_BODY в relay.php.', ['Limits record size (' + MAX_BODY + ' bytes)', 'A record of ' + (H.b.length / 1000).toFixed(1) + ' KB was accepted with no limit.', 'Check MAX_BODY in relay.php.']);
    add('sizeok', 'Принимает записи почти до предела (' + (I.b.length / 1000).toFixed(1) + ' КБ при лимите ' + MAX_BODY + ')', 'warn', m.get(I.id) === I.s, 'Запись на ' + (I.b.length / 1000).toFixed(1) + ' КБ не принята: объявления с длинным описанием, несколькими фото или кириллицей на этом релее не опубликуются.' + lim, 'Поднимите MAX_BODY в relay.php до ' + MAX_BODY + ' (описание до 1200 символов кириллицей — это около 2,4 КБ только текста).', ['Accepts records close to the limit (' + (I.b.length / 1000).toFixed(1) + ' KB with a limit of ' + MAX_BODY + ')', 'A record of ' + (I.b.length / 1000).toFixed(1) + ' KB was not accepted: listings with a long description, several photos or Cyrillic text cannot be published on this relay.' + limE, 'Raise MAX_BODY in relay.php to ' + MAX_BODY + ' (a 1200-character Cyrillic description alone is about 2.4 KB).']);

    // Фото
    const pimg = async (d, h, n) => (await req(U('putimg') + '&h=' + h + '&n=' + n + '&ttl=1', { method: 'POST', body: d })).status;
    const j1 = newJpeg(), h1 = hex(await sha(j1));
    add('noref', 'Не принимает фото, на которое нет записи', 'warn', await pimg(j1, h1, await nonce(h1)) !== 200, 'Релей берёт любые фото: его можно забить чужими файлами, а вы будете их хранить.', upd, ['Rejects a photo that has no matching record', 'The relay takes any photo: it can be filled with other people’s files, and you would store them.', updE]);
    const j2 = newJpeg(), h2 = hex(await sha(j2));
    await put([await make(ed, { ttl: 60, cat: 'Разное', title: 'relay-check (тест, исчезнет сам)', price: '', desc: 'Проверка релея, запись удалится через пару минут.', img: [], ph: [h2], contact: '', region: '' }, { t: Date.now() - 60 * DAY + 120000 })]);
    const s2 = await pimg(j2, h2, await nonce(h2)), ri = await req(U('img') + '&h=' + h2), got = new Uint8Array(await ri.arrayBuffer());
    add('imgput', 'Принимает фото по записи и отдаёт его без изменений', 'crit', s2 === 200 && ri.ok && got.length === j2.length && got.every((x, i) => x === j2[i]), 'Загрузка: ' + s2 + ', скачивание: ' + ri.status + '.', 'Объявления не смогут показывать фото. Проверьте расширения PHP и права на папку data.', ['Accepts a photo for a record and serves it unchanged', 'Upload: ' + s2 + ', download: ' + ri.status + '.', 'Listings will not be able to show photos. Check the PHP extensions and permissions on the data folder.']);
    add('imgtype', 'Отдаёт фото с типом image/jpeg', 'warn', (ri.headers.get('content-type') || '').includes('image/jpeg'), 'Тип ответа: ' + ri.headers.get('content-type') + '.', upd, ['Serves photos as image/jpeg', 'Response type: ' + ri.headers.get('content-type') + '.', updE]);
    const hx = hex(rnd(32)); add('imghash', 'Проверяет, что хеш фото совпадает с содержимым', 'crit', (await pimg(j2, hx, await nonce(hx))) !== 200, 'Релей принял фото под чужим хешем: можно подменять фото в чужих объявлениях.', upd, ['Checks that the photo hash matches its content', 'The relay accepted a photo under a foreign hash: photos in other people’s listings can be swapped.', updE]);
    const junk = rnd(500); junk.set([0xff, 0xd8, 0xff]); const hj = hex(await sha(junk));
    add('imgjunk', 'Отвергает файлы, которые не являются настоящим JPEG', 'warn', (await pimg(junk, hj, await nonce(hj))) !== 200, 'Релей принял случайные байты с заголовком JPEG: он годится для хранения чего угодно.', upd, ['Rejects files that are not real JPEGs', 'The relay accepted random bytes with a JPEG header: it can be used to store anything.', updE]);
    const big = rnd(IMG_MAX + 10000); big.set([0xff, 0xd8, 0xff]); const hb = hex(await sha(big));
    add('imgbig', 'Ограничивает размер фото', 'warn', (await pimg(big, hb, await nonce(hb))) !== 200, 'Принято фото на ' + Math.round((IMG_MAX + 10000) / 1000) + ' КБ при лимите ' + Math.round(IMG_MAX / 1000) + '.', 'Проверьте IMG_MAX в relay.php.', ['Limits photo size', 'A photo of ' + Math.round((IMG_MAX + 10000) / 1000) + ' KB was accepted with a limit of ' + Math.round(IMG_MAX / 1000) + '.', 'Check IMG_MAX in relay.php.']);
    add('img404', 'На несуществующее фото отвечает 404', 'warn', (await req(U('img') + '&h=' + '0'.repeat(64))).status === 404, 'Клиенты не отличат «нет фото» от ошибки.', upd, ['Returns 404 for a nonexistent photo', 'Clients cannot tell “no photo” from an error.', updE]);

    // Блоклист. Слова задаёт тот, кто запускает проверку (основы из blocklist.txt релея); ответ релея {rej:[{i,r:'censored'}]} говорит, поймал ли он слово.
    // Если фильтра на релее нет, тестовое объявление примется и будет видно на доске ~2 минуты (дата выставлена так, что срок почти истёк).
    const words = blockWords((opts.blockWords || []).join('\n')).sort(() => Math.random() - .5).slice(0, 2);
    if (words.length) {
      const plan = [], recs = [];
      for (const w of words) for (const [kind, title] of censorVariants(w)) {
        recs.push(await make(ed, { ttl: 60, cat: 'Разное', title, price: '', desc: 'Проверка релея, запись удалится через пару минут.', img: [], ph: [], contact: '', region: '' }, { t: Date.now() - 60 * DAY + 120000 }));
        plan.push({ w, kind });
      }
      const res = await req(U('put'), { method: 'POST', body: JSON.stringify(recs.map(x => ({ b: x.b, s: x.s }))) }), jr = await J(res);
      const why = new Map((jr?.rej || []).map(x => [x.i, x.r])), verdict = i => why.get(i) === 'censored' ? 'caught' : why.has(i) ? 'other' : 'passed';
      const unclear = res.status !== 200 || plan.some((_, i) => verdict(i) === 'other');
      if (unclear) add('censor', 'Не принимает объявления с запрещёнными словами из блоклиста', 'warn', false, 'Проверка не дала результата: релей ответил ' + res.status + (jr?.rej?.length ? ', отказы: ' + [...new Set(jr.rej.map(x => x.r))].join(', ') : '') + '. Повторите через минуту.', '', ['Rejects listings with forbidden words from the blocklist', 'The check gave no result: the relay answered ' + res.status + (jr?.rej?.length ? ', rejections: ' + [...new Set(jr.rej.map(x => x.r))].join(', ') : '') + '. Repeat in a minute.', '']);
      else {
        const miss = plan.filter((p, i) => p.kind === 'plain' && verdict(i) === 'passed').map(p => '«' + p.w + '»');
        add('censor', 'Не принимает объявления с запрещёнными словами из блоклиста', 'warn', !miss.length,
          'Релей принял объявление со словом из блоклиста: ' + miss.join(', ') + '. Тестовое объявление исчезнет само через пару минут.',
          'Положите blocklist.txt со списком основ рядом с relay.php (или укажите путь в BLOCKLIST) и убедитесь, что в файле есть эти слова. Нет файла — фильтр выключен.', ['Rejects listings with forbidden words from the blocklist', 'The relay accepted a listing with a word from the blocklist: ' + miss.join(', ') + '. The test listing will disappear by itself in a couple of minutes.', 'Put blocklist.txt with the list of stems next to relay.php (or set its path in BLOCKLIST) and make sure these words are in the file. No file means the filter is off.']);
        if (!miss.length) {
          const names = { look: 'латинские двойники букв', zw: 'невидимые символы внутри слова', dots: 'точки между буквами' }, namesE = { look: 'Latin lookalike letters', zw: 'invisible characters inside a word', dots: 'dots between letters' }, slip = {};
          plan.forEach((p, i) => { if (p.kind !== 'plain' && verdict(i) === 'passed') (slip[p.kind] = slip[p.kind] || []).push('«' + p.w + '»') });
          const ks = Object.keys(slip);
          add('censor2', 'Ловит обходы блоклиста (латиница вместо кириллицы, невидимые символы, точки между буквами)', 'warn', !ks.length,
            'Прошло: ' + ks.map(k => names[k] + ' (' + slip[k].join(', ') + ')').join('; ') + '. Тестовые объявления исчезнут сами через пару минут.',
            'Релей с устаревшей версией norm_text() или censored(). ' + upd, ['Catches blocklist evasion (Latin lookalikes, invisible characters, dots between letters)', 'Got through: ' + ks.map(k => namesE[k] + ' (' + slip[k].join(', ') + ')').join('; ') + '. The test listings will disappear by themselves in a couple of minutes.', 'The relay has an outdated norm_text() or censored(). ' + updE]);
        }
      }
    }

    if (opts.burst !== false) { // нагрузочный тест: последним, потому что после него релей на минуту закроет нас по лимиту
      let hit = false; const w = async () => { for (let i = 0; i < 70 && !hit; i++) if ((await fetch(U('get') + '&since=1000000000000', { signal: AbortSignal.timeout(15000) })).status === 429) hit = true };
      await Promise.all([w(), w(), w()]);
      add('rate', 'Ограничивает частоту запросов (429)', 'warn', hit, 'Около 200 быстрых запросов подряд прошли без ограничений: релей легко положить нагрузкой.', 'Проверьте GET_PER_MIN и, если релей за прокси, настройки IP_HEADER и PROXY_HOPS: иначе все пользователи считаются одним адресом.', ['Rate-limits requests (429)', 'About 200 rapid requests in a row went through without restrictions: the relay is easy to overload.', 'Check GET_PER_MIN and, if the relay is behind a proxy, IP_HEADER and PROXY_HOPS: otherwise all users count as one address.']);
    }
  } catch (e) { add('error', 'Проверка завершилась без ошибок', 'crit', false, 'Сбой во время проверки: ' + e.message, 'Релей оборвал соединение или ответил не так, как ожидалось.', ['Check completed without errors', 'Failure during the check: ' + e.message, 'The relay dropped the connection or answered unexpectedly.']) }
  return end();
}

// В публичный список попадают релеи, которые прошли проверку сейчас, и не ниже 80% последних запусков (history: url -> [{t,v}])
function publishable(urls, history, minRuns = 3) {
  return urls.filter(u => { const h = history[u] || []; return h.length >= minRuns && h[h.length - 1].v === 'good' && h.filter(x => x.v === 'good').length / h.length >= 0.8 });
}
const api = { run, publishable, blockWords };
if (typeof module !== 'undefined') module.exports = api; else root.RelayCheck = api;
})(typeof self !== 'undefined' ? self : globalThis);
