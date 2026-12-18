#!/usr/bin/env node
// Периодическая проверка релеев и публикация списка нормальных. Нужен Node 20+.
//   1. Положите рядом relaycheck.js и файл relays-candidates.txt (адреса relay.php, по одному в строке).
//      Для проверки блоклиста добавьте blocklist.txt (основы слов, как у релея): релей должен отвергать их. Нет файла — эта проверка пропускается.
//   2. Запускайте по расписанию, например раз в 6 часов:  0 */6 * * *  cd /путь && node relay-watch.js
//   3. Отдавайте relays.json статикой (его читает страница relay-check.html и его можно подключить в клиент).
// В список попадает релей, который прошёл проверку в последнем запуске и в 80% последних запусков (минимум 3 запуска),
// поэтому нестабильные и только что появившиеся релеи в список не попадают.
const fs = require('fs'), path = require('path'), { run, publishable, blockWords } = require('./relaycheck.js');
const dir = __dirname, rd = (f, d) => { try { return fs.readFileSync(path.join(dir, f), 'utf8') } catch { return d } };
const urls = [...new Set(rd('relays-candidates.txt', '').split(/\s+/).filter(u => /^https?:\/\//i.test(u)))];
const words = blockWords(rd('blocklist.txt', '')); // тот же blocklist.txt, что у релеев; нет файла = проверка блоклиста пропускается
const hist = JSON.parse(rd('relays-history.json', '{}')), report = {};
(async () => {
  for (const u of urls) { // по очереди, чтобы не создавать нагрузку
    const r = await run(u, { burst: true, blockWords: words }).catch(e => ({ verdict: 'bad', checks: [], at: new Date().toISOString(), ms: 0, err: e.message }));
    (hist[u] = hist[u] || []).push({ t: r.at, v: r.verdict }); hist[u] = hist[u].slice(-20);
    report[u] = { verdict: r.verdict, ms: r.ms, failed: r.checks.filter(c => !c.ok).map(c => ({ id: c.id, level: c.level, detail: c.detail })) };
    console.log(r.verdict.padEnd(5), u, r.checks.filter(c => !c.ok).map(c => c.id).join(',')); 
  }
  const good = publishable(urls, hist), now = new Date().toISOString();
  fs.writeFileSync(path.join(dir, 'relays-history.json'), JSON.stringify(hist));
  fs.writeFileSync(path.join(dir, 'relays-report.json'), JSON.stringify({ updated: now, report }, null, 1));
  fs.writeFileSync(path.join(dir, 'relays.json'), JSON.stringify({
    updated: now, note: 'Релеи, прошедшие автоматическую проверку. Список не заменяет вашего решения, каким релеям доверять.',
    relays: good.map(u => ({ url: u, checked: hist[u][hist[u].length - 1].t, uptime: +(hist[u].filter(x => x.v === 'good').length / hist[u].length).toFixed(2) })),
  }, null, 1));
  console.log('В списке: ' + good.length + ' из ' + urls.length);
})();
