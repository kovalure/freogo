<?php
// Релей доски объявлений. Ничего не решает: проверяет «пропуск» (hashcash) и ПОДПИСЬ, хранит записи и отдаёт их другим.
// Подписи проверяют и релей (чтобы мусор и «подсаженные» записи не занимали место), и клиенты (релею они не обязаны верить).
const BITS = 16;         // сложность hashcash, должна совпадать с index.html
const FBITS = 20;        // сложность для записей-жалоб, должна совпадать с index.html
const MAX_BODY = 5000;   // максимум байт на запись (кириллица = 2 байта на символ; описание до 1200 символов)
const MAX_BATCH = 50;    // записей за один POST
const PAGE = 500;        // записей за один GET
const PUT_PER_MIN = 60;  // записей с одного IP в минуту
const PUT_PER_HOUR = 600;// записей с одного IP в час
const GET_PER_MIN = 120; // запросов чтения с одного IP в минуту (клиент читает два потока: служебные записи и объявления по фильтру)
const MAX_TERMS = 6;     // поисковых слов в одном запросе
const REG_MAX = 1000;    // регионов в списке для выпадающего меню клиента
// --- Защита релея от опасного содержимого. Безопасность оператора важнее, чем риск случайно удалить чужое объявление ---
const FLAG_DELETE = 30;      // сколько РАЗНЫХ авторов жалоб удаляют объявление с релея физически (0 = не удалять: тогда его только скрывают клиенты)
const FLAG_NEED_AD = false;  // true: жалоба считается, только если у жалобщика есть живое объявление на этом релее (накрутить жалоб заметно дороже)
const MODERATORS = [];       // открытые ключи модераторов релея, строками. Их записи hide/ban релей исполняет физически. Свой ключ: «Сеть и данные» в клиенте
const STRIKES_BAN = 3;       // после стольких удалённых объявлений автора релей блокирует его ключ (0 = не блокировать)
const BAN_DAYS = 30;         // на сколько дней блокируется ключ
const GONE_DAYS = 60;        // сколько дней релей помнит удалённое: тот же id, те же фото и тот же текст повторно не принимаются
const GONE_FP = true;        // не принимать заново объявление с тем же текстом (название+описание+контакт), что и удалённое
const BLOCKIMG = '';         // файл с хешами запрещённых фото (sha256 hex, по одному в строке, # — комментарий). Пусто = blockimg.txt рядом со скриптом
const PER_KEY_MAX = 200; // живых записей одного ключа на релее
const MAX_RECS = 100000; // живых записей на релее всего; когда место кончилось, релей отвечает 507 и клиенты повторяют позже
const IMG_MAX = 120000;        // максимум байт на фото (клиент сжимает до ~90 КБ)
const IMG_DIM = 1024;          // максимум сторона фото в пикселях (клиент делает 600x400 или 400x600; старые фото 800x600)
const IMG_TOTAL = 1000000000;  // всего байт фото на релее
const IMG_PUT_PER_MIN = 150;   // «вес» загрузок с IP в минуту (1 единица = 10 КБ)
const IMG_GET_PER_MIN = 400;   // скачиваний фото с IP в минуту
const DB_MAX = 1600000000;     // жёсткий потолок размера базы, байт: последний рубеж от переполнения диска
const DATA_DIR = '';     // абсолютный путь к папке данных ВНЕ веб-корня (рекомендуется). Пусто = ./data рядом со скриптом
const IP_HEADER = '';    // за прокси: 'HTTP_CF_CONNECTING_IP' или 'HTTP_X_FORWARDED_FOR'
const PROXY_HOPS = 1;    // сколько доверенных прокси добавляют адрес в конец IP_HEADER (для Cloudflare и одного nginx — 1)
const BLOCKLIST = '';    // файл со списком запрещённых основ слов, по одной на строку. Пусто = blocklist.txt рядом со скриптом. Нет файла = фильтр выключен

ini_set('display_errors', '0');
set_exception_handler(function (Throwable $e) {
    while (ob_get_level()) ob_end_clean();
    $full = stripos($e->getMessage(), 'full') !== false;
    http_response_code($full ? 507 : 500);
    header('Content-Type: application/json; charset=utf-8');
    echo json_encode(['error' => $full ? 'full' : 'server']);
});
if (extension_loaded('zlib')) ob_start('ob_gzhandler');
header('Access-Control-Allow-Origin: *');
header('Access-Control-Allow-Headers: Content-Type');
header('Content-Type: application/json; charset=utf-8');
header('Cache-Control: no-store');
header('X-Content-Type-Options: nosniff');
if ($_SERVER['REQUEST_METHOD'] === 'OPTIONS') exit;

$dir = DATA_DIR !== '' ? rtrim(DATA_DIR, '/\\') : __DIR__ . '/data';
if (!is_dir($dir)) mkdir($dir, 0755, true);
if (DATA_DIR === '' && !is_file("$dir/.htaccess")) { // запасная защита, если папка осталась в веб-корне; на nginx закройте её правилом location
    file_put_contents("$dir/.htaccess", "<IfModule mod_authz_core.c>\nRequire all denied\n</IfModule>\n<IfModule !mod_authz_core.c>\nDeny from all\n</IfModule>\n");
    file_put_contents("$dir/index.html", '');
}
$db = new PDO('sqlite:' . $dir . '/relay.sqlite');
$db->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
$db->exec('PRAGMA journal_mode=WAL; PRAGMA busy_timeout=5000; PRAGMA synchronous=NORMAL');
$db->exec('PRAGMA max_page_count=' . max(1000, intdiv(DB_MAX, max(512, (int)$db->query('PRAGMA page_size')->fetchColumn()))));
$db->exec('CREATE TABLE IF NOT EXISTS recs(seq INTEGER PRIMARY KEY AUTOINCREMENT, id TEXT UNIQUE, pk TEXT, b TEXT, s TEXT, exp INTEGER);
CREATE INDEX IF NOT EXISTS recs_pk ON recs(pk);
CREATE INDEX IF NOT EXISTS recs_exp ON recs(exp);
CREATE TABLE IF NOT EXISTS imgs(h TEXT PRIMARY KEY, d BLOB, exp INTEGER);
CREATE TABLE IF NOT EXISTS refs(h TEXT PRIMARY KEY, exp INTEGER);
CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v TEXT);
CREATE TABLE IF NOT EXISTS rl(k TEXT PRIMARY KEY, w INTEGER, n INTEGER);
CREATE TABLE IF NOT EXISTS gone(h TEXT PRIMARY KEY, exp INTEGER, why TEXT);
CREATE TABLE IF NOT EXISTS bans(pk TEXT PRIMARY KEY, exp INTEGER);
CREATE TABLE IF NOT EXISTS strikes(pk TEXT PRIMARY KEY, n INTEGER, exp INTEGER)');

// Поисковые поля записи. Клиент просит у релея только то, что подходит под его фильтр (раздел, регион, слова в названии),
// поэтому всё, по чему идёт отбор, лежит в отдельных колонках с индексами, а не в JSON.
//   kind: 'a' = объявление, 'c' = служебная запись (удаление, скрытие, бан, жалоба): их клиент получает всегда, они влияют на показ
//   cat/reg/tx: раздел, регион и название в нормальной форме (нижний регистр, ё=е), rgo: регион как написал автор
//   rep: id записи, которую это объявление заменяет (правка); pcat/preg/ptx: раздел/регион/название заменённой версии
//        (NULL = той версии на этом релее нет). Нужны, чтобы клиент, у которого есть старая версия, получил и правку, даже если она ушла в другой раздел
function ixn(string $s): string { // та же нормализация, что nz() в клиенте
    $s = preg_replace('/^\s+|\s+$/u', '', $s) ?? $s;
    return str_replace('ё', 'е', mb_strtolower($s, 'UTF-8'));
}
function ix_terms(string $q): array { // слова поиска: любые разделители, не больше MAX_TERMS, без повторов
    $out = [];
    foreach (preg_split('/[^\p{L}\p{N}]+/u', ixn($q), -1, PREG_SPLIT_NO_EMPTY) ?: [] as $w) {
        $w = mb_substr($w, 0, 40);
        if (!in_array($w, $out, true)) $out[] = $w;
        if (count($out) >= MAX_TERMS) break;
    }
    return $out;
}
function ix_fields(array $o): array { // [kind, cat, reg, rgo, tx, rep, ref, root]; ref: на какое объявление жалоба, root: корень цепочки правок
    $ad = array_key_exists('title', $o) && !array_key_exists('del', $o) && !array_key_exists('flag', $o) && !truthy($o['hide'] ?? null) && !truthy($o['ban'] ?? null); // как isAd() в клиенте
    if (!$ad) return ['c', '', '', '', '', '', is_string($o['flag'] ?? null) && strlen($o['flag']) <= 100 ? $o['flag'] : '', ''];
    $rg = is_string($o['region'] ?? null) ? trim($o['region']) : '';
    return ['a', is_string($o['cat'] ?? null) && $o['cat'] !== '' ? $o['cat'] : 'Разное', ixn($rg), $rg, ixn((string)($o['title'] ?? '')), is_string($o['rep'] ?? null) ? $o['rep'] : '', '', is_string($o['root'] ?? null) ? $o['root'] : ''];
}

try { $db->exec('ALTER TABLE gone ADD COLUMN why TEXT'); } catch (Throwable $e) {} // база предыдущей версии: причина удаления (flags / mod / ban)
foreach (['kind TEXT', 'cat TEXT', 'reg TEXT', 'rgo TEXT', 'tx TEXT', "rep TEXT NOT NULL DEFAULT ''", "ref TEXT NOT NULL DEFAULT ''", "root TEXT NOT NULL DEFAULT ''", 'pcat TEXT', 'preg TEXT', 'ptx TEXT'] as $def) { // миграция старой базы
    static $cols = null;
    if ($cols === null) $cols = array_column($db->query('PRAGMA table_info(recs)')->fetchAll(PDO::FETCH_ASSOC), 'name');
    if (!in_array(strtok($def, ' '), $cols, true)) { try { $db->exec("ALTER TABLE recs ADD COLUMN $def"); } catch (Throwable $e) {} } // второй параллельный запрос получит «duplicate column»: это нормально
}
if (!$db->query("SELECT 1 FROM meta WHERE k='ix2'")->fetchColumn()) { // один раз: заполнить новые колонки у записей, которые были до обновления
    @set_time_limit(0);
    $db->exec('BEGIN IMMEDIATE');
    if (!$db->query("SELECT 1 FROM meta WHERE k='ix2'")->fetchColumn()) {
        $sel = $db->prepare('SELECT seq,b FROM recs WHERE seq > ? ORDER BY seq LIMIT 2000');
        $upd = $db->prepare('UPDATE recs SET kind=?,cat=?,reg=?,rgo=?,tx=?,rep=?,ref=?,root=? WHERE seq=?');
        for ($last = 0;;) {
            $sel->execute([$last]);
            $rows = $sel->fetchAll(PDO::FETCH_ASSOC);
            if (!$rows) break;
            foreach ($rows as $r) {
                $last = (int)$r['seq'];
                $o = json_decode($r['b'], true, 8);
                $upd->execute(array_merge(is_array($o) ? ix_fields($o) : ['c', '', '', '', '', '', '', ''], [$last]));
            }
        }
        $db->exec("UPDATE recs SET pcat=(SELECT o.cat FROM recs o WHERE o.id=recs.rep AND o.kind='a'), preg=(SELECT o.reg FROM recs o WHERE o.id=recs.rep AND o.kind='a'), ptx=(SELECT o.tx FROM recs o WHERE o.id=recs.rep AND o.kind='a') WHERE kind='a' AND rep<>''");
        $db->exec("INSERT OR REPLACE INTO meta(k,v) VALUES('ix2','1')");
    }
    $db->exec('COMMIT');
}
$db->exec("CREATE INDEX IF NOT EXISTS recs_k ON recs(kind,seq);
CREATE INDEX IF NOT EXISTS recs_kc ON recs(kind,cat,seq);
CREATE INDEX IF NOT EXISTS recs_kr ON recs(kind,reg,seq);
CREATE INDEX IF NOT EXISTS recs_kcr ON recs(kind,cat,reg,seq);
CREATE INDEX IF NOT EXISTS recs_rp ON recs(seq) WHERE kind='a' AND rep<>'';
CREATE INDEX IF NOT EXISTS recs_ref ON recs(ref,pk);
CREATE INDEX IF NOT EXISTS recs_root ON recs(root)");
// «Эпоха» базы: если релей пересоздан с нуля, номера seq начнутся заново, и клиенты по смене эпохи сбросят свой курсор
$ep = $db->query("SELECT v FROM meta WHERE k='ep'")->fetchColumn();
if (!$ep) {
    $db->prepare("INSERT OR IGNORE INTO meta(k,v) VALUES('ep',?)")->execute([bin2hex(random_bytes(8))]);
    $ep = $db->query("SELECT v FROM meta WHERE k='ep'")->fetchColumn();
}
if (mt_rand(1, 50) === 1) { // редкая уборка вместо проверки на каждый запрос
    $db->prepare('DELETE FROM recs WHERE exp < ?')->execute([time()]);
    $db->prepare('DELETE FROM imgs WHERE exp < ?')->execute([time()]);
    $db->prepare('DELETE FROM refs WHERE exp < ?')->execute([time()]);
    $db->prepare('DELETE FROM rl WHERE w < ?')->execute([time() - 7200]);
    foreach (['gone', 'bans', 'strikes'] as $t) $db->prepare("DELETE FROM $t WHERE exp < ?")->execute([time()]);
}

function is_list($a): bool { return is_array($a) && ($a === [] || array_keys($a) === range(0, count($a) - 1)); }
function ulen(string $s): int { $n = preg_match_all('/./su', $s); return $n === false ? PHP_INT_MAX : $n; } // символы, а не байты
function truthy($v): bool { return !($v === null || $v === false || $v === 0 || $v === 0.0 || $v === ''); } // как в JS: пустой массив «истинен»

// Фильтр по ключевым словам. Список основ лежит в blocklist.txt (по одной на строку, # — комментарий).
// Основа ловит все словоформы: проверка идёт с начала слова. Нет файла или он пуст = фильтр выключен.
function norm_text(string $s): string {
    if (class_exists('Normalizer')) $s = Normalizer::normalize($s, Normalizer::FORM_KC) ?: $s;
    $s = mb_strtolower($s, 'UTF-8');
    $s = preg_replace('/[\p{Cf}\p{Mn}]/u', '', $s) ?? $s; // невидимые символы, диакритика
    // латинские двойники кириллических букв → кириллица
    return strtr($s, ['ё' => 'е', 'a' => 'а', 'c' => 'с', 'e' => 'е', 'o' => 'о', 'p' => 'р', 'x' => 'х',
                      'y' => 'у', 'k' => 'к', 'm' => 'м', 't' => 'т', 'h' => 'н', 'b' => 'в']);
}

function censored(array $o): bool {
    static $stems = null;
    if ($stems === null) {
        $stems = [];
        $file = BLOCKLIST !== '' ? BLOCKLIST : __DIR__ . '/blocklist.txt';
        foreach (@file($file, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) ?: [] as $l) {
            $l = trim($l);
            if ($l === '' || $l[0] === '#') continue;
            $stems[] = norm_text($l);
        }
    }
    if (!$stems) return false;

    $parts = [];
    foreach (['title', 'desc', 'contact', 'region', 'price', 'cat'] as $f)
        if (is_string($o[$f] ?? null)) $parts[] = $o[$f];
    foreach ((array)($o['img'] ?? []) as $u) if (is_string($u)) $parts[] = $u;
    if (!$parts) return false;

    $t = norm_text(implode("\n", $parts));
    $words = trim(preg_replace('/[^\p{L}\p{N}]+/u', ' ', $t) ?? $t); // слова через пробел
    $glued = preg_replace('/[^\p{L}\p{N}]+/u', '', $t) ?? $t;       // «с.л.о.в.о» → «слово»

    foreach ($stems as $st) {
        if (preg_match('/(?<![\p{L}\p{N}])' . preg_quote($st, '/') . '/u', $words)) return true;
        // в склеенном тексте только длинные основы, иначе много ложных срабатываний
        if (mb_strlen($st) >= 6 && mb_strpos($glued, $st) !== false) return true;
    }
    return false;
}

// Адрес клиента. Из заголовка прокси берём элемент, добавленный НАШИМ прокси (с конца), а не первый: первый подделывается клиентом.
// IPv6 считаем по сети /64, иначе у одного пользователя миллиарды адресов.
function client_ip(): string {
    $ip = $_SERVER['REMOTE_ADDR'] ?? '?';
    if (IP_HEADER && !empty($_SERVER[IP_HEADER])) {
        $p = array_map('trim', explode(',', $_SERVER[IP_HEADER]));
        $c = $p[max(0, count($p) - PROXY_HOPS)];
        if (filter_var($c, FILTER_VALIDATE_IP)) $ip = $c;
    }
    $b = @inet_pton($ip);
    if ($b !== false && strlen($b) === 16) {
        if (substr($b, 0, 12) === "\0\0\0\0\0\0\0\0\0\0\xff\xff") return inet_ntop(substr($b, 12));
        return bin2hex(substr($b, 0, 8)) . '/64';
    }
    return $ip;
}

function limit(PDO $db, string $kind, int $max, int $cost = 1, int $win = 60): void {
    $ip = client_ip();
    $w = intdiv(time(), $win) * $win;
    $db->prepare('INSERT INTO rl(k,w,n) VALUES(?,?,?) ON CONFLICT(k) DO UPDATE SET n = CASE WHEN w = excluded.w THEN n + excluded.n ELSE excluded.n END, w = excluded.w')
       ->execute(["$ip|$kind", $w, $cost]);
    $q = $db->prepare('SELECT n FROM rl WHERE k = ?');
    $q->execute(["$ip|$kind"]);
    if ((int)$q->fetchColumn() > $max) {
        http_response_code(429);
        header('Retry-After: 30');
        echo json_encode(['error' => 'rate']);
        exit;
    }
}

function zero_bits(string $h): int {
    $n = 0;
    foreach (str_split($h) as $c) {
        $v = ord($c);
        if ($v === 0) { $n += 8; continue; }
        return $n + 8 - strlen(decbin($v));
    }
    return $n;
}

// Подпись: Ed25519 (ключ 32 байта) или ECDSA P-256 (ключ 65 байт, подпись r||s, как отдаёт WebCrypto)
function der_int(string $x): string {
    $x = ltrim($x, "\0");
    if ($x === '') $x = "\0";
    if (ord($x[0]) & 0x80) $x = "\0" . $x;
    return "\x02" . chr(strlen($x)) . $x;
}
function sig_ok(string $pk64, string $msg, string $s64): bool {
    $pk = base64_decode($pk64, true); $sig = base64_decode($s64, true);
    if ($pk === false || $sig === false) return false;
    if (strlen($pk) === 32) {
        return function_exists('sodium_crypto_sign_verify_detached') && strlen($sig) === 64
            && sodium_crypto_sign_verify_detached($sig, $msg, $pk);
    }
    if (strlen($pk) === 65 && $pk[0] === "\x04" && strlen($sig) === 64 && function_exists('openssl_verify')) {
        $seq = der_int(substr($sig, 0, 32)) . der_int(substr($sig, 32));
        $der = "\x30" . chr(strlen($seq)) . $seq;
        $spki = hex2bin('3059301306072a8648ce3d020106082a8648ce3d030107034200') . $pk;
        $pem = "-----BEGIN PUBLIC KEY-----\n" . chunk_split(base64_encode($spki), 64, "\n") . "-----END PUBLIC KEY-----\n";
        return openssl_verify($msg, $der, $pem, OPENSSL_ALGO_SHA256) === 1;
    }
    return false;
}

// Та же проверка формы, что в check() у клиента: релей не хранит то, что клиенты всё равно выбросят
function body_ok(array $o): bool {
    $F = ['title' => 80, 'price' => 30, 'desc' => 1200, 'contact' => 80, 'region' => 40];
    $strs = fn($a, $n) => is_list($a) && count($a) <= $n && !array_filter($a, fn($s) => !is_string($s) || ulen($s) > 100);
    if (array_key_exists('flag', $o) && (!is_string($o['flag']) || ulen($o['flag']) > 100)) return false;
    if (array_key_exists('del', $o)) return is_string($o['del']);
    if (truthy($o['hide'] ?? null) || truthy($o['ban'] ?? null)) {
        $hide = truthy($o['hide'] ?? null) ? $o['hide'] : []; $ban = truthy($o['ban'] ?? null) ? $o['ban'] : [];
        return $strs($hide, 50) && $strs($ban, 50);
    }
    if (array_key_exists('flag', $o)) return true;
    foreach ($F as $f => $n) if (!is_string($o[$f] ?? null) || ulen($o[$f]) > $n) return false;
    if (array_key_exists('cat', $o) && (!is_string($o['cat']) || ulen($o['cat']) > 40)) return false;
    if (array_key_exists('rep', $o) && !is_string($o['rep'])) return false;
    if (array_key_exists('root', $o) && (!is_string($o['root']) || ulen($o['root']) > 100)) return false;
    if (trim($o['title']) === '') return false;
    $img = $o['img'] ?? null;
    if (!is_list($img) || count($img) > 3) return false;
    foreach ($img as $u) if (!is_string($u) || ulen($u) > 300 || !preg_match('#^https?://#i', $u)) return false;
    if (array_key_exists('ph', $o)) {
        $ph = $o['ph'];
        if (!is_list($ph) || count($img) + count($ph) > 3) return false;
        foreach ($ph as $x) if (!is_string($x) || !preg_match('/^[0-9a-f]{64}$/', $x)) return false;
    }
    return true;
}

// ---------- Защита релея: удаление, «надгробия», блокировка ключей ----------
function is_banned(PDO $db, string $pk): bool {
    if (in_array($pk, MODERATORS, true)) return false;
    $q = $db->prepare('SELECT 1 FROM bans WHERE pk = ? AND exp >= ?');
    $q->execute([$pk, time()]);
    return (bool)$q->fetchColumn();
}
function gone_has(PDO $db, array $keys): bool { // «надгробия»: id, корни, хеши фото, отпечатки текста удалённых объявлений
    $keys = array_values(array_unique(array_filter($keys, 'is_string')));
    if (!$keys) return false;
    $q = $db->prepare('SELECT 1 FROM gone WHERE exp >= ? AND h IN (' . implode(',', array_fill(0, count($keys), '?')) . ') LIMIT 1');
    $q->execute(array_merge([time()], $keys));
    return (bool)$q->fetchColumn();
}
function gone_find(PDO $db, array $keys): array { // какие из ключей помечены как удалённые и почему
    $keys = array_values(array_unique(array_filter($keys, 'is_string')));
    if (!$keys) return [];
    $q = $db->prepare('SELECT h,why FROM gone WHERE exp >= ? AND h IN (' . implode(',', array_fill(0, count($keys), '?')) . ')');
    $q->execute(array_merge([time()], $keys));
    return $q->fetchAll(PDO::FETCH_ASSOC);
}
function gone_add(PDO $db, array $keys, string $why = 'flags'): void { // why: flags (жалобы), mod (модератор), ban (блокировка ключа)
    $q = $db->prepare('INSERT OR REPLACE INTO gone(h,exp,why) VALUES(?,?,?)');
    $e = time() + GONE_DAYS * 86400;
    foreach ($keys as $k) if (is_string($k) && $k !== '' && strlen($k) <= 100) $q->execute([$k, $e, $why]);
}
function ban_until(PDO $db, string $pk): int { // до какого времени ключ заблокирован (0 = не заблокирован)
    if (in_array($pk, MODERATORS, true)) return 0;
    $q = $db->prepare('SELECT exp FROM bans WHERE pk = ? AND exp >= ?');
    $q->execute([$pk, time()]);
    return (int)$q->fetchColumn();
}
function blocked_imgs(): array {
    static $set = null;
    if ($set === null) {
        $set = [];
        $f = BLOCKIMG !== '' ? BLOCKIMG : __DIR__ . '/blockimg.txt';
        foreach (@file($f, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) ?: [] as $l) { $l = strtolower(trim($l)); if (preg_match('/^[0-9a-f]{64}$/', $l)) $set[$l] = 1; }
    }
    return $set;
}
function ad_fp(array $o): string { return 'f:' . sha1(ixn((string)($o['title'] ?? '')) . '|' . ixn((string)($o['desc'] ?? '')) . '|' . ixn((string)($o['contact'] ?? ''))); }

// Сколько разных авторов пожаловались на объявление (как flags() в клиенте: без автора объявления и без заблокированных)
function flag_count(PDO $db, string $root, string $author): int {
    $sql = "SELECT COUNT(DISTINCT pk) FROM recs INDEXED BY recs_ref WHERE ref = ? AND kind = 'c' AND exp >= ? AND pk <> ? AND pk NOT IN (SELECT pk FROM bans WHERE exp >= ?)"
         . (FLAG_NEED_AD ? " AND pk IN (SELECT pk FROM recs WHERE kind = 'a' AND exp >= ?)" : '');
    $q = $db->prepare($sql);
    $q->execute(array_merge([$root, time(), $author, time()], FLAG_NEED_AD ? [time()] : []));
    return (int)$q->fetchColumn();
}
function flag_check(PDO $db, string $root): void { // пришла жалоба: если набралось достаточно, удаляем объявление
    if (strlen($root) > 100) return;
    $q = $db->prepare("SELECT pk FROM recs WHERE kind = 'a' AND exp >= ? AND (id = ? OR root = ?) LIMIT 1");
    $q->execute([time(), $root, $root]);
    $pk = $q->fetchColumn();
    if (is_string($pk) && flag_count($db, $root, $pk) >= FLAG_DELETE) kill_family($db, $root, true);
}
// Физическое удаление объявления со всеми его версиями (правками), фото и пометка «удалено»: чтобы не вернулось тем же id, тем же текстом или теми же фото
function kill_family(PDO $db, string $root, bool $strike, string $why = 'flags'): int {
    $q = $db->prepare("SELECT id,pk,b FROM recs WHERE kind = 'a' AND (id = ? OR root = ?)");
    $q->execute([$root, $root]);
    $rows = $q->fetchAll(PDO::FETCH_ASSOC);
    $keys = [$root]; $ph = []; $pks = [];
    foreach ($rows as $r) {
        $keys[] = $r['id']; $pks[(string)$r['pk']] = 1;
        $o = json_decode($r['b'], true, 8);
        if (!is_array($o)) continue;
        if (GONE_FP) $keys[] = ad_fp($o);
        foreach ((array)($o['ph'] ?? []) as $x) if (is_string($x) && preg_match('/^[0-9a-f]{64}$/', $x)) { $keys[] = $x; $ph[] = $x; }
    }
    gone_add($db, $keys, $why);
    $db->prepare("DELETE FROM recs WHERE kind = 'a' AND (id = ? OR root = ?)")->execute([$root, $root]);
    foreach (array_unique($ph) as $x) { $db->prepare('DELETE FROM imgs WHERE h = ?')->execute([$x]); $db->prepare('DELETE FROM refs WHERE h = ?')->execute([$x]); }
    if ($strike && STRIKES_BAN > 0) foreach (array_keys($pks) as $pk) {
        $pk = (string)$pk;
        if (in_array($pk, MODERATORS, true)) continue;
        $db->prepare('INSERT INTO strikes(pk,n,exp) VALUES(?,1,?) ON CONFLICT(pk) DO UPDATE SET n = n + 1, exp = excluded.exp')->execute([$pk, time() + 90 * 86400]);
        $n = $db->prepare('SELECT n FROM strikes WHERE pk = ?'); $n->execute([$pk]);
        if ((int)$n->fetchColumn() >= STRIKES_BAN) {
            $db->prepare('INSERT OR REPLACE INTO bans(pk,exp) VALUES(?,?)')->execute([$pk, time() + BAN_DAYS * 86400]);
            purge_pk($db, $pk);
        }
    }
    return count($rows);
}
function purge_pk(PDO $db, string $pk): void { // все объявления заблокированного автора
    $q = $db->prepare("SELECT id,root FROM recs WHERE kind = 'a' AND pk = ? LIMIT 1000");
    $q->execute([$pk]);
    $seen = [];
    foreach ($q->fetchAll(PDO::FETCH_ASSOC) as $r) {
        $root = $r['root'] !== '' ? $r['root'] : $r['id'];
        if (isset($seen[$root])) continue;
        $seen[$root] = 1;
        kill_family($db, $root, false, 'ban');
    }
}
function mod_apply(PDO $db, array $o, int $exp): void { // запись модератора релея: скрытие = удаление, бан = блокировка ключа и удаление всех его объявлений
    foreach (is_list($o['hide'] ?? null) ? $o['hide'] : [] as $id) {
        if (!is_string($id) || strlen($id) > 100) continue;
        gone_add($db, [$id], 'mod');
        $q = $db->prepare("SELECT id,root FROM recs WHERE id = ? AND kind = 'a'");
        $q->execute([$id]);
        if ($r = $q->fetch(PDO::FETCH_ASSOC)) kill_family($db, $r['root'] !== '' ? $r['root'] : $r['id'], false, 'mod');
    }
    foreach (is_list($o['ban'] ?? null) ? $o['ban'] : [] as $pk) {
        if (!is_string($pk) || strlen($pk) > 100 || in_array($pk, MODERATORS, true)) continue;
        $db->prepare('INSERT OR REPLACE INTO bans(pk,exp) VALUES(?,?)')->execute([$pk, $exp]);
        purge_pk($db, $pk);
    }
}

$a = $_GET['a'] ?? '';

if ($a === 'put' && $_SERVER['REQUEST_METHOD'] === 'POST') {
    $raw = file_get_contents('php://input', false, null, 0, 400001);
    if (!is_string($raw) || strlen($raw) > 400000) { http_response_code(413); echo json_encode(['error' => 'big']); exit; }
    $in = json_decode($raw, true, 6);
    $in = is_list($in) ? array_slice($in, 0, MAX_BATCH) : [];
    limit($db, 'put', PUT_PER_MIN, max(1, count($in)));
    limit($db, 'puth', PUT_PER_HOUR, max(1, count($in)), 3600);
    $now = time();
    $tot = $db->prepare('SELECT COUNT(*) FROM recs WHERE exp >= ?');
    $tot->execute([$now]);
    if ((int)$tot->fetchColumn() >= MAX_RECS) { http_response_code(507); echo json_encode(['error' => 'full']); exit; }
    $st = $db->prepare('INSERT OR IGNORE INTO recs(id,pk,b,s,exp,kind,cat,reg,rgo,tx,rep,ref,root,pcat,preg,ptx) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)');
    $prv = $db->prepare("SELECT cat,reg,tx FROM recs WHERE id = ? AND kind = 'a'");
    $cnt = $db->prepare('SELECT COUNT(*) FROM recs WHERE pk = ? AND exp >= ?');
    $ref = $db->prepare('INSERT INTO refs(h,exp) VALUES(?,?) ON CONFLICT(h) DO UPDATE SET exp = MAX(exp, excluded.exp)');
    $ext = $db->prepare('UPDATE imgs SET exp = MAX(exp, ?) WHERE h = ?');
    $ok = 0; $rej = [];
    $rj = function (string $r, array $e = []) use (&$rej, &$i) { $rej[] = ['i' => $i, 'r' => $r] + $e; }; // отказ: номер записи в пачке и причина, клиент покажет автору
    foreach ($in as $i => $x) {
        if (!is_array($x)) { $rj('invalid'); continue; }
        $b = $x['b'] ?? null; $s = $x['s'] ?? null;
        if (!is_string($b) || !is_string($s) || strlen($b) > MAX_BODY || strlen($s) > 200) { $rj('invalid'); continue; }
        $o = json_decode($b, true, 8);
        if (!is_array($o) || ($o['v'] ?? 0) !== 1 || !(is_int($o['t'] ?? null) || is_float($o['t'] ?? null)) || !(is_int($o['ttl'] ?? null) || is_float($o['ttl'] ?? null))) { $rj('invalid'); continue; }
        if (!is_string($o['pk'] ?? null) || strlen($o['pk']) > 100) { $rj('invalid'); continue; }
        $t = $o['t'] / 1000; $ttl = $o['ttl'];
        if ($ttl <= 0 || $ttl > 60 || $t > $now + 86400 || $t + $ttl * 86400 < $now) { $rj('invalid'); continue; }
        $oo = json_decode($b, false, 8); // в режиме массивов объект {"0":..} неотличим от списка, а клиент (JS) такой объект отвергает
        foreach (['img', 'ph', 'hide', 'ban'] as $k) if (isset($oo->$k) && !is_array($oo->$k)) { $rj('invalid'); continue 2; }
        if (!body_ok($o)) { $rj('invalid'); continue; }
        if (censored($o)) { $rj('censored'); continue; } // запрещённые слова
        $h = hash('sha256', $b, true);
        if (zero_bits($h) < (array_key_exists('flag', $o) ? FBITS : BITS)) { $rj('invalid'); continue; }
        $cnt->execute([$o['pk'], $now]);
        $fx = ix_fields($o); $isad = $fx[0] === 'a'; $hex = bin2hex($h);
        if (($bu = ban_until($db, $o['pk'])) > 0) { $rj('banned', ['id' => $hex, 'u' => $bu]); continue; } // ключ заблокирован на этом релее
        if ((int)$cnt->fetchColumn() >= PER_KEY_MAX) { $rj('quota', ['id' => $hex]); continue; }
        if ($isad) {
            $gk = [$hex, $fx[7]]; foreach ((array)($o['ph'] ?? []) as $x) $gk[] = $x;
            if (GONE_FP) $gk[] = ad_fp($o);
            if ($gr = gone_find($db, $gk)) { // это (или то же по тексту / фото) уже удаляли
                $code = 'gonefp'; $why = $gr[0]['why'] ?? 'flags'; $phs = (array)($o['ph'] ?? []);
                foreach ($gr as $g) {
                    if ($g['h'] === $hex || $g['h'] === $fx[7]) { $code = 'gone'; $why = $g['why'] ?? 'flags'; break; }
                    if (in_array($g['h'], $phs, true)) { $code = 'gonephoto'; $why = $g['why'] ?? 'flags'; }
                }
                $rj($code, ['id' => $hex, 'w' => $why]); continue;
            }
            if (array_intersect((array)($o['ph'] ?? []), array_keys(blocked_imgs()))) { $rj('blockimg', ['id' => $hex]); continue; } // фото из списка запрещённых
            if (FLAG_DELETE > 0 && flag_count($db, $fx[7] !== '' ? $fx[7] : $hex, $o['pk']) >= FLAG_DELETE) { $rj('flagged', ['id' => $hex]); continue; } // жалобы набрались раньше, чем пришло объявление
        } elseif ($fx[6] !== '' && gone_has($db, [$fx[6]])) { $rj('gone', ['id' => $hex]); continue; } // жалоба на уже удалённое: не храним
        if (!sig_ok($o['pk'], $b, $s)) { $rj('invalid'); continue; } // самая дорогая проверка — последней
        $exp = (int)($t + $ttl * 86400);
        $pv = [null, null, null];
        if ($isad && $fx[5] !== '') { $prv->execute([$fx[5]]); $r0 = $prv->fetch(PDO::FETCH_NUM); if ($r0) $pv = $r0; } // что было в заменяемой версии
        $st->execute(array_merge([$hex, $o['pk'], $b, $s, $exp], $fx, $pv));
        if ($st->rowCount() > 0 && $isad && is_list($o['ph'] ?? null)) foreach ($o['ph'] as $ph) { $ref->execute([$ph, $exp]); $ext->execute([$exp, $ph]); }
        if ($st->rowCount() > 0) {
            if (!$isad && FLAG_DELETE > 0 && $fx[6] !== '') flag_check($db, $fx[6]); // жалоб достаточно: объявление удаляется с релея
            if (in_array($o['pk'], MODERATORS, true)) mod_apply($db, $o, $exp);
        }
        $ok++;
    }
    echo json_encode(['ok' => $ok, 'rej' => $rej]);
    exit;
}

// Условие отбора по полям (cat/reg/tx или их «прежним» копиям pcat/preg/ptx). Слова: LIKE по нормализованному названию, И/ИЛИ
function filt_sql(string $c, string $r, string $t, string $cat, string $reg, array $terms, string $mode, array &$p): string {
    $w = [];
    if ($cat !== '') { $w[] = "$c = ?"; $p[] = $cat; }
    if ($reg !== '') { $w[] = "$r = ?"; $p[] = $reg; }
    if ($terms) {
        $parts = [];
        foreach ($terms as $x) { $parts[] = "$t LIKE ? ESCAPE '\\'"; $p[] = '%' . addcslashes($x, '%_\\') . '%'; }
        $w[] = '(' . implode($mode === 'or' ? ' OR ' : ' AND ', $parts) . ')';
    }
    return implode(' AND ', $w);
}
function pull_rows(PDO $db, string $idx, string $where, array $p, int $since, int $max): array {
    $q = $db->prepare("SELECT seq,b,s FROM recs $idx WHERE seq > ? AND seq <= ? AND exp >= ? AND $where ORDER BY seq LIMIT " . PAGE);
    $q->execute(array_merge([$since, $max, time()], $p));
    return $q->fetchAll(PDO::FETCH_ASSOC);
}

// Чтение. k=c: служебные записи (удаления, скрытия, баны, жалобы), клиенту нужны все.
// k=a: объявления по фильтру cat / reg / q (слова) / m (and|or) или pk (все объявления автора). Без k: всё подряд (старые клиенты).
// since: курсор, cur в ответе: «всё подходящее до cur уже отдано». more: есть ещё (читать дальше).
if ($a === 'get') {
    limit($db, 'get', GET_PER_MIN);
    $since = max(0, (int)($_GET['since'] ?? 0));
    $k = (string)($_GET['k'] ?? '');
    $cat = $k === 'a' ? mb_substr((string)($_GET['cat'] ?? ''), 0, 40) : '';
    $reg = $k === 'a' ? ixn(mb_substr((string)($_GET['reg'] ?? ''), 0, 40)) : '';
    $pkf = $k === 'a' ? substr((string)($_GET['pk'] ?? ''), 0, 100) : '';
    $terms = $k === 'a' && $pkf === '' ? ix_terms((string)($_GET['q'] ?? '')) : [];
    $mode = ($_GET['m'] ?? '') === 'or' ? 'or' : 'and';
    $db->beginTransaction(); // один снимок: max и выборка согласованы, запись, пришедшая между ними, не потеряется
    $max = (int)$db->query('SELECT COALESCE(MAX(seq),0) FROM recs')->fetchColumn();
    $jobs = [];
    if ($k === 'c') $jobs[] = ['INDEXED BY recs_k', "kind = 'c'", []];
    elseif ($k === 'a' && $pkf !== '') $jobs[] = ['INDEXED BY recs_pk', "kind = 'a' AND pk = ?", [$pkf]];
    elseif ($k === 'a') {
        $p = []; $w = filt_sql('cat', 'reg', 'tx', $cat, $reg, $terms, $mode, $p);
        $jobs[] = ['INDEXED BY ' . ($cat !== '' && $reg !== '' ? 'recs_kcr' : ($cat !== '' ? 'recs_kc' : ($reg !== '' ? 'recs_kr' : 'recs_k'))), "kind = 'a'" . ($w !== '' ? " AND $w" : ''), $p];
        if ($w !== '') { // правки: если заменённая версия подходила под фильтр (или неизвестна), клиент должен увидеть правку, чтобы убрать старую
            $p = []; $pw = filt_sql('pcat', 'preg', 'ptx', $cat, $reg, $terms, $mode, $p);
            $jobs[] = ['', "kind = 'a' AND rep <> '' AND (pcat IS NULL OR ($pw))", $p];
        }
    } else $jobs[] = ['', '1', []];
    $rows = []; $bound = $max;
    foreach ($jobs as [$idx, $where, $p]) {
        $r = pull_rows($db, $idx, $where, $p, $since, $max);
        if (count($r) >= PAGE) $bound = min($bound, (int)end($r)['seq']); // эта выборка упёрлась в лимит: дальше её границы курсор двигать нельзя
        foreach ($r as $x) $rows[(int)$x['seq']] = $x;
    }
    $db->commit();
    ksort($rows);
    $rows = array_filter($rows, fn($seq) => $seq <= $bound, ARRAY_FILTER_USE_KEY);
    $cur = $bound;
    if (count($rows) > PAGE) { $rows = array_slice($rows, 0, PAGE, true); $cur = (int)array_key_last($rows); }
    echo json_encode([
        'recs' => array_values(array_map(fn($r) => ['b' => $r['b'], 's' => $r['s']], $rows)),
        'cur' => $cur,
        'more' => $cur < $max,
        'ep' => $ep,
    ]);
    exit;
}

// Состояние ключа автора на этом релее: заблокирован ли, сколько его объявлений удалено и какие из перечисленных id удалены (и почему).
// Клиент спрашивает редко и только про свои пропавшие объявления: так автор узнаёт причину, а не гадает.
if ($a === 'st' && $_SERVER['REQUEST_METHOD'] === 'POST') {
    limit($db, 'get', GET_PER_MIN);
    $in = json_decode(file_get_contents('php://input', false, null, 0, 20001) ?: '', true, 4);
    $pk = is_array($in) && is_string($in['pk'] ?? null) ? substr($in['pk'], 0, 100) : '';
    $ids = is_array($in) && is_list($in['ids'] ?? null) ? array_slice(array_filter($in['ids'], fn($v) => is_string($v) && strlen($v) <= 100), 0, 120) : [];
    $n = $db->prepare('SELECT n FROM strikes WHERE pk = ? AND exp >= ?'); $n->execute([$pk, time()]);
    $gone = [];
    foreach (array_chunk(array_values($ids), 60) as $ch) foreach (gone_find($db, $ch) as $r) $gone[$r['h']] = $r['why'] ?? 'flags';
    echo json_encode(['ban' => $pk !== '' ? ban_until($db, $pk) : 0, 'n' => (int)$n->fetchColumn(), 'max' => STRIKES_BAN, 'th' => FLAG_DELETE, 'gone' => (object)$gone]);
    exit;
}

// Список регионов для выпадающего меню: чаще встречающиеся первыми. Клиент не может собрать его сам, он не скачивает все объявления. Кеш на 5 минут.
if ($a === 'regs') {
    limit($db, 'get', GET_PER_MIN);
    $t = (int)$db->query("SELECT v FROM meta WHERE k='regs_t'")->fetchColumn();
    $j = time() - $t < 300 ? $db->query("SELECT v FROM meta WHERE k='regs'")->fetchColumn() : false;
    if (!is_string($j)) {
        $q = $db->prepare("SELECT MAX(rgo) AS n FROM recs INDEXED BY recs_kr WHERE kind = 'a' AND reg <> '' AND exp >= ? GROUP BY reg ORDER BY COUNT(*) DESC LIMIT " . REG_MAX);
        $q->execute([time()]);
        $j = json_encode(array_column($q->fetchAll(PDO::FETCH_ASSOC), 'n'), JSON_UNESCAPED_UNICODE) ?: '[]';
        $m = $db->prepare('INSERT OR REPLACE INTO meta(k,v) VALUES(?,?)');
        $m->execute(['regs', $j]); $m->execute(['regs_t', (string)time()]);
    }
    echo '{"regs":' . $j . '}';
    exit;
}

// Фото лежат отдельно от записей и адресуются по sha256. Принимаются только те, на которые уже есть подписанная запись на этом релее
// (поле ph): иначе релей превращался бы в бесплатный файлообменник. Срок жизни фото = срок записи, который не продлить чужой загрузкой.
if ($a === 'putimg' && $_SERVER['REQUEST_METHOD'] === 'POST') {
    $h = (string)($_GET['h'] ?? ''); $n = (string)($_GET['n'] ?? '');
    $d = file_get_contents('php://input', false, null, 0, IMG_MAX + 1);
    $bad = !preg_match('/^[0-9a-f]{64}$/', $h) || !preg_match('/^\d{1,12}$/', $n) || !is_string($d) || strlen($d) < 100 || strlen($d) > IMG_MAX
        || substr($d, 0, 3) !== "\xFF\xD8\xFF" || substr($d, -2) !== "\xFF\xD9" // настоящий JPEG без «хвоста» с посторонними данными
        || hash('sha256', $d) !== $h || zero_bits(hash('sha256', "$h:$n", true)) < BITS;
    if (!$bad && (isset(blocked_imgs()[$h]) || gone_has($db, [$h]))) $bad = true; // запрещённое или уже удалённое фото: 400, клиент больше не повторяет
    if (!$bad) {
        $i = @getimagesizefromstring($d);
        $bad = !$i || $i[2] !== IMAGETYPE_JPEG || $i[0] > IMG_DIM || $i[1] > IMG_DIM || $i[0] < 16 || $i[1] < 16;
    }
    if ($bad) { http_response_code(400); echo json_encode(['error' => 'bad']); exit; }
    limit($db, 'imgput', IMG_PUT_PER_MIN, max(1, intdiv(strlen($d), 10000)));
    $r = $db->prepare('SELECT exp FROM refs WHERE h = ? AND exp >= ?');
    $r->execute([$h, time()]);
    $exp = (int)$r->fetchColumn();
    if (!$exp) { http_response_code(409); echo json_encode(['error' => 'noref']); exit; } // записи с этим фото ещё нет; клиент повторит позже
    if ((int)$db->query('SELECT COALESCE(SUM(LENGTH(d)),0) FROM imgs')->fetchColumn() + strlen($d) > IMG_TOTAL) {
        http_response_code(507); echo json_encode(['error' => 'full']); exit;
    }
    $st = $db->prepare('INSERT INTO imgs(h,d,exp) VALUES(?,?,?) ON CONFLICT(h) DO UPDATE SET exp = MAX(exp, excluded.exp)');
    $st->bindValue(1, $h); $st->bindValue(2, $d, PDO::PARAM_LOB); $st->bindValue(3, $exp, PDO::PARAM_INT);
    $st->execute();
    echo json_encode(['ok' => 1]);
    exit;
}

if ($a === 'img') {
    limit($db, 'imgget', IMG_GET_PER_MIN);
    $h = (string)($_GET['h'] ?? '');
    $q = $db->prepare('SELECT d FROM imgs WHERE h = ?');
    $q->execute([preg_match('/^[0-9a-f]{64}$/', $h) ? $h : '']);
    $d = $q->fetchColumn();
    if (is_resource($d)) $d = stream_get_contents($d);
    while (ob_get_level()) ob_end_clean();
    if (!is_string($d)) { http_response_code(404); exit; }
    header('Content-Type: image/jpeg');
    header('Cache-Control: public, max-age=31536000, immutable'); // адрес = хеш содержимого, менять нечему
    header("Content-Security-Policy: default-src 'none'; sandbox");
    echo $d;
    exit;
}

echo json_encode(['relay' => 'ok', 'bits' => BITS, 'sig' => 1]);
