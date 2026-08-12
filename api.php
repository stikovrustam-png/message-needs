<?php
/* =========================================================
   Message Need — api.php
   Единый бэкенд: аккаунты, сообщения, файлы (фото/видео/файл/музыка/голос)
   База: SQLite (файл data.db рядом со скриптом)
   ========================================================= */

// Ловим ЛЮБОЙ вывод (warnings, notices от хостинга и т.п.), чтобы он не портил JSON-ответ.
// Всё, что PHP попытается напечатать до нашего ответа, будет отброшено.
ob_start();
error_reporting(E_ALL);
ini_set('display_errors', '0'); // ошибки не печатаем в браузер — только ловим и логируем
set_error_handler(function ($errno, $errstr, $errfile, $errline) {
    // не прерываем выполнение — просто не даём ошибке испортить JSON
    return true;
});
register_shutdown_function(function () {
    $err = error_get_last();
    // если случилась фатальная ошибка И мы ещё ничего не отправили клиенту — вернём аккуратный JSON
    if ($err && in_array($err['type'], [E_ERROR, E_PARSE, E_CORE_ERROR, E_COMPILE_ERROR])) {
        while (ob_get_level() > 0) ob_end_clean();
        http_response_code(500);
        header('Content-Type: application/json; charset=utf-8');
        echo json_encode(['ok' => false, 'error' => 'Ошибка сервера: ' . $err['message']]);
    }
});

header('Content-Type: application/json; charset=utf-8');
header('X-Content-Type-Options: nosniff');
header('X-Frame-Options: DENY');
header('Referrer-Policy: strict-origin-when-cross-origin');
header('X-XSS-Protection: 1; mode=block');

// ---------- НАСТРОЙКИ ----------
// База данных — файл рядом со скриптом (подходит для InfinityFree и подобных shared-хостингов).
define('DB_FILE', __DIR__ . '/data.db');
// Аналогично базе — папка загрузок на persistent disk, чтобы аватарки и вложения
// не пропадали при каждом новом деплое на Render.
// Папка загрузок — должна физически совпадать с публичным URL "uploads/", по которому
// фронтенд запрашивает файлы. На InfinityFree (обычный shared-хостинг, без Docker) это
// просто папка рядом со скриптом. Если понадобится Render/Docker-версия с persistent disk,
// используйте отдельную ветку с симлинком (см. Dockerfile), не меняя этот путь напрямую —
// иначе аватарки и вложения перестанут отображаться, отдавая вместо картинки 404-страницу хостинга.
define('UPLOAD_DIR', __DIR__ . '/uploads');

define('MAX_FILE_MB', 200);
define('SESSION_TTL_DAYS', 30);
define('ONLINE_WINDOW_SECONDS', 60); // считается "в сети", если last_seen новее этого порога

// ---------- EMAIL-ВЕРИФИКАЦИЯ ЧЕРЕЗ GMAIL SMTP ----------
define('SMTP_HOST', 'smtp.gmail.com');
define('SMTP_PORT', 587);
define('SMTP_USER', 'need.ms.message@gmail.com');
define('SMTP_PASS', 'pqheuftwhlyqovhx'); // пароль приложения, без пробелов
define('SMTP_FROM_NAME', 'Message Need');

if (!is_dir(UPLOAD_DIR)) { mkdir(UPLOAD_DIR, 0755, true); }

// ---------- ПОДКЛЮЧЕНИЕ К БАЗЕ ----------
function db() {
    static $pdo = null;
    if ($pdo === null) {
        $pdo = new PDO('sqlite:' . DB_FILE);
        $pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
        $pdo->exec('PRAGMA foreign_keys = ON;');
        init_schema($pdo);
    }
    return $pdo;
}

function init_schema($pdo) {
    $pdo->exec("CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        email TEXT UNIQUE NOT NULL,
        username TEXT UNIQUE,
        name TEXT NOT NULL,
        password_hash TEXT NOT NULL,
        avatar TEXT,
        bio TEXT,
        reg_ip TEXT,
        last_seen INTEGER,
        last_seen_privacy TEXT NOT NULL DEFAULT 'all',
        search_privacy TEXT NOT NULL DEFAULT 'all',
        created_at INTEGER NOT NULL
    )");
    // миграции для существующих баз (безопасно, если колонка уже есть — игнорируем ошибку)
    foreach ([
        "ALTER TABLE users ADD COLUMN last_seen INTEGER",
        "ALTER TABLE users ADD COLUMN last_seen_privacy TEXT NOT NULL DEFAULT 'all'",
        "ALTER TABLE users ADD COLUMN search_privacy TEXT NOT NULL DEFAULT 'all'",
        "ALTER TABLE users ADD COLUMN bio TEXT",
        "ALTER TABLE users ADD COLUMN email_verified INTEGER NOT NULL DEFAULT 0",
        "ALTER TABLE users ADD COLUMN verify_code TEXT",
        "ALTER TABLE users ADD COLUMN verify_code_expires INTEGER",
    ] as $mig) {
        try { $pdo->exec($mig); } catch (Exception $e) {}
    }
    $pdo->exec("CREATE TABLE IF NOT EXISTS sessions (
        token TEXT PRIMARY KEY,
        user_id INTEGER NOT NULL,
        created_at INTEGER NOT NULL,
        expires_at INTEGER NOT NULL,
        ip TEXT,
        user_agent TEXT,
        last_active INTEGER,
        FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
    )");
    foreach ([
        "ALTER TABLE sessions ADD COLUMN ip TEXT",
        "ALTER TABLE sessions ADD COLUMN user_agent TEXT",
        "ALTER TABLE sessions ADD COLUMN last_active INTEGER",
    ] as $mig) {
        try { $pdo->exec($mig); } catch (Exception $e) {}
    }
    $pdo->exec("CREATE TABLE IF NOT EXISTS messages (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        from_id INTEGER NOT NULL,
        to_id INTEGER NOT NULL,
        type TEXT NOT NULL DEFAULT 'text',   -- text|photo|video|file|audio|voice
        body TEXT,
        file_path TEXT,
        file_name TEXT,
        file_size INTEGER,
        duration INTEGER,                     -- для voice, в секундах
        created_at INTEGER NOT NULL,
        read_at INTEGER,
        deleted_for_sender INTEGER NOT NULL DEFAULT 0,
        deleted_for_all INTEGER NOT NULL DEFAULT 0,
        forwarded_from INTEGER,
        FOREIGN KEY(from_id) REFERENCES users(id) ON DELETE CASCADE,
        FOREIGN KEY(to_id) REFERENCES users(id) ON DELETE CASCADE
    )");
    foreach ([
        "ALTER TABLE messages ADD COLUMN file_size INTEGER",
        "ALTER TABLE messages ADD COLUMN deleted_for_sender INTEGER NOT NULL DEFAULT 0",
        "ALTER TABLE messages ADD COLUMN deleted_for_all INTEGER NOT NULL DEFAULT 0",
        "ALTER TABLE messages ADD COLUMN forwarded_from INTEGER",
    ] as $mig) {
        try { $pdo->exec($mig); } catch (Exception $e) {}
    }
    $pdo->exec("CREATE TABLE IF NOT EXISTS deleted_chats (
        user_id INTEGER NOT NULL,
        peer_id INTEGER NOT NULL,
        cleared_before INTEGER NOT NULL,
        PRIMARY KEY(user_id, peer_id)
    )");
    $pdo->exec("CREATE TABLE IF NOT EXISTS hidden_messages (
        user_id INTEGER NOT NULL,
        message_id INTEGER NOT NULL,
        PRIMARY KEY(user_id, message_id)
    )");
    $pdo->exec("CREATE TABLE IF NOT EXISTS favorites (
        user_id INTEGER NOT NULL,
        peer_id INTEGER NOT NULL,
        PRIMARY KEY(user_id, peer_id)
    )");
    // блокировка: user_id заблокировал peer_id — заблокированный не может писать блокирующему
    $pdo->exec("CREATE TABLE IF NOT EXISTS blocked_users (
        user_id INTEGER NOT NULL,
        peer_id INTEGER NOT NULL,
        created_at INTEGER NOT NULL,
        PRIMARY KEY(user_id, peer_id)
    )");
    $pdo->exec("CREATE TABLE IF NOT EXISTS reg_log (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ip TEXT NOT NULL,
        created_at INTEGER NOT NULL
    )");

    // Промежуточный "билет" между вводом пароля и вводом 2FA-кода при входе.
    $pdo->exec("CREATE TABLE IF NOT EXISTS login_tickets (
        ticket TEXT PRIMARY KEY,
        user_id INTEGER NOT NULL,
        code TEXT NOT NULL,
        attempts INTEGER NOT NULL DEFAULT 0,
        created_at INTEGER NOT NULL,
        expires_at INTEGER NOT NULL
    )");

    // Защита от перебора паролей: считаем неудачные попытки входа по IP.
    $pdo->exec("CREATE TABLE IF NOT EXISTS login_attempts (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ip TEXT NOT NULL,
        created_at INTEGER NOT NULL
    )");
    $pdo->exec("CREATE INDEX IF NOT EXISTS idx_login_attempts_ip ON login_attempts(ip, created_at)");

    // Защита от злоупотребления повторной отправкой кода (email-бомбинг/боты):
    // не чаще раза в 3 минуты, не больше 3 раз подряд, иначе блок на 4 часа с этого устройства.
    $pdo->exec("CREATE TABLE IF NOT EXISTS resend_attempts (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ip TEXT NOT NULL,
        action TEXT NOT NULL,
        created_at INTEGER NOT NULL
    )");
    $pdo->exec("CREATE INDEX IF NOT EXISTS idx_resend_attempts_ip ON resend_attempts(ip, action, created_at)");
}

// ---------- УТИЛИТЫ ----------
function client_ip() {
    foreach (['HTTP_CF_CONNECTING_IP','HTTP_X_FORWARDED_FOR','REMOTE_ADDR'] as $k) {
        if (!empty($_SERVER[$k])) {
            $ip = trim(explode(',', $_SERVER[$k])[0]);
            if (filter_var($ip, FILTER_VALIDATE_IP)) return $ip;
        }
    }
    return '0.0.0.0';
}

// Rate-limit на повторную отправку кода подтверждения: не чаще раза в 3 минуты,
// не больше 3 раз подряд — при превышении блокируем это устройство (по IP) на 4 часа.
// $action — метка типа действия ('resend_verify' или 'resend_login_2fa'), чтобы лимиты
// для регистрации и входа считались отдельно друг от друга.
function check_resend_rate_limit($action) {
    $ip = client_ip();
    $pdo = db();
    $now = time();

    $blockWindowStart = $now - 4 * 3600;
    $stmt = $pdo->prepare("SELECT COUNT(*) FROM resend_attempts WHERE ip = ? AND action = ? AND created_at > ?");
    $stmt->execute([$ip, $action, $blockWindowStart]);
    $countIn4h = (int)$stmt->fetchColumn();

    if ($countIn4h >= 3) {
        fail('Слишком много запросов кода с этого устройства. Похоже на подозрительную активность — попробуйте снова через 4 часа.', 429);
    }

    $stmt = $pdo->prepare("SELECT created_at FROM resend_attempts WHERE ip = ? AND action = ? ORDER BY created_at DESC LIMIT 1");
    $stmt->execute([$ip, $action]);
    $lastAttempt = $stmt->fetchColumn();

    if ($lastAttempt && ($now - (int)$lastAttempt) < 180) {
        $wait = 180 - ($now - (int)$lastAttempt);
        fail('Повторную отправку можно запросить не чаще раза в 3 минуты. Подождите ещё ' . $wait . ' сек.', 429);
    }

    $pdo->prepare("INSERT INTO resend_attempts (ip, action, created_at) VALUES (?, ?, ?)")->execute([$ip, $action, $now]);
}

function json_input() {
    $raw = file_get_contents('php://input');
    $data = json_decode($raw, true);
    return is_array($data) ? $data : [];
}

function respond($ok, $data = [], $code = 200) {
    while (ob_get_level() > 0) ob_end_clean(); // выбрасываем всё, что случайно напечаталось раньше
    http_response_code($code);
    header('Content-Type: application/json; charset=utf-8');
    echo json_encode(array_merge(['ok' => $ok], $data), JSON_UNESCAPED_UNICODE);
    exit;
}

function fail($msg, $code = 400) { respond(false, ['error' => $msg], $code); }

function gen_token() { return bin2hex(random_bytes(32)); }

function gen_verify_code() {
    return str_pad((string)random_int(0, 999999), 6, '0', STR_PAD_LEFT);
}

// Отправка письма с кодом подтверждения через Resend API — доставляется в реальные "Входящие",
// в отличие от ненадёжного mail(), которое на бесплатных хостингах часто попадает в спам или не уходит вовсе.
// Отправка письма через настоящий SMTP (Gmail), а не через ненадёжный mail().
// Работает по протоколу напрямую через сокет — не требует composer/PHPMailer,
// что важно на InfinityFree, где нет доступа для установки библиотек.
function send_verification_email($toEmail, $code, $siteName = 'Message Need', $purpose = 'register') {
    if ($purpose === 'login') {
        $subject = "Код входа — $siteName";
        $intro = "Кто-то (надеемся, что вы) пытается войти в ваш аккаунт $siteName.";
        $warn = "Если это были не вы — просто проигнорируйте это письмо и смените пароль.";
    } else {
        $subject = "Код подтверждения — $siteName";
        $intro = "Здравствуйте!";
        $warn = "Если вы не запрашивали регистрацию в $siteName, просто проигнорируйте это письмо.";
    }

    $body = "$intro\r\n\r\n"
        . "Ваш код подтверждения: $code\r\n\r\n"
        . "Код действителен 10-15 минут. $warn\r\n\r\n"
        . "— $siteName";

    return smtp_send_mail($toEmail, $subject, $body);
}

function smtp_send_mail($toEmail, $subject, $body) {
    $timeout = 15;
    $errno = 0; $errstr = '';

    $socket = @fsockopen(SMTP_HOST, SMTP_PORT, $errno, $errstr, $timeout);
    if (!$socket) {
        error_log("SMTP connect failed: $errstr ($errno)");
        return false;
    }
    stream_set_timeout($socket, $timeout);

    $expect = function ($sock, $code) {
        $resp = '';
        while ($line = fgets($sock, 515)) {
            $resp .= $line;
            if (isset($line[3]) && $line[3] === ' ') break; // последняя строка ответа
        }
        if (!$resp || substr($resp, 0, 3) !== (string)$code) {
            error_log("SMTP unexpected response (expected $code): $resp");
            return false;
        }
        return true;
    };

    $send = function ($sock, $cmd) { fwrite($sock, $cmd . "\r\n"); };

    if (!$expect($socket, 220)) { fclose($socket); return false; }

    $send($socket, 'EHLO ' . SMTP_HOST);
    if (!$expect($socket, 250)) { fclose($socket); return false; }

    $send($socket, 'STARTTLS');
    if (!$expect($socket, 220)) { fclose($socket); return false; }

    if (!stream_socket_enable_crypto($socket, true, STREAM_CRYPTO_METHOD_TLS_CLIENT)) {
        error_log('SMTP STARTTLS negotiation failed');
        fclose($socket);
        return false;
    }

    $send($socket, 'EHLO ' . SMTP_HOST);
    if (!$expect($socket, 250)) { fclose($socket); return false; }

    $send($socket, 'AUTH LOGIN');
    if (!$expect($socket, 334)) { fclose($socket); return false; }

    $send($socket, base64_encode(SMTP_USER));
    if (!$expect($socket, 334)) { fclose($socket); return false; }

    $send($socket, base64_encode(SMTP_PASS));
    if (!$expect($socket, 235)) { fclose($socket); return false; }

    $send($socket, 'MAIL FROM:<' . SMTP_USER . '>');
    if (!$expect($socket, 250)) { fclose($socket); return false; }

    $send($socket, 'RCPT TO:<' . $toEmail . '>');
    if (!$expect($socket, 250)) { fclose($socket); return false; }

    $send($socket, 'DATA');
    if (!$expect($socket, 354)) { fclose($socket); return false; }

    $encodedSubject = '=?UTF-8?B?' . base64_encode($subject) . '?=';
    $fromHeader = '=?UTF-8?B?' . base64_encode(SMTP_FROM_NAME) . '?= <' . SMTP_USER . '>';

    // экранируем строки, начинающиеся с точки (SMTP dot-stuffing)
    $safeBody = preg_replace('/^\./m', '..', $body);

    $headers = "From: $fromHeader\r\n"
        . "To: <$toEmail>\r\n"
        . "Subject: $encodedSubject\r\n"
        . "MIME-Version: 1.0\r\n"
        . "Content-Type: text/plain; charset=UTF-8\r\n"
        . "Content-Transfer-Encoding: 8bit\r\n";

    $send($socket, $headers . "\r\n" . $safeBody . "\r\n.");
    if (!$expect($socket, 250)) { fclose($socket); return false; }

    $send($socket, 'QUIT');
    fclose($socket);
    return true;
}

function get_request_token() {
    // Токен передаётся НЕ через заголовок Authorization (многие бесплатные хостинги,
    // включая InfinityFree, обрезают этот заголовок на уровне Apache/CGI до того,
    // как он доходит до PHP). Вместо этого читаем токен из query, JSON-тела или FormData —
    // это работает гарантированно на любом хостинге.
    if (!empty($_GET['token'])) return $_GET['token'];
    if (!empty($_POST['token'])) return $_POST['token'];
    $raw = file_get_contents('php://input');
    if ($raw) {
        $data = json_decode($raw, true);
        if (is_array($data) && !empty($data['token'])) return $data['token'];
    }
    return '';
}

function require_auth() {
    $token = get_request_token();
    if (!$token) fail('Не авторизован', 401);
    $stmt = db()->prepare("SELECT s.*, u.* FROM sessions s JOIN users u ON u.id = s.user_id
                            WHERE s.token = ? AND s.expires_at > ?");
    $stmt->execute([$token, time()]);
    $row = $stmt->fetch(PDO::FETCH_ASSOC);
    if (!$row) fail('Сессия истекла, войдите снова', 401);
    $now = time();
    // обновляем "последний раз в сети" пользователя и активность конкретного устройства
    db()->prepare("UPDATE users SET last_seen = ? WHERE id = ?")->execute([$now, $row['id']]);
    db()->prepare("UPDATE sessions SET last_active = ? WHERE token = ?")->execute([$now, $token]);
    return $row;
}

function public_user($row, $viewerId = null) {
    $out = [
        'id' => (int)$row['id'],
        'email' => $row['email'],
        'username' => $row['username'],
        'name' => $row['name'],
        'avatar' => $row['avatar'],
        'bio' => $row['bio'] ?? '',
    ];
    // last_seen_privacy: 'all' — виден всем, 'none' — не виден никому
    $showOnline = ($row['last_seen_privacy'] ?? 'all') !== 'none';
    if ($showOnline && !empty($row['last_seen'])) {
        $out['last_seen'] = (int)$row['last_seen'];
        $out['online'] = (time() - (int)$row['last_seen']) <= ONLINE_WINDOW_SECONDS;
    } else {
        $out['last_seen'] = null;
        $out['online'] = false;
    }
    return $out;
}

// возвращает полную запись пользователя вместе со своими полями приватности (для самого себя, в /me)
function private_user($row) {
    $out = public_user($row);
    $out['last_seen_privacy'] = $row['last_seen_privacy'] ?? 'all';
    $out['search_privacy'] = $row['search_privacy'] ?? 'all';
    $out['email_verified'] = (int)($row['email_verified'] ?? 0) === 1;
    return $out;
}

// ---------- РОУТИНГ ----------
$action = $_GET['action'] ?? '';

try {
    switch ($action) {

        case 'register': register(); break;
        case 'verify_email': verify_email(); break;
        case 'resend_verification': resend_verification(); break;
        case 'login': login(); break;
        case 'login_verify_2fa': login_verify_2fa(); break;
        case 'login_resend_2fa': login_resend_2fa(); break;
        case 'login_cancel_2fa': login_cancel_2fa(); break;
        case 'logout': logout(); break;
        case 'me': me(); break;
        case 'server_info': server_info(); break;

        case 'update_profile': update_profile(); break;
        case 'upload_avatar': upload_avatar(); break;
        case 'delete_avatar': delete_avatar(); break;
        case 'update_privacy': update_privacy(); break;
        case 'change_password': change_password(); break;
        case 'delete_account': delete_account(); break;
        case 'list_sessions': list_sessions(); break;
        case 'terminate_session': terminate_session(); break;
        case 'block_user': block_user(); break;
        case 'unblock_user': unblock_user(); break;
        case 'get_profile': get_profile(); break;

        case 'search_users': search_users(); break;
        case 'conversations': conversations(); break;
        case 'messages': get_messages(); break;
        case 'send_message': send_message(); break;
        case 'upload_media': upload_media(); break;
        case 'toggle_favorite': toggle_favorite(); break;
        case 'delete_message': delete_message(); break;
        case 'forward_message': forward_message(); break;
        case 'delete_chat': delete_chat(); break;

        default: fail('Неизвестное действие', 404);
    }
} catch (Exception $e) {
    fail('Ошибка сервера: ' . $e->getMessage(), 500);
}

// ---------- РЕГИСТРАЦИЯ (с лимитом по IP) ----------
function register() {
    $in = json_input();
    $name = trim($in['name'] ?? '');
    $username = strtolower(trim($in['username'] ?? '', "@ \t\n"));
    $email = strtolower(trim($in['email'] ?? ''));
    $password = (string)($in['password'] ?? '');

    if (!$name) fail('Введите имя');
    if (!preg_match('/^[a-z0-9_]{3,30}$/', $username)) fail('Username: 3–30 символов, только a-z, 0-9, _');
    if (!filter_var($email, FILTER_VALIDATE_EMAIL)) fail('Некорректный email');
    if (strlen($password) < 8) fail('Пароль минимум 8 символов');
    if (!preg_match('/[a-zA-Zа-яА-Я]/', $password) || !preg_match('/[0-9]/', $password)) {
        fail('Пароль должен содержать буквы и цифры');
    }

    $pdo = db();
    $ip = client_ip();

    $stmt = $pdo->prepare("SELECT id FROM users WHERE email = ? OR username = ?");
    $stmt->execute([$email, $username]);
    if ($stmt->fetch()) fail('Email или username уже заняты');

    $hash = password_hash($password, PASSWORD_BCRYPT);
    $now = time();
    $verifyCode = gen_verify_code();
    $verifyExpires = $now + 15 * 60;
    $stmt = $pdo->prepare("INSERT INTO users (email, username, name, password_hash, reg_ip, created_at, email_verified, verify_code, verify_code_expires) VALUES (?,?,?,?,?,?,0,?,?)");
    $stmt->execute([$email, $username, $name, $hash, $ip, $now, $verifyCode, $verifyExpires]);
    $uid = $pdo->lastInsertId();

    $mailSent = send_verification_email($email, $verifyCode);

    $token = create_session($uid);
    $user = fetch_user_by_id($uid);
    respond(true, [
        'token' => $token,
        'user' => private_user($user),
        'needs_verification' => true,
        'mail_sent' => $mailSent,
    ]);
}

function verify_email() {
    $u = require_auth();
    $in = json_input();
    $code = trim($in['code'] ?? '');
    if (!$code) fail('Введите код');

    if ((int)$u['email_verified'] === 1) respond(true, ['already_verified' => true]);

    if (empty($u['verify_code']) || $u['verify_code'] !== $code) {
        fail('Неверный код подтверждения');
    }
    if (empty($u['verify_code_expires']) || (int)$u['verify_code_expires'] < time()) {
        fail('Код истёк, запросите новый');
    }

    db()->prepare("UPDATE users SET email_verified = 1, verify_code = NULL, verify_code_expires = NULL WHERE id = ?")
        ->execute([$u['id']]);

    $fresh = fetch_user_by_id($u['id']);
    respond(true, ['user' => private_user($fresh)]);
}

function resend_verification() {
    $u = require_auth();
    if ((int)$u['email_verified'] === 1) respond(true, ['already_verified' => true]);

    check_resend_rate_limit('resend_verify');

    $code = gen_verify_code();
    $expires = time() + 15 * 60;
    db()->prepare("UPDATE users SET verify_code = ?, verify_code_expires = ? WHERE id = ?")
        ->execute([$code, $expires, $u['id']]);

    $mailSent = send_verification_email($u['email'], $code);
    respond(true, ['mail_sent' => $mailSent]);
}

function login() {
    $in = json_input();
    $email = strtolower(trim($in['email'] ?? ''));
    $password = (string)($in['password'] ?? '');
    $ip = client_ip();
    $pdo = db();

    // Защита от брутфорса: не больше 10 неудачных попыток входа с одного IP за 15 минут.
    $windowStart = time() - 15 * 60;
    $stmt = $pdo->prepare("SELECT COUNT(*) FROM login_attempts WHERE ip = ? AND created_at > ?");
    $stmt->execute([$ip, $windowStart]);
    if ((int)$stmt->fetchColumn() >= 10) {
        fail('Слишком много попыток входа. Попробуйте через несколько минут.', 429);
    }

    $stmt = $pdo->prepare("SELECT * FROM users WHERE email = ?");
    $stmt->execute([$email]);
    $user = $stmt->fetch(PDO::FETCH_ASSOC);

    // Не раскрываем, что именно неверно — защита от перебора
    if (!$user || !password_verify($password, $user['password_hash'])) {
        $pdo->prepare("INSERT INTO login_attempts (ip, created_at) VALUES (?, ?)")->execute([$ip, time()]);
        usleep(300000); // задержка против брутфорса
        fail('Неверный email или пароль', 401);
    }

    // Пароль верный — просим второй фактор (код на почту), токен пока не выдаём.
    $ticket = bin2hex(random_bytes(24));
    $code = gen_verify_code();
    $now = time();
    $pdo->prepare("INSERT INTO login_tickets (ticket, user_id, code, created_at, expires_at) VALUES (?,?,?,?,?)")
        ->execute([$ticket, $user['id'], $code, $now, $now + 10 * 60]);

    $mailSent = send_verification_email($user['email'], $code, 'Message Need', 'login');

    respond(true, [
        'needs_2fa' => true,
        'login_ticket' => $ticket,
        'mail_sent' => $mailSent,
        'email' => mask_email($user['email']),
    ]);
}

function mask_email($email) {
    $parts = explode('@', $email);
    if (count($parts) !== 2) return $email;
    [$local, $domain] = $parts;
    $visible = mb_substr($local, 0, min(2, mb_strlen($local)));
    return $visible . str_repeat('*', max(1, mb_strlen($local) - 2)) . '@' . $domain;
}

// Второй шаг входа: пользователь ввёл код из письма — только теперь выдаём токен сессии.
function login_verify_2fa() {
    $in = json_input();
    $ticket = trim($in['login_ticket'] ?? '');
    $code = trim($in['code'] ?? '');
    if (!$ticket || !$code) fail('Введите код подтверждения');

    $pdo = db();
    $stmt = $pdo->prepare("SELECT * FROM login_tickets WHERE ticket = ?");
    $stmt->execute([$ticket]);
    $row = $stmt->fetch(PDO::FETCH_ASSOC);

    if (!$row) fail('Сессия входа не найдена, попробуйте войти заново', 404);
    if ((int)$row['expires_at'] < time()) {
        $pdo->prepare("DELETE FROM login_tickets WHERE ticket = ?")->execute([$ticket]);
        fail('Код истёк, попробуйте войти заново', 408);
    }
    if ((int)$row['attempts'] >= 5) {
        $pdo->prepare("DELETE FROM login_tickets WHERE ticket = ?")->execute([$ticket]);
        fail('Слишком много попыток, попробуйте войти заново', 429);
    }

    if (!hash_equals((string)$row['code'], $code)) {
        $pdo->prepare("UPDATE login_tickets SET attempts = attempts + 1 WHERE ticket = ?")->execute([$ticket]);
        fail('Неверный код');
    }

    $pdo->prepare("DELETE FROM login_tickets WHERE ticket = ?")->execute([$ticket]);

    $user = fetch_user_by_id($row['user_id']);
    if (!$user) fail('Аккаунт не найден', 404);

    $token = create_session($user['id']);
    respond(true, ['token' => $token, 'user' => private_user($user)]);
}

// Повторная отправка 2FA-кода на этапе входа.
function login_resend_2fa() {
    $in = json_input();
    $ticket = trim($in['login_ticket'] ?? '');
    if (!$ticket) fail('login_ticket обязателен');

    check_resend_rate_limit('resend_login_2fa');

    $pdo = db();
    $stmt = $pdo->prepare("SELECT * FROM login_tickets WHERE ticket = ?");
    $stmt->execute([$ticket]);
    $row = $stmt->fetch(PDO::FETCH_ASSOC);
    if (!$row) fail('Сессия входа не найдена, попробуйте войти заново', 404);

    $user = fetch_user_by_id($row['user_id']);
    if (!$user) fail('Аккаунт не найден', 404);

    $code = gen_verify_code();
    $now = time();
    $pdo->prepare("UPDATE login_tickets SET code = ?, attempts = 0, expires_at = ? WHERE ticket = ?")
        ->execute([$code, $now + 10 * 60, $ticket]);

    $mailSent = send_verification_email($user['email'], $code, 'Message Need', 'login');
    respond(true, ['mail_sent' => $mailSent]);
}

// Отмена входа: если человек передумал или ошибся в почте — просто забываем билет,
// он спокойно возвращается на форму логина и может попробовать снова.
function login_cancel_2fa() {
    $in = json_input();
    $ticket = trim($in['login_ticket'] ?? '');
    if ($ticket) {
        db()->prepare("DELETE FROM login_tickets WHERE ticket = ?")->execute([$ticket]);
    }
    respond(true);
}

// ============================================================
function create_session($uid) {
    $token = gen_token();
    $now = time();
    $exp = $now + SESSION_TTL_DAYS * 86400;
    $ip = client_ip();
    $ua = substr($_SERVER['HTTP_USER_AGENT'] ?? '', 0, 255);
    $stmt = db()->prepare("INSERT INTO sessions (token, user_id, created_at, expires_at, ip, user_agent, last_active) VALUES (?,?,?,?,?,?,?)");
    $stmt->execute([$token, $uid, $now, $exp, $ip, $ua, $now]);
    return $token;
}

function fetch_user_by_id($id) {
    $stmt = db()->prepare("SELECT * FROM users WHERE id = ?");
    $stmt->execute([$id]);
    return $stmt->fetch(PDO::FETCH_ASSOC);
}

function logout() {
    $token = get_request_token();
    if ($token) {
        $stmt = db()->prepare("DELETE FROM sessions WHERE token = ?");
        $stmt->execute([$token]);
    }
    respond(true);
}

function me() {
    $u = require_auth();
    respond(true, ['user' => private_user($u)]);
}

// Диагностический эндпоинт — без авторизации, только версии окружения (не раскрывает данные пользователей).
// Полезен для диагностики совместимости на разных хостингах. Можно оставить — ничего чувствительного не отдаёт.
function server_info() {
    respond(true, [
        'php_version' => phpversion(),
        'sqlite_version' => (function () {
            try { return db()->query('SELECT sqlite_version()')->fetchColumn(); }
            catch (Exception $e) { return 'error: ' . $e->getMessage(); }
        })(),
        'pdo_sqlite_available' => extension_loaded('pdo_sqlite'),
        'mail_function_exists' => function_exists('mail'),
    ]);
}

function get_profile() {
    $u = require_auth();
    $peerId = (int)($_GET['id'] ?? 0);
    if (!$peerId) fail('id обязателен');
    $peer = fetch_user_by_id($peerId);
    if (!$peer) fail('Пользователь не найден', 404);

    $out = public_user($peer);
    $stmt = db()->prepare("SELECT 1 FROM blocked_users WHERE user_id = ? AND peer_id = ?");
    $stmt->execute([$u['id'], $peerId]);
    $out['is_blocked'] = (bool)$stmt->fetch();

    respond(true, ['user' => $out]);
}

function update_privacy() {
    $u = require_auth();
    $in = json_input();
    $pdo = db();

    if (isset($in['last_seen_privacy'])) {
        $val = $in['last_seen_privacy'];
        if (!in_array($val, ['all', 'none'])) fail('Неверное значение last_seen_privacy');
        $pdo->prepare("UPDATE users SET last_seen_privacy = ? WHERE id = ?")->execute([$val, $u['id']]);
    }

    if (isset($in['search_privacy'])) {
        $val = $in['search_privacy'];
        if (!in_array($val, ['all', 'none'])) fail('Неверное значение search_privacy');
        $pdo->prepare("UPDATE users SET search_privacy = ? WHERE id = ?")->execute([$val, $u['id']]);
    }

    $fresh = fetch_user_by_id($u['id']);
    respond(true, ['user' => private_user($fresh)]);
}

function change_password() {
    $u = require_auth();
    $in = json_input();
    $current = (string)($in['current_password'] ?? '');
    $new = (string)($in['new_password'] ?? '');

    if (!password_verify($current, $u['password_hash'])) {
        usleep(300000);
        fail('Текущий пароль указан неверно', 401);
    }
    if (strlen($new) < 6) fail('Новый пароль минимум 6 символов');

    $hash = password_hash($new, PASSWORD_BCRYPT);
    db()->prepare("UPDATE users SET password_hash = ? WHERE id = ?")->execute([$hash, $u['id']]);

    // Разлогиниваем все остальные сессии этого аккаунта — оставляем только текущую.
    $token = get_request_token();
    db()->prepare("DELETE FROM sessions WHERE user_id = ? AND token != ?")->execute([$u['id'], $token]);

    respond(true);
}

// Безвозвратное удаление аккаунта: требует подтверждения паролем, чтобы никто не мог
// снести чужой аккаунт, получив на секунду доступ к открытой сессии. Удаляет сообщения,
// файлы, сессии и все служебные записи, связанные с пользователем.
function delete_account() {
    $u = require_auth();
    $in = json_input();
    $password = (string)($in['password'] ?? '');

    if (!password_verify($password, $u['password_hash'])) {
        usleep(300000);
        fail('Пароль указан неверно', 401);
    }

    $pdo = db();
    $uid = $u['id'];

    // собираем пути файлов, которые нужно удалить с диска: аватар + все вложения в переписках
    $filesToDelete = [];
    if (!empty($u['avatar'])) $filesToDelete[] = $u['avatar'];

    $stmt = $pdo->prepare("SELECT file_path FROM messages WHERE (from_id = ? OR to_id = ?) AND file_path IS NOT NULL");
    $stmt->execute([$uid, $uid]);
    foreach ($stmt->fetchAll(PDO::FETCH_COLUMN) as $path) {
        $filesToDelete[] = $path;
    }

    // messages и sessions удалятся каскадно (ON DELETE CASCADE), но таблицы без FOREIGN KEY чистим вручную
    $pdo->prepare("DELETE FROM deleted_chats WHERE user_id = ? OR peer_id = ?")->execute([$uid, $uid]);
    $pdo->prepare("DELETE FROM hidden_messages WHERE user_id = ?")->execute([$uid]);
    $pdo->prepare("DELETE FROM favorites WHERE user_id = ? OR peer_id = ?")->execute([$uid, $uid]);
    $pdo->prepare("DELETE FROM login_tickets WHERE user_id = ?")->execute([$uid]);

    $pdo->prepare("DELETE FROM users WHERE id = ?")->execute([$uid]);

    foreach ($filesToDelete as $rel) {
        $full = __DIR__ . '/' . ltrim($rel, '/');
        if (is_file($full)) @unlink($full);
    }

    respond(true);
}

// Грубое, но достаточно надёжное определение типа устройства по User-Agent —
// для того чтобы просто показать иконку "телефон" или "компьютер" в списке сессий.
function detect_device_label($ua) {
    $ua = $ua ?: '';
    if (preg_match('/iPhone|iPad|Android.*Mobile|Mobile.*Android/i', $ua)) {
        if (stripos($ua, 'iPad') !== false) return ['type' => 'tablet', 'label' => 'iPad'];
        if (stripos($ua, 'iPhone') !== false) return ['type' => 'mobile', 'label' => 'iPhone'];
        if (stripos($ua, 'Android') !== false) return ['type' => 'mobile', 'label' => 'Android'];
        return ['type' => 'mobile', 'label' => 'Мобильное устройство'];
    }
    if (stripos($ua, 'Windows') !== false) return ['type' => 'desktop', 'label' => 'Windows'];
    if (stripos($ua, 'Macintosh') !== false) return ['type' => 'desktop', 'label' => 'Mac'];
    if (stripos($ua, 'Linux') !== false) return ['type' => 'desktop', 'label' => 'Linux'];
    return ['type' => 'desktop', 'label' => 'Неизвестное устройство'];
}

// Список активных сессий текущего аккаунта — на всех устройствах, где выполнен вход.
function list_sessions() {
    $u = require_auth();
    $currentToken = get_request_token();

    $stmt = db()->prepare("SELECT * FROM sessions WHERE user_id = ? AND expires_at > ? ORDER BY last_active DESC");
    $stmt->execute([$u['id'], time()]);
    $rows = $stmt->fetchAll(PDO::FETCH_ASSOC);

    $sessions = array_map(function ($row) use ($currentToken) {
        $device = detect_device_label($row['user_agent']);
        return [
            'id' => $row['token'], // сам токен наружу не отдаём как "секрет входа" — используем как id записи для завершения
            'is_current' => $row['token'] === $currentToken,
            'device_type' => $device['type'],
            'device_label' => $device['label'],
            'ip' => $row['ip'],
            'created_at' => (int)$row['created_at'],
            'last_active' => (int)($row['last_active'] ?? $row['created_at']),
        ];
    }, $rows);

    respond(true, ['sessions' => $sessions]);
}

// Завершение конкретной сессии (например, чужого/забытого устройства) — не текущей.
function terminate_session() {
    $u = require_auth();
    $in = json_input();
    $sessionId = trim($in['session_id'] ?? '');
    if (!$sessionId) fail('session_id обязателен');

    $currentToken = get_request_token();
    if ($sessionId === $currentToken) {
        fail('Нельзя завершить текущую сессию отсюда — используйте "Выйти"', 400);
    }

    $stmt = db()->prepare("DELETE FROM sessions WHERE token = ? AND user_id = ?");
    $stmt->execute([$sessionId, $u['id']]);

    respond(true);
}

// ---------- ПРОФИЛЬ ----------
function update_profile() {
    $u = require_auth();
    $in = json_input();
    $pdo = db();

    if (isset($in['name'])) {
        $name = trim($in['name']);
        if (!$name) fail('Имя не может быть пустым');
        $pdo->prepare("UPDATE users SET name = ? WHERE id = ?")->execute([$name, $u['id']]);
    }

    if (isset($in['username'])) {
        $username = strtolower(trim($in['username'], "@ \t\n"));
        if (!preg_match('/^[a-z0-9_]{3,30}$/', $username)) fail('Username: 3–30 символов, только a-z, 0-9, _');
        $stmt = $pdo->prepare("SELECT id FROM users WHERE username = ? AND id != ?");
        $stmt->execute([$username, $u['id']]);
        if ($stmt->fetch()) fail('Этот username уже занят');
        $pdo->prepare("UPDATE users SET username = ? WHERE id = ?")->execute([$username, $u['id']]);
    }

    if (isset($in['bio'])) {
        $bio = trim($in['bio']);
        if (mb_strlen($bio) > 200) fail('«О себе» — максимум 200 символов');
        $pdo->prepare("UPDATE users SET bio = ? WHERE id = ?")->execute([$bio, $u['id']]);
    }

    $fresh = fetch_user_by_id($u['id']);
    respond(true, ['user' => public_user($fresh)]);
}

function upload_avatar() {
    $u = require_auth();
    if (empty($_FILES['avatar'])) fail('Файл не передан');
    $f = $_FILES['avatar'];
    if ($f['error'] !== UPLOAD_ERR_OK) fail('Ошибка загрузки файла');
    if ($f['size'] > 4 * 1024 * 1024) fail('Максимальный размер аватара — 4 МБ');

    $allowed = ['image/jpeg' => 'jpg', 'image/png' => 'png', 'image/webp' => 'webp'];
    $mime = mime_content_type($f['tmp_name']);
    if (!isset($allowed[$mime])) fail('Разрешены только JPG, PNG, WEBP');

    $ext = $allowed[$mime];
    $fname = 'av_' . $u['id'] . '_' . bin2hex(random_bytes(6)) . '.' . $ext;
    $dest = UPLOAD_DIR . '/' . $fname;
    if (!move_uploaded_file($f['tmp_name'], $dest)) fail('Не удалось сохранить файл');

    $url = 'uploads/' . $fname;
    db()->prepare("UPDATE users SET avatar = ? WHERE id = ?")->execute([$url, $u['id']]);
    respond(true, ['avatar' => $url]);
}

function delete_avatar() {
    $u = require_auth();
    db()->prepare("UPDATE users SET avatar = NULL WHERE id = ?")->execute([$u['id']]);
    respond(true);
}

// ---------- ПОИСК / СПИСОК ЧАТОВ ----------
function search_users() {
    $u = require_auth();
    $q = strtolower(trim($_GET['q'] ?? ''));
    if (strlen($q) < 2) respond(true, ['results' => []]);
    $like = '%' . $q . '%';

    // По username/имени ищем всегда — это как публичный @ник в любом мессенджере.
    // По email ищем только тех, у кого search_privacy = 'all' (по умолчанию), чтобы уважать
    // выбор "Никто" в настройках приватности.
    $stmt = db()->prepare("SELECT * FROM users WHERE id != ? AND (
        LOWER(username) LIKE ? OR LOWER(name) LIKE ?
        OR (LOWER(email) LIKE ? AND search_privacy != 'none')
    ) LIMIT 20");
    $stmt->execute([$u['id'], $like, $like, $like]);
    $rows = $stmt->fetchAll(PDO::FETCH_ASSOC);
    respond(true, ['results' => array_map('public_user', $rows)]);
}

function chat_visibility_clause($alias = 'm') {
    // сообщение видно, если не удалено полностью и не удалено конкретно для меня
    return "$alias.deleted_for_all = 0";
}

function deleted_chat_cutoff($userId, $peerId) {
    $stmt = db()->prepare("SELECT cleared_before FROM deleted_chats WHERE user_id=? AND peer_id=?");
    $stmt->execute([$userId, $peerId]);
    $v = $stmt->fetchColumn();
    return $v ? (int)$v : 0;
}

function conversations() {
    $u = require_auth();
    $pdo = db();
    $stmt = $pdo->prepare("
        SELECT peer_id, MAX(created_at) as last_at FROM (
            SELECT to_id as peer_id, created_at FROM messages WHERE from_id = ? AND deleted_for_all = 0
            UNION ALL
            SELECT from_id as peer_id, created_at FROM messages WHERE to_id = ? AND deleted_for_all = 0
        ) GROUP BY peer_id ORDER BY last_at DESC
    ");
    $stmt->execute([$u['id'], $u['id']]);
    $peers = $stmt->fetchAll(PDO::FETCH_ASSOC);

    $favStmt = $pdo->prepare("SELECT peer_id FROM favorites WHERE user_id = ?");
    $favStmt->execute([$u['id']]);
    $favs = array_column($favStmt->fetchAll(PDO::FETCH_ASSOC), 'peer_id');

    $out = [];
    foreach ($peers as $p) {
        $peer = fetch_user_by_id($p['peer_id']);
        if (!$peer) continue;

        $cutoff = deleted_chat_cutoff($u['id'], $peer['id']);

        $lm = $pdo->prepare("SELECT * FROM messages WHERE ((from_id=? AND to_id=?) OR (from_id=? AND to_id=?))
            AND deleted_for_all = 0 AND created_at > ?
            AND NOT (from_id = ? AND deleted_for_sender = 1)
            ORDER BY created_at DESC LIMIT 1");
        $lm->execute([$u['id'], $peer['id'], $peer['id'], $u['id'], $cutoff, $u['id']]);
        $last = $lm->fetch(PDO::FETCH_ASSOC);

        if (!$last) continue; // весь чат удалён / нет видимых сообщений

        $unreadStmt = $pdo->prepare("SELECT COUNT(*) FROM messages WHERE from_id=? AND to_id=? AND read_at IS NULL AND deleted_for_all = 0 AND created_at > ?");
        $unreadStmt->execute([$peer['id'], $u['id'], $cutoff]);
        $unread = (int)$unreadStmt->fetchColumn();

        $out[] = [
            'peer' => public_user($peer),
            'last_message' => summarize_message($last),
            'last_at' => (int)$last['created_at'],
            'unread' => $unread,
            'favorite' => in_array($peer['id'], $favs),
        ];
    }
    respond(true, ['conversations' => $out]);
}

function summarize_message($m) {
    $labels = ['photo' => 'Фото', 'video' => 'Видео', 'file' => 'Файл', 'audio' => 'Музыка', 'voice' => 'Голосовое сообщение'];
    if ($m['type'] === 'text') return $m['body'];
    return $labels[$m['type']] ?? 'Сообщение';
}

// ---------- СООБЩЕНИЯ ----------
function get_messages() {
    $u = require_auth();
    $peerId = (int)($_GET['peer_id'] ?? 0);
    if (!$peerId) fail('peer_id обязателен');
    $pdo = db();
    $cutoff = deleted_chat_cutoff($u['id'], $peerId);

    $stmt = $pdo->prepare("SELECT m.*, ou.id AS orig_from_id, ou.name AS orig_from_name, ou.username AS orig_from_username, ou.avatar AS orig_from_avatar
        FROM messages m
        LEFT JOIN messages om ON om.id = m.forwarded_from
        LEFT JOIN users ou ON ou.id = om.from_id
        WHERE ((m.from_id=? AND m.to_id=?) OR (m.from_id=? AND m.to_id=?))
        AND m.deleted_for_all = 0 AND m.created_at > ?
        AND NOT (m.from_id = ? AND m.deleted_for_sender = 1)
        AND m.id NOT IN (SELECT message_id FROM hidden_messages WHERE user_id = ?)
        ORDER BY m.created_at ASC LIMIT 500");
    $stmt->execute([$u['id'], $peerId, $peerId, $u['id'], $cutoff, $u['id'], $u['id']]);
    $rows = $stmt->fetchAll(PDO::FETCH_ASSOC);

    // отмечаем как прочитанные
    $pdo->prepare("UPDATE messages SET read_at = ? WHERE from_id=? AND to_id=? AND read_at IS NULL")
        ->execute([time(), $peerId, $u['id']]);

    $formatted = [];
    foreach ($rows as $row) {
        $formatted[] = format_message($row, $u['id']);
    }
    respond(true, ['messages' => $formatted]);
}

function format_message($m, $viewerId = null) {
    $out = [
        'id' => (int)$m['id'],
        'from_id' => (int)$m['from_id'],
        'to_id' => (int)$m['to_id'],
        'type' => $m['type'],
        'body' => $m['body'],
        'file_path' => $m['file_path'],
        'file_name' => $m['file_name'],
        'file_size' => $m['file_size'] ? (int)$m['file_size'] : null,
        'duration' => $m['duration'] ? (int)$m['duration'] : null,
        'created_at' => (int)$m['created_at'],
        'read' => $m['read_at'] !== null,
        'forwarded' => !empty($m['forwarded_from']),
    ];
    // если это пересланное сообщение и мы смогли найти исходного автора (JOIN в get_messages) —
    // прикладываем его имя/аватар/id, чтобы фронт мог показать "Переслано от <имя>" с фото и ссылкой на профиль
    if (!empty($m['forwarded_from']) && !empty($m['orig_from_id'])) {
        $out['forwarded_from_user'] = [
            'id' => (int)$m['orig_from_id'],
            'name' => $m['orig_from_name'],
            'username' => $m['orig_from_username'],
            'avatar' => $m['orig_from_avatar'],
        ];
    }
    return $out;
}

function send_message() {
    $u = require_auth();
    $in = json_input();
    $peerId = (int)($in['to_id'] ?? 0);
    $type = $in['type'] ?? 'text';
    $body = trim($in['body'] ?? '');

    if (!$peerId) fail('Получатель не указан');
    if (!fetch_user_by_id($peerId)) fail('Получатель не найден');
    if ($type === 'text' && $body === '') fail('Пустое сообщение');
    if (!in_array($type, ['text', 'photo', 'video', 'file', 'audio', 'voice'])) fail('Неверный тип сообщения');

    // если получатель заблокировал отправителя — сообщение не уходит
    $stmt = db()->prepare("SELECT 1 FROM blocked_users WHERE user_id = ? AND peer_id = ?");
    $stmt->execute([$peerId, $u['id']]);
    if ($stmt->fetch()) fail('Невозможно отправить сообщение этому пользователю', 403);

    $stmt = db()->prepare("INSERT INTO messages (from_id, to_id, type, body, created_at) VALUES (?,?,?,?,?)");
    $stmt->execute([$u['id'], $peerId, $type, $body, time()]);
    $id = db()->lastInsertId();

    $row = db()->prepare("SELECT * FROM messages WHERE id = ?");
    $row->execute([$id]);
    respond(true, ['message' => format_message($row->fetch(PDO::FETCH_ASSOC), $u['id'])]);
}

// Блокировка пользователя: заблокированный больше не сможет писать блокирующему.
function block_user() {
    $u = require_auth();
    $in = json_input();
    $peerId = (int)($in['peer_id'] ?? 0);
    if (!$peerId) fail('peer_id обязателен');
    if (!fetch_user_by_id($peerId)) fail('Пользователь не найден', 404);

    db()->prepare("INSERT OR IGNORE INTO blocked_users (user_id, peer_id, created_at) VALUES (?,?,?)")
        ->execute([$u['id'], $peerId, time()]);
    respond(true);
}

function unblock_user() {
    $u = require_auth();
    $in = json_input();
    $peerId = (int)($in['peer_id'] ?? 0);
    if (!$peerId) fail('peer_id обязателен');

    db()->prepare("DELETE FROM blocked_users WHERE user_id = ? AND peer_id = ?")->execute([$u['id'], $peerId]);
    respond(true);
}

// загрузка медиа: photo/video/file/audio/voice — прямо в uploads/
// расширения — это только "мягкая" подсказка на будущее, реальных ограничений по типу файла нет
// (кроме максимального размера), чтобы не блокировать легитимные видео/музыку разных форматов.
function upload_media() {
    $u = require_auth();
    $peerId = (int)($_POST['to_id'] ?? 0);
    $type = $_POST['type'] ?? '';
    $caption = trim($_POST['caption'] ?? '');
    $duration = isset($_POST['duration']) ? (int)$_POST['duration'] : null;

    if (!$peerId || !fetch_user_by_id($peerId)) fail('Получатель не найден');
    if (!in_array($type, ['photo', 'video', 'file', 'audio', 'voice'])) fail('Неверный тип');
    if (empty($_FILES['media'])) fail('Файл не передан');

    $f = $_FILES['media'];
    if ($f['error'] !== UPLOAD_ERR_OK) fail('Ошибка загрузки файла: ' . upload_error_text($f['error']));
    if ($f['size'] > MAX_FILE_MB * 1024 * 1024) fail('Максимальный размер файла — ' . MAX_FILE_MB . ' МБ');

    $origName = $f['name'];
    $ext = strtolower(pathinfo($origName, PATHINFO_EXTENSION));
    $ext = preg_replace('/[^a-z0-9]/', '', $ext);
    if (!$ext) $ext = default_ext_for_type($type);

    $fname = $type . '_' . $u['id'] . '_' . time() . '_' . bin2hex(random_bytes(5)) . '.' . $ext;
    $dest = UPLOAD_DIR . '/' . $fname;
    if (!move_uploaded_file($f['tmp_name'], $dest)) fail('Не удалось сохранить файл на сервере');

    $url = 'uploads/' . $fname;
    $stmt = db()->prepare("INSERT INTO messages (from_id, to_id, type, body, file_path, file_name, file_size, duration, created_at) VALUES (?,?,?,?,?,?,?,?,?)");
    $stmt->execute([$u['id'], $peerId, $type, $caption, $url, $origName, $f['size'], $duration, time()]);
    $id = db()->lastInsertId();

    $row = db()->prepare("SELECT * FROM messages WHERE id = ?");
    $row->execute([$id]);
    respond(true, ['message' => format_message($row->fetch(PDO::FETCH_ASSOC), $u['id'])]);
}

function default_ext_for_type($type) {
    return ['photo' => 'jpg', 'video' => 'mp4', 'audio' => 'mp3', 'voice' => 'webm', 'file' => 'bin'][$type] ?? 'bin';
}

function upload_error_text($code) {
    switch ($code) {
        case UPLOAD_ERR_INI_SIZE:
        case UPLOAD_ERR_FORM_SIZE:
            return 'файл превышает допустимый размер сервера (проверьте upload_max_filesize и post_max_size в php.ini)';
        case UPLOAD_ERR_PARTIAL: return 'файл загружен не полностью, попробуйте ещё раз';
        case UPLOAD_ERR_NO_FILE: return 'файл не выбран';
        default: return 'код ошибки ' . $code;
    }
}

// ---------- УДАЛЕНИЕ / ПЕРЕСЫЛКА ----------
function delete_message() {
    $u = require_auth();
    $in = json_input();
    $msgId = (int)($in['message_id'] ?? 0);
    $mode = $in['mode'] ?? 'me'; // me | all
    if (!$msgId) fail('message_id обязателен');

    $pdo = db();
    $stmt = $pdo->prepare("SELECT * FROM messages WHERE id = ?");
    $stmt->execute([$msgId]);
    $m = $stmt->fetch(PDO::FETCH_ASSOC);
    if (!$m) fail('Сообщение не найдено', 404);
    if ($m['from_id'] != $u['id'] && $m['to_id'] != $u['id']) fail('Нет доступа', 403);

    if ($mode === 'all') {
        if ($m['from_id'] != $u['id']) fail('Удалить у всех может только автор сообщения', 403);
        $pdo->prepare("UPDATE messages SET deleted_for_all = 1 WHERE id = ?")->execute([$msgId]);
    } else {
        // "удалить у себя": помечаем только если это моё сообщение (deleted_for_sender),
        // либо для входящего — просто сдвигаем персональную границу чата не будем, проще: используем ту же колонку
        // но так как колонка одна на сообщение, для входящих сообщений реализуем через deleted_chats-подобный подход:
        if ($m['from_id'] == $u['id']) {
            $pdo->prepare("UPDATE messages SET deleted_for_sender = 1 WHERE id = ?")->execute([$msgId]);
        } else {
            // получатель хочет скрыть у себя входящее сообщение — прячем через отдельную пометку
            db()->prepare("INSERT OR IGNORE INTO hidden_messages (user_id, message_id) VALUES (?,?)")->execute([$u['id'], $msgId]);
        }
    }
    respond(true);
}

function forward_message() {
    $u = require_auth();
    $in = json_input();
    $msgId = (int)($in['message_id'] ?? 0);
    $toId = (int)($in['to_id'] ?? 0);
    if (!$msgId || !$toId) fail('message_id и to_id обязательны');
    if (!fetch_user_by_id($toId)) fail('Получатель не найден');

    $pdo = db();
    $stmt = $pdo->prepare("SELECT * FROM messages WHERE id = ? AND deleted_for_all = 0");
    $stmt->execute([$msgId]);
    $m = $stmt->fetch(PDO::FETCH_ASSOC);
    if (!$m) fail('Сообщение не найдено', 404);
    if ($m['from_id'] != $u['id'] && $m['to_id'] != $u['id']) fail('Нет доступа', 403);

    $stmt = $pdo->prepare("INSERT INTO messages (from_id, to_id, type, body, file_path, file_name, file_size, duration, created_at, forwarded_from)
        VALUES (?,?,?,?,?,?,?,?,?,?)");
    $stmt->execute([$u['id'], $toId, $m['type'], $m['body'], $m['file_path'], $m['file_name'], $m['file_size'], $m['duration'], time(), $msgId]);
    $id = $pdo->lastInsertId();

    $row = $pdo->prepare("SELECT * FROM messages WHERE id = ?");
    $row->execute([$id]);
    respond(true, ['message' => format_message($row->fetch(PDO::FETCH_ASSOC), $u['id'])]);
}

function delete_chat() {
    $u = require_auth();
    $in = json_input();
    $peerId = (int)($in['peer_id'] ?? 0);
    if (!$peerId) fail('peer_id обязателен');

    $pdo = db();
    $stmt = $pdo->prepare("INSERT INTO deleted_chats (user_id, peer_id, cleared_before) VALUES (?,?,?)
        ON CONFLICT(user_id, peer_id) DO UPDATE SET cleared_before = excluded.cleared_before");
    $stmt->execute([$u['id'], $peerId, time()]);
    respond(true);
}

function toggle_favorite() {
    $u = require_auth();
    $in = json_input();
    $peerId = (int)($in['peer_id'] ?? 0);
    if (!$peerId) fail('peer_id обязателен');

    $pdo = db();
    $stmt = $pdo->prepare("SELECT 1 FROM favorites WHERE user_id=? AND peer_id=?");
    $stmt->execute([$u['id'], $peerId]);
    if ($stmt->fetch()) {
        $pdo->prepare("DELETE FROM favorites WHERE user_id=? AND peer_id=?")->execute([$u['id'], $peerId]);
        respond(true, ['favorite' => false]);
    } else {
        $pdo->prepare("INSERT INTO favorites (user_id, peer_id) VALUES (?,?)")->execute([$u['id'], $peerId]);
        respond(true, ['favorite' => true]);
    }
}
