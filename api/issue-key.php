<?php
/**
 * api/issue-key.php — автоматическая выдача лицензионного ключа DrillSim PRO.
 *
 * POST JSON {hwid, plan: "30d"|"1y"|"lifetime", email, fio?, secret?}
 *   - с верным secret (переменная окружения DRILLSIM_ISSUE_SECRET; его передаёт
 *     обработчик успешной оплаты или администратор) ключ создаётся сразу,
 *     возвращается в ответе и отправляется на email клиента;
 *   - без secret заявка сохраняется со статусом pending, владельцу уходит письмо.
 */
declare(strict_types=1);

require __DIR__ . '/license.php';

if (($_SERVER['REQUEST_METHOD'] ?? 'GET') !== 'POST') {
    jsonResponse(['ok' => false, 'error' => 'method_not_allowed'], 405);
}
checkRateLimit('issue_key', 10);

$body  = readRequestBody();
$hwid  = strtoupper(trim((string)($body['hwid'] ?? '')));
$plan  = (string)($body['plan'] ?? '1y');
$email = strtolower(trim((string)($body['email'] ?? '')));
$fio   = mb_substr(trim((string)($body['fio'] ?? '')), 0, 120);

$planDays = ['30d' => 30, '1y' => 365, 'lifetime' => 0];
if (!preg_match('/^[A-Z0-9-]{8,40}$/', $hwid) || !filter_var($email, FILTER_VALIDATE_EMAIL) || !isset($planDays[$plan])) {
    jsonResponse(['ok' => false, 'error' => 'bad_request', 'message' => 'Требуются корректные hwid, email и тариф.'], 400);
}

$now    = time();
$expTag = $plan === 'lifetime' ? 'LIFETIME' : date('Ymd', $now + $planDays[$plan] * 86400);

$issueSecret = getenv('DRILLSIM_ISSUE_SECRET');
$paid = is_string($issueSecret) && $issueSecret !== ''
    && hash_equals($issueSecret, (string)($body['secret'] ?? ''));

$pdo = openLicenseDb();
$pdo->exec('CREATE TABLE IF NOT EXISTS key_orders (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    hwid TEXT NOT NULL,
    email TEXT NOT NULL,
    fio TEXT,
    plan TEXT NOT NULL,
    status TEXT NOT NULL,
    license_key TEXT,
    created_at INTEGER NOT NULL,
    ip TEXT
)');

$key = $paid ? generateLicenseKey($hwid, $expTag) : null;

$ins = $pdo->prepare('INSERT INTO key_orders (hwid, email, fio, plan, status, license_key, created_at, ip)
                      VALUES (:h, :e, :f, :p, :s, :k, :c, :ip)');
$ins->execute([
    ':h' => $hwid, ':e' => $email, ':f' => $fio, ':p' => $plan,
    ':s' => $paid ? 'issued' : 'pending', ':k' => $key, ':c' => $now,
    ':ip' => $_SERVER['REMOTE_ADDR'] ?? '',
]);
$orderId = (int)$pdo->lastInsertId();

if ($paid) {
    $sent = sendLicenseEmail($email, 'Ваш лицензионный ключ DrillSim PRO',
        "Здравствуйте!\n\nВаш ключ активации: {$key}\nID устройства: {$hwid}\nТариф: {$plan}\n\n"
        . "Введите ключ в окне «Лицензия устройства» на сайте.\n");
    jsonResponse(['ok' => true, 'order_id' => $orderId, 'key' => $key, 'exp_tag' => $expTag, 'email_sent' => $sent]);
}

$owner = getenv('DRILLSIM_OWNER_EMAIL') ?: 'support@drillsim.ru';
sendLicenseEmail($owner, "Заявка на ключ DrillSim PRO №{$orderId}",
    "HWID: {$hwid}\nТариф: {$plan}\nEmail: {$email}\nФИО: {$fio}\n");
jsonResponse(['ok' => true, 'order_id' => $orderId, 'status' => 'pending',
    'message' => "Заявка №{$orderId} принята. Ключ придёт на {$email} после подтверждения оплаты."]);
