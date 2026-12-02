<?php
declare(strict_types=1);

ini_set('display_errors', '0');
header('Cache-Control: no-store, private');
header('X-Content-Type-Options: nosniff');

function blockedAddress(string $ip): bool
{
    $packed = @inet_pton($ip);
    if ($packed === false) {
        return true;
    }
    $mappedPrefix = str_repeat("\0", 10) . "\xff\xff";
    if (strlen($packed) === 16 && str_starts_with($packed, $mappedPrefix)) {
        $mapped = inet_ntop(substr($packed, 12));
        if (!is_string($mapped)) {
            return true;
        }
        $ip = $mapped;
    }
    return filter_var(
        $ip,
        FILTER_VALIDATE_IP,
        FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE
    ) === false;
}

function blockedHostname(string $host): bool
{
    $host = strtolower(trim($host, "[]"));
    if ($host === '' || $host === 'localhost' || str_ends_with($host, '.localhost') || str_ends_with($host, '.local') || str_ends_with($host, '.internal')) {
        return true;
    }
    return $host === 'metadata.google.internal' || str_starts_with($host, 'metadata.');
}

function resolvedAddresses(string $host): array
{
    if (filter_var($host, FILTER_VALIDATE_IP)) {
        return [$host];
    }
    $addresses = [];
    $records = @dns_get_record($host, DNS_A + DNS_AAAA);
    if (is_array($records)) {
        foreach ($records as $record) {
            if (isset($record['ip'])) {
                $addresses[] = $record['ip'];
            }
            if (isset($record['ipv6'])) {
                $addresses[] = $record['ipv6'];
            }
        }
    }
    if ($addresses === []) {
        $v4 = @gethostbynamel($host);
        if (is_array($v4)) {
            $addresses = $v4;
        }
    }
    return $addresses;
}

function publicWebsiteAllowed(array $target): bool
{
    $scheme = strtolower((string) ($target['scheme'] ?? ''));
    $host = strtolower((string) ($target['host'] ?? ''));
    $path = (string) ($target['path'] ?? '/');
    $port = isset($target['port']) ? (int) $target['port'] : ($scheme === 'https' ? 443 : 80);
    if (!in_array($scheme, ['http', 'https'], true) || blockedHostname($host)) {
        return false;
    }
    if (($scheme === 'https' && $port !== 443) || ($scheme === 'http' && $port !== 80)) {
        return false;
    }
    if (
        isset($target['user']) || isset($target['pass']) || isset($target['fragment']) ||
        $path === '' || $path[0] !== '/' || str_contains($path, '\\') || strlen($path) > 2048
    ) {
        return false;
    }
    $addresses = resolvedAddresses($host);
    if ($addresses === []) {
        return false;
    }
    foreach ($addresses as $address) {
        if (blockedAddress($address)) {
            return false;
        }
    }
    return true;
}

function respond(int $httpStatus, array $payload): void
{
    http_response_code($httpStatus);
    header('Content-Type: application/json; charset=utf-8');
    echo json_encode($payload, JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE);
    exit;
}

if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
    header('Allow: POST');
    respond(405, ['error' => 'method_not_allowed']);
}

$secret = getenv('PORTAL_RELAY_SECRET');
if (!is_string($secret) || $secret === '') {
    $secretFile = __DIR__ . DIRECTORY_SEPARATOR . 'relay-secret.php';
    if (is_file($secretFile)) {
        $secretConfig = require $secretFile;
        $secret = is_array($secretConfig) ? ($secretConfig['PORTAL_RELAY_SECRET'] ?? '') : '';
    }
}
if (!is_string($secret) || strlen($secret) < 32) {
    respond(503, ['error' => 'relay_not_configured']);
}

$contentLength = (int) ($_SERVER['CONTENT_LENGTH'] ?? 0);
if ($contentLength > 524288) {
    respond(413, ['error' => 'request_too_large']);
}

$rawBody = file_get_contents('php://input', false, null, 0, 524289);
if (!is_string($rawBody) || strlen($rawBody) > 524288) {
    respond(413, ['error' => 'request_too_large']);
}

$timestamp = $_SERVER['HTTP_X_RELAY_TIMESTAMP'] ?? '';
$nonce = strtolower($_SERVER['HTTP_X_RELAY_NONCE'] ?? '');
$signature = strtolower($_SERVER['HTTP_X_RELAY_SIGNATURE'] ?? '');
if (
    !ctype_digit($timestamp) ||
    abs(time() - (int) $timestamp) > 300 ||
    !preg_match('/^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/', $nonce) ||
    !preg_match('/^[a-f0-9]{64}$/', $signature)
) {
    respond(401, ['error' => 'invalid_relay_auth']);
}

$expectedSignature = hash_hmac('sha256', $timestamp . "\n" . $nonce . "\n" . $rawBody, $secret);
if (!hash_equals($expectedSignature, $signature)) {
    respond(401, ['error' => 'invalid_relay_auth']);
}

$request = json_decode($rawBody, true);
if (!is_array($request)) {
    respond(400, ['error' => 'invalid_json']);
}

$targetUrl = $request['url'] ?? null;
$method = strtoupper((string) ($request['method'] ?? ''));
$bodyBase64 = (string) ($request['bodyBase64'] ?? '');
$requestHeaders = $request['headers'] ?? [];
if (!is_string($targetUrl) || strlen($targetUrl) > 4096 || !in_array($method, ['GET', 'POST'], true) || !is_array($requestHeaders)) {
    respond(400, ['error' => 'invalid_request']);
}

$target = parse_url($targetUrl);
if (!is_array($target) || !publicWebsiteAllowed($target)) {
    respond(403, ['error' => 'target_not_allowed']);
}

$requestBody = base64_decode($bodyBase64, true);
if (!is_string($requestBody) || strlen($requestBody) > 524288 || ($method === 'GET' && $requestBody !== '')) {
    respond(400, ['error' => 'invalid_request_body']);
}

$allowedRequestHeaders = [
    'accept' => 'Accept',
    'accept-language' => 'Accept-Language',
    'content-type' => 'Content-Type',
    'cookie' => 'Cookie',
    'origin' => 'Origin',
    'referer' => 'Referer',
    'user-agent' => 'User-Agent',
];
$forwardHeaders = [];
foreach ($requestHeaders as $name => $value) {
    $normalizedName = strtolower((string) $name);
    if (!isset($allowedRequestHeaders[$normalizedName]) || !is_string($value)) {
        continue;
    }
    if (strlen($value) > 8192 || str_contains($value, "\r") || str_contains($value, "\n")) {
        respond(400, ['error' => 'invalid_request_header']);
    }
    $forwardHeaders[] = $allowedRequestHeaders[$normalizedName] . ': ' . $value;
}

$lockPath = rtrim(sys_get_temp_dir(), DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR . 'pmp-relay-' . substr(hash('sha256', $secret), 0, 24) . '.lock';
$lock = @fopen($lockPath, 'c');
if ($lock === false) {
    respond(503, ['error' => 'relay_busy']);
}
@chmod($lockPath, 0600);
if (!flock($lock, LOCK_EX | LOCK_NB)) {
    fclose($lock);
    respond(429, ['error' => 'relay_busy']);
}

$replayStatePath = rtrim(sys_get_temp_dir(), DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR . 'pmp-relay-' . substr(hash('sha256', $secret), 0, 24) . '.json';
$replayStateRaw = @file_get_contents($replayStatePath);
$replayState = is_string($replayStateRaw) ? json_decode($replayStateRaw, true) : [];
if (!is_array($replayState)) {
    $replayState = [];
}
$now = time();
foreach ($replayState as $usedNonce => $usedAt) {
    if (!is_int($usedAt) || $usedAt < $now - 300) {
        unset($replayState[$usedNonce]);
    }
}
if (isset($replayState[$nonce])) {
    flock($lock, LOCK_UN);
    fclose($lock);
    respond(409, ['error' => 'request_replayed']);
}
$replayState[$nonce] = $now;
if (count($replayState) > 2000) {
    $replayState = array_slice($replayState, -1000, null, true);
}
if (@file_put_contents($replayStatePath, json_encode($replayState), LOCK_EX) === false) {
    flock($lock, LOCK_UN);
    fclose($lock);
    respond(503, ['error' => 'relay_state_unavailable']);
}
@chmod($replayStatePath, 0600);

if (!function_exists('curl_init')) {
    flock($lock, LOCK_UN);
    fclose($lock);
    respond(503, ['error' => 'curl_extension_required']);
}

$curl = curl_init($targetUrl);
if ($curl === false) {
    flock($lock, LOCK_UN);
    fclose($lock);
    respond(502, ['error' => 'upstream_request_failed']);
}

$upstreamHeaders = [];
$upstreamBody = '';
$maxResponseBytes = 67108864;

curl_setopt_array($curl, [
    CURLOPT_RETURNTRANSFER => false,
    CURLOPT_FOLLOWLOCATION => false,
    CURLOPT_MAXREDIRS => 0,
    CURLOPT_CONNECTTIMEOUT => 15,
    CURLOPT_TIMEOUT => 120,
    CURLOPT_SSL_VERIFYPEER => true,
    CURLOPT_SSL_VERIFYHOST => 2,
    CURLOPT_PROTOCOLS => CURLPROTO_HTTP | CURLPROTO_HTTPS,
    CURLOPT_CUSTOMREQUEST => $method,
    CURLOPT_HTTPHEADER => $forwardHeaders,
    CURLOPT_ENCODING => '',
    CURLOPT_HEADERFUNCTION => static function ($handle, string $line) use (&$upstreamHeaders): int {
        $length = strlen($line);
        if (preg_match('/^HTTP\/\S+\s+\d+/i', $line)) {
            $upstreamHeaders = [];
            return $length;
        }
        $separator = strpos($line, ':');
        if ($separator === false) {
            return $length;
        }
        $name = strtolower(trim(substr($line, 0, $separator)));
        $value = trim(substr($line, $separator + 1));
        if ($name === 'set-cookie') {
            $upstreamHeaders['set-cookie'][] = $value;
        } elseif (in_array($name, ['content-type', 'content-disposition', 'location', 'retry-after'], true)) {
            $upstreamHeaders[$name] = $value;
        }
        return $length;
    },
    CURLOPT_WRITEFUNCTION => static function ($handle, string $chunk) use (&$upstreamBody, $maxResponseBytes): int {
        if (strlen($upstreamBody) + strlen($chunk) > $maxResponseBytes) {
            return 0;
        }
        $upstreamBody .= $chunk;
        return strlen($chunk);
    },
]);

if ($method === 'POST') {
    curl_setopt($curl, CURLOPT_POSTFIELDS, $requestBody);
}

$completed = curl_exec($curl);
$curlError = curl_errno($curl);
$upstreamStatus = (int) curl_getinfo($curl, CURLINFO_RESPONSE_CODE);
curl_close($curl);
flock($lock, LOCK_UN);
fclose($lock);

if ($completed === false || $curlError !== 0 || $upstreamStatus < 100) {
    respond(502, ['error' => $curlError === CURLE_WRITE_ERROR ? 'upstream_response_too_large' : 'upstream_request_failed']);
}

respond(200, [
    'status' => $upstreamStatus,
    'headers' => $upstreamHeaders,
    'bodyBase64' => base64_encode($upstreamBody),
]);
