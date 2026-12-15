<?php
declare(strict_types=1);

require dirname(__DIR__) . '/vendor/autoload.php';

use Firebase\JWT\JWT;
use Firebase\JWT\Key;

header('Content-Type: application/json; charset=utf-8');

$origin = $_SERVER['HTTP_ORIGIN'] ?? '';
$allowedOrigins = [
    'https://desk.asc.com.my',
    'https://www.asc.com.my',
    'http://localhost:4321',
];
if ($origin !== '' && in_array($origin, $allowedOrigins, true)) {
    header("Access-Control-Allow-Origin: {$origin}");
    header('Vary: Origin');
}
header('Access-Control-Allow-Methods: GET, POST, PUT, PATCH, OPTIONS');
header('Access-Control-Allow-Headers: Content-Type, Authorization');

if (($_SERVER['REQUEST_METHOD'] ?? 'GET') === 'OPTIONS') {
    http_response_code(204);
    exit;
}

function sendJson(int $status, array $payload): never
{
    http_response_code($status);
    echo json_encode($payload, JSON_UNESCAPED_UNICODE);
    exit;
}

function getConfig(): array
{
    static $cfg = null;
    if (is_array($cfg)) {
        return $cfg;
    }

    $cfg = require dirname(__DIR__) . '/config/db.php';
    return $cfg;
}

function getDb(): PDO
{
    static $pdo = null;
    if ($pdo instanceof PDO) {
        return $pdo;
    }

    $cfg = getConfig();
    $dsn = sprintf(
        'mysql:host=%s;port=%s;dbname=%s;charset=%s',
        $cfg['host'],
        $cfg['port'] ?? 3306,
        $cfg['dbname'],
        $cfg['charset'] ?? 'utf8mb4'
    );

    $pdo = new PDO($dsn, $cfg['user'], $cfg['pass'], [
        PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
        PDO::ATTR_EMULATE_PREPARES => false,
    ]);

    return $pdo;
}

function getGoogleFirebasePublicKeys(string $cacheFile = '/tmp/firebase_certs.json'): array
{
    if (is_file($cacheFile)) {
        $cached = json_decode((string) file_get_contents($cacheFile), true);
        if (is_array($cached) && (($cached['expires_at'] ?? 0) > time()) && !empty($cached['certs'])) {
            $keys = [];
            foreach ($cached['certs'] as $kid => $pem) {
                $keys[$kid] = new Key($pem, 'RS256');
            }
            return $keys;
        }
    }

    $url = 'https://www.googleapis.com/robot/v1/metadata/x509/securetoken@system.gserviceaccount.com';
    $ctx = stream_context_create(['http' => ['timeout' => 5]]);
    $raw = @file_get_contents($url, false, $ctx);
    if ($raw === false) {
        throw new RuntimeException('Unable to fetch Google public keys');
    }

    $maxAge = 3600;
    foreach ($http_response_header ?? [] as $headerLine) {
        if (stripos($headerLine, 'Cache-Control:') === 0 && preg_match('/max-age=(\d+)/i', $headerLine, $m)) {
            $maxAge = max(60, (int) $m[1]);
            break;
        }
    }

    $certs = json_decode($raw, true);
    if (!is_array($certs) || $certs === []) {
        throw new RuntimeException('Invalid Google public key payload');
    }

    file_put_contents(
        $cacheFile,
        json_encode(['expires_at' => time() + $maxAge, 'certs' => $certs]),
        LOCK_EX
    );

    $keys = [];
    foreach ($certs as $kid => $pem) {
        $keys[$kid] = new Key($pem, 'RS256');
    }

    return $keys;
}

function getAuthorizationHeader(): string
{
    if (!empty($_SERVER['HTTP_AUTHORIZATION'])) {
        return (string) $_SERVER['HTTP_AUTHORIZATION'];
    }
    if (!empty($_SERVER['REDIRECT_HTTP_AUTHORIZATION'])) {
        return (string) $_SERVER['REDIRECT_HTTP_AUTHORIZATION'];
    }
    if (function_exists('getallheaders')) {
        foreach (getallheaders() as $name => $value) {
            if (strtolower((string) $name) === 'authorization') {
                return (string) $value;
            }
        }
    }
    return '';
}

function verifyFirebaseBearerToken(string $authHeader, string $projectId): ?array
{
    if ($projectId === '' || !preg_match('/^Bearer\s+(\S+)$/i', trim($authHeader), $matches)) {
        return null;
    }

    try {
        $keys = getGoogleFirebasePublicKeys();
        $decoded = JWT::decode($matches[1], $keys);
        $claims = json_decode(json_encode($decoded, JSON_THROW_ON_ERROR), true, 512, JSON_THROW_ON_ERROR);

        $expectedIss = 'https://securetoken.google.com/' . $projectId;
        if (($claims['aud'] ?? '') !== $projectId) {
            return null;
        }
        if (($claims['iss'] ?? '') !== $expectedIss) {
            return null;
        }
        if (!is_string($claims['sub'] ?? null) || $claims['sub'] === '') {
            return null;
        }

        return $claims;
    } catch (Throwable $e) {
        error_log('Firebase Bearer token verification failed: ' . $e->getMessage());
        return null;
    }
}

function hasAllowedRole(array $claims, array $allowedRoles): bool
{
    if (($claims['admin'] ?? false) === true) {
        return true;
    }
    $role = $claims['role'] ?? null;
    return is_string($role) && in_array($role, $allowedRoles, true);
}

function readJsonBody(): array
{
    $raw = file_get_contents('php://input');
    if ($raw === false || trim($raw) === '') {
        return [];
    }

    $decoded = json_decode($raw, true);
    if (!is_array($decoded)) {
        sendJson(400, ['ok' => false, 'error' => 'Invalid JSON body']);
    }

    return $decoded;
}

function cleanNullableText(mixed $value, int $maxLen): ?string
{
    if ($value === null) {
        return null;
    }
    if (!is_string($value) && !is_scalar($value)) {
        return null;
    }
    $trimmed = trim((string) $value);
    if ($trimmed === '') {
        return null;
    }
    return mb_substr($trimmed, 0, $maxLen);
}

function cleanDigitsPhone(mixed $value): ?string
{
    if ($value === null || $value === '') {
        return null;
    }
    $digits = preg_replace('/\D+/', '', (string) $value) ?? '';
    return $digits === '' ? null : substr($digits, 0, 20);
}

function parseLocationInput(array $input, bool $isCreate): array
{
    $errors = [];
    $fields = [];

    if ($isCreate || array_key_exists('code', $input)) {
        $code = strtoupper(trim((string) ($input['code'] ?? '')));
        if ($code === '') {
            $errors['code'] = 'Code is required';
        } elseif (mb_strlen($code) > 12) {
            $errors['code'] = 'Code must be 12 characters or fewer';
        } else {
            $fields['code'] = $code;
        }
    }

    if ($isCreate || array_key_exists('name', $input)) {
        $name = trim((string) ($input['name'] ?? ''));
        if ($name === '') {
            $errors['name'] = 'Name is required';
        } elseif (mb_strlen($name) > 120) {
            $errors['name'] = 'Name must be 120 characters or fewer';
        } else {
            $fields['loc_name'] = $name;
        }
    }

    $textMap = [
        'address_line1' => ['address_line1', 120],
        'address_line2' => ['address_line2', 120],
        'postcode'      => ['postcode', 10],
        'city'          => ['city', 80],
        'state'         => ['loc_state', 80],
    ];

    foreach ($textMap as $inputKey => [$dbCol, $maxLen]) {
        if ($isCreate || array_key_exists($inputKey, $input)) {
            $fields[$dbCol] = cleanNullableText($input[$inputKey] ?? null, $maxLen);
        }
    }

    if ($isCreate || array_key_exists('phone', $input)) {
        $fields['phone'] = cleanDigitsPhone($input['phone'] ?? null);
    }

    if ($isCreate || array_key_exists('users', $input)) {
        $rawUsers = $input['users'] ?? 0;
        if (filter_var($rawUsers, FILTER_VALIDATE_INT) === false || (int) $rawUsers < 0) {
            $errors['users'] = 'Users must be a non-negative integer';
        } else {
            $fields['users'] = (int) $rawUsers;
        }
    }

    if ($isCreate || array_key_exists('status', $input)) {
        $status = strtolower(trim((string) ($input['status'] ?? 'active')));
        if (!in_array($status, ['active', 'inactive'], true)) {
            $errors['status'] = 'Status must be active or inactive';
        } else {
            $fields['loc_status'] = $status;
        }
    }

    if ($errors !== []) {
        sendJson(422, ['ok' => false, 'error' => 'Validation failed', 'fields' => $errors]);
    }

    return $fields;
}

function getLocationById(PDO $pdo, int $id): ?array
{
    $stmt = $pdo->prepare(
        "SELECT id,
                code,
                loc_name   AS name,
                address_line1, address_line2, postcode, city,
                loc_state  AS state,
                phone,
                users,
                loc_status AS status
         FROM locations
         WHERE id = :id
         LIMIT 1"
    );
    $stmt->execute([':id' => $id]);
    $row = $stmt->fetch(PDO::FETCH_ASSOC);
    return $row === false ? null : $row;
}

$cfg = getConfig();
$projectId = (string) ($cfg['firebase_project_id'] ?? '');
$claims = verifyFirebaseBearerToken(getAuthorizationHeader(), $projectId);

if ($claims === null) {
    sendJson(401, ['ok' => false, 'error' => 'Unauthorized']);
}

if (!hasAllowedRole($claims, ['owner', 'admin'])) {
    sendJson(403, ['ok' => false, 'error' => 'Forbidden']);
}

$method = $_SERVER['REQUEST_METHOD'] ?? 'GET';
$path = parse_url($_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH) ?: '/';
$path = preg_replace('#^/v1#', '', $path) ?: '/';
$path = '/' . trim($path, '/');

try {
    $pdo = getDb();

    // GET /locations
    if ($method === 'GET' && $path === '/locations') {
        $stmt = $pdo->query(
            "SELECT id,
                    code,
                    loc_name   AS name,
                    address_line1, address_line2, postcode, city,
                    loc_state  AS state,
                    phone,
                    users,
                    loc_status AS status
             FROM locations
             ORDER BY id ASC"
        );

        sendJson(200, [
            'ok'        => true,
            'locations' => $stmt->fetchAll(PDO::FETCH_ASSOC),
        ]);
    }

    // POST /locations (create)
    if ($method === 'POST' && $path === '/locations') {
        $fields = parseLocationInput(readJsonBody(), true);
        $columns = array_keys($fields);
        $placeholders = array_map(static fn(string $col): string => ':' . $col, $columns);

        $sql = sprintf(
            'INSERT INTO locations (%s) VALUES (%s)',
            implode(', ', $columns),
            implode(', ', $placeholders)
        );

        $params = [];
        foreach ($fields as $col => $val) {
            $params[':' . $col] = $val;
        }

        try {
            $stmt = $pdo->prepare($sql);
            $stmt->execute($params);
            $newId = (int) $pdo->lastInsertId();
            sendJson(201, [
                'ok'       => true,
                'location' => getLocationById($pdo, $newId),
            ]);
        } catch (PDOException $e) {
            if (($e->errorInfo[1] ?? null) === 1062) {
                sendJson(409, ['ok' => false, 'error' => 'Location code already exists']);
            }
            throw $e;
        }
    }

    // PUT or PATCH /locations/{id} (update)
    if (in_array($method, ['PUT', 'PATCH'], true) && preg_match('#^/locations/([1-9]\d*)$#', $path, $matches)) {
        $id = (int) $matches[1];
        if (getLocationById($pdo, $id) === null) {
            sendJson(404, ['ok' => false, 'error' => 'Location not found']);
        }

        $fields = parseLocationInput(readJsonBody(), false);
        if ($fields === []) {
            sendJson(400, ['ok' => false, 'error' => 'No fields to update']);
        }

        $setParts = [];
        $params = [':id' => $id];
        foreach ($fields as $col => $val) {
            $setParts[] = "{$col} = :{$col}";
            $params[':' . $col] = $val;
        }

        try {
            $sql = 'UPDATE locations SET ' . implode(', ', $setParts) . ' WHERE id = :id';
            $stmt = $pdo->prepare($sql);
            $stmt->execute($params);
            sendJson(200, [
                'ok'       => true,
                'location' => getLocationById($pdo, $id),
            ]);
        } catch (PDOException $e) {
            if (($e->errorInfo[1] ?? null) === 1062) {
                sendJson(409, ['ok' => false, 'error' => 'Location code already exists']);
            }
            throw $e;
        }
    }

    // Method not allowed on known routes
    if ($path === '/locations' || preg_match('#^/locations/([1-9]\d*)$#', $path)) {
        sendJson(405, ['ok' => false, 'error' => 'Method not allowed']);
    }

    sendJson(404, ['ok' => false, 'error' => 'Not found']);
} catch (Throwable $e) {
    error_log($e->getMessage());
    sendJson(500, ['ok' => false, 'error' => 'Server error']);
}