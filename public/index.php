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
header('Access-Control-Allow-Methods: GET, OPTIONS');
header('Access-Control-Allow-Headers: Content-Type, Authorization');

if (($_SERVER['REQUEST_METHOD'] ?? 'GET') === 'OPTIONS') {
    http_response_code(204);
    exit;
}

function getConfig(): array
{
    static $cfg = null;
    if (is_array($cfg)) {
        return $cfg;
    }

    $cfg = require '/var/www/api.asc.com.my/config/db.php';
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

$cfg = getConfig();
$projectId = (string) ($cfg['firebase_project_id'] ?? '');
$claims = verifyFirebaseBearerToken(getAuthorizationHeader(), $projectId);

if ($claims === null) {
    http_response_code(401);
    echo json_encode(['ok' => false, 'error' => 'Unauthorized']);
    exit;
}

$path = parse_url($_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH) ?: '/';
$path = preg_replace('#^/v1#', '', $path) ?: '/';

if (($_SERVER['REQUEST_METHOD'] ?? 'GET') !== 'GET') {
    http_response_code(405);
    echo json_encode(['ok' => false, 'error' => 'Method not allowed']);
    exit;
}

try {
    if ($path === '/locations') {
        if (!hasAllowedRole($claims, ['owner', 'admin'])) {
            http_response_code(403);
            echo json_encode(['ok' => false, 'error' => 'Forbidden']);
            exit;
        }

        $pdo = getDb();
        $stmt = $pdo->query(
            "SELECT code,
                    loc_name   AS name,
                    address_line1, address_line2, postcode, city,
                    loc_state  AS state,
                    loc_status AS status
            FROM locations
            ORDER BY id ASC"
        );

        echo json_encode([
            'ok'        => true,
            'locations' => $stmt->fetchAll(PDO::FETCH_ASSOC),
        ]);
        exit;
    }

    http_response_code(404);
    echo json_encode(['ok' => false, 'error' => 'Not found']);
} catch (Throwable $e) {
    error_log($e->getMessage());
    http_response_code(500);
    echo json_encode(['ok' => false, 'error' => 'Server error']);
}