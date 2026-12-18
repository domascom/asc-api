<?php
declare(strict_types=1);

use Firebase\JWT\JWT;
use Firebase\JWT\Key;

function getConfig(): array
{
    static $cfg = null;
    if (is_array($cfg)) {
        return $cfg;
    }
    $cfg = require dirname(__DIR__, 2) . '/config/db.php';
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
        if (($claims['aud'] ?? '') !== $projectId || ($claims['iss'] ?? '') !== $expectedIss) {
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

function hasClaim(array $claims, string $key): bool
{
    return ($claims[$key] ?? false) === true;
}

function hasAnyClaim(array $claims, array $keys): bool
{
    foreach ($keys as $key) {
        if (hasClaim($claims, $key)) {
            return true;
        }
    }
    return false;
}

function requireAnyClaim(array $claims, array $keys): void
{
    if (!hasAnyClaim($claims, $keys)) {
        sendJson(403, ['ok' => false, 'error' => 'Forbidden']);
    }
}

function hasAllowedRole(array $claims, array $allowedRoles): bool
{
    if (hasClaim($claims, 'admin') || hasAnyClaim($claims, $allowedRoles)) {
        return true;
    }
    $role = $claims['role'] ?? null;
    return is_string($role) && in_array($role, $allowedRoles, true);
}

function requireAllowedRole(array $claims, array $allowedRoles): void
{
    if (!hasAllowedRole($claims, $allowedRoles)) {
        sendJson(403, ['ok' => false, 'error' => 'Forbidden']);
    }
}
