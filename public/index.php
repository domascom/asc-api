<?php
declare(strict_types=1);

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
header('Access-Control-Allow-Headers: Content-Type, Authorization, X-Api-Key');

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

$cfg = getConfig();
$providedKey = $_SERVER['HTTP_X_API_KEY'] ?? '';
$expectedKey = (string) ($cfg['api_key'] ?? '');

if ($expectedKey === '' || !hash_equals($expectedKey, $providedKey)) {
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
        $pdo = getDb();
        $stmt = $pdo->query(
            "SELECT code, loc_name, address_line1, address_line2, postcode, city, loc_state, loc_status  FROM locations WHERE status = 'active' ORDER BY id ASC"
        );
        $codes = array_column($stmt->fetchAll(), 'code');
        $names = array_column($stmt->fetchAll(), 'loc_name');
        $address_line1s = array_column($stmt->fetchAll(), 'address_line1');
        $address_line2s = array_column($stmt->fetchAll(), 'address_line2');
        $postcodes = array_column($stmt->fetchAll(), 'postcode');
        $cities = array_column($stmt->fetchAll(), 'city');
        $states = array_column($stmt->fetchAll(), 'loc_state');
        $status = array_column($stmt->fetchAll(), 'loc_status');
        

        echo json_encode([
            'ok' => true,
            'codes' => $codes,
            'address_line1s' => $address_line1s,
            'address_line2s' => $address_line2s,
            'postcodes' => $postcodes,
            'cities' => $cities,
            'states' => $states,
            'status' => $status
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