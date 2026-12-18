<?php
declare(strict_types=1);

require dirname(__DIR__) . '/vendor/autoload.php';
require dirname(__DIR__) . '/src/Http/Response.php';
require dirname(__DIR__) . '/src/Auth/FirebaseAuth.php';
require dirname(__DIR__) . '/src/Auth/FirebaseAdmin.php';

$origin = $_SERVER['HTTP_ORIGIN'] ?? '';
$allowedOrigins = [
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

$cfg = getConfig();
$projectId = (string) ($cfg['firebase_project_id'] ?? '');
$claims = verifyFirebaseBearerToken(getAuthorizationHeader(), $projectId);

if ($claims === null) {
    sendJson(401, ['ok' => false, 'error' => 'Unauthorized']);
}

$method = $_SERVER['REQUEST_METHOD'] ?? 'GET';
$path = parse_url($_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH) ?: '/';
$path = preg_replace('#^/v1#', '', $path) ?: '/';
$path = '/' . trim($path, '/');

try {
    if ($path === '/locations' || preg_match('#^/locations/([A-Za-z0-9_-]{1,12})$#', $path)) {
        require dirname(__DIR__) . '/src/Routes/locations.php';
        exit;
    }
    if ($path === '/users' || preg_match('#^/users/[^/]+$#', $path)) {
        $firebaseAdmin = new App\Auth\FirebaseAdmin('/var/www/api.asc.com.my/config/firebase-service-account.json');
        require dirname(__DIR__) . '/src/Routes/users.php';
        exit;
    }
    if ($path === '/contacts' || preg_match('#^/contacts/\d+(?:/(?:addresses|persons|bank-accounts))?$#', $path)) {
        require dirname(__DIR__) . '/src/Routes/contacts.php';
        exit;
    }
    sendJson(404, ['ok' => false, 'error' => 'Not found']);
} catch (Throwable $e) {
    error_log($e->getMessage());
    sendJson(500, ['ok' => false, 'error' => 'Server error']);
}
