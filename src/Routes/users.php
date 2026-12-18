<?php
declare(strict_types=1);

const ALLOWED_PERMISSION_KEYS = [
    'sales',
    'manager',
    'procurement',
    'accounting',
    'auditor',
    'admin',
];

function hasClaim(array $claims, string $key): bool
{
    return ($claims[$key] ?? false) === true;
}

function requireUserRouteAccess(array $claims, string $method): void
{
    if ($method === 'GET') {
        if (!hasClaim($claims, 'admin') && !hasClaim($claims, 'auditor')) {
            sendJson(403, ['ok' => false, 'error' => 'Forbidden']);
        }
        return;
    }

    if (!hasClaim($claims, 'admin')) {
        sendJson(403, ['ok' => false, 'error' => 'Forbidden']);
    }
}

function normalizePermissions(mixed $raw, bool $isCreate): array
{
    if ($raw === null) {
        if (!$isCreate) {
            return [];
        }
        $raw = [];
    }

    if (is_string($raw)) {
        $decoded = json_decode($raw, true);
        if (!is_array($decoded)) {
            sendJson(422, [
                'ok' => false,
                'error' => 'Validation failed',
                'fields' => ['permissions' => 'Permissions must be a valid JSON object'],
            ]);
        }
        $raw = $decoded;
    }

    if (!is_array($raw)) {
        sendJson(422, [
            'ok' => false,
            'error' => 'Validation failed',
            'fields' => ['permissions' => 'Permissions must be an object of boolean flags'],
        ]);
    }

    $result = [];
    if ($isCreate) {
        foreach (ALLOWED_PERMISSION_KEYS as $key) {
            $result[$key] = false;
        }
    }

    foreach ($raw as $key => $val) {
        if (!is_string($key) || !in_array($key, ALLOWED_PERMISSION_KEYS, true)) {
            sendJson(422, [
                'ok' => false,
                'error' => 'Validation failed',
                'fields' => ['permissions' => 'Unknown permission key: ' . (string) $key],
            ]);
        }
        $result[$key] = filter_var($val, FILTER_VALIDATE_BOOLEAN, FILTER_NULL_ON_FAILURE) ?? false;
    }

    return $result;
}

function parseUserInput(array $input, bool $isCreate, bool $requireFirebaseUid = true): array
{
    $errors = [];
    $fields = [];

    if (($isCreate && $requireFirebaseUid) || array_key_exists('firebase_uid', $input)) {
        $uid = trim((string) ($input['firebase_uid'] ?? ''));
        if ($uid === '') {
            $errors['firebase_uid'] = 'Firebase UID is required';
        } elseif (strlen($uid) > 128) {
            $errors['firebase_uid'] = 'Firebase UID must be 128 characters or fewer';
        } else {
            $fields['firebase_uid'] = $uid;
        }
    }

    if ($isCreate || array_key_exists('email', $input)) {
        $email = strtolower(trim((string) ($input['email'] ?? '')));
        if ($email === '' || filter_var($email, FILTER_VALIDATE_EMAIL) === false) {
            $errors['email'] = 'Valid email is required';
        } elseif (strlen($email) > 190) {
            $errors['email'] = 'Email must be 190 characters or fewer';
        } else {
            $fields['email'] = $email;
        }
    }

    if ($isCreate || array_key_exists('full_name', $input)) {
        $fullName = trim((string) ($input['full_name'] ?? ''));
        if ($fullName === '') {
            $errors['full_name'] = 'Full name is required';
        } elseif (mb_strlen($fullName) > 120) {
            $errors['full_name'] = 'Full name must be 120 characters or fewer';
        } else {
            $fields['full_name'] = $fullName;
        }
    }

    if ($isCreate || array_key_exists('home_location', $input)) {
        $rawLoc = $input['home_location'] ?? null;
        if ($rawLoc === null || trim((string) $rawLoc) === '') {
            $fields['home_location'] = null;
        } else {
            $locCode = strtoupper(trim((string) $rawLoc));
            if (!preg_match('/^[A-Z0-9_-]{1,12}$/', $locCode)) {
                $errors['home_location'] = 'Home location must be a valid location code';
            } else {
                $fields['home_location'] = $locCode;
            }
        }
    }

    if ($isCreate || array_key_exists('allow_other_locations', $input)) {
        $rawAllow = $input['allow_other_locations'] ?? 0;
        $boolAllow = filter_var($rawAllow, FILTER_VALIDATE_BOOLEAN, FILTER_NULL_ON_FAILURE);
        if ($boolAllow === null && !in_array((string) $rawAllow, ['0', '1'], true)) {
            $errors['allow_other_locations'] = 'allow_other_locations must be boolean or 0/1';
        } else {
            $fields['allow_other_locations'] = ($boolAllow ?? ((string) $rawAllow === '1')) ? 1 : 0;
        }
    }

    if ($isCreate || array_key_exists('permissions', $input)) {
        $perms = normalizePermissions($input['permissions'] ?? null, $isCreate);
        if ($isCreate || $perms !== []) {
            $fields['permissions'] = json_encode($perms, JSON_UNESCAPED_SLASHES);
        }
    }

    if ($isCreate || array_key_exists('user_status', $input)) {
        $status = strtolower(trim((string) ($input['user_status'] ?? 'active')));
        if (!in_array($status, ['active', 'inactive'], true)) {
            $errors['user_status'] = 'user_status must be active or inactive';
        } else {
            $fields['user_status'] = $status;
        }
    }

    if ($errors !== []) {
        sendJson(422, ['ok' => false, 'error' => 'Validation failed', 'fields' => $errors]);
    }

    return $fields;
}

function validateUserHomeLocation(PDO $pdo, ?string $code): void
{
    if ($code === null) {
        return;
    }

    $stmt = $pdo->prepare('SELECT code, loc_status FROM locations WHERE code = :code LIMIT 1');
    $stmt->execute([':code' => $code]);
    $loc = $stmt->fetch(PDO::FETCH_ASSOC);

    if ($loc === false) {
        sendJson(422, [
            'ok' => false,
            'error' => 'Validation failed',
            'fields' => ['home_location' => 'Location code does not exist'],
        ]);
    }
}

function formatUserRow(array $row): array
{
    $decodedPerms = json_decode((string) ($row['permissions'] ?? '{}'), true);
    $row['permissions'] = is_array($decodedPerms) ? $decodedPerms : [];
    $row['allow_other_locations'] = (int) ($row['allow_other_locations'] ?? 0);
    return $row;
}

function getUserById(PDO $pdo, int $id): ?array
{
    $stmt = $pdo->prepare(
        'SELECT id, firebase_uid, email, full_name, home_location,
                allow_other_locations, permissions, user_status,
                created_at, updated_at
         FROM users
         WHERE id = :id
         LIMIT 1'
    );
    $stmt->execute([':id' => $id]);
    $row = $stmt->fetch(PDO::FETCH_ASSOC);
    return $row === false ? null : formatUserRow($row);
}

function getUserByFirebaseUid(PDO $pdo, string $firebaseUid): ?array
{
    $stmt = $pdo->prepare(
        'SELECT id, firebase_uid, email, full_name, home_location,
                allow_other_locations, permissions, user_status,
                created_at, updated_at
         FROM users
         WHERE firebase_uid = :firebase_uid
         LIMIT 1'
    );
    $stmt->execute([':firebase_uid' => $firebaseUid]);
    $row = $stmt->fetch(PDO::FETCH_ASSOC);
    return $row === false ? null : formatUserRow($row);
}

requireUserRouteAccess($claims, $method);

$pdo = getDb();

if ($path === '/users') {
    if ($method === 'GET') {
        $stmt = $pdo->query(
            'SELECT id, firebase_uid, email, full_name, home_location,
                    allow_other_locations, permissions, user_status,
                    created_at, updated_at
             FROM users
             ORDER BY id ASC'
        );
        $users = array_map('formatUserRow', $stmt->fetchAll(PDO::FETCH_ASSOC));
        sendJson(200, ['ok' => true, 'users' => $users]);
    }

    if ($method === 'POST') {
        error_log('[POST /users] 0. Entered POST /users');
        $rawInput = readJsonBody();
        error_log('[POST /users] 0a. Parsed JSON keys: ' . implode(',', array_keys($rawInput)));

        $password = trim((string) ($rawInput['password'] ?? ''));
        if ($password === '' || strlen($password) < 6) {
            sendJson(422, [
                'ok' => false,
                'error' => 'Validation failed',
                'fields' => ['password' => 'Password must be at least 6 characters'],
            ]);
        }

        $fields = parseUserInput($rawInput, true, false);
        error_log('[POST /users] 0b. Validated fields for ' . ($fields['email'] ?? 'unknown'));

        validateUserHomeLocation($pdo, $fields['home_location'] ?? null);
        error_log('[POST /users] 0c. Home location validated: ' . ($fields['home_location'] ?? 'null'));

        $permsArray = json_decode($fields['permissions'], true) ?: [];

        try {
            error_log('[POST /users] 1. Starting createUser for ' . $fields['email']);
            $firebaseUid = $firebaseAdmin->createUser($fields['email'], $password);
            error_log('[POST /users] 2. Created Firebase UID: ' . $firebaseUid);

            error_log('[POST /users] 3. Setting custom claims: ' . json_encode($permsArray));
            $firebaseAdmin->setCustomClaims($firebaseUid, $permsArray);
            error_log('[POST /users] 4. Custom claims set');

            if (($fields['user_status'] ?? 'active') === 'inactive') {
                $firebaseAdmin->setUserDisabled($firebaseUid, true);
                $firebaseAdmin->revokeRefreshTokens($firebaseUid);
                error_log('[POST /users] 5. User disabled & tokens revoked');
            }
        } catch (Throwable $e) {
            error_log('[POST /users] FAILED Firebase: ' . get_class($e) . ': ' . $e->getMessage() . ' in ' . $e->getFile() . ':' . $e->getLine());
            sendJson(502, [
                'ok' => false,
                'error' => 'Failed to provision Firebase account: ' . $e->getMessage(),
            ]);
        }

        $fields['firebase_uid'] = $firebaseUid;

        try {
            $columns = array_keys($fields);
            $placeholders = array_map(static fn(string $col): string => ':' . $col, $columns);
            $params = [];
            foreach ($fields as $col => $val) {
                $params[':' . $col] = $val;
            }

            $sql = sprintf(
                'INSERT INTO users (%s) VALUES (%s)',
                implode(', ', $columns),
                implode(', ', $placeholders)
            );
            error_log('[POST /users] 6. Inserting into MariaDB');
            $stmt = $pdo->prepare($sql);
            $stmt->execute($params);

            $newId = (int) $pdo->lastInsertId();
            error_log('[POST /users] 7. Inserted user ID ' . $newId);
            sendJson(201, ['ok' => true, 'user' => getUserById($pdo, $newId)]);
        } catch (PDOException $e) {
            error_log('[POST /users] FAILED DB: ' . $e->getMessage());
            try {
                $firebaseAdmin->deleteUser($firebaseUid);
                error_log('[POST /users] 8. Rolled back Firebase UID ' . $firebaseUid);
            } catch (Throwable $cleanupErr) {
                error_log('[POST /users] Firebase cleanup failed after DB error: ' . $cleanupErr->getMessage());
            }

            if (($e->errorInfo[1] ?? null) === 1062) {
                sendJson(409, ['ok' => false, 'error' => 'User with that Firebase UID or email already exists']);
            }
            throw $e;
        }
    }


    sendJson(405, ['ok' => false, 'error' => 'Method not allowed']);
}

if (preg_match('#^/users/([^/]+)$#', $path, $matches)) {
    $uid = trim(urldecode($matches[1]));

    if ($method === 'GET') {
        $user = getUserByFirebaseUid($pdo, $uid);
        if ($user === null) {
            sendJson(404, ['ok' => false, 'error' => 'User not found']);
        }
        sendJson(200, ['ok' => true, 'user' => $user]);
    }

    if ($method === 'PUT' || $method === 'PATCH') {
        $existing = getUserByFirebaseUid($pdo, $uid);
        if ($existing === null) {
            sendJson(404, ['ok' => false, 'error' => 'User not found']);
        }

        $fields = parseUserInput(readJsonBody(), false);
        if ($fields === []) {
            sendJson(400, ['ok' => false, 'error' => 'No fields to update']);
        }

        if (array_key_exists('home_location', $fields)) {
            validateUserHomeLocation($pdo, $fields['home_location']);
        }

        $isBecomingInactive = ($fields['user_status'] ?? null) === 'inactive';
        $isBecomingActive = ($fields['user_status'] ?? null) === 'active'
            && (($existing['user_status'] ?? 'active') !== 'active');
        $allFalsePerms = array_fill_keys(ALLOWED_PERMISSION_KEYS, false);

        if ($isBecomingInactive) {
            $fields['permissions'] = json_encode($allFalsePerms, JSON_UNESCAPED_SLASHES);
        }

        try {
            if ($isBecomingActive) {
                $firebaseAdmin->setUserDisabled($uid, false);
            }

            if (array_key_exists('permissions', $fields) || $isBecomingInactive) {
                $permsArray = $isBecomingInactive
                    ? $allFalsePerms
                    : (json_decode($fields['permissions'], true) ?: []);
                $firebaseAdmin->setCustomClaims($uid, $permsArray);
            }

            if ($isBecomingInactive) {
                $firebaseAdmin->setUserDisabled($uid, true);
                $firebaseAdmin->revokeRefreshTokens($uid);
            }
        } catch (Throwable $e) {
            error_log('Firebase account/claim sync failed: ' . $e->getMessage());
            sendJson(502, [
                'ok' => false,
                'error' => 'Failed to sync Firebase account state: ' . $e->getMessage(),
            ]);
        }

        $setParts = [];
        $params = [':firebase_uid' => $uid];
        foreach ($fields as $col => $val) {
            $setParts[] = "{$col} = :{$col}";
            $params[':' . $col] = $val;
        }

        try {
            $sql = 'UPDATE users SET ' . implode(', ', $setParts) . ' WHERE firebase_uid = :firebase_uid';
            $stmt = $pdo->prepare($sql);
            $stmt->execute($params);
            sendJson(200, ['ok' => true, 'user' => getUserByFirebaseUid($pdo, $uid)]);
        } catch (PDOException $e) {
            if (($e->errorInfo[1] ?? null) === 1062) {
                sendJson(409, ['ok' => false, 'error' => 'User with that Firebase UID or email already exists']);
            }
            throw $e;
        }
    }

    sendJson(405, ['ok' => false, 'error' => 'Method not allowed']);
}

sendJson(404, ['ok' => false, 'error' => 'Not found']);
