<?php
declare(strict_types=1);

requireAllowedRole($claims, ['owner', 'admin']);

function parseLocationInput(array $input, bool $isCreate): array
{
    $errors = [];
    $fields = [];

    if ($isCreate || array_key_exists('code', $input)) {
        $code = strtoupper(trim((string) ($input['code'] ?? '')));
        if ($code === '') {
            $errors['code'] = 'Code is required';
        } elseif (!preg_match('/^[A-Z0-9_-]{1,12}$/', $code)) {
            $errors['code'] = 'Code must be 1-12 letters, numbers, hyphens, or underscores';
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

function getLocationByCode(PDO $pdo, string $code): ?array
{
    $stmt = $pdo->prepare(
        "SELECT l.id,
                l.code,
                l.loc_name   AS name,
                l.address_line1, l.address_line2, l.postcode, l.city,
                l.loc_state  AS state,
                l.phone,
                COUNT(CASE WHEN u.user_status = 'active' THEN 1 END) AS users,
                l.loc_status AS status
         FROM locations l
         LEFT JOIN users u ON u.home_location = l.code
         WHERE l.code = :code
         GROUP BY l.id,
                  l.code,
                  l.loc_name,
                  l.address_line1, l.address_line2, l.postcode, l.city,
                  l.loc_state,
                  l.phone,
                  l.loc_status
         LIMIT 1"
    );
    $stmt->execute([':code' => strtoupper($code)]);
    $row = $stmt->fetch(PDO::FETCH_ASSOC);
    return $row === false ? null : $row;
}

$pdo = getDb();

if ($path === '/locations') {
    if ($method === 'GET') {
        $stmt = $pdo->query(
            "SELECT l.id,
                    l.code,
                    l.loc_name   AS name,
                    l.address_line1, l.address_line2, l.postcode, l.city,
                    l.loc_state  AS state,
                    l.phone,
                    COUNT(CASE WHEN u.user_status = 'active' THEN 1 END) AS users,
                    l.loc_status AS status
             FROM locations l
             LEFT JOIN users u ON u.home_location = l.code
             GROUP BY l.id,
                      l.code,
                      l.loc_name,
                      l.address_line1, l.address_line2, l.postcode, l.city,
                      l.loc_state,
                      l.phone,
                      l.loc_status
             ORDER BY l.id ASC"
        );
        sendJson(200, ['ok' => true, 'locations' => $stmt->fetchAll(PDO::FETCH_ASSOC)]);
    }

    if ($method === 'POST') {
        $fields = parseLocationInput(readJsonBody(), true);
        $columns = array_keys($fields);
        $placeholders = array_map(static fn(string $col): string => ':' . $col, $columns);
        $params = [];
        foreach ($fields as $col => $val) {
            $params[':' . $col] = $val;
        }

        try {
            $sql = sprintf(
                'INSERT INTO locations (%s) VALUES (%s)',
                implode(', ', $columns),
                implode(', ', $placeholders)
            );
            $stmt = $pdo->prepare($sql);
            $stmt->execute($params);
            sendJson(201, ['ok' => true, 'location' => getLocationByCode($pdo, $fields['code'])]);
        } catch (PDOException $e) {
            if (($e->errorInfo[1] ?? null) === 1062) {
                sendJson(409, ['ok' => false, 'error' => 'Location code already exists']);
            }
            throw $e;
        }
    }

    sendJson(405, ['ok' => false, 'error' => 'Method not allowed']);
}

if (preg_match('#^/locations/([A-Za-z0-9_-]{1,12})$#', $path, $matches)) {
    $code = strtoupper($matches[1]);

    if ($method === 'GET') {
        $location = getLocationByCode($pdo, $code);
        if ($location === null) {
            sendJson(404, ['ok' => false, 'error' => 'Location not found']);
        }
        sendJson(200, ['ok' => true, 'location' => $location]);
    }

    if ($method === 'PUT' || $method === 'PATCH') {
        $existing = getLocationByCode($pdo, $code);
        if ($existing === null) {
            sendJson(404, ['ok' => false, 'error' => 'Location not found']);
        }

        $fields = parseLocationInput(readJsonBody(), false);
        if ($fields === []) {
            sendJson(400, ['ok' => false, 'error' => 'No fields to update']);
        }

        $setParts = [];
        $params = [':id' => (int) $existing['id']];
        foreach ($fields as $col => $val) {
            $setParts[] = "{$col} = :{$col}";
            $params[':' . $col] = $val;
        }

        try {
            $sql = 'UPDATE locations SET ' . implode(', ', $setParts) . ' WHERE id = :id';
            $stmt = $pdo->prepare($sql);
            $stmt->execute($params);
            $updatedCode = $fields['code'] ?? $code;
            sendJson(200, ['ok' => true, 'location' => getLocationByCode($pdo, $updatedCode)]);
        } catch (PDOException $e) {
            if (($e->errorInfo[1] ?? null) === 1062) {
                sendJson(409, ['ok' => false, 'error' => 'Location code already exists']);
            }
            throw $e;
        }
    }

    sendJson(405, ['ok' => false, 'error' => 'Method not allowed']);
}

sendJson(404, ['ok' => false, 'error' => 'Not found']);
