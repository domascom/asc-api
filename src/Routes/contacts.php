<?php
declare(strict_types=1);

$uid = (string) ($claims['sub'] ?? $claims['user_id'] ?? '');
if ($uid === '') {
    sendJson(401, ['ok' => false, 'error' => 'Unauthorized']);
}

$isAdminOrManager = hasAnyClaim($claims, ['admin', 'manager']);
$isAuditor        = hasClaim($claims, 'auditor');
$isSales          = hasClaim($claims, 'sales');
$isProcurement    = hasClaim($claims, 'procurement');
$isAccounting     = hasClaim($claims, 'accounting');

$canRead             = $isAdminOrManager || $isAuditor || $isSales || $isProcurement || $isAccounting;
$canManageCustomer   = $isAdminOrManager || $isSales;
$canManageSupplier   = $isAdminOrManager || $isProcurement;
$canToggleStatus     = $isAdminOrManager;
$canEditTaxBilling   = $isAdminOrManager || $isAccounting;
$canEditBank         = $isAdminOrManager || $isAccounting;
$accountingOnly      = $isAccounting && !$isAdminOrManager && !$isSales && !$isProcurement;
$readOnly            = $isAuditor && !$isAdminOrManager && !$isSales && !$isProcurement && !$isAccounting;

if (!$canRead) {
    sendJson(403, ['ok' => false, 'error' => 'Forbidden']);
}

$pdo = getDb();

function getContactDetail(PDO $pdo, int $id): ?array
{
    $stmt = $pdo->prepare('SELECT * FROM contacts WHERE id = :id LIMIT 1');
    $stmt->execute([':id' => $id]);
    $contact = $stmt->fetch(PDO::FETCH_ASSOC);
    if ($contact === false) {
        return null;
    }

    $ccpStmt = $pdo->prepare('SELECT * FROM contact_customer_profiles WHERE contact_id = :id LIMIT 1');
    $ccpStmt->execute([':id' => $id]);
    $customerProfile = $ccpStmt->fetch(PDO::FETCH_ASSOC) ?: null;

    $cspStmt = $pdo->prepare('SELECT * FROM contact_supplier_profiles WHERE contact_id = :id LIMIT 1');
    $cspStmt->execute([':id' => $id]);
    $supplierProfile = $cspStmt->fetch(PDO::FETCH_ASSOC) ?: null;

    $addrStmt = $pdo->prepare(
        'SELECT * FROM contact_addresses WHERE contact_id = :id ORDER BY is_default_billing DESC, is_default_shipping DESC, id ASC'
    );
    $addrStmt->execute([':id' => $id]);

    $picStmt = $pdo->prepare(
        'SELECT * FROM contact_persons WHERE contact_id = :id ORDER BY is_primary DESC, id ASC'
    );
    $picStmt->execute([':id' => $id]);

    $bankAccounts = [];
    if ($supplierProfile !== null) {
        $bankStmt = $pdo->prepare(
            'SELECT * FROM contact_supplier_bank_accounts WHERE contact_id = :id ORDER BY is_active DESC, is_primary DESC, id DESC'
        );
        $bankStmt->execute([':id' => $id]);
        $bankAccounts = $bankStmt->fetchAll(PDO::FETCH_ASSOC);
    }

    $contact['id'] = (int) $contact['id'];
    $contact['is_tin_verified'] = (int) $contact['is_tin_verified'] === 1;
    $contact['roles'] = [
        'customer' => $customerProfile !== null && (int) $customerProfile['is_active'] === 1,
        'supplier' => $supplierProfile !== null && (int) $supplierProfile['is_active'] === 1,
    ];
    $contact['customer_profile'] = $customerProfile;
    $contact['supplier_profile'] = $supplierProfile;
    $contact['addresses'] = $addrStmt->fetchAll(PDO::FETCH_ASSOC);
    $contact['persons'] = $picStmt->fetchAll(PDO::FETCH_ASSOC);
    $contact['supplier_bank_accounts'] = $bankAccounts;

    return $contact;
}

function insertContactAddress(PDO $pdo, int $contactId, array $a): void
{
    $line1 = cleanNullableText($a['address_line1'] ?? null, 200);
    if ($line1 === null) {
        return;
    }

    $defBill = !empty($a['is_default_billing']) ? 1 : 0;
    $defShip = !empty($a['is_default_shipping']) ? 1 : 0;

    if ($defBill) {
        $pdo->prepare('UPDATE contact_addresses SET is_default_billing = 0 WHERE contact_id = :cid')->execute([':cid' => $contactId]);
    }
    if ($defShip) {
        $pdo->prepare('UPDATE contact_addresses SET is_default_shipping = 0 WHERE contact_id = :cid')->execute([':cid' => $contactId]);
    }

    $type = in_array($a['address_type'] ?? 'billing', ['billing', 'shipping', 'both', 'other'], true)
        ? $a['address_type']
        : 'billing';

    $pdo->prepare(
        'INSERT INTO contact_addresses (
            contact_id, address_type, label, address_line1, address_line2,
            postcode, city, state, state_code, country_code,
            is_default_billing, is_default_shipping, is_active
        ) VALUES (
            :cid, :type, :label, :l1, :l2, :postcode, :city, :state, :state_code, :country,
            :def_bill, :def_ship, 1
        )'
    )->execute([
        ':cid'        => $contactId,
        ':type'       => $type,
        ':label'      => cleanNullableText($a['label'] ?? null, 80),
        ':l1'         => $line1,
        ':l2'         => cleanNullableText($a['address_line2'] ?? null, 200),
        ':postcode'   => cleanNullableText($a['postcode'] ?? null, 20),
        ':city'       => cleanNullableText($a['city'] ?? null, 100),
        ':state'      => cleanNullableText($a['state'] ?? null, 100),
        ':state_code' => cleanNullableText($a['state_code'] ?? null, 16),
        ':country'    => strtoupper(cleanNullableText($a['country_code'] ?? 'MYS', 3) ?? 'MYS'),
        ':def_bill'   => $defBill,
        ':def_ship'   => $defShip,
    ]);
}

function insertContactPerson(PDO $pdo, int $contactId, array $p): void
{
    $name = cleanNullableText($p['full_name'] ?? null, 120);
    if ($name === null) {
        return;
    }

    $isPrimary = !empty($p['is_primary']) ? 1 : 0;
    if ($isPrimary) {
        $pdo->prepare('UPDATE contact_persons SET is_primary = 0 WHERE contact_id = :cid')->execute([':cid' => $contactId]);
    }

    $pdo->prepare(
        'INSERT INTO contact_persons (
            contact_id, full_name, role_title, email, phone, is_primary, is_active
        ) VALUES (:cid, :name, :role_title, :email, :phone, :primary, 1)'
    )->execute([
        ':cid'        => $contactId,
        ':name'       => $name,
        ':role_title' => cleanNullableText($p['role_title'] ?? null, 80),
        ':email'      => cleanNullableText($p['email'] ?? null, 190),
        ':phone'      => cleanDigitsPhone($p['phone'] ?? null),
        ':primary'    => $isPrimary,
    ]);
}

if ($path === '/contacts') {
    if ($method === 'GET') {
        $q      = cleanNullableText($_GET['q'] ?? null, 160);
        $role   = $_GET['role'] ?? null;
        $status = $_GET['status'] ?? null;
        $kind   = $_GET['kind'] ?? null;

        $where = [];
        $params = [];

        if ($status === 'active' || $status === 'inactive') {
            $where[] = 'c.status = :status';
            $params[':status'] = $status;
        }
        if ($kind === 'organization' || $kind === 'individual') {
            $where[] = 'c.kind = :kind';
            $params[':kind'] = $kind;
        }
        if ($q !== null) {
            $where[] = '(c.contact_code LIKE :q OR c.display_name LIKE :q OR c.legal_name LIKE :q OR c.tin LIKE :q OR c.id_number LIKE :q)';
            $params[':q'] = '%' . $q . '%';
        }

        if ($role === 'customer') {
            $where[] = 'ccp.contact_id IS NOT NULL AND ccp.is_active = 1';
        } elseif ($role === 'supplier') {
            $where[] = 'csp.contact_id IS NOT NULL AND csp.is_active = 1';
        } elseif ($role === 'both') {
            $where[] = '(ccp.contact_id IS NOT NULL AND ccp.is_active = 1) AND (csp.contact_id IS NOT NULL AND csp.is_active = 1)';
        } elseif (!$readOnly && !$accountingOnly) {
            if ($canManageCustomer && !$canManageSupplier) {
                $where[] = '(ccp.contact_id IS NOT NULL OR (ccp.contact_id IS NULL AND csp.contact_id IS NULL))';
            } elseif ($canManageSupplier && !$canManageCustomer) {
                $where[] = '(csp.contact_id IS NOT NULL OR (ccp.contact_id IS NULL AND csp.contact_id IS NULL))';
            }
        }

        $sql = 'SELECT c.id, c.contact_code, c.kind, c.display_name, c.legal_name,
                       c.tin, c.is_tin_verified, c.id_type, c.id_number, c.sst_number,
                       c.msic_code, c.email, c.phone, c.primary_location, c.status,
                       CASE WHEN ccp.contact_id IS NOT NULL AND ccp.is_active = 1 THEN 1 ELSE 0 END AS is_customer,
                       CASE WHEN csp.contact_id IS NOT NULL AND csp.is_active = 1 THEN 1 ELSE 0 END AS is_supplier,
                       ccp.payment_terms_days AS customer_terms_days,
                       ccp.credit_limit AS customer_credit_limit,
                       csp.payment_terms_days AS supplier_terms_days
                FROM contacts c
                LEFT JOIN contact_customer_profiles ccp ON ccp.contact_id = c.id
                LEFT JOIN contact_supplier_profiles csp ON csp.contact_id = c.id';

        if ($where !== []) {
            $sql .= ' WHERE ' . implode(' AND ', $where);
        }
        $sql .= ' ORDER BY c.id DESC LIMIT 200';

        $stmt = $pdo->prepare($sql);
        $stmt->execute($params);
        $contacts = array_map(static function (array $r): array {
            $isCustomer = (int) $r['is_customer'] === 1;
            $isSupplier = (int) $r['is_supplier'] === 1;
            unset($r['is_customer'], $r['is_supplier']);
            $r['id'] = (int) $r['id'];
            $r['is_tin_verified'] = (int) $r['is_tin_verified'] === 1;
            $r['roles'] = ['customer' => $isCustomer, 'supplier' => $isSupplier];
            return $r;
        }, $stmt->fetchAll(PDO::FETCH_ASSOC));

        sendJson(200, ['ok' => true, 'contacts' => $contacts]);
    }

    if ($method === 'POST') {
        $body = readJsonBody();
        $wantCustomer = !empty($body['customer_profile']) && is_array($body['customer_profile']);
        $wantSupplier = !empty($body['supplier_profile']) && is_array($body['supplier_profile']);

        if (!$wantCustomer && !$wantSupplier) {
            sendJson(422, ['ok' => false, 'error' => 'At least one profile (customer_profile or supplier_profile) is required']);
        }
        if ($wantCustomer && !$canManageCustomer) {
            sendJson(403, ['ok' => false, 'error' => 'Missing customer management permission']);
        }
        if ($wantSupplier && !$canManageSupplier) {
            sendJson(403, ['ok' => false, 'error' => 'Missing supplier management permission']);
        }

        $displayName = cleanNullableText($body['display_name'] ?? null, 160);
        if ($displayName === null) {
            sendJson(422, ['ok' => false, 'error' => 'Validation failed', 'fields' => ['display_name' => 'display_name is required']]);
        }

        $kind = in_array($body['kind'] ?? 'organization', ['organization', 'individual'], true)
            ? $body['kind']
            : 'organization';

        $pdo->beginTransaction();
        try {
            $nextNum = (int) $pdo->query('SELECT COALESCE(MAX(id), 0) + 1 FROM contacts FOR UPDATE')->fetchColumn();
            $contactCode = sprintf('C-%04d', $nextNum);

            $pdo->prepare(
                'INSERT INTO contacts (
                    contact_code, kind, display_name, legal_name,
                    tin, is_tin_verified, tin_verified_at, id_type, id_number, sst_number,
                    msic_code, msic_description, email, phone, primary_location,
                    status, notes, created_by_uid, updated_by_uid
                ) VALUES (
                    :code, :kind, :display_name, :legal_name,
                    :tin, 0, NULL, :id_type, :id_number, :sst_number,
                    :msic_code, :msic_description, :email, :phone, :primary_location,
                    \'active\', :notes, :uid, :uid
                )'
            )->execute([
                ':code'             => $contactCode,
                ':kind'             => $kind,
                ':display_name'     => $displayName,
                ':legal_name'       => cleanNullableText($body['legal_name'] ?? null, 160),
                ':tin'              => cleanNullableText($body['tin'] ?? null, 32),
                ':id_type'          => cleanNullableText($body['id_type'] ?? null, 16),
                ':id_number'        => cleanNullableText($body['id_number'] ?? null, 64),
                ':sst_number'       => cleanNullableText($body['sst_number'] ?? null, 128),
                ':msic_code'        => cleanNullableText($body['msic_code'] ?? null, 16),
                ':msic_description' => cleanNullableText($body['msic_description'] ?? null, 160),
                ':email'            => cleanNullableText($body['email'] ?? null, 190),
                ':phone'            => cleanDigitsPhone($body['phone'] ?? null),
                ':primary_location' => cleanNullableText($body['primary_location'] ?? null, 16),
                ':notes'            => cleanNullableText($body['notes'] ?? null, 2000),
                ':uid'              => $uid,
            ]);

            $contactId = (int) $pdo->lastInsertId();

            if ($wantCustomer) {
                $cp = $body['customer_profile'];
                $pdo->prepare(
                    'INSERT INTO contact_customer_profiles (
                        contact_id, payment_terms_days, credit_limit, currency,
                        receivable_account_code, is_active, updated_by_uid
                    ) VALUES (:cid, :terms, :limit, :curr, :acct, 1, :uid)'
                )->execute([
                    ':cid'   => $contactId,
                    ':terms' => max(0, (int) ($cp['payment_terms_days'] ?? 0)),
                    ':limit' => number_format((float) ($cp['credit_limit'] ?? 0), 2, '.', ''),
                    ':curr'  => strtoupper(cleanNullableText($cp['currency'] ?? 'MYR', 3) ?? 'MYR'),
                    ':acct'  => cleanNullableText($cp['receivable_account_code'] ?? null, 32),
                    ':uid'   => $uid,
                ]);
            }

            if ($wantSupplier) {
                $sp = $body['supplier_profile'];
                $pdo->prepare(
                    'INSERT INTO contact_supplier_profiles (
                        contact_id, payment_terms_days, currency,
                        payable_account_code, is_active, updated_by_uid
                    ) VALUES (:cid, :terms, :curr, :acct, 1, :uid)'
                )->execute([
                    ':cid'   => $contactId,
                    ':terms' => max(0, (int) ($sp['payment_terms_days'] ?? 0)),
                    ':curr'  => strtoupper(cleanNullableText($sp['currency'] ?? 'MYR', 3) ?? 'MYR'),
                    ':acct'  => cleanNullableText($sp['payable_account_code'] ?? null, 32),
                    ':uid'   => $uid,
                ]);
            }

            if (!empty($body['address']) && is_array($body['address'])) {
                insertContactAddress($pdo, $contactId, $body['address']);
            }
            if (!empty($body['person']) && is_array($body['person'])) {
                insertContactPerson($pdo, $contactId, $body['person']);
            }

            $pdo->commit();
            sendJson(201, ['ok' => true, 'contact' => getContactDetail($pdo, $contactId)]);
        } catch (Throwable $e) {
            $pdo->rollBack();
            throw $e;
        }
    }

    sendJson(405, ['ok' => false, 'error' => 'Method not allowed']);
}

if (preg_match('#^/contacts/(\d+)$#', $path, $m)) {
    $id = (int) $m[1];

    if ($method === 'GET') {
        $contact = getContactDetail($pdo, $id);
        if ($contact === null) {
            sendJson(404, ['ok' => false, 'error' => 'Contact not found']);
        }
        sendJson(200, ['ok' => true, 'contact' => $contact]);
    }

    if ($method === 'PUT' || $method === 'PATCH') {
        if ($readOnly) {
            sendJson(403, ['ok' => false, 'error' => 'Auditor role is read-only']);
        }

        $existing = getContactDetail($pdo, $id);
        if ($existing === null) {
            sendJson(404, ['ok' => false, 'error' => 'Contact not found']);
        }

        $body = readJsonBody();
        $hasCustomer = $existing['customer_profile'] !== null;
        $hasSupplier = $existing['supplier_profile'] !== null;

        if ($accountingOnly) {
            foreach (['display_name', 'legal_name', 'kind', 'email', 'phone', 'primary_location', 'status', 'notes', 'customer_profile', 'supplier_profile'] as $field) {
                if (array_key_exists($field, $body)) {
                    sendJson(403, ['ok' => false, 'error' => "Accounting role cannot modify {$field}"]);
                }
            }
        } else {
            if ($hasCustomer && !$canManageCustomer) {
                sendJson(403, ['ok' => false, 'error' => 'Missing customer management permission']);
            }
            if ($hasSupplier && !$canManageSupplier) {
                sendJson(403, ['ok' => false, 'error' => 'Missing supplier management permission']);
            }
            if (array_key_exists('status', $body) && !$canToggleStatus) {
                sendJson(403, ['ok' => false, 'error' => 'Only admin or manager can change contact status']);
            }
        }

        $pdo->beginTransaction();
        try {
            $setParts = [];
            $params = [':id' => $id, ':uid' => $uid];

            foreach (['tin' => 32, 'id_type' => 16, 'id_number' => 64, 'sst_number' => 128, 'msic_code' => 16, 'msic_description' => 160] as $col => $maxLen) {
                if (array_key_exists($col, $body)) {
                    $setParts[] = "{$col} = :{$col}";
                    $params[":{$col}"] = cleanNullableText($body[$col], $maxLen);
                }
            }

            if (array_key_exists('is_tin_verified', $body) && $canEditTaxBilling) {
                $verified = !empty($body['is_tin_verified']) ? 1 : 0;
                $setParts[] = 'is_tin_verified = :verified';
                $setParts[] = 'tin_verified_at = ' . ($verified ? 'NOW()' : 'NULL');
                $params[':verified'] = $verified;
            }

            if (!$accountingOnly) {
                foreach (['display_name' => 160, 'legal_name' => 160, 'email' => 190, 'primary_location' => 16, 'notes' => 2000] as $col => $maxLen) {
                    if (array_key_exists($col, $body)) {
                        $setParts[] = "{$col} = :{$col}";
                        $params[":{$col}"] = cleanNullableText($body[$col], $maxLen);
                    }
                }
                if (array_key_exists('phone', $body)) {
                    $setParts[] = 'phone = :phone';
                    $params[':phone'] = cleanDigitsPhone($body['phone']);
                }
                if (array_key_exists('kind', $body) && in_array($body['kind'], ['organization', 'individual'], true)) {
                    $setParts[] = 'kind = :kind';
                    $params[':kind'] = $body['kind'];
                }
                if (array_key_exists('status', $body) && in_array($body['status'], ['active', 'inactive'], true)) {
                    $setParts[] = 'status = :status';
                    $params[':status'] = $body['status'];
                }
            }

            if ($setParts !== []) {
                $setParts[] = 'updated_by_uid = :uid';
                $pdo->prepare('UPDATE contacts SET ' . implode(', ', $setParts) . ' WHERE id = :id')->execute($params);
            }

            $pdo->commit();
            sendJson(200, ['ok' => true, 'contact' => getContactDetail($pdo, $id)]);
        } catch (Throwable $e) {
            $pdo->rollBack();
            throw $e;
        }
    }

    sendJson(405, ['ok' => false, 'error' => 'Method not allowed']);
}

if (preg_match('#^/contacts/(\d+)/(addresses|persons|bank-accounts)$#', $path, $m)) {
    $contactId = (int) $m[1];
    $sub = $m[2];

    if ($method !== 'POST') {
        sendJson(405, ['ok' => false, 'error' => 'Method not allowed']);
    }

    $body = readJsonBody();

    if ($sub === 'addresses') {
        if ($readOnly) {
            sendJson(403, ['ok' => false, 'error' => 'Auditor role is read-only']);
        }
        if ($accountingOnly && (($body['address_type'] ?? 'billing') === 'shipping')) {
            sendJson(403, ['ok' => false, 'error' => 'Accounting role cannot add shipping addresses']);
        }
        $pdo->beginTransaction();
        try {
            insertContactAddress($pdo, $contactId, $body);
            $pdo->commit();
            sendJson(201, ['ok' => true, 'contact' => getContactDetail($pdo, $contactId)]);
        } catch (Throwable $e) {
            $pdo->rollBack();
            throw $e;
        }
    }

    if ($sub === 'persons') {
        if ($readOnly || $accountingOnly) {
            sendJson(403, ['ok' => false, 'error' => 'Forbidden']);
        }
        $pdo->beginTransaction();
        try {
            insertContactPerson($pdo, $contactId, $body);
            $pdo->commit();
            sendJson(201, ['ok' => true, 'contact' => getContactDetail($pdo, $contactId)]);
        } catch (Throwable $e) {
            $pdo->rollBack();
            throw $e;
        }
    }

    if ($sub === 'bank-accounts') {
        if (!$canEditBank) {
            sendJson(403, ['ok' => false, 'error' => 'Only admin, manager, or accounting can manage supplier bank accounts']);
        }
        $bankName = cleanNullableText($body['bank_name'] ?? null, 120);
        $holder   = cleanNullableText($body['account_holder_name'] ?? null, 160);
        $acctNo   = cleanNullableText($body['account_number'] ?? null, 64);
        if ($bankName === null || $holder === null || $acctNo === null) {
            sendJson(422, ['ok' => false, 'error' => 'bank_name, account_holder_name, and account_number are required']);
        }

        $isPrimary = !empty($body['is_primary']) ? 1 : 0;

        $pdo->beginTransaction();
        try {
            $chk = $pdo->prepare('SELECT 1 FROM contact_supplier_profiles WHERE contact_id = :cid LIMIT 1');
            $chk->execute([':cid' => $contactId]);
            if (!$chk->fetchColumn()) {
                $pdo->rollBack();
                sendJson(422, ['ok' => false, 'error' => 'Contact has no supplier profile']);
            }

            if ($isPrimary) {
                $pdo->prepare(
                    'UPDATE contact_supplier_bank_accounts
                     SET is_primary = 0, is_active = 0, superseded_at = NOW(), updated_by_uid = :uid
                     WHERE contact_id = :cid AND is_active = 1'
                )->execute([':cid' => $contactId, ':uid' => $uid]);
            }

            $pdo->prepare(
                'INSERT INTO contact_supplier_bank_accounts (
                    contact_id, bank_name, bank_code, account_holder_name, account_number,
                    currency, swift_bic, is_primary, is_active, notes, created_by_uid, updated_by_uid
                ) VALUES (
                    :cid, :bank_name, :bank_code, :holder, :acct,
                    :curr, :swift, :primary, 1, :notes, :uid, :uid
                )'
            )->execute([
                ':cid'       => $contactId,
                ':bank_name' => $bankName,
                ':bank_code' => cleanNullableText($body['bank_code'] ?? null, 32),
                ':holder'    => $holder,
                ':acct'      => $acctNo,
                ':curr'      => strtoupper(cleanNullableText($body['currency'] ?? 'MYR', 3) ?? 'MYR'),
                ':swift'     => cleanNullableText($body['swift_bic'] ?? null, 20),
                ':primary'   => $isPrimary,
                ':notes'     => cleanNullableText($body['notes'] ?? null, 255),
                ':uid'       => $uid,
            ]);

            $pdo->commit();
            sendJson(201, ['ok' => true, 'contact' => getContactDetail($pdo, $contactId)]);
        } catch (Throwable $e) {
            $pdo->rollBack();
            throw $e;
        }
    }
}

sendJson(404, ['ok' => false, 'error' => 'Not found']);
