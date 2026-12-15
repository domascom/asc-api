<?php
declare(strict_types=1);

function sendJson(int $status, array $payload): never
{
    http_response_code($status);
    header('Content-Type: application/json; charset=utf-8');
    echo json_encode($payload, JSON_UNESCAPED_UNICODE);
    exit;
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
    if ($value === null || (!is_string($value) && !is_scalar($value))) {
        return null;
    }
    $trimmed = trim((string) $value);
    return $trimmed === '' ? null : mb_substr($trimmed, 0, $maxLen);
}

function cleanDigitsPhone(mixed $value): ?string
{
    if ($value === null || $value === '') {
        return null;
    }
    $digits = preg_replace('/\D+/', '', (string) $value) ?? '';
    return $digits === '' ? null : substr($digits, 0, 20);
}