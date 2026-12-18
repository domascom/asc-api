<?php
declare(strict_types=1);

namespace App\Auth;

use RuntimeException;

final class FirebaseAdmin
{
    private const TOKEN_URL = 'https://oauth2.googleapis.com/token';
    private const IDENTITY_TOOLKIT_BASE = 'https://identitytoolkit.googleapis.com/v1/projects';
    private const SCOPE = 'https://www.googleapis.com/auth/identitytoolkit';

    private string $projectId;
    private string $clientEmail;
    private string $privateKey;
    private string $cacheFile;

    public function __construct(
        string $serviceAccountPath = '/var/www/api/config/firebase-service-account.json',
        string $cacheFile = '/tmp/firebase_admin_oauth_token.json'
    ) {
        if (!is_file($serviceAccountPath) || !is_readable($serviceAccountPath)) {
            throw new RuntimeException('Firebase service account file is missing or unreadable.');
        }

        $raw = file_get_contents($serviceAccountPath);
        $data = is_string($raw) ? json_decode($raw, true) : null;

        if (!is_array($data)) {
            throw new RuntimeException('Invalid Firebase service account JSON.');
        }

        $this->projectId = (string) ($data['project_id'] ?? '');
        $this->clientEmail = (string) ($data['client_email'] ?? '');
        $this->privateKey = (string) ($data['private_key'] ?? '');
        $this->cacheFile = $cacheFile;

        if ($this->projectId === '' || $this->clientEmail === '' || $this->privateKey === '') {
            throw new RuntimeException('Service account JSON missing project_id, client_email, or private_key.');
        }
    }

    private static function base64UrlEncode(string $data): string
    {
        return rtrim(strtr(base64_encode($data), '+/', '-_'), '=');
    }

    private function buildSignedJwtAssertion(): string
    {
        $now = time();
        $header = ['alg' => 'RS256', 'typ' => 'JWT'];
        $payload = [
            'iss' => $this->clientEmail,
            'sub' => $this->clientEmail,
            'aud' => self::TOKEN_URL,
            'scope' => self::SCOPE,
            'iat' => $now,
            'exp' => $now + 3600,
        ];

        $encodedHeader = self::base64UrlEncode(json_encode($header, JSON_UNESCAPED_SLASHES) ?: '{}');
        $encodedPayload = self::base64UrlEncode(json_encode($payload, JSON_UNESCAPED_SLASHES) ?: '{}');
        $signingInput = $encodedHeader . '.' . $encodedPayload;

        $keyResource = openssl_pkey_get_private($this->privateKey);
        if ($keyResource === false) {
            throw new RuntimeException('Failed to parse service account private key: ' . openssl_error_string());
        }

        $signature = '';
        $ok = openssl_sign($signingInput, $signature, $keyResource, OPENSSL_ALGO_SHA256);
        if (!$ok) {
            throw new RuntimeException('Failed to sign JWT assertion: ' . openssl_error_string());
        }

        return $signingInput . '.' . self::base64UrlEncode($signature);
    }

    private function getAccessToken(): string
    {
        if (is_file($this->cacheFile)) {
            $cachedRaw = file_get_contents($this->cacheFile);
            $cached = is_string($cachedRaw) ? json_decode($cachedRaw, true) : null;
            if (
                is_array($cached)
                && isset($cached['access_token'], $cached['expires_at'])
                && time() < ((int) $cached['expires_at'] - 60)
            ) {
                return (string) $cached['access_token'];
            }
        }

        $assertion = $this->buildSignedJwtAssertion();
        $postFields = http_build_query([
            'grant_type' => 'urn:ietf:params:oauth:grant-type:jwt-bearer',
            'assertion' => $assertion,
        ]);

        $ch = curl_init(self::TOKEN_URL);
        curl_setopt_array($ch, [
            CURLOPT_POST => true,
            CURLOPT_POSTFIELDS => $postFields,
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_HTTPHEADER => ['Content-Type: application/x-www-form-urlencoded'],
            CURLOPT_TIMEOUT => 15,
        ]);

        $response = curl_exec($ch);
        $status = (int) curl_getinfo($ch, CURLINFO_HTTP_CODE);
        $curlErr = curl_error($ch);
        curl_close($ch);

        if ($response === false || $curlErr !== '') {
            throw new RuntimeException('OAuth token request failed: ' . $curlErr);
        }

        $decoded = json_decode($response, true);
        if ($status < 200 || $status >= 300 || !is_array($decoded) || empty($decoded['access_token'])) {
            $msg = is_array($decoded) ? ($decoded['error_description'] ?? $decoded['error'] ?? $response) : $response;
            throw new RuntimeException('Google OAuth token error (' . $status . '): ' . (string) $msg);
        }

        $expiresIn = (int) ($decoded['expires_in'] ?? 3600);
        $cachePayload = [
            'access_token' => (string) $decoded['access_token'],
            'expires_at' => time() + $expiresIn,
        ];
        @file_put_contents($this->cacheFile, json_encode($cachePayload), LOCK_EX);
        @chmod($this->cacheFile, 0600);

        return (string) $decoded['access_token'];
    }

    private function requestIdentityToolkit(string $endpoint, array $body): array
    {
        $token = $this->getAccessToken();
        $url = self::IDENTITY_TOOLKIT_BASE . '/' . rawurlencode($this->projectId) . '/' . ltrim($endpoint, '/');

        $ch = curl_init($url);
        curl_setopt_array($ch, [
            CURLOPT_POST => true,
            CURLOPT_POSTFIELDS => json_encode($body, JSON_UNESCAPED_SLASHES),
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_HTTPHEADER => [
                'Authorization: Bearer ' . $token,
                'Content-Type: application/json',
            ],
            CURLOPT_TIMEOUT => 15,
        ]);

        $response = curl_exec($ch);
        $status = (int) curl_getinfo($ch, CURLINFO_HTTP_CODE);
        $curlErr = curl_error($ch);
        curl_close($ch);

        if ($response === false || $curlErr !== '') {
            throw new RuntimeException('Firebase Admin request failed: ' . $curlErr);
        }

        $decoded = json_decode($response, true);
        if ($status < 200 || $status >= 300 || !is_array($decoded)) {
            $msg = is_array($decoded)
                ? ($decoded['error']['message'] ?? $response)
                : $response;
            throw new RuntimeException('Firebase Auth API error (' . $status . '): ' . (string) $msg);
        }

        return $decoded;
    }

    public function createUser(string $email, string $password, string $displayName = ''): string
    {
        $payload = [
            'email' => $email,
            'password' => $password,
            'emailVerified' => false,
        ];
        if ($displayName !== '') {
            $payload['displayName'] = $displayName;
        }

        $res = $this->requestIdentityToolkit('accounts', $payload);
        $uid = (string) ($res['localId'] ?? '');
        if ($uid === '') {
            throw new RuntimeException('Firebase accounts create did not return localId.');
        }

        return $uid;
    }

    public function setCustomClaims(string $uid, array $claims): void
    {
        $this->requestIdentityToolkit('accounts:update', [
            'localId' => $uid,
            'customAttributes' => json_encode($claims, JSON_UNESCAPED_SLASHES),
        ]);
    }

    public function deleteUser(string $uid): void
    {
        $this->requestIdentityToolkit('accounts:delete', [
            'localId' => $uid,
        ]);
    }

    public function setUserDisabled(string $uid, bool $disabled): void
    {
        $this->requestIdentityToolkit('accounts:update', [
            'localId' => $uid,
            'disableUser' => $disabled,
        ]);
    }

    public function revokeRefreshTokens(string $uid): void
    {
        $this->requestIdentityToolkit('accounts:update', [
            'localId' => $uid,
            'validSince' => time(),
        ]);
    }
}
