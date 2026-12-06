<?php
// Fixtures for shared cryptography rules in PHP (coverage wave 3).

// ruleid: aise.generic.crypto.hardcoded-key
$HMAC_KEY = 'placeholder-hmac-key-for-fixture';

function sign_payload(string $body): string
{
    global $HMAC_KEY;
    // ruleid: aise.generic.crypto.hardcoded-key
    return hash_hmac('sha256', $body, 'inline-hmac-secret-key');
}

// ok: aise.generic.crypto.hardcoded-key
function sign_env(string $body): string
{
    return hash_hmac('sha256', $body, getenv('HMAC_KEY') ?: '');
}

function encrypt_fixed_iv(string $data, string $key): string
{
    // ruleid: aise.generic.crypto.static-iv
    return openssl_encrypt($data, 'AES-256-CBC', $key, 0, 'fixed-iv-sixteen');
}

function encrypt_random_iv(string $data, string $key): string
{
    // ok: aise.generic.crypto.static-iv
    return openssl_encrypt($data, 'AES-256-CBC', $key, 0, random_bytes(16));
}

function legacy_des(string $data, string $key): string
{
    // ruleid: aise.generic.crypto.weak-cipher
    return openssl_encrypt($data, 'DES-ECB', $key, OPENSSL_RAW_DATA);
}

function aes_gcm(string $data, string $key): string
{
    // ok: aise.generic.crypto.weak-cipher
    return openssl_encrypt($data, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, random_bytes(12));
}

function etag(string $body): string
{
    // ruleid: aise.generic.crypto.weak-hash
    return md5($body);
}

function cache_key(string $url): string
{
    // ok: aise.generic.crypto.weak-hash
    return hash('sha256', $url);
}

function reset_code(): int
{
    // ruleid: aise.generic.crypto.weak-random
    $reset_code = rand(100000, 999999);
    return $reset_code;
}

function reset_code_secure(): string
{
    // ok: aise.generic.crypto.weak-random
    return bin2hex(random_bytes(16));
}

function weak_rsa(): void
{
    // ruleid: aise.generic.crypto.short-key
    openssl_pkey_new(['private_key_bits' => 512, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
}

function strong_rsa(): void
{
    // ok: aise.generic.crypto.short-key
    openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
}