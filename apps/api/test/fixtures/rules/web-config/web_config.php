<?php
// Fixtures for shared web-config rules in PHP (coverage wave 3).

use Firebase\JWT\JWT;

function fetch_remote(): string
{
    // ruleid: aise.generic.transport.cleartext-url
    return file_get_contents('http://api.example.com/data');
}

function decode_token(string $jwt): object
{
    // ruleid: aise.generic.auth.jwt-validation-disabled
    return JWT::decode($jwt, new stdClass(), ['algorithm' => 'none']);
}

function cors_bad(): void
{
    // ruleid: aise.generic.config.cors-any-origin-credentials
    header('Access-Control-Allow-Origin: *');
    header('Access-Control-Allow-Credentials: true');
}

function session_cookie(): void
{
    // ruleid: aise.generic.config.insecure-cookie
    setcookie('session_token', 'abc', 0, '/', '', false, false);
}

class VerifyCsrfToken
{
    // ruleid: aise.generic.config.csrf-disabled
    protected $except = ['*'];
}

// ruleid: aise.generic.config.error-details-exposed
ini_set('display_errors', '1');