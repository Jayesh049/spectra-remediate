<?php
// Fixtures for aise.generic.tls.verification-disabled and aise.generic.crypto.weak-password-hash in PHP.

$ch = curl_init('https://api.example.com/');
// ruleid: aise.generic.tls.verification-disabled
curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, false);
// ok: aise.generic.tls.verification-disabled
curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, true);

// ruleid: aise.generic.tls.verification-disabled
$client = new GuzzleHttp\Client(['verify' => false]);

function store_user($name, $password)
{
    // ruleid: aise.generic.crypto.weak-password-hash
    $hash = md5($password);
    // ok: aise.generic.crypto.weak-password-hash
    $safe = password_hash($password, PASSWORD_DEFAULT);
    return [$hash, $safe];
}

function cache_key($url)
{
    // ok: aise.generic.crypto.weak-password-hash
    // ruleid: aise.generic.crypto.weak-hash
    return md5($url);
}
