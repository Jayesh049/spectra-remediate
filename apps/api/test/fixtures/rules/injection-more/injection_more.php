<?php
// Fixtures for shared injection-more rules in PHP (coverage wave 3).

use Illuminate\Http\Request;
use ZipArchive;

function search(Request $request)
{
    $term = $request->input('q');
    // ruleid: aise.generic.redos.tainted-regex
    return preg_match('/' . $term . '/i', 'haystack');
}

function login(Request $request)
{
    $user = $request->input('user');
    // ruleid: aise.generic.logi.tainted-log
    error_log("Login attempt for $user");
}

function create_user(Request $request)
{
    // ruleid: aise.generic.massassign.whole-request
    return User::create($request->all());
}

function avatar(Request $request)
{
    $file = $request->file('avatar');
    // ruleid: aise.generic.upload.client-file-name
    return $file->storeAs('uploads', $file->getClientOriginalName());
}

function unzip(string $path, string $dest)
{
    $zip = new ZipArchive();
    $zip->open($path);
    // ruleid: aise.generic.path.zip-slip
    $zip->extractTo($dest);
}