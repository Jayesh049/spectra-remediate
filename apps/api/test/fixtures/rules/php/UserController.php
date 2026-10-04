<?php
// Fixtures for Laravel: controller parameters, $request input, route closures, raw SQL and outbound calls.

namespace App\Http\Controllers;

use GuzzleHttp\Client;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Route;

class UserController extends Controller
{
    public function search(Request $request)
    {
        $term = $request->input('term');
        // ruleid: aise.php.sqli.tainted-sql-string
        $users = DB::select("SELECT * FROM users WHERE name LIKE '%" . $term . "%'");

        // ok: aise.php.sqli.tainted-sql-string
        $same = DB::select('SELECT * FROM users WHERE name LIKE ?', ['%' . $term . '%']);

        // ruleid: aise.php.sqli.tainted-sql-string
        $sorted = DB::table('users')->orderByRaw($request->query('sort') . ' DESC')->get();

        return response()->json($users);
    }

    public function show(string $slug, int $id)
    {
        // ruleid: aise.php.sqli.tainted-sql-string
        $post = DB::select("SELECT * FROM posts WHERE slug = '{$slug}'");

        // ok: aise.php.sqli.tainted-sql-string
        $byId = DB::select("SELECT * FROM posts WHERE id = " . $id);

        return view('post', ['post' => $post]);
    }

    public function preview(Request $request)
    {
        $url = $request->input('url');
        // ruleid: aise.php.ssrf.tainted-url
        $response = Http::get($url);

        $client = new Client();
        // ruleid: aise.php.ssrf.tainted-url
        $body = $client->request('GET', $url)->getBody();

        // ok: aise.php.ssrf.tainted-url
        $avatar = Http::get('https://avatars.example.com/users/' . $url);

        $ch = curl_init();
        // ruleid: aise.php.ssrf.tainted-url
        curl_setopt($ch, CURLOPT_URL, $url);
        return $response->body();
    }
}

Route::get('/files/{name}', function ($name) {
    // ruleid: aise.php.path.tainted-path
    return response(file_get_contents(storage_path('app/') . $name));
});

Route::get('/health', function () {
    // ok: aise.php.path.tainted-path
    return response(file_get_contents(storage_path('app/health.txt')));
});
