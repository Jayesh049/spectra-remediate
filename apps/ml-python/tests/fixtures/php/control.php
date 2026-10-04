<?php
function branches($a, $b) {
    if ($a) {
        one();
    } elseif ($b) {
        two();
    } else {
        three();
    }
    if ($a):
        four();
    endif;
    return $a;
}

function loops($items) {
    foreach ($items as $item) {
        while (true) {
            if ($item) {
                break 2;
            }
            continue;
        }
    }
    for ($i = 0; $i < 3; $i++) {
        use_it($i);
    }
}

function sw($x) {
    switch ($x) {
        case 1:
            a();
        case 2:
            b();
            break;
        default:
            c();
    }
}

function guarded($path) {
    try {
        read_file($path);
    } catch (Exception $e) {
        throw new RuntimeException("bad", 0, $e);
    } finally {
        close_file($path);
    }
    goto done;
    skipped();
    done:
    return true;
}

$handler = function ($x) {
    return $x + 1;
};
$short = fn($y) => $y * 2;
