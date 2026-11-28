<?php

function esc_out($s) {
    return htmlspecialchars($s, ENT_QUOTES, 'UTF-8');
}

function id_or_die($id) {
    if (!ctype_digit($id)) {
        die('bad id');
    }
    return $id;
}

function leaky($s) {
    if ($s === '') {
        return 'x';
    }
    return $s;
}

function shell_arg($a) {
    return escapeshellarg($a);
}
