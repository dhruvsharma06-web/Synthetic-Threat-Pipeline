<?php
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $body = file_get_contents('php://input', false, null, 0, 2048);
    if ($body !== false) {
        apache_note('postbody', $body);
    }
}
