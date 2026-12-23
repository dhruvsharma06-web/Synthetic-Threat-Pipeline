<?php
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $body = file_get_contents('php://input', false, null, 0, 2048);
    if ($body === '') {  // PHP has already consumed a multipart form
        $body = substr(http_build_query($_POST), 0, 2048);
    }
    if ($body !== false) {
        apache_note('postbody', $body);
    }
}
