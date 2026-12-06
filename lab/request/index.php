<?php
// lab/request/index.php — same sink, but read from request and cookie too.
// It is the target for --where post and --where cookie.
if (getenv('LAB_MODE') !== 'true') { http_response_code(403); exit('Lab only'); }
session_start();
$path = $_REQUEST['page'] ?? $_COOKIE['page'] ?? '';
if ($path !== '') {
    include($path);
} else {
    echo "PHP " . phpversion() . " | page via request or cookie";
}
