<?php
session_start();
require_once __DIR__ . '/config.php';
require_once __DIR__ . '/helpers.php';
if (!empty($_SESSION['user'])) {
    audit_log('LOGOUT', 'usuarios', (int)$_SESSION['user']['id'], 'Cierre de sesión');
}
$_SESSION = [];
session_destroy();
header('Location: login.php');
exit;
