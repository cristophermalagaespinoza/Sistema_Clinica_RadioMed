<?php
// config.php
// Ajusta estos datos según tu servidor local o hosting.
declare(strict_types=1);

const DB_HOST = 'localhost';
const DB_NAME = 'radiomed_db';
const DB_USER = 'root';
const DB_PASS = '';

const APP_NAME = 'Radiomed';
const APP_SUBTITLE = 'Tamizaje preliminar radiológico y químico';
const APP_ENV = 'DEMO_ACADEMICO';

mysqli_report(MYSQLI_REPORT_ERROR | MYSQLI_REPORT_STRICT);

function db(): mysqli {
    static $conn = null;
    if ($conn === null) {
        $conn = new mysqli(DB_HOST, DB_USER, DB_PASS, DB_NAME);
        $conn->set_charset('utf8mb4');
    }
    return $conn;
}

function app_url(string $path = ''): string {
    $base = rtrim(dirname($_SERVER['SCRIPT_NAME']), '/\\');
    return $base . '/' . ltrim($path, '/');
}
