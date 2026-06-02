<?php
// auth.php
declare(strict_types=1);

function current_user(): ?array {
    return $_SESSION['user'] ?? null;
}

function is_logged(): bool {
    return !empty($_SESSION['user']);
}

function require_login(): void {
    if (!is_logged()) {
        redirect('login.php');
    }
}

function has_role(array|string $roles): bool {
    $roles = is_array($roles) ? $roles : [$roles];
    return is_logged() && in_array($_SESSION['user']['rol'], $roles, true);
}

function require_role(array|string $roles): void {
    if (!has_role($roles)) {
        http_response_code(403);
        exit('Acceso denegado. Tu perfil no tiene permisos para esta acción.');
    }
}

function menu_allowed(string $mod): bool {
    $rol = $_SESSION['user']['rol'] ?? '';
    $matrix = [
        'ADMINISTRADOR' => ['dashboard','casos','nuevo_caso','alertas','sustancias','normativas','usuarios','auditoria','info'],
        'EVALUADOR'     => ['dashboard','casos','nuevo_caso','alertas','info'],
        'ESPECIALISTA'  => ['dashboard','casos','alertas','info'],
        'AUTORIDAD'     => ['dashboard','casos','alertas','info'],
        'CONSULTOR'     => ['dashboard','info']
    ];
    return in_array($mod, $matrix[$rol] ?? [], true);
}
