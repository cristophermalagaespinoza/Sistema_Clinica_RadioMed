<?php
// helpers.php
declare(strict_types=1);

function e(?string $value): string {
    return htmlspecialchars((string)$value, ENT_QUOTES, 'UTF-8');
}

function redirect(string $url): never {
    header('Location: ' . $url);
    exit;
}

function csrf_token(): string {
    if (empty($_SESSION['csrf_token'])) {
        $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
    }
    return $_SESSION['csrf_token'];
}

function csrf_field(): string {
    return '<input type="hidden" name="csrf_token" value="' . e(csrf_token()) . '">';
}

function verify_csrf(): void {
    $sent = $_POST['csrf_token'] ?? '';
    if (!$sent || !hash_equals($_SESSION['csrf_token'] ?? '', $sent)) {
        http_response_code(403);
        exit('Solicitud rechazada por seguridad CSRF.');
    }
}

function flash(string $type, string $message): void {
    $_SESSION['flash'][] = ['type' => $type, 'message' => $message];
}

function render_flash(): void {
    $items = $_SESSION['flash'] ?? [];
    unset($_SESSION['flash']);
    foreach ($items as $item) {
        echo '<div class="alert alert-' . e($item['type']) . '">' . e($item['message']) . '</div>';
    }
}

function post_text(string $key, int $max = 255, bool $required = true): string {
    $value = trim((string)($_POST[$key] ?? ''));
    $value = preg_replace('/\s+/', ' ', $value);
    if ($required && $value === '') {
        throw new RuntimeException("El campo {$key} es obligatorio.");
    }
    if (mb_strlen($value) > $max) {
        throw new RuntimeException("El campo {$key} supera el máximo permitido.");
    }
    // Evita entrada con etiquetas HTML. El sistema no registra código como dato clínico.
    if ($value !== strip_tags($value)) {
        throw new RuntimeException("El campo {$key} contiene caracteres no permitidos.");
    }
    return $value;
}

function post_int(string $key, int $min, int $max): int {
    $raw = $_POST[$key] ?? null;
    if (!filter_var($raw, FILTER_VALIDATE_INT)) {
        throw new RuntimeException("El campo {$key} debe ser un número entero válido.");
    }
    $value = (int)$raw;
    if ($value < $min || $value > $max) {
        throw new RuntimeException("El campo {$key} está fuera del rango permitido.");
    }
    return $value;
}

function post_float(string $key, float $min, float $max): float {
    $raw = str_replace(',', '.', (string)($_POST[$key] ?? ''));
    if (!is_numeric($raw)) {
        throw new RuntimeException("El campo {$key} debe ser numérico.");
    }
    $value = (float)$raw;
    if ($value < $min || $value > $max) {
        throw new RuntimeException("El campo {$key} está fuera del rango permitido.");
    }
    return $value;
}

function post_enum(string $key, array $allowed): string {
    $value = (string)($_POST[$key] ?? '');
    if (!in_array($value, $allowed, true)) {
        throw new RuntimeException("El campo {$key} tiene un valor no permitido.");
    }
    return $value;
}

function row_exists(string $table, int $id, string $extraWhere = ''): bool {
    $sql = "SELECT id FROM {$table} WHERE id = ? {$extraWhere} LIMIT 1";
    $stmt = db()->prepare($sql);
    $stmt->bind_param('i', $id);
    $stmt->execute();
    return (bool)$stmt->get_result()->fetch_assoc();
}

function audit_log(string $accion, string $tabla, ?int $registroId = null, string $detalle = ''): void {
    if (empty($_SESSION['user']['id'])) return;
    $ip = $_SERVER['REMOTE_ADDR'] ?? 'N/D';
    $uid = (int)$_SESSION['user']['id'];
    $stmt = db()->prepare('INSERT INTO auditoria(usuario_id, accion, tabla_afectada, registro_id, detalle, ip) VALUES(?,?,?,?,?,?)');
    $stmt->bind_param('ississ', $uid, $accion, $tabla, $registroId, $detalle, $ip);
    $stmt->execute();
}

function fetch_all(string $sql, string $types = '', array $params = []): array {
    $stmt = db()->prepare($sql);
    if ($types !== '') {
        $stmt->bind_param($types, ...$params);
    }
    $stmt->execute();
    return $stmt->get_result()->fetch_all(MYSQLI_ASSOC);
}

function fetch_one(string $sql, string $types = '', array $params = []): ?array {
    $stmt = db()->prepare($sql);
    if ($types !== '') {
        $stmt->bind_param($types, ...$params);
    }
    $stmt->execute();
    $row = $stmt->get_result()->fetch_assoc();
    return $row ?: null;
}

function level_class(string $nivel): string {
    return match($nivel) {
        'BAJO' => 'risk-low',
        'MODERADO' => 'risk-medium',
        'ALTO' => 'risk-high',
        'CRITICO' => 'risk-critical',
        default => 'risk-none'
    };
}
