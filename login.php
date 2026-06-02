<?php
session_start();
require_once __DIR__ . '/config.php';
require_once __DIR__ . '/helpers.php';

if (!empty($_SESSION['user'])) {
    redirect('index.php');
}

$error = '';
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    try {
        verify_csrf();
        $correo = strtolower(post_text('correo', 150));
        $clave = (string)($_POST['clave'] ?? '');
        $stmt = db()->prepare("SELECT u.id,u.nombre,u.correo,u.password_hash,u.estado,r.nombre AS rol FROM usuarios u JOIN roles r ON r.id=u.rol_id WHERE u.correo=? LIMIT 1");
        $stmt->bind_param('s', $correo);
        $stmt->execute();
        $user = $stmt->get_result()->fetch_assoc();
        if (!$user || $user['estado'] !== 'ACTIVO' || !password_verify($clave, $user['password_hash'])) {
            throw new RuntimeException('Credenciales inválidas o usuario inactivo.');
        }
        session_regenerate_id(true);
        $_SESSION['user'] = [
            'id' => (int)$user['id'],
            'nombre' => $user['nombre'],
            'correo' => $user['correo'],
            'rol' => $user['rol']
        ];
        audit_log('LOGIN', 'usuarios', (int)$user['id'], 'Inicio de sesión correcto');
        redirect('index.php');
    } catch (Throwable $e) {
        $error = $e->getMessage();
    }
}
?>
<!doctype html>
<html lang="es">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>Ingreso | Radiomed</title>
    <link rel="stylesheet" href="assets/css/style.css">
</head>
<body class="login-body">
    <main class="login-card">
        <div class="brand brand-login">
            <div class="logo-mark" aria-label="Logo Radiomed">
                <svg viewBox="0 0 64 64" role="img">
                    <circle cx="32" cy="32" r="29" fill="none" stroke="currentColor" stroke-width="4"/>
                    <path d="M32 14v36M14 32h36" stroke="currentColor" stroke-width="5" stroke-linecap="round"/>
                    <path d="M43 21c6 6 6 16 0 22M21 21c-6 6-6 16 0 22" fill="none" stroke="currentColor" stroke-width="4" stroke-linecap="round"/>
                    <circle cx="32" cy="32" r="6" fill="currentColor"/>
                </svg>
            </div>
            <div>
                <h1>Radiomed</h1>
                <p>Clínica de tamizaje radiológico y químico</p>
            </div>
        </div>
        <h2>Acceso seguro</h2>
        <p class="muted">Ingrese con su perfil autorizado. El sistema registra auditoría de acceso y operaciones críticas.</p>
        <?php if ($error): ?><div class="alert alert-danger"><?= e($error) ?></div><?php endif; ?>
        <form method="post" autocomplete="off">
            <?= csrf_field() ?>
            <label>Correo institucional</label>
            <input type="email" name="correo" required maxlength="150" placeholder="admin@radiomed.pe">
            <label>Contraseña</label>
            <input type="password" name="clave" required placeholder="••••••••">
            <button class="btn btn-primary full" type="submit">Ingresar a la plataforma</button>
        </form>
        <div class="demo-box">
            <strong>Demo inicial</strong><br>
            Admin: admin@radiomed.pe / Admin123*<br>
            Evaluador: evaluador@radiomed.pe / Eval123*
        </div>
    </main>
</body>
</html>
