<?php
session_start();
require_once __DIR__ . '/config.php';
require_once __DIR__ . '/helpers.php';
require_once __DIR__ . '/auth.php';
require_login();

function create_alert_for_case(int $caseId, string $nivel, string $mensaje): void {
    if (!in_array($nivel, ['MODERADO','ALTO','CRITICO'], true)) return;
    $stmt = db()->prepare('INSERT INTO alertas(caso_id,nivel,mensaje) VALUES(?,?,?)');
    $stmt->bind_param('iss', $caseId, $nivel, $mensaje);
    $stmt->execute();
}

function handle_post(): void {
    if ($_SERVER['REQUEST_METHOD'] !== 'POST') return;
    verify_csrf();
    $action = $_POST['action'] ?? '';

    try {
        if ($action === 'save_usuario') {
            require_role('ADMINISTRADOR');
            $nombre = post_text('nombre', 120);
            $correo = strtolower(post_text('correo', 150));
            if (!filter_var($correo, FILTER_VALIDATE_EMAIL)) throw new RuntimeException('Correo inválido.');
            $rol_id = post_int('rol_id', 1, 99);
            $estado = post_enum('estado', ['ACTIVO','INACTIVO']);
            if (!row_exists('roles', $rol_id)) throw new RuntimeException('Rol no válido.');
            $clave = (string)($_POST['clave'] ?? '');
            if (strlen($clave) < 8) throw new RuntimeException('La contraseña debe tener al menos 8 caracteres.');
            $hash = password_hash($clave, PASSWORD_DEFAULT);
            $stmt = db()->prepare('INSERT INTO usuarios(nombre,correo,password_hash,rol_id,estado) VALUES(?,?,?,?,?)');
            $stmt->bind_param('sssis', $nombre, $correo, $hash, $rol_id, $estado);
            $stmt->execute();
            audit_log('CREAR_USUARIO', 'usuarios', db()->insert_id, $correo);
            flash('success', 'Usuario registrado correctamente.');
            redirect('index.php?mod=usuarios');
        }

        if ($action === 'save_sustancia') {
            require_role('ADMINISTRADOR');
            $nombre = post_text('nombre', 120);
            $tipo = post_enum('tipo', ['RADIACTIVA','QUIMICA']);
            $descripcion = post_text('descripcion', 2000);
            $caso = post_text('caso_mundial', 180, false);
            $peru = post_text('antecedente_peru', 180, false);
            $stmt = db()->prepare('INSERT INTO sustancias(nombre,tipo,descripcion,caso_mundial,antecedente_peru) VALUES(?,?,?,?,?)');
            $stmt->bind_param('sssss', $nombre, $tipo, $descripcion, $caso, $peru);
            $stmt->execute();
            audit_log('CREAR_SUSTANCIA', 'sustancias', db()->insert_id, $nombre);
            flash('success', 'Sustancia registrada. Recuerda asociar unidades, vías y escala si será usada en tamizaje.');
            redirect('index.php?mod=sustancias');
        }

        if ($action === 'save_normativa') {
            require_role('ADMINISTRADOR');
            $nombre = post_text('nombre', 180);
            $pais = post_text('pais', 80);
            $institucion = post_text('institucion', 120);
            $descripcion = post_text('descripcion', 2000, false);
            $stmt = db()->prepare('INSERT INTO normativas(nombre,pais,institucion,descripcion) VALUES(?,?,?,?)');
            $stmt->bind_param('ssss', $nombre, $pais, $institucion, $descripcion);
            $stmt->execute();
            audit_log('CREAR_NORMATIVA', 'normativas', db()->insert_id, $nombre);
            flash('success', 'Normativa registrada.');
            redirect('index.php?mod=normativas');
        }

        if ($action === 'save_escala') {
            require_role('ADMINISTRADOR');
            $sustancia_id = post_int('sustancia_id', 1, 999999);
            $normativa_id = post_int('normativa_id', 1, 999999);
            $unidad_id = post_int('unidad_id', 1, 999999);
            $nivel = post_enum('nivel', ['BAJO','MODERADO','ALTO','CRITICO']);
            $desde = post_float('desde', 0, 999999999);
            $hastaRaw = trim((string)($_POST['hasta'] ?? ''));
            $hasta = null;
            if ($hastaRaw !== '') {
                $hasta = post_float('hasta', 0, 999999999);
                if ($hasta <= $desde) throw new RuntimeException('El rango hasta debe ser mayor que desde.');
            }
            $accionTxt = post_text('accion', 1000);
            if (!row_exists('sustancias', $sustancia_id, "AND estado='ACTIVO'")) throw new RuntimeException('Sustancia inválida.');
            if (!row_exists('normativas', $normativa_id, "AND estado='ACTIVO'")) throw new RuntimeException('Normativa inválida.');
            $rel = fetch_one('SELECT 1 FROM sustancia_unidades WHERE sustancia_id=? AND unidad_id=?', 'ii', [$sustancia_id,$unidad_id]);
            if (!$rel) throw new RuntimeException('La unidad seleccionada no corresponde a la sustancia.');
            $stmt = db()->prepare('INSERT INTO escalas_riesgo(sustancia_id,normativa_id,unidad_id,nivel,desde,hasta,accion) VALUES(?,?,?,?,?,?,?)');
            $stmt->bind_param('iiisdds', $sustancia_id, $normativa_id, $unidad_id, $nivel, $desde, $hasta, $accionTxt);
            $stmt->execute();
            audit_log('CREAR_ESCALA', 'escalas_riesgo', db()->insert_id, $nivel);
            flash('success', 'Escala de riesgo registrada.');
            redirect('index.php?mod=normativas');
        }

        if ($action === 'save_caso') {
            require_role(['ADMINISTRADOR','EVALUADOR']);
            $codigo = 'RAD-' . date('Ymd') . '-' . strtoupper(substr(bin2hex(random_bytes(3)), 0, 6));
            $nombres = post_text('nombres', 150);
            $edad = post_int('edad', 0, 120);
            $sexo = post_enum('sexo', ['MASCULINO','FEMENINO','NO_ESPECIFICA']);
            $ocupacion = post_text('ocupacion', 120, false);
            $vulnerable = post_enum('condicion_vulnerable', ['NINGUNA','NIÑO','GESTANTE','ADULTO_MAYOR','TRABAJADOR_EXPUSTO','OTRA']);
            $antecedentes = post_text('antecedentes', 2000, false);

            $sustancia_id = post_int('sustancia_id', 1, 999999);
            $normativa_id = post_int('normativa_id', 1, 999999);
            $unidad_id = post_int('unidad_id', 1, 999999);
            $via_id = post_int('via_id', 1, 999999);
            $tipo_evento = post_enum('tipo_evento', ['LABORAL','AMBIENTAL','INDUSTRIAL','MEDICO','DOMESTICO','DESCONOCIDO']);
            $fecha_exposicion = post_text('fecha_exposicion', 30);
            $ts = strtotime($fecha_exposicion);
            if (!$ts || $ts > time() + 3600) throw new RuntimeException('La fecha de exposición es inválida o futura.');
            $fechaSql = date('Y-m-d H:i:s', $ts);
            $lugar_evento = post_text('lugar_evento', 180);
            $tiempo = post_float('tiempo_exposicion_horas', 0.01, 100000);
            $valor = post_float('valor_medido', 0, 999999999);
            $tipo_muestra = post_enum('tipo_muestra', ['SANGRE','ORINA','CABELLO','AGUA','AIRE','SUELO','MEDICION_RADIOLOGICA','OTRA']);
            $sintomas = post_text('sintomas', 2500);
            $zona = post_text('zona_corporal', 120, false);
            $equipo = post_text('equipo_utilizado', 160, false);

            $sustancia = fetch_one("SELECT * FROM sustancias WHERE id=? AND estado='ACTIVO'", 'i', [$sustancia_id]);
            if (!$sustancia) throw new RuntimeException('Sustancia no válida.');
            if (!row_exists('normativas', $normativa_id, "AND estado='ACTIVO'")) throw new RuntimeException('Normativa no válida.');
            $unidadOk = fetch_one('SELECT 1 FROM sustancia_unidades WHERE sustancia_id=? AND unidad_id=?', 'ii', [$sustancia_id,$unidad_id]);
            if (!$unidadOk) throw new RuntimeException('La unidad no corresponde a la sustancia seleccionada.');
            $viaOk = fetch_one('SELECT 1 FROM sustancia_vias WHERE sustancia_id=? AND via_id=?', 'ii', [$sustancia_id,$via_id]);
            if (!$viaOk) throw new RuntimeException('La vía de exposición no corresponde a la sustancia seleccionada.');

            // Regla crítica: la medición radiológica solo se permite con sustancias radiactivas.
            if ($tipo_muestra === 'MEDICION_RADIOLOGICA' && $sustancia['tipo'] !== 'RADIACTIVA') {
                throw new RuntimeException('Una medición radiológica solo corresponde a sustancias radiactivas.');
            }

            $escala = fetch_one(
                "SELECT er.*, u.simbolo FROM escalas_riesgo er JOIN unidades u ON u.id=er.unidad_id
                 WHERE er.sustancia_id=? AND er.normativa_id=? AND er.unidad_id=? AND er.estado='ACTIVO'
                   AND ? >= er.desde AND (er.hasta IS NULL OR ? <= er.hasta)
                 ORDER BY er.desde DESC LIMIT 1",
                'iiidd', [$sustancia_id,$normativa_id,$unidad_id,$valor,$valor]
            );
            if (!$escala) {
                throw new RuntimeException('No existe una escala activa para la sustancia, normativa, unidad y valor ingresados. Debe configurarla antes de registrar el caso.');
            }

            $nivel = $escala['nivel'];
            $interpretacion = 'Resultado orientativo de tamizaje: ' . $nivel . '. ' . $escala['accion'];
            if ($vulnerable !== 'NINGUNA') {
                $interpretacion .= ' Condición vulnerable registrada: requiere criterio profesional incluso con resultados no críticos.';
            }
            $estado = in_array($nivel, ['MODERADO','ALTO','CRITICO'], true) ? 'ALERTA_GENERADA' : 'REGISTRADO';

            db()->begin_transaction();
            $uid = (int)$_SESSION['user']['id'];
            $stmtP = db()->prepare('INSERT INTO personas(codigo,nombres,edad,sexo,ocupacion,condicion_vulnerable,antecedentes,created_by) VALUES(?,?,?,?,?,?,?,?)');
            $stmtP->bind_param('ssissssi', $codigo, $nombres, $edad, $sexo, $ocupacion, $vulnerable, $antecedentes, $uid);
            $stmtP->execute();
            $persona_id = db()->insert_id;

            $stmtC = db()->prepare('INSERT INTO casos(persona_id,sustancia_id,normativa_id,unidad_id,via_id,tipo_evento,fecha_exposicion,lugar_evento,tiempo_exposicion_horas,valor_medido,tipo_muestra,sintomas,zona_corporal,equipo_utilizado,nivel_riesgo,interpretacion,estado,created_by) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)');
            $stmtC->bind_param('iiiiisssddsssssssi', $persona_id,$sustancia_id,$normativa_id,$unidad_id,$via_id,$tipo_evento,$fechaSql,$lugar_evento,$tiempo,$valor,$tipo_muestra,$sintomas,$zona,$equipo,$nivel,$interpretacion,$estado,$uid);
            $stmtC->execute();
            $caseId = db()->insert_id;

            if ($estado === 'ALERTA_GENERADA') {
                create_alert_for_case($caseId, $nivel, 'Caso con riesgo ' . $nivel . '. Requiere revisión por perfil competente.');
            }
            db()->commit();
            audit_log('CREAR_CASO', 'casos', $caseId, 'Nivel: ' . $nivel . ' / Sustancia: ' . $sustancia['nombre']);
            flash('success', 'Caso registrado y clasificado como ' . $nivel . '.');
            redirect('index.php?mod=detalle_caso&id=' . $caseId);
        }

        if ($action === 'review_case') {
            require_role(['ADMINISTRADOR','ESPECIALISTA']);
            $caseId = post_int('caso_id', 1, 999999999);
            $estado = post_enum('estado', ['EN_REVISION','DERIVADO','CERRADO']);
            $obs = post_text('observacion_especialista', 2500);
            $uid = (int)$_SESSION['user']['id'];
            $stmt = db()->prepare('UPDATE casos SET estado=?, reviewed_by=?, observacion_especialista=? WHERE id=?');
            $stmt->bind_param('sisi', $estado, $uid, $obs, $caseId);
            $stmt->execute();
            audit_log('REVISAR_CASO', 'casos', $caseId, $estado);
            flash('success', 'Caso actualizado por especialista.');
            redirect('index.php?mod=detalle_caso&id=' . $caseId);
        }

        if ($action === 'alerta_estado') {
            require_role(['ADMINISTRADOR','ESPECIALISTA','AUTORIDAD']);
            $alertaId = post_int('alerta_id', 1, 999999999);
            $estado = post_enum('estado', ['PENDIENTE','REVISADA','CERRADA']);
            $stmt = db()->prepare('UPDATE alertas SET estado=? WHERE id=?');
            $stmt->bind_param('si', $estado, $alertaId);
            $stmt->execute();
            audit_log('ACTUALIZAR_ALERTA', 'alertas', $alertaId, $estado);
            flash('success', 'Estado de alerta actualizado.');
            redirect('index.php?mod=alertas');
        }

        throw new RuntimeException('Acción no reconocida.');
    } catch (Throwable $e) {
        if (db()->errno) { @db()->rollback(); }
        flash('danger', $e->getMessage());
        redirect('index.php?mod=' . e($_GET['mod'] ?? 'dashboard'));
    }
}

handle_post();

$mod = $_GET['mod'] ?? 'dashboard';
if ($mod === 'detalle_caso') {
    // El detalle depende del permiso sobre casos.
    if (!menu_allowed('casos')) $mod = 'dashboard';
} elseif (!menu_allowed($mod)) {
    flash('danger', 'No tienes permisos para acceder a ese módulo.');
    $mod = 'dashboard';
}

$user = current_user();

function render_header(array $user, string $mod): void { ?>
<!doctype html>
<html lang="es">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title><?= e(APP_NAME) ?> | Plataforma clínica</title>
    <link rel="stylesheet" href="assets/css/style.css">
</head>
<body>
<div class="layout">
    <aside class="sidebar">
        <div class="brand">
            <div class="logo-mark">
                <svg viewBox="0 0 64 64" role="img" aria-label="Logo Radiomed">
                    <circle cx="32" cy="32" r="29" fill="none" stroke="currentColor" stroke-width="4"/>
                    <path d="M32 14v36M14 32h36" stroke="currentColor" stroke-width="5" stroke-linecap="round"/>
                    <path d="M43 21c6 6 6 16 0 22M21 21c-6 6-6 16 0 22" fill="none" stroke="currentColor" stroke-width="4" stroke-linecap="round"/>
                    <circle cx="32" cy="32" r="6" fill="currentColor"/>
                </svg>
            </div>
            <div>
                <h1>Radiomed</h1>
                <p>Clínica especializada</p>
            </div>
        </div>
        <nav class="nav">
            <?php
            $items = [
                'dashboard' => 'Panel de control',
                'nuevo_caso' => 'Nuevo tamizaje',
                'casos' => 'Casos registrados',
                'alertas' => 'Alertas',
                'info' => 'Ambiente informativo',
                'sustancias' => 'Sustancias',
                'normativas' => 'Normativas y escalas',
                'usuarios' => 'Usuarios y perfiles',
                'auditoria' => 'Auditoría'
            ];
            foreach ($items as $key => $label) {
                if (menu_allowed($key)) {
                    $active = $mod === $key ? 'active' : '';
                    echo '<a class="'.$active.'" href="index.php?mod='.e($key).'">'.e($label).'</a>';
                }
            }
            ?>
        </nav>
        <div class="sidebar-footer">
            <strong><?= e($user['nombre']) ?></strong>
            <span><?= e($user['rol']) ?></span>
            <a class="logout" href="logout.php">Cerrar sesión</a>
        </div>
    </aside>
    <main class="main">
        <header class="topbar">
            <div>
                <span class="eyebrow">Plataforma segura de tamizaje preliminar</span>
                <h2><?= e(APP_SUBTITLE) ?></h2>
            </div>
            <div class="badge">Modo <?= e(APP_ENV) ?></div>
        </header>
        <section class="notice">
            Resultado orientativo. No reemplaza diagnóstico médico, toxicológico ni radiológico especializado. Los valores y escalas deben ser validados antes de uso real.
        </section>
        <?php render_flash(); ?>
<?php }

function render_footer(): void { ?>
    </main>
</div>
<script>
function filterBySustancia() {
    const s = document.getElementById('sustancia_id');
    if (!s) return;
    const tipo = s.options[s.selectedIndex]?.dataset.tipo || '';
    document.querySelectorAll('[data-sustancia]').forEach(el => {
        el.style.display = (el.dataset.sustancia === s.value) ? '' : 'none';
    });
    document.querySelectorAll('[data-tipo-muestra]').forEach(opt => {
        const allowed = opt.dataset.tipoMuestra;
        opt.disabled = !(allowed === 'MIXTA' || allowed === tipo);
    });
}
document.addEventListener('DOMContentLoaded', filterBySustancia);
</script>
</body>
</html>
<?php }

render_header($user, $mod);

if ($mod === 'dashboard') {
    $cards = [
        'casos' => fetch_one('SELECT COUNT(*) total FROM casos')['total'] ?? 0,
        'alertas' => fetch_one("SELECT COUNT(*) total FROM alertas WHERE estado='PENDIENTE'")['total'] ?? 0,
        'alto' => fetch_one("SELECT COUNT(*) total FROM casos WHERE nivel_riesgo IN ('ALTO','CRITICO')")['total'] ?? 0,
        'sustancias' => fetch_one("SELECT COUNT(*) total FROM sustancias WHERE estado='ACTIVO'")['total'] ?? 0,
    ];
    $riesgos = fetch_all('SELECT nivel_riesgo, COUNT(*) total FROM casos GROUP BY nivel_riesgo ORDER BY FIELD(nivel_riesgo,"BAJO","MODERADO","ALTO","CRITICO","NO_CLASIFICADO")');
    $ultimos = fetch_all('SELECT c.id,p.codigo,p.nombres,s.nombre sustancia,c.nivel_riesgo,c.estado,c.created_at FROM casos c JOIN personas p ON p.id=c.persona_id JOIN sustancias s ON s.id=c.sustancia_id ORDER BY c.id DESC LIMIT 8');
    ?>
    <section class="hero">
        <div>
            <span class="eyebrow">Radiomed Clinical Risk Screening</span>
            <h1>Control seguro para exposición radiológica y química</h1>
            <p>Registra datos limitados por catálogos, valida reglas de negocio, clasifica el riesgo orientativo y genera alertas auditables.</p>
        </div>
        <a class="btn btn-primary" href="index.php?mod=nuevo_caso">Registrar nuevo tamizaje</a>
    </section>
    <div class="cards">
        <div class="card stat"><span>Casos</span><strong><?= (int)$cards['casos'] ?></strong></div>
        <div class="card stat"><span>Alertas pendientes</span><strong><?= (int)$cards['alertas'] ?></strong></div>
        <div class="card stat"><span>Alto / crítico</span><strong><?= (int)$cards['alto'] ?></strong></div>
        <div class="card stat"><span>Sustancias activas</span><strong><?= (int)$cards['sustancias'] ?></strong></div>
    </div>
    <div class="grid-2">
        <div class="card">
            <h3>Distribución por riesgo</h3>
            <?php foreach ($riesgos as $r): ?>
                <div class="risk-row"><span class="pill <?= level_class($r['nivel_riesgo']) ?>"><?= e($r['nivel_riesgo']) ?></span><strong><?= (int)$r['total'] ?></strong></div>
            <?php endforeach; if (!$riesgos): ?><p class="muted">Aún no hay casos registrados.</p><?php endif; ?>
        </div>
        <div class="card">
            <h3>Últimos casos</h3>
            <div class="table-wrap"><table>
                <thead><tr><th>Código</th><th>Sustancia</th><th>Riesgo</th><th>Estado</th></tr></thead>
                <tbody>
                <?php foreach ($ultimos as $c): ?>
                    <tr>
                        <td><a href="index.php?mod=detalle_caso&id=<?= (int)$c['id'] ?>"><?= e($c['codigo']) ?></a></td>
                        <td><?= e($c['sustancia']) ?></td>
                        <td><span class="pill <?= level_class($c['nivel_riesgo']) ?>"><?= e($c['nivel_riesgo']) ?></span></td>
                        <td><?= e($c['estado']) ?></td>
                    </tr>
                <?php endforeach; ?>
                </tbody>
            </table></div>
        </div>
    </div>
    <?php
}

if ($mod === 'nuevo_caso') {
    require_role(['ADMINISTRADOR','EVALUADOR']);
    $sustancias = fetch_all("SELECT * FROM sustancias WHERE estado='ACTIVO' ORDER BY tipo,nombre");
    $unidades = fetch_all('SELECT su.sustancia_id,u.id,u.simbolo,u.nombre FROM sustancia_unidades su JOIN unidades u ON u.id=su.unidad_id ORDER BY u.simbolo');
    $vias = fetch_all('SELECT sv.sustancia_id,v.id,v.nombre FROM sustancia_vias sv JOIN vias_exposicion v ON v.id=sv.via_id ORDER BY v.nombre');
    $normativas = fetch_all("SELECT * FROM normativas WHERE estado='ACTIVO' ORDER BY nombre");
    ?>
    <div class="card">
        <h3>Nuevo tamizaje preliminar</h3>
        <p class="muted">Los campos se regulan por catálogos. El backend vuelve a validar sustancia, vía, unidad, rango y escala antes de guardar.</p>
        <form method="post" class="form-grid">
            <?= csrf_field() ?><input type="hidden" name="action" value="save_caso">
            <h4>Datos de la persona evaluada</h4>
            <label>Nombres o identificación interna<input name="nombres" required maxlength="150" placeholder="Paciente o código interno"></label>
            <label>Edad<input type="number" name="edad" min="0" max="120" required></label>
            <label>Sexo<select name="sexo" required><option value="MASCULINO">Masculino</option><option value="FEMENINO">Femenino</option><option value="NO_ESPECIFICA">No especifica</option></select></label>
            <label>Ocupación<input name="ocupacion" maxlength="120" placeholder="Ej. Técnico, trabajador minero, estudiante"></label>
            <label>Condición vulnerable<select name="condicion_vulnerable" required><option>NINGUNA</option><option>NIÑO</option><option>GESTANTE</option><option>ADULTO_MAYOR</option><option>TRABAJADOR_EXPUSTO</option><option>OTRA</option></select></label>
            <label class="wide">Antecedentes<textarea name="antecedentes" maxlength="2000" placeholder="Antecedentes relevantes, sin diagnóstico definitivo"></textarea></label>

            <h4>Datos de exposición y medición</h4>
            <label>Sustancia<select id="sustancia_id" name="sustancia_id" required onchange="filterBySustancia()">
                <?php foreach ($sustancias as $s): ?><option value="<?= (int)$s['id'] ?>" data-tipo="<?= e($s['tipo']) ?>"><?= e($s['nombre']) ?> - <?= e($s['tipo']) ?></option><?php endforeach; ?>
            </select></label>
            <label>Normativa / escala<select name="normativa_id" required><?php foreach ($normativas as $n): ?><option value="<?= (int)$n['id'] ?>"><?= e($n['nombre']) ?> (<?= e($n['pais']) ?>)</option><?php endforeach; ?></select></label>
            <label>Unidad<select name="unidad_id" required>
                <?php foreach ($unidades as $u): ?><option data-sustancia="<?= (int)$u['sustancia_id'] ?>" value="<?= (int)$u['id'] ?>"><?= e($u['simbolo']) ?> - <?= e($u['nombre']) ?></option><?php endforeach; ?>
            </select></label>
            <label>Vía de exposición<select name="via_id" required>
                <?php foreach ($vias as $v): ?><option data-sustancia="<?= (int)$v['sustancia_id'] ?>" value="<?= (int)$v['id'] ?>"><?= e($v['nombre']) ?></option><?php endforeach; ?>
            </select></label>
            <label>Tipo de evento<select name="tipo_evento" required><option>LABORAL</option><option>AMBIENTAL</option><option>INDUSTRIAL</option><option>MEDICO</option><option>DOMESTICO</option><option>DESCONOCIDO</option></select></label>
            <label>Fecha y hora de exposición<input type="datetime-local" name="fecha_exposicion" required max="<?= date('Y-m-d\TH:i') ?>"></label>
            <label>Lugar del evento<input name="lugar_evento" required maxlength="180" placeholder="Clínica, zona, área, localidad"></label>
            <label>Tiempo de exposición, horas<input type="number" step="0.01" min="0.01" max="100000" name="tiempo_exposicion_horas" required></label>
            <label>Valor medido<input type="number" step="0.0001" min="0" max="999999999" name="valor_medido" required></label>
            <label>Tipo de muestra<select name="tipo_muestra" required>
                <option data-tipo-muestra="QUIMICA">SANGRE</option><option data-tipo-muestra="QUIMICA">ORINA</option><option data-tipo-muestra="QUIMICA">CABELLO</option><option data-tipo-muestra="QUIMICA">AGUA</option><option data-tipo-muestra="QUIMICA">AIRE</option><option data-tipo-muestra="QUIMICA">SUELO</option><option data-tipo-muestra="RADIACTIVA">MEDICION_RADIOLOGICA</option><option data-tipo-muestra="MIXTA">OTRA</option>
            </select></label>
            <label>Zona corporal<input name="zona_corporal" maxlength="120" placeholder="Ej. piel, ojos, tiroides, respiratorio"></label>
            <label>Equipo utilizado<input name="equipo_utilizado" maxlength="160" placeholder="Dosímetro, detector, laboratorio, etc."></label>
            <label class="wide">Síntomas reportados<textarea name="sintomas" required maxlength="2500" placeholder="Describir síntomas observados o ausencia de síntomas"></textarea></label>
            <div class="wide form-actions"><button class="btn btn-primary" type="submit">Calcular y registrar caso</button></div>
        </form>
    </div>
    <?php
}

if ($mod === 'casos') {
    require_role(['ADMINISTRADOR','EVALUADOR','ESPECIALISTA','AUTORIDAD']);
    $q = trim((string)($_GET['q'] ?? ''));
    $nivel = (string)($_GET['nivel'] ?? '');
    $where = '1=1'; $types = ''; $params = [];
    if ($q !== '') { $where .= ' AND (p.codigo LIKE ? OR p.nombres LIKE ? OR s.nombre LIKE ?)'; $like='%'.$q.'%'; $types.='sss'; array_push($params,$like,$like,$like); }
    if (in_array($nivel, ['BAJO','MODERADO','ALTO','CRITICO','NO_CLASIFICADO'], true)) { $where .= ' AND c.nivel_riesgo=?'; $types.='s'; $params[]=$nivel; }
    $casos = fetch_all("SELECT c.id,p.codigo,p.nombres,s.nombre sustancia,s.tipo,c.valor_medido,u.simbolo,c.nivel_riesgo,c.estado,c.created_at FROM casos c JOIN personas p ON p.id=c.persona_id JOIN sustancias s ON s.id=c.sustancia_id JOIN unidades u ON u.id=c.unidad_id WHERE $where ORDER BY c.id DESC LIMIT 100", $types, $params);
    ?>
    <div class="card">
        <h3>Casos registrados</h3>
        <form method="get" class="filters"><input type="hidden" name="mod" value="casos"><input name="q" value="<?= e($q) ?>" placeholder="Buscar por código, paciente o sustancia"><select name="nivel"><option value="">Todos los riesgos</option><?php foreach(['BAJO','MODERADO','ALTO','CRITICO','NO_CLASIFICADO'] as $n): ?><option <?= $nivel===$n?'selected':'' ?>><?= e($n) ?></option><?php endforeach; ?></select><button class="btn" type="submit">Filtrar</button></form>
        <div class="table-wrap"><table>
            <thead><tr><th>Código</th><th>Persona</th><th>Sustancia</th><th>Valor</th><th>Riesgo</th><th>Estado</th><th>Fecha</th></tr></thead>
            <tbody><?php foreach ($casos as $c): ?><tr>
                <td><a href="index.php?mod=detalle_caso&id=<?= (int)$c['id'] ?>"><?= e($c['codigo']) ?></a></td>
                <td><?= e($c['nombres']) ?></td><td><?= e($c['sustancia']) ?> <small><?= e($c['tipo']) ?></small></td>
                <td><?= e($c['valor_medido']) ?> <?= e($c['simbolo']) ?></td><td><span class="pill <?= level_class($c['nivel_riesgo']) ?>"><?= e($c['nivel_riesgo']) ?></span></td>
                <td><?= e($c['estado']) ?></td><td><?= e($c['created_at']) ?></td>
            </tr><?php endforeach; ?></tbody>
        </table></div>
    </div>
    <?php
}

if ($mod === 'detalle_caso') {
    require_role(['ADMINISTRADOR','EVALUADOR','ESPECIALISTA','AUTORIDAD']);
    $id = (int)($_GET['id'] ?? 0);
    $c = fetch_one('SELECT c.*,p.codigo,p.nombres,p.edad,p.sexo,p.ocupacion,p.condicion_vulnerable,p.antecedentes,s.nombre sustancia,s.tipo,n.nombre normativa,u.simbolo,v.nombre via,uc.nombre creador,ur.nombre revisor FROM casos c JOIN personas p ON p.id=c.persona_id JOIN sustancias s ON s.id=c.sustancia_id JOIN normativas n ON n.id=c.normativa_id JOIN unidades u ON u.id=c.unidad_id JOIN vias_exposicion v ON v.id=c.via_id JOIN usuarios uc ON uc.id=c.created_by LEFT JOIN usuarios ur ON ur.id=c.reviewed_by WHERE c.id=?', 'i', [$id]);
    if (!$c) { echo '<div class="alert alert-danger">Caso no encontrado.</div>'; }
    else { ?>
    <div class="case-header card">
        <div><span class="eyebrow">Caso <?= e($c['codigo']) ?></span><h3><?= e($c['nombres']) ?> · <?= e($c['sustancia']) ?></h3><p><?= e($c['interpretacion']) ?></p></div>
        <span class="pill big <?= level_class($c['nivel_riesgo']) ?>"><?= e($c['nivel_riesgo']) ?></span>
    </div>
    <div class="grid-2">
        <div class="card"><h3>Datos del caso</h3>
            <dl class="details"><dt>Edad / sexo</dt><dd><?= (int)$c['edad'] ?> / <?= e($c['sexo']) ?></dd><dt>Condición vulnerable</dt><dd><?= e($c['condicion_vulnerable']) ?></dd><dt>Ocupación</dt><dd><?= e($c['ocupacion']) ?></dd><dt>Sustancia</dt><dd><?= e($c['sustancia']) ?> (<?= e($c['tipo']) ?>)</dd><dt>Vía</dt><dd><?= e($c['via']) ?></dd><dt>Medición</dt><dd><?= e($c['valor_medido']) ?> <?= e($c['simbolo']) ?> / <?= e($c['tipo_muestra']) ?></dd><dt>Normativa</dt><dd><?= e($c['normativa']) ?></dd><dt>Estado</dt><dd><?= e($c['estado']) ?></dd><dt>Creador</dt><dd><?= e($c['creador']) ?></dd></dl>
        </div>
        <div class="card"><h3>Exposición y síntomas</h3>
            <dl class="details"><dt>Fecha exposición</dt><dd><?= e($c['fecha_exposicion']) ?></dd><dt>Lugar</dt><dd><?= e($c['lugar_evento']) ?></dd><dt>Tiempo</dt><dd><?= e($c['tiempo_exposicion_horas']) ?> horas</dd><dt>Evento</dt><dd><?= e($c['tipo_evento']) ?></dd><dt>Síntomas</dt><dd><?= e($c['sintomas']) ?></dd><dt>Antecedentes</dt><dd><?= e($c['antecedentes']) ?></dd><dt>Equipo</dt><dd><?= e($c['equipo_utilizado']) ?></dd></dl>
        </div>
    </div>
    <?php if (has_role(['ADMINISTRADOR','ESPECIALISTA'])): ?>
    <div class="card"><h3>Revisión del especialista</h3>
        <form method="post" class="form-grid">
            <?= csrf_field() ?><input type="hidden" name="action" value="review_case"><input type="hidden" name="caso_id" value="<?= (int)$c['id'] ?>">
            <label>Estado<select name="estado" required><option>EN_REVISION</option><option>DERIVADO</option><option>CERRADO</option></select></label>
            <label class="wide">Observación especializada<textarea name="observacion_especialista" maxlength="2500" required><?= e($c['observacion_especialista']) ?></textarea></label>
            <div class="wide form-actions"><button class="btn btn-primary" type="submit">Guardar revisión</button></div>
        </form>
    </div>
    <?php endif; } }

if ($mod === 'alertas') {
    require_role(['ADMINISTRADOR','EVALUADOR','ESPECIALISTA','AUTORIDAD']);
    $alertas = fetch_all('SELECT a.*,p.codigo,p.nombres,s.nombre sustancia,c.nivel_riesgo FROM alertas a JOIN casos c ON c.id=a.caso_id JOIN personas p ON p.id=c.persona_id JOIN sustancias s ON s.id=c.sustancia_id ORDER BY a.id DESC LIMIT 100');
    ?>
    <div class="card"><h3>Alertas preventivas</h3><div class="table-wrap"><table>
    <thead><tr><th>Caso</th><th>Paciente</th><th>Sustancia</th><th>Nivel</th><th>Mensaje</th><th>Estado</th><th>Acción</th></tr></thead><tbody>
    <?php foreach($alertas as $a): ?><tr><td><a href="index.php?mod=detalle_caso&id=<?= (int)$a['caso_id'] ?>"><?= e($a['codigo']) ?></a></td><td><?= e($a['nombres']) ?></td><td><?= e($a['sustancia']) ?></td><td><span class="pill <?= level_class($a['nivel']) ?>"><?= e($a['nivel']) ?></span></td><td><?= e($a['mensaje']) ?></td><td><?= e($a['estado']) ?></td><td><?php if(has_role(['ADMINISTRADOR','ESPECIALISTA','AUTORIDAD'])): ?><form method="post" class="inline-form"><?= csrf_field() ?><input type="hidden" name="action" value="alerta_estado"><input type="hidden" name="alerta_id" value="<?= (int)$a['id'] ?>"><select name="estado"><option>PENDIENTE</option><option>REVISADA</option><option>CERRADA</option></select><button class="btn small">Actualizar</button></form><?php endif; ?></td></tr><?php endforeach; ?>
    </tbody></table></div></div>
    <?php
}

if ($mod === 'info') {
    $sustancias = fetch_all("SELECT * FROM sustancias WHERE estado='ACTIVO' ORDER BY tipo,nombre");
    ?>
    <div class="card"><h3>Ambiente informativo Radiomed</h3><p class="muted">Información educativa para prevención, orientación y registro inicial. No constituye diagnóstico.</p></div>
    <div class="info-grid">
    <?php foreach($sustancias as $s): ?><article class="card info-card"><span class="pill <?= $s['tipo']==='RADIACTIVA'?'risk-high':'risk-medium' ?>"><?= e($s['tipo']) ?></span><h3><?= e($s['nombre']) ?></h3><p><?= e($s['descripcion']) ?></p><dl><dt>Caso mundial</dt><dd><?= e($s['caso_mundial']) ?></dd><dt>Antecedente en Perú</dt><dd><?= e($s['antecedente_peru']) ?></dd></dl></article><?php endforeach; ?>
    </div>
    <?php
}

if ($mod === 'sustancias') {
    require_role('ADMINISTRADOR');
    $sustancias = fetch_all('SELECT * FROM sustancias ORDER BY tipo,nombre');
    ?>
    <div class="grid-2"><div class="card"><h3>Registrar sustancia</h3><form method="post" class="form-grid one">
        <?= csrf_field() ?><input type="hidden" name="action" value="save_sustancia">
        <label>Nombre<input name="nombre" required maxlength="120"></label><label>Tipo<select name="tipo"><option>RADIACTIVA</option><option>QUIMICA</option></select></label><label>Descripción<textarea name="descripcion" required maxlength="2000"></textarea></label><label>Caso mundial<input name="caso_mundial" maxlength="180"></label><label>Antecedente Perú<input name="antecedente_peru" maxlength="180"></label><button class="btn btn-primary">Guardar</button>
    </form></div><div class="card"><h3>Catálogo</h3><div class="table-wrap"><table><thead><tr><th>Nombre</th><th>Tipo</th><th>Caso</th><th>Perú</th></tr></thead><tbody><?php foreach($sustancias as $s): ?><tr><td><?= e($s['nombre']) ?></td><td><?= e($s['tipo']) ?></td><td><?= e($s['caso_mundial']) ?></td><td><?= e($s['antecedente_peru']) ?></td></tr><?php endforeach; ?></tbody></table></div></div></div>
    <?php
}

if ($mod === 'normativas') {
    require_role('ADMINISTRADOR');
    $normas = fetch_all('SELECT * FROM normativas ORDER BY id DESC');
    $sustancias = fetch_all("SELECT * FROM sustancias WHERE estado='ACTIVO' ORDER BY nombre");
    $unidades = fetch_all('SELECT su.sustancia_id,u.id,u.simbolo,u.nombre FROM sustancia_unidades su JOIN unidades u ON u.id=su.unidad_id ORDER BY u.simbolo');
    $escalas = fetch_all('SELECT er.*,s.nombre sustancia,n.nombre normativa,u.simbolo FROM escalas_riesgo er JOIN sustancias s ON s.id=er.sustancia_id JOIN normativas n ON n.id=er.normativa_id JOIN unidades u ON u.id=er.unidad_id ORDER BY er.id DESC LIMIT 100');
    ?>
    <div class="grid-2"><div class="card"><h3>Registrar normativa</h3><form method="post" class="form-grid one"><?= csrf_field() ?><input type="hidden" name="action" value="save_normativa"><label>Nombre<input name="nombre" required maxlength="180"></label><label>País<input name="pais" required maxlength="80"></label><label>Institución<input name="institucion" required maxlength="120"></label><label>Descripción<textarea name="descripcion" maxlength="2000"></textarea></label><button class="btn btn-primary">Guardar normativa</button></form></div>
    <div class="card"><h3>Registrar escala de riesgo</h3><form method="post" class="form-grid one"><?= csrf_field() ?><input type="hidden" name="action" value="save_escala"><label>Sustancia<select id="sustancia_id" name="sustancia_id" onchange="filterBySustancia()" required><?php foreach($sustancias as $s): ?><option value="<?= (int)$s['id'] ?>" data-tipo="<?= e($s['tipo']) ?>"><?= e($s['nombre']) ?></option><?php endforeach; ?></select></label><label>Normativa<select name="normativa_id" required><?php foreach($normas as $n): ?><option value="<?= (int)$n['id'] ?>"><?= e($n['nombre']) ?></option><?php endforeach; ?></select></label><label>Unidad<select name="unidad_id" required><?php foreach($unidades as $u): ?><option data-sustancia="<?= (int)$u['sustancia_id'] ?>" value="<?= (int)$u['id'] ?>"><?= e($u['simbolo']) ?> - <?= e($u['nombre']) ?></option><?php endforeach; ?></select></label><label>Nivel<select name="nivel"><option>BAJO</option><option>MODERADO</option><option>ALTO</option><option>CRITICO</option></select></label><label>Desde<input type="number" step="0.0001" min="0" name="desde" required></label><label>Hasta<input type="number" step="0.0001" min="0" name="hasta" placeholder="Vacío = sin límite"></label><label>Acción<textarea name="accion" required maxlength="1000"></textarea></label><button class="btn btn-primary">Guardar escala</button></form></div></div>
    <div class="card"><h3>Escalas registradas</h3><div class="table-wrap"><table><thead><tr><th>Sustancia</th><th>Normativa</th><th>Unidad</th><th>Nivel</th><th>Rango</th><th>Acción</th></tr></thead><tbody><?php foreach($escalas as $e2): ?><tr><td><?= e($e2['sustancia']) ?></td><td><?= e($e2['normativa']) ?></td><td><?= e($e2['simbolo']) ?></td><td><span class="pill <?= level_class($e2['nivel']) ?>"><?= e($e2['nivel']) ?></span></td><td><?= e($e2['desde']) ?> - <?= e($e2['hasta'] ?? '∞') ?></td><td><?= e($e2['accion']) ?></td></tr><?php endforeach; ?></tbody></table></div></div>
    <?php
}

if ($mod === 'usuarios') {
    require_role('ADMINISTRADOR');
    $roles = fetch_all('SELECT * FROM roles ORDER BY id');
    $usuarios = fetch_all('SELECT u.*,r.nombre rol FROM usuarios u JOIN roles r ON r.id=u.rol_id ORDER BY u.id DESC');
    ?>
    <div class="grid-2"><div class="card"><h3>Registrar usuario</h3><form method="post" class="form-grid one"><?= csrf_field() ?><input type="hidden" name="action" value="save_usuario"><label>Nombre<input name="nombre" required maxlength="120"></label><label>Correo<input type="email" name="correo" required maxlength="150"></label><label>Contraseña temporal<input type="password" name="clave" required minlength="8"></label><label>Rol<select name="rol_id"><?php foreach($roles as $r): ?><option value="<?= (int)$r['id'] ?>"><?= e($r['nombre']) ?></option><?php endforeach; ?></select></label><label>Estado<select name="estado"><option>ACTIVO</option><option>INACTIVO</option></select></label><button class="btn btn-primary">Guardar usuario</button></form></div><div class="card"><h3>Usuarios</h3><div class="table-wrap"><table><thead><tr><th>Nombre</th><th>Correo</th><th>Rol</th><th>Estado</th></tr></thead><tbody><?php foreach($usuarios as $u): ?><tr><td><?= e($u['nombre']) ?></td><td><?= e($u['correo']) ?></td><td><?= e($u['rol']) ?></td><td><?= e($u['estado']) ?></td></tr><?php endforeach; ?></tbody></table></div></div></div>
    <?php
}

if ($mod === 'auditoria') {
    require_role('ADMINISTRADOR');
    $logs = fetch_all('SELECT a.*,u.nombre usuario FROM auditoria a JOIN usuarios u ON u.id=a.usuario_id ORDER BY a.id DESC LIMIT 200');
    ?>
    <div class="card"><h3>Auditoría del sistema</h3><p class="muted">Registro de accesos y operaciones críticas para revisión de seguridad.</p><div class="table-wrap"><table><thead><tr><th>Fecha</th><th>Usuario</th><th>Acción</th><th>Tabla</th><th>ID</th><th>Detalle</th><th>IP</th></tr></thead><tbody><?php foreach($logs as $l): ?><tr><td><?= e($l['created_at']) ?></td><td><?= e($l['usuario']) ?></td><td><?= e($l['accion']) ?></td><td><?= e($l['tabla_afectada']) ?></td><td><?= e((string)$l['registro_id']) ?></td><td><?= e($l['detalle']) ?></td><td><?= e($l['ip']) ?></td></tr><?php endforeach; ?></tbody></table></div></div>
    <?php
}

render_footer();
