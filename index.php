<?php
// api.php - Versión con manejo de imágenes
header("Content-Type: application/json");
require_once 'config.php';

// ==========================================================
// 1. Configuración de imágenes
// ==========================================================
define('UPLOAD_DIR', __DIR__ . '/imagenes/');   // Ruta absoluta
define('UPLOAD_URL', '/imagenes/');              // URL pública
define('MAX_FILE_SIZE', 5 * 1024 * 1024);        // 5 MB
$allowed_mime = ['image/jpeg', 'image/png', 'image/webp', 'image/gif'];

// Crear directorio si no existe
if (!is_dir(UPLOAD_DIR)) {
    mkdir(UPLOAD_DIR, 0755, true);
}

// ==========================================================
// 2. Headers CORS y sesión (igual que antes)
// ==========================================================
$allowed_origins = ['https://iabetta.sitioz.com'];
$origin = $_SERVER['HTTP_ORIGIN'] ?? '';
if (in_array($origin, $allowed_origins)) {
    header("Access-Control-Allow-Origin: $origin");
    header("Access-Control-Allow-Credentials: true");
}
header("Access-Control-Allow-Methods: GET, POST, PUT, DELETE, OPTIONS");
header("Access-Control-Allow-Headers: Content-Type, Authorization, X-HTTP-Method-Override");
header("Content-Type: application/json");

if ($_SERVER['REQUEST_METHOD'] === 'OPTIONS') {
    http_response_code(200);
    exit;
}

session_start([
    'cookie_httponly' => true,
    'cookie_secure'   => true,
    'cookie_samesite' => 'Lax',
    'use_strict_mode' => true,
]);

// ==========================================================
// 3. Whitelist de tablas
// ==========================================================
$allowed_tables = [
    'acuarios', 'peces', 'usuarios', 'parametros', 'login',
    'verify', 'logout', 'reproducciones', 'especies', 'envios', 'transportadoras'
];

$path_info = explode('/', trim($_SERVER['PATH_INFO'] ?? '', '/'));
$table = $path_info[0] ?? null;
$id    = $path_info[1] ?? null;

if (!$table) {
    echo json_encode(["message" => "IABETTA API v1.0 - Sistema Activo"]);
    exit;
}

if (!in_array($table, $allowed_tables)) {
    http_response_code(404);
    echo json_encode(["error" => "Recurso no válido"]);
    exit;
}

// ==========================================================
// 4. Detectar método real (para soportar _method en POST)
// ==========================================================
$method = $_SERVER['REQUEST_METHOD'];
if ($method === 'POST' && isset($_POST['_method'])) {
    $method = strtoupper($_POST['_method']);
}

// ==========================================================
// 5. Función para obtener datos combinados (JSON o multipart)
// ==========================================================
function getInputData() {
    $isMultipart = isset($_SERVER['CONTENT_TYPE']) && 
                   strpos($_SERVER['CONTENT_TYPE'], 'multipart/form-data') !== false;
    
    if ($isMultipart) {
        // Datos de formulario (incluye _method si existe)
        $data = $_POST;
        // Eliminar _method para que no se guarde en la BD
        unset($data['_method']);
        return $data;
    } else {
        // JSON normal
        $input = json_decode(file_get_contents('php://input'), true);
        return $input ?? [];
    }
}

// ==========================================================
// 6. Función para procesar archivos subidos
// ==========================================================
function processUploadedFiles($allowedColumns) {
    global $allowed_mime;
    $fileData = [];
    
    foreach ($_FILES as $fieldName => $file) {
        // Solo procesar si el campo está entre las columnas de la tabla
        if (!in_array($fieldName, $allowedColumns)) {
            continue;
        }
        
        if ($file['error'] !== UPLOAD_ERR_OK) {
            // Si no hubo archivo, simplemente ignorar
            if ($file['error'] === UPLOAD_ERR_NO_FILE) continue;
            throw new Exception("Error al subir el archivo '$fieldName': código " . $file['error']);
        }
        
        // Validar tamaño
        if ($file['size'] > MAX_FILE_SIZE) {
            throw new Exception("El archivo '$fieldName' excede el tamaño máximo de " . (MAX_FILE_SIZE/1024/1024) . " MB");
        }
        
        // Validar MIME
        $finfo = finfo_open(FILEINFO_MIME_TYPE);
        $mime = finfo_file($finfo, $file['tmp_name']);
        finfo_close($finfo);
        if (!in_array($mime, $allowed_mime)) {
            throw new Exception("Tipo de archivo no permitido en '$fieldName'. Solo JPEG, PNG, WEBP, GIF.");
        }
        
        // Generar nombre único
        $extension = pathinfo($file['name'], PATHINFO_EXTENSION);
        $filename = uniqid() . '_' . bin2hex(random_bytes(8)) . '.' . $extension;
        $destino = UPLOAD_DIR . $filename;
        
        if (!move_uploaded_file($file['tmp_name'], $destino)) {
            throw new Exception("No se pudo guardar el archivo '$fieldName'");
        }
        
        // Guardar la ruta pública
        $fileData[$fieldName] = UPLOAD_URL . $filename;
    }
    
    return $fileData;
}

// ==========================================================
// 7. LOGIN, VERIFY, LOGOUT (sin cambios)
// ==========================================================
if ($table === 'login' && $method === 'POST') {
    $data = getInputData();
    $user = trim($data['usuario'] ?? '');
    $pass = trim($data['password'] ?? '');
    // ... (mismo código que tenías)
    if (empty($user) || empty($pass)) {
        http_response_code(400);
        echo json_encode(["error" => "Usuario y contraseña requeridos"]);
        exit;
    }
    $stmt = $pdo->prepare("SELECT id_usuario, password FROM usuarios WHERE usuario = ?");
    $stmt->execute([$user]);
    $usuario = $stmt->fetch(PDO::FETCH_ASSOC);
    if ($usuario && password_verify($pass, $usuario['password'])) {
        session_regenerate_id(true);
        $_SESSION['user_id'] = (int)$usuario['id_usuario'];
        $_SESSION['ip'] = $_SERVER['REMOTE_ADDR'];
        $_SESSION['user_agent'] = $_SERVER['HTTP_USER_AGENT'];
        echo json_encode(["status" => "success", "message" => "Bienvenido al criadero"]);
    } else {
        usleep(rand(200000, 500000));
        http_response_code(401);
        echo json_encode(["error" => "Credenciales incorrectas"]);
    }
    exit;
}

if ($table === 'verify' && $method === 'GET') {
    if (isset($_SESSION['user_id'])) {
        echo json_encode(["status" => "ok", "id_usuario" => $_SESSION['user_id']]);
    } else {
        http_response_code(401);
        echo json_encode(["error" => "No autenticado"]);
    }
    exit;
}

if ($table === 'logout' && $method === 'POST') {
    session_destroy();
    echo json_encode(["status" => "ok", "message" => "Sesión cerrada"]);
    exit;
}

// ==========================================================
// 8. Protección de recursos (sesión)
// ==========================================================
if (empty($_SESSION['user_id'])) {
    http_response_code(401);
    echo json_encode(["error" => "No autorizado"]);
    exit;
}
if ($_SESSION['ip'] !== $_SERVER['REMOTE_ADDR'] || $_SESSION['user_agent'] !== $_SERVER['HTTP_USER_AGENT']) {
    session_destroy();
    http_response_code(401);
    echo json_encode(["error" => "Sesión inválida"]);
    exit;
}

// ==========================================================
// 9. Funciones auxiliares
// ==========================================================
function getPrimaryKeyName($table) {
    $map = [
        'acuarios' => 'id_acuario',
        'peces' => 'id_pece',
        'usuarios' => 'id_usuario',
        'parametros' => 'id_parametro',
        'reproducciones' => 'id_reproduccion',
        'especies' => 'id_especie',
        'envios' => 'id_envio',
        'transportadoras' => 'id_transportadora'
    ];
    return $map[$table] ?? 'id';
}

function escapeIdentifier($identifier) {
    return '`' . str_replace('`', '', $identifier) . '`';
}

// ==========================================================
// 10. CRUD Genérico CON SOPORTE DE IMÁGENES
// ==========================================================
try {
    $escapedTable = escapeIdentifier($table);
    $pk = getPrimaryKeyName($table);
    $escapedPk = escapeIdentifier($pk);
    
    // Obtener columnas reales de la tabla una sola vez
    $stmtCols = $pdo->prepare("DESCRIBE $escapedTable");
    $stmtCols->execute();
    $realColumns = $stmtCols->fetchAll(PDO::FETCH_COLUMN);
    
    switch ($method) {
        case 'GET':
            if ($id) {
                if (!ctype_digit($id)) throw new Exception("ID inválido");
                $sql = "SELECT * FROM $escapedTable WHERE $escapedPk = ? AND (deleted_at IS NULL OR deleted_at = '0000-00-00 00:00:00')";
                $stmt = $pdo->prepare($sql);
                $stmt->execute([$id]);
                $result = $stmt->fetch(PDO::FETCH_ASSOC);
                if (!$result) {
                    http_response_code(404);
                    echo json_encode(["error" => "Registro no encontrado"]);
                } else {
                    echo json_encode($result);
                }
            } else {
                $sql = "SELECT * FROM $escapedTable WHERE (deleted_at IS NULL OR deleted_at = '0000-00-00 00:00:00') LIMIT 1000";
                $stmt = $pdo->query($sql);
                echo json_encode($stmt->fetchAll(PDO::FETCH_ASSOC));
            }
            break;
        
        case 'POST':
            // Obtener datos (texto + archivos)
            $inputData = getInputData();
            
            // Procesar archivos (si hay)
            if (!empty($_FILES)) {
                $uploadedPaths = processUploadedFiles($realColumns);
                // Mezclar con los datos de texto (los archivos sobreescriben si hay conflicto)
                $inputData = array_merge($inputData, $uploadedPaths);
            }
            
            if (empty($inputData)) {
                throw new Exception("Datos no proporcionados");
            }
            
            // Filtrar solo columnas que existen en la tabla (excluir PK y deleted_at)
            $filtered = array_filter($inputData, function($key) use ($realColumns, $pk) {
                return in_array($key, $realColumns) && $key !== $pk && $key !== 'deleted_at';
            }, ARRAY_FILTER_USE_KEY);
            
            if (empty($filtered)) {
                throw new Exception("No hay columnas válidas para insertar");
            }
            
            $escapedColumns = array_map('escapeIdentifier', array_keys($filtered));
            $columns = implode(',', $escapedColumns);
            $placeholders = implode(',', array_fill(0, count($filtered), '?'));
            $sql = "INSERT INTO $escapedTable ($columns) VALUES ($placeholders)";
            $stmt = $pdo->prepare($sql);
            $stmt->execute(array_values($filtered));
            
            echo json_encode(["status" => "success", "id" => $pdo->lastInsertId()]);
            break;
        
        case 'PUT':
            if (!$id || !ctype_digit($id)) throw new Exception("ID inválido");
            
            // Obtener datos según content-type
            $inputData = getInputData();
            
            // Procesar archivos si los hay
            if (!empty($_FILES)) {
                $uploadedPaths = processUploadedFiles($realColumns);
                $inputData = array_merge($inputData, $uploadedPaths);
            }
            
            if (empty($inputData)) {
                throw new Exception("Datos no proporcionados");
            }
            
            // Construir SET dinámicamente
            $updates = [];
            $params = [];
            foreach ($inputData as $key => $value) {
                if (in_array($key, $realColumns) && $key !== $pk && $key !== 'deleted_at') {
                    $updates[] = escapeIdentifier($key) . " = ?";
                    $params[] = $value;
                }
            }
            if (empty($updates)) {
                throw new Exception("No hay columnas válidas para actualizar");
            }
            $params[] = $id;
            $sql = "UPDATE $escapedTable SET " . implode(', ', $updates) . " WHERE $escapedPk = ? AND (deleted_at IS NULL OR deleted_at = '0000-00-00 00:00:00')";
            $stmt = $pdo->prepare($sql);
            $stmt->execute($params);
            echo json_encode(["status" => "updated"]);
            break;
        
        case 'DELETE':
            if (!$id || !ctype_digit($id)) throw new Exception("ID inválido");
            $sql = "UPDATE $escapedTable SET deleted_at = NOW() WHERE $escapedPk = ? AND (deleted_at IS NULL OR deleted_at = '0000-00-00 00:00:00')";
            $stmt = $pdo->prepare($sql);
            $stmt->execute([$id]);
            echo json_encode(["status" => "deleted"]);
            break;
        
        default:
            http_response_code(405);
            echo json_encode(["error" => "Método no permitido"]);
    }
} catch (Exception $e) {
    http_response_code(400);
    echo json_encode(["error" => $e->getMessage()]);
}