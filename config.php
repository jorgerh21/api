<?php
$host = "localhost";
$db_name = "root";
$username = "iabetta"; // Cambia esto por tu usuario
$password = "";     // Cambia esto por tu contraseña

try {
    $pdo = new PDO("mysql:host=$host;dbname=$db_name;charset=utf8", $username, $password);
    
    // LA CORRECCI�0�7N EST�0�9 EN ESTA L�0�1NEA:
    $pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
    
} catch (PDOException $e) {
    die("Error de conexi��n: " . $e->getMessage());
}
?>
