<?php
ob_start("ob_gzhandler");
header_remove("X-Powered-By");
header("Content-Type: application/json; charset=utf-8");
$raw = file_get_contents("_dependencies.json");
$data = json_decode($raw, false, 512, JSON_THROW_ON_ERROR);
echo json_encode($data, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR);
?>