<?php
// Echo app: returns every value PHP parsed ($_GET, $_POST, $_FILES, JSON body).
// The same parser sits under Laravel and Symfony.
function flatten($v, &$out) {
    if (is_array($v)) {
        foreach ($v as $k => $x) { $out[] = (string)$k; flatten($x, $out); }
    } elseif ($v !== null) {
        $out[] = is_bool($v) ? ($v ? 'true' : 'false') : (string)$v;
    }
}
$seen = [];
flatten($_GET, $seen);
flatten($_POST, $seen);
foreach ($_FILES as $k => $f) {
    $seen[] = $k;
    $seen[] = (string)$f['name'];
    if (is_file($f['tmp_name'])) { $seen[] = file_get_contents($f['tmp_name']); }
}
$json = json_decode(file_get_contents('php://input'), true);
flatten($json, $seen);
header('Content-Type: application/json');
echo json_encode(['seen' => $seen]);
