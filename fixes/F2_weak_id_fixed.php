<?php
/**
 * F2. Слабкі ідентифікатори сесії (CWE-330, CWE-384).
 *
 * БУЛО (weak_id/source/low.php):
 *   $_SESSION['last_session_id']++; $cookie_value = $_SESSION['last_session_id'];
 *   setcookie("dvwaSession", $cookie_value);
 *   Значення — послідовне ціле (1,2,3,...), тривіально вгадати.
 *
 * СТАЛО: 160-бітне значення з криптографічно стійкого генератора,
 *        непередбачуване й унікальне; cookie з прапорцями захисту.
 */
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $cookie_value = bin2hex(random_bytes(20)); // 160 біт ентропії
    setcookie('dvwaSession', $cookie_value, [
        'expires'  => time() + 3600,
        'path'     => '/vulnerabilities/weak_id/',
        'domain'   => $_SERVER['HTTP_HOST'],
        'secure'   => true,     // F3
        'httponly' => true,     // F3
        'samesite' => 'Strict', // F3
    ]);
}
?>
