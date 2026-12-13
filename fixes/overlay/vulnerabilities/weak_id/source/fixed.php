<?php
/*
 * [РГР-16 FIX F2] Передбачувані ідентифікатори сесії (CWE-330, CWE-341).
 *
 * БУЛО (low.php):
 *   $_SESSION['last_session_id']++;
 *   setcookie("dvwaSession", $_SESSION['last_session_id']);   // 1, 2, 3, ...
 *   - значення є лічильником: наступне тривіально передбачити;
 *   - cookie без HttpOnly / SameSite / Secure (F3).
 *
 * СТАЛО: 256 біт із криптографічно стійкого генератора (random_bytes),
 *        cookie з HttpOnly, SameSite=Strict і Secure (якщо HTTPS).
 */

$html = "";

if( $_SERVER[ 'REQUEST_METHOD' ] === 'POST' ) {
	$cookie_value = bin2hex( random_bytes( 32 ) );   // 64 hex-символи = 256 біт
	setcookie( 'dvwaSession', $cookie_value, [
		'expires'  => time() + 3600,
		'path'     => '/vulnerabilities/weak_id/',
		'secure'   => dvwa_is_https(),
		'httponly' => true,
		'samesite' => 'Strict',
	] );
}
?>
