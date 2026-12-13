<?php
/*
 * [РГР-16 FIX F5] Відбите XSS (CWE-79).
 *
 * БУЛО (low.php):
 *   $html .= '<pre>Hello ' . $_GET[ 'name' ] . '</pre>';
 *   - введення вставляється в HTML як є.
 *
 * СТАЛО: контекстне екранування для HTML-тіла (htmlspecialchars з
 *        ENT_QUOTES | ENT_HTML5 і явним UTF-8) + обмеження довжини.
 */

if( array_key_exists( "name", $_GET ) && $_GET[ 'name' ] !== '' ) {
	$name = htmlspecialchars( mb_substr( (string)$_GET[ 'name' ], 0, 100 ), ENT_QUOTES | ENT_HTML5, 'UTF-8' );
	$html .= "<pre>Hello {$name}</pre>";
}
?>
