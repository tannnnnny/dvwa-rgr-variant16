<?php
/**
 * F5. Відбите XSS (CWE-79).
 *
 * БУЛО (xss_r/source/low.php):
 *   $html .= '<pre>Hello ' . $_GET['name'] . '</pre>';
 *   Вхід виводиться в HTML без екранування -> виконання скрипту.
 *
 * СТАЛО: контекстне екранування виводу htmlspecialchars() з прапорцями
 *        ENT_QUOTES | ENT_HTML5 і явним кодуванням.
 */
if (array_key_exists('name', $_GET) && $_GET['name'] !== null) {
    $name = htmlspecialchars($_GET['name'], ENT_QUOTES | ENT_HTML5, 'UTF-8');
    $html .= "<pre>Hello {$name}</pre>";
}
?>
