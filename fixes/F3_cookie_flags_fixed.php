<?php
/**
 * F3. Відсутні атрибути захисту cookie сесії (CWE-1004, CWE-614, CWE-1275).
 *
 * БУЛО (dvwa/includes/dvwaPage.inc.php, рівень != impossible):
 *   $httponly = false; $samesite = ""; $secure = false;
 *   session_set_cookie_params([... 'secure'=>false,'httponly'=>false,'samesite'=>'' ]);
 *   Cookie сесії доступний із JavaScript (крадіжка через XSS) і додається
 *   до міжсайтових запитів (посилює CSRF).
 *
 * СТАЛО: завжди вмикаємо HttpOnly, Secure і SameSite=Strict незалежно
 *        від рівня, а при автентифікації перегенеровуємо ідентифікатор
 *        сесії (захист від фіксації сесії, CWE-384).
 */
function dvwa_start_session_fixed() {
    $params = [
        'lifetime' => 86400,
        'path'     => '/',
        'domain'   => parse_url($_SERVER['HTTP_HOST'], PHP_URL_HOST),
        'secure'   => true,
        'httponly' => true,
        'samesite' => 'Strict',
    ];
    if (session_status() === PHP_SESSION_ACTIVE) {
        session_write_close();
    }
    session_set_cookie_params($params);
    session_start();
    session_regenerate_id(true); // новий ID після входу -> без фіксації сесії
}
?>
