<?php
/**
 * F1. CSRF — зміна пароля (CWE-352).
 *
 * БУЛО (vulnerabilities/csrf/source/low.php):
 *   if( isset( $_GET['Change'] ) ) {
 *       if( $pass_new == $pass_conf ) { ... UPDATE users SET password ... }
 *   }
 *   Пароль змінюється лише за наявності GET-параметрів, без анти-CSRF
 *   токена та без підтвердження поточного пароля. Досить, щоб жертва
 *   відкрила підготовлений URL/сторінку.
 *
 * СТАЛО (виправлення): три незалежні умови.
 *   1) операція лише через POST;
 *   2) обов'язковий анти-CSRF токен, прив'язаний до сесії;
 *   3) підтвердження поточного пароля;
 *   4) параметризований запит до БД.
 */
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['Change'])) {
    // 2) анти-CSRF токен
    checkToken($_REQUEST['user_token'], $_SESSION['session_token'], 'index.php');

    $pass_curr = md5(stripslashes($_POST['password_current']));
    $pass_new  = $_POST['password_new'];
    $pass_conf = $_POST['password_conf'];

    // 3) перевірка поточного пароля параметризованим запитом
    $stmt = $db->prepare('SELECT password FROM users WHERE user = :user AND password = :cur LIMIT 1;');
    $stmt->bindValue(':user', dvwaCurrentUser(), PDO::PARAM_STR);
    $stmt->bindValue(':cur',  $pass_curr,        PDO::PARAM_STR);
    $stmt->execute();

    if ($pass_new === $pass_conf && $stmt->rowCount() === 1) {
        $upd = $db->prepare('UPDATE users SET password = :pw WHERE user = :user;');
        $upd->bindValue(':pw',   md5(stripslashes($pass_new)), PDO::PARAM_STR);
        $upd->bindValue(':user', dvwaCurrentUser(),            PDO::PARAM_STR);
        $upd->execute();
        $html .= '<pre>Password Changed.</pre>';
    } else {
        $html .= '<pre>Passwords did not match or current password incorrect.</pre>';
    }
}
generateSessionToken();
?>
