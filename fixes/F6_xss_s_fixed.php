<?php
/**
 * F6. Збережене XSS у гостьовій книзі (CWE-79).
 *
 * БУЛО (xss_s/source/low.php):
 *   $message = $_POST['mtxMessage']; $name = $_POST['txtName'];
 *   INSERT INTO guestbook (comment, name) VALUES ('$message','$name')
 *   Введення зберігається й виводиться без екранування -> скрипт
 *   виконується в кожного відвідувача сторінки.
 *
 * СТАЛО: екранування на вході (захист від подвійного тлумачення)
 *        та параметризований запис; вивід також екранується.
 */
if (isset($_POST['btnSign'])) {
    checkToken($_REQUEST['user_token'], $_SESSION['session_token'], 'index.php');
    $message = trim($_POST['mtxMessage']);
    $name    = trim($_POST['txtName']);
    // екранування спецсимволів HTML + обмеження довжини
    $message = htmlspecialchars(substr($message, 0, 500), ENT_QUOTES | ENT_HTML5, 'UTF-8');
    $name    = htmlspecialchars(substr($name, 0, 100),    ENT_QUOTES | ENT_HTML5, 'UTF-8');
    $stmt = $db->prepare('INSERT INTO guestbook (comment, name) VALUES (:c, :n);');
    $stmt->bindValue(':c', $message, PDO::PARAM_STR);
    $stmt->bindValue(':n', $name,    PDO::PARAM_STR);
    $stmt->execute();
}
?>
