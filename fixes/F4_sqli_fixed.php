<?php
/**
 * F4. SQL-ін'єкція у параметрі id (CWE-89).
 *
 * БУЛО (sqli/source/low.php):
 *   $id = $_REQUEST['id'];
 *   $query = "SELECT first_name, last_name FROM users WHERE user_id = '$id';";
 *   $result = mysqli_query($conn, $query);
 *   Вхід підставляється в текст запиту конкатенацією: '1 OR 1=1', UNION тощо.
 *
 * СТАЛО: підготовлений вираз із прив'язкою параметра + валідація типу.
 */
if (isset($_GET['Submit'])) {
    checkToken($_REQUEST['user_token'], $_SESSION['session_token'], 'index.php');
    $id = $_GET['id'];
    if (is_numeric($id)) {                 // очікуємо ціле
        $id = (int) $id;
        $stmt = $db->prepare('SELECT first_name, last_name FROM users WHERE user_id = :id LIMIT 1;');
        $stmt->bindValue(':id', $id, PDO::PARAM_INT);
        $stmt->execute();
        if ($row = $stmt->fetch(PDO::FETCH_ASSOC)) {
            $html .= 'First name: ' . htmlspecialchars($row['first_name']) . "<br>";
            $html .= 'Surname: '    . htmlspecialchars($row['last_name'])  . "<br>";
        }
    }
    generateSessionToken();
}
?>
