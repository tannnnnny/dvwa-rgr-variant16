<?php
/*
 * [РГР-16 FIX F1] CSRF при зміні пароля (CWE-352).
 *
 * БУЛО (low.php): зміна пароля за GET-запитом
 *   if( isset( $_GET[ 'Change' ] ) ) { ...UPDATE users SET password = '$pass_new'... }
 *   - немає анти-CSRF токена, немає підтвердження поточного пароля,
 *     операція зі зміною стану доступна методом GET (працює з <img>/посилання),
 *     SQL-запит зібрано конкатенацією.
 *
 * СТАЛО:
 *   1) лише POST (GET-запит із параметрами нічого не змінює);
 *   2) обов'язковий анти-CSRF токен, прив'язаний до сесії
 *      (random_bytes(32), hash_equals - див. dvwaPage.inc.php);
 *   3) підтвердження поточного пароля (повторна автентифікація);
 *   4) параметризовані запити PDO;
 *   5) після зміни пароля - новий ідентифікатор сесії.
 */

if( $_SERVER[ 'REQUEST_METHOD' ] === 'POST' && isset( $_POST[ 'Change' ] ) ) {
	checkToken( $_POST[ 'user_token' ] ?? '', $_SESSION[ 'session_token' ] ?? '', 'index.php' );

	$pass_curr = (string)( $_POST[ 'password_current' ] ?? '' );
	$pass_new  = (string)( $_POST[ 'password_new' ] ?? '' );
	$pass_conf = (string)( $_POST[ 'password_conf' ] ?? '' );
	$user      = dvwaCurrentUser();

	$data = $db->prepare( 'SELECT password FROM users WHERE user = :user AND password = :password LIMIT 1;' );
	$data->bindValue( ':user', $user, PDO::PARAM_STR );
	$data->bindValue( ':password', md5( $pass_curr ), PDO::PARAM_STR );
	$data->execute();

	if( $pass_new !== '' && hash_equals( $pass_new, $pass_conf ) && $data->rowCount() === 1 ) {
		$upd = $db->prepare( 'UPDATE users SET password = :password WHERE user = :user;' );
		// MD5 залишено лише для сумісності зі схемою DVWA; рекомендація - Argon2id (розд. 5 звіту)
		$upd->bindValue( ':password', md5( $pass_new ), PDO::PARAM_STR );
		$upd->bindValue( ':user', $user, PDO::PARAM_STR );
		$upd->execute();
		session_regenerate_id( true );
		$html .= "<pre>Password Changed.</pre>";
	}
	else {
		$html .= "<pre>Passwords did not match or current password incorrect.</pre>";
	}
}

// новий токен на кожне відображення форми
generateSessionToken();

?>
