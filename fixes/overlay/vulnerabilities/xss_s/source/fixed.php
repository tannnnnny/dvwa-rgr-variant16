<?php
/*
 * [РГР-16 FIX F6] Збережене XSS у гостьовій книзі (CWE-79).
 *
 * БУЛО (low.php + dvwaGuestbook()):
 *   INSERT INTO guestbook ( comment, name ) VALUES ( '$message', '$name' );
 *   ... "Message: {$comment}"   // вивід із БД без екранування
 *
 * СТАЛО:
 *   - запис параметризованим запитом PDO (дані зберігаються як є, без
 *     «подвійного» екранування) з перевіркою довжини;
 *   - екранування ПРИ ВИВОДІ в dvwaGuestbook() (dvwaPage.inc.php) - саме
 *     воно нейтралізує і нові, і вже збережені раніше навантаження.
 */

if( isset( $_POST[ 'btnSign' ] ) ) {
	$message = trim( (string)( $_POST[ 'mtxMessage' ] ?? '' ) );
	$name    = trim( (string)( $_POST[ 'txtName' ] ?? '' ) );

	if( $message === '' || $name === '' || mb_strlen( $message ) > 300 || mb_strlen( $name ) > 30 ) {
		$html .= "<pre>Name (1-30) and message (1-300 characters) are required.</pre>";
	}
	else {
		$data = $db->prepare( 'INSERT INTO guestbook ( comment, name ) VALUES ( :message, :name );' );
		$data->bindValue( ':message', $message, PDO::PARAM_STR );
		$data->bindValue( ':name', $name, PDO::PARAM_STR );
		$data->execute();
	}
}
?>
