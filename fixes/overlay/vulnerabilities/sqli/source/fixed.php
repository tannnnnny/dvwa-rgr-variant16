<?php
/*
 * [РГР-16 FIX F4] SQL-ін'єкція у параметрі id (CWE-89).
 *
 * БУЛО (low.php):
 *   $id = $_REQUEST[ 'id' ];
 *   $query = "SELECT first_name, last_name FROM users WHERE user_id = '$id';";
 *   - введення конкатенується в текст SQL: ' OR '1'='1, UNION SELECT ...
 *
 * СТАЛО: сувора валідація (лише ціле додатне число), підготовлений запит
 *        PDO з прив'язкою параметра, не більше одного рядка, екранування виводу.
 */

if( isset( $_REQUEST[ 'Submit' ] ) ) {
	$id = filter_var( $_REQUEST[ 'id' ] ?? '', FILTER_VALIDATE_INT, [ 'options' => [ 'min_range' => 1 ] ] );

	if( $id === false ) {
		$html .= "<pre>User ID must be a positive integer.</pre>";
	}
	else {
		$data = $db->prepare( 'SELECT first_name, last_name FROM users WHERE user_id = :id LIMIT 1;' );
		$data->bindValue( ':id', $id, PDO::PARAM_INT );
		$data->execute();
		if( $row = $data->fetch( PDO::FETCH_ASSOC ) ) {
			$first = htmlspecialchars( $row[ 'first_name' ], ENT_QUOTES | ENT_HTML5, 'UTF-8' );
			$last  = htmlspecialchars( $row[ 'last_name' ],  ENT_QUOTES | ENT_HTML5, 'UTF-8' );
			$html .= "<pre>ID: {$id}<br />First name: {$first}<br />Surname: {$last}</pre>";
		}
	}
}
?>
