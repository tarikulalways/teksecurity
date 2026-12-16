<?php
/**
 * Traffic log reader and writer.
 *
 * @package TekSecurity
 */

namespace TekSecurity\Helpers;

use TekSecurity\Core\Installer;
use TekSecurity\Core\Options;
use TekSecurity\Helpers\Rules;

defined( 'ABSPATH' ) || exit;

/**
 * Every firewall decision goes through here.
 */
class Logger {

	/**
	 * Record a blocked or logged request.
	 *
	 * @param array $event {
	 *     @type string $attack_type One of the keys in Firewall::types().
	 *     @type string $rule_id     Rule identifier, e.g. TS-SQLI-1003.
	 *     @type string $rule_name   Human readable rule name.
	 *     @type string $action      blocked|logged.
	 *     @type string $method      HTTP method.
	 *     @type string $path        Request URI.
	 *     @type string $matched_in  Where the payload was found.
	 *     @type string $payload     The offending value.
	 * }
	 * @return int Inserted row id, or 0 on failure.
	 */
	public static function record( array $event ) {
		global $wpdb;

		$ip = isset( $event['ip'] ) ? $event['ip'] : Ip::current();

		// Everything below comes from the request the firewall just inspected,
		// so it is sanitised here, on the way into the database, rather than
		// trusted. Matching happens earlier, against the raw value.
		$row = array(
			'created_at'  => current_time( 'mysql' ),
			'attack_type' => self::clean( $event['attack_type'] ?? '', 32 ),
			'rule_id'     => self::clean( $event['rule_id'] ?? '', 40 ),
			'rule_name'   => self::clean( $event['rule_name'] ?? '', 190 ),
			'action'      => 'logged' === ( $event['action'] ?? '' ) ? 'logged' : 'blocked',
			'method'      => self::clean( $event['method'] ?? 'GET', 10 ),
			'path'        => substr( esc_url_raw( self::redact_query( $event['path'] ?? '' ) ), 0, 2000 ),
			'matched_in'  => self::clean( $event['matched_in'] ?? '', 190 ),
			'payload'     => self::is_secret_field( $event['matched_in'] ?? '' )
				? '[hidden: sensitive field]'
				: self::evidence( self::redact_query( $event['payload'] ?? '' ), 2000 ),
			'ip'          => self::clean( $ip, 45 ),
			'country'     => self::clean( $event['country'] ?? Ip::country( $ip ), 2 ),
			'user_agent'  => self::clean( $event['user_agent'] ?? Ip::user_agent(), 500 ),
			'user_id'     => (int) ( $event['user_id'] ?? get_current_user_id() ),
		);

		$inserted = $wpdb->insert( Installer::table( 'events' ), $row ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery

		if ( ! $inserted ) {
			return 0;
		}

		$id  = (int) $wpdb->insert_id;
		$row['id'] = $id;

		/**
		 * Fires after a firewall event has been written to the log.
		 *
		 * @param array $row The stored row.
		 */
		do_action( 'teksecurity_event_logged', $row );

		return $id;
	}

	/**
	 * Whether the matched field holds a password, key, token or code.
	 *
	 * The traffic log is readable in the admin and ends up in exports and
	 * backups, so the value of such a field is never written to it. The rule
	 * and the field name are still logged, which is what explains the block.
	 *
	 * @param string $matched_in Where the match was found, e.g. "pwd (body)".
	 * @return bool
	 */
	protected static function is_secret_field( $matched_in ) {
		$name = (string) strtok( (string) $matched_in, ' ' );

		return self::is_secret_name( $name )
			|| false !== strpos( (string) $matched_in, '(cookie)' );
	}

	/**
	 * Whether a parameter name says its value must not be stored.
	 *
	 * @param string $name Parameter name.
	 * @return bool
	 */
	protected static function is_secret_name( $name ) {
		// "auth(?!or)": `author` is an ordinary field and useful evidence.
		return 1 === preg_match( '/pass|pwd|secret|token|nonce|auth(?!or)|key|otp|2fa|code|cvv|card|cookie/i', $name );
	}

	/**
	 * Blank the secret values in a URL's query string.
	 *
	 * A password-reset key or login token travels in the address, so the path
	 * of a blocked request needs the same care as its fields.
	 *
	 * @param mixed $text URL, or text holding one.
	 * @return string
	 */
	protected static function redact_query( $text ) {
		return (string) preg_replace_callback(
			'/([?&])([^=&#?]+)=([^&#\s]*)/',
			static function ( $part ) {
				return self::is_secret_name( rawurldecode( $part[2] ) )
					? $part[1] . $part[2] . '=hidden'
					: $part[0];
			},
			(string) $text
		);
	}

	/**
	 * Sanitise a short, structured value on its way into the log table.
	 *
	 * @param mixed $value  Raw value, usually taken from the request.
	 * @param int   $length Maximum stored length.
	 * @return string
	 */
	protected static function clean( $value, $length ) {
		return substr( sanitize_text_field( (string) $value ), 0, $length );
	}

	/**
	 * Sanitise the matched payload without destroying the evidence.
	 *
	 * `sanitize_text_field()` is wrong here: it strips the tags and the
	 * percent-encoded octets that are the whole reason the request was
	 * blocked, which would leave the log showing an empty attack. So the
	 * value is made safe instead of blanked - invalid UTF-8 is dropped,
	 * control characters and null bytes are removed, and the length is
	 * capped. It is stored as text, never executed, and escaped on output.
	 *
	 * @param mixed $value  Matched value from the request.
	 * @param int   $length Maximum stored length.
	 * @return string
	 */
	protected static function evidence( $value, $length ) {
		$value = wp_check_invalid_utf8( (string) $value, true );
		$value = preg_replace( '/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/', '', $value );

		return substr( (string) $value, 0, $length );
	}

	/**
	 * Query the traffic log.
	 *
	 * @param array $args {
	 *     @type string $search   Free text over IP, path, rule and type.
	 *     @type string $action   all|blocked|logged.
	 *     @type string $type     all|<attack type>.
	 *     @type int    $page     Zero-based page index.
	 *     @type int    $per_page Rows per page.
	 *     @type int    $days     Restrict to the last N days.
	 * }
	 * @return array { @type array $rows, @type int $total }
	 */
	public static function query( array $args = array() ) {
		global $wpdb;

		$args = wp_parse_args(
			$args,
			array(
				'search'   => '',
				'action'   => 'all',
				'type'     => 'all',
				'page'     => 0,
				'per_page' => 12,
				'days'     => 0,
			)
		);

		$table  = esc_sql( Installer::table( 'events' ) );
		$where  = array( '1=%d' );
		$params = array( 1 );

		if ( 'all' !== $args['action'] && '' !== $args['action'] ) {
			$where[]  = 'action = %s';
			$params[] = strtolower( $args['action'] );
		}

		if ( 'all' !== $args['type'] && '' !== $args['type'] ) {
			$where[]  = 'attack_type = %s';
			$params[] = $args['type'];
		}

		if ( $args['days'] > 0 ) {
			$where[]  = 'created_at >= %s';
			$params[] = gmdate( 'Y-m-d H:i:s', strtotime( '-' . (int) $args['days'] . ' days', self::now() ) );
		}

		if ( '' !== trim( (string) $args['search'] ) ) {
			$like     = '%' . $wpdb->esc_like( trim( $args['search'] ) ) . '%';
			$where[]  = '(ip LIKE %s OR path LIKE %s OR rule_id LIKE %s OR attack_type LIKE %s OR rule_name LIKE %s)';
			$params   = array_merge( $params, array( $like, $like, $like, $like, $like ) );
		}

		// $clause is built above from this method's own fixed fragments; every
		// value the caller supplied travels as a placeholder in $params.
		$clause   = implode( ' AND ', $where );
		$per_page = max( 1, min( 100, (int) $args['per_page'] ) );
		$offset   = max( 0, (int) $args['page'] ) * $per_page;

		// The placeholders live inside $clause, which is assembled above, so the
		// sniffs that count them statically cannot see them.
		// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQLPlaceholders, PluginCheck.Security.DirectDB.UnescapedDBParameter
		$total = (int) $wpdb->get_var(
			$wpdb->prepare( "SELECT COUNT(*) FROM {$table} WHERE {$clause}", $params )
		);

		$rows = $wpdb->get_results(
			$wpdb->prepare(
				"SELECT * FROM {$table} WHERE {$clause} ORDER BY created_at DESC, id DESC LIMIT %d OFFSET %d",
				array_merge( $params, array( $per_page, $offset ) )
			),
			ARRAY_A
		);
		// phpcs:enable

		return array(
			'rows'  => array_map( array( __CLASS__, 'shape' ), (array) $rows ),
			'total' => $total,
		);
	}

	/**
	 * Fetch a single event.
	 *
	 * @param int $id Event id.
	 * @return array|null
	 */
	public static function find( $id ) {
		global $wpdb;

		$table = esc_sql( Installer::table( 'events' ) );
		// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.DirectDatabaseQuery
		$row = $wpdb->get_row( $wpdb->prepare( "SELECT * FROM {$table} WHERE id = %d", (int) $id ), ARRAY_A );

		return $row ? self::shape( $row ) : null;
	}

	/**
	 * Count events grouped by attack type within a window.
	 *
	 * @param int $days Window in days.
	 * @return array type => count
	 */
	public static function counts_by_type( $days = 7 ) {
		global $wpdb;

		$table = esc_sql( Installer::table( 'events' ) );
		$since = gmdate( 'Y-m-d H:i:s', strtotime( '-' . (int) $days . ' days', self::now() ) );

		// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.DirectDatabaseQuery
		$rows = $wpdb->get_results( $wpdb->prepare( "SELECT attack_type, COUNT(*) AS total FROM {$table} WHERE created_at >= %s GROUP BY attack_type", $since ), ARRAY_A );

		$out = array();
		foreach ( (array) $rows as $row ) {
			$out[ $row['attack_type'] ] = (int) $row['total'];
		}

		return $out;
	}

	/**
	 * Blocked counts for each of the last N days, oldest first.
	 *
	 * @param int $days Number of days including today.
	 * @return array List of [ 'date' => Y-m-d, 'total' => int ].
	 */
	public static function blocked_by_day( $days = 7 ) {
		global $wpdb;

		$table = esc_sql( Installer::table( 'events' ) );
		$since = gmdate( 'Y-m-d 00:00:00', strtotime( '-' . ( (int) $days - 1 ) . ' days', self::now() ) );

		// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.DirectDatabaseQuery
		$rows = $wpdb->get_results( $wpdb->prepare( "SELECT DATE(created_at) AS day, COUNT(*) AS total FROM {$table} WHERE action = 'blocked' AND created_at >= %s GROUP BY DATE(created_at)", $since ), ARRAY_A );

		$totals = array();
		foreach ( (array) $rows as $row ) {
			$totals[ $row['day'] ] = (int) $row['total'];
		}

		$series = array();
		for ( $i = (int) $days - 1; $i >= 0; $i-- ) {
			$date     = gmdate( 'Y-m-d', strtotime( '-' . $i . ' days', self::now() ) );
			$series[] = array(
				'date'  => $date,
				'total' => isset( $totals[ $date ] ) ? $totals[ $date ] : 0,
			);
		}

		return $series;
	}

	/**
	 * Aggregate numbers for the dashboard.
	 *
	 * @return array
	 */
	public static function summary() {
		global $wpdb;

		$table = esc_sql( Installer::table( 'events' ) );
		$today = gmdate( 'Y-m-d 00:00:00', self::now() );
		$yest  = gmdate( 'Y-m-d 00:00:00', strtotime( '-1 day', self::now() ) );
		$week  = gmdate( 'Y-m-d H:i:s', strtotime( '-7 days', self::now() ) );

		// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.DirectDatabaseQuery
		$blocked_today = (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM {$table} WHERE action = 'blocked' AND created_at >= %s", $today ) );
		$blocked_yest  = (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM {$table} WHERE action = 'blocked' AND created_at >= %s AND created_at < %s", $yest, $today ) );
		$blocked_week  = (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM {$table} WHERE action = 'blocked' AND created_at >= %s", $week ) );
		$logged_week   = (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM {$table} WHERE action = 'logged' AND created_at >= %s", $week ) );
		$unique_ips    = (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(DISTINCT ip) FROM {$table} WHERE created_at >= %s", $week ) );
		$last_blocked  = $wpdb->get_var( $wpdb->prepare( "SELECT created_at FROM {$table} WHERE action = 'blocked' AND created_at >= %s ORDER BY created_at DESC LIMIT 1", $week ) );
		// phpcs:enable

		return array(
			'blocked_today'     => $blocked_today,
			'blocked_yesterday' => $blocked_yest,
			'blocked_week'      => $blocked_week,
			'logged_week'       => $logged_week,
			'unique_ips'        => $unique_ips,
			'last_blocked_at'   => $last_blocked ? self::to_iso( $last_blocked ) : null,
		);
	}

	/**
	 * Delete events older than the retention window.
	 *
	 * @return int Rows removed.
	 */
	public static function prune() {
		global $wpdb;

		$days  = max( 1, (int) Options::get( 'data.retention', 30 ) );
		$table = esc_sql( Installer::table( 'events' ) );
		$since = gmdate( 'Y-m-d H:i:s', strtotime( '-' . $days . ' days', self::now() ) );

		// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.DirectDatabaseQuery
		return (int) $wpdb->query( $wpdb->prepare( "DELETE FROM {$table} WHERE created_at < %s", $since ) );
	}

	/**
	 * Normalise a database row for the REST API.
	 *
	 * @param array $row Raw row.
	 * @return array
	 */
	protected static function shape( array $row ) {
		return array(
			'id'         => (int) $row['id'],
			'createdAt'  => self::to_iso( $row['created_at'] ),
			'type'       => $row['attack_type'],
			'ruleId'     => $row['rule_id'],
			// Names are stored in English; translate on the way out.
			'ruleName'   => Rules::rule_name( $row['rule_id'], $row['rule_name'] ),
			'action'     => $row['action'],
			'method'     => $row['method'],
			'path'       => $row['path'],
			'matchedIn'  => $row['matched_in'],
			'payload'    => Rules::payload_label( $row['rule_id'], $row['payload'] ),
			'ip'         => $row['ip'],
			'country'    => $row['country'],
			'userAgent'  => $row['user_agent'],
			'userId'     => (int) $row['user_id'],
		);
	}

	/**
	 * Convert a site-local MySQL datetime to an ISO 8601 string.
	 *
	 * @param string $mysql Datetime.
	 * @return string
	 */
	protected static function to_iso( $mysql ) {
		return gmdate( 'c', (int) get_gmt_from_date( $mysql, 'U' ) );
	}

	/**
	 * Current site-local timestamp.
	 *
	 * @return int
	 */
	protected static function now() {
		return (int) current_time( 'timestamp' ); // phpcs:ignore WordPress.DateTime.CurrentTimeTimestamp
	}
}
