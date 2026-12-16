<?php
/**
 * Web application firewall.
 *
 * @package TekSecurity
 */

namespace TekSecurity\Modules;

use TekSecurity\Core\Installer;
use TekSecurity\Core\Options;
use TekSecurity\Core\Plugin;
use TekSecurity\Helpers\Input;
use TekSecurity\Helpers\Ip;
use TekSecurity\Helpers\IpList;
use TekSecurity\Helpers\Logger;
use TekSecurity\Helpers\Rules;

defined( 'ABSPATH' ) || exit;

/**
 * Inspects each request before WordPress finishes loading.
 */
class Firewall {

	/**
	 * Rule exclusions, loaded once.
	 *
	 * @var array|null
	 */
	protected static $exclusions = null;

	/**
	 * Hook into the request lifecycle.
	 *
	 * @return void
	 */
	public function register() {
		add_action( 'plugins_loaded', array( $this, 'inspect' ), 1 );
	}

	/**
	 * Run the firewall against the current request.
	 *
	 * @return void
	 */
	public function inspect() {
		if ( ( defined( 'WP_CLI' ) && WP_CLI ) || ( defined( 'DOING_CRON' ) && DOING_CRON ) ) {
			return;
		}

		/**
		 * Short-circuit the firewall for a request.
		 *
		 * @param bool $skip Whether to skip inspection.
		 */
		if ( apply_filters( 'teksecurity_skip_firewall', false ) ) {
			return;
		}

		$ip = Ip::current();

		if ( IpList::is_allowed( $ip ) ) {
			return;
		}

		if ( IpList::is_blocked( $ip ) ) {
			Logger::record(
				array(
					'attack_type' => 'malicious',
					'rule_id'     => 'TS-IP-0001',
					'rule_name'   => 'Address is on your blocklist',
					'action'      => 'blocked',
					'method'      => self::method(),
					'path'        => self::uri(),
					'matched_in'  => 'ip',
					'payload'     => $ip,
				)
			);
			$this->deny();
		}

		if ( 'off' === Options::get( 'firewall.mode', 'protect' ) ) {
			return;
		}

		if ( self::is_trusted_author() ) {
			return;
		}

		$hit = $this->match();

		if ( ! $hit ) {
			return;
		}

		$mode   = Options::get( 'firewall.mode', 'protect' );
		$module = Options::get( 'firewall.modules.' . $hit['type'], array() );
		$action = 'learning' === $mode || 'log' === ( $module['act'] ?? 'block' ) ? 'logged' : 'blocked';

		Logger::record(
			array(
				'attack_type' => $hit['type'],
				'rule_id'     => $hit['rule_id'],
				'rule_name'   => $hit['rule_name'],
				'action'      => $action,
				'method'      => self::method(),
				'path'        => self::uri(),
				'matched_in'  => $hit['matched_in'],
				'payload'     => $hit['payload'],
			)
		);

		if ( 'blocked' === $action ) {
			$this->deny();
		}
	}

	/**
	 * Whether this request comes from someone already allowed to post markup.
	 *
	 * The signatures hunt for exactly what an administrator legitimately types
	 * all day: an `<svg>` icon, a YouTube `<iframe>`, an `onclick` handler, a
	 * tracking `<script>`, a sentence that happens to contain "union select".
	 * Running them against a trusted author turns ordinary editing into a 403
	 * and makes the plugin unusable on a real site.
	 *
	 * `unfiltered_html` is the right test because it is the capability core
	 * itself uses to decide who may save raw markup: on a single site that is
	 * administrators and editors, on multisite only super admins. Someone who
	 * can already save a `<script>` through the editor gains nothing by
	 * smuggling one past the firewall, so there is nothing left to protect
	 * against. Everyone else - logged out, subscribers, customers, contributors
	 * - is still inspected in full.
	 *
	 * The IP blocklist and the rate limiter run before this and are not
	 * affected: a blocked address stays blocked whoever it claims to be.
	 *
	 * @return bool
	 */
	public static function is_trusted_author() {
		$trusted = is_user_logged_in() && current_user_can( 'unfiltered_html' );

		/**
		 * Filter whether the signature scan is skipped for this user.
		 *
		 * @param bool $trusted Whether the current user may post markup.
		 */
		return (bool) apply_filters( 'teksecurity_trusted_author', $trusted );
	}

	/**
	 * Find the first signature that matches the request.
	 *
	 * @return array|null
	 */
	protected function match() {
		$candidates = $this->candidates();
		$signatures = Rules::signatures();
		$path       = Input::path();

		foreach ( $signatures as $module => $rules ) {
			$settings = Options::get( 'firewall.modules.' . $module, array( 'on' => true ) );

			if ( empty( $settings['on'] ) ) {
				continue;
			}

			foreach ( $rules as $rule ) {
				if ( '' === $rule['pattern'] ) {
					continue; // Upload and author rules run inside the Hardening module.
				}

				if ( self::is_excluded( $rule['id'], $path ) ) {
					continue;
				}

				foreach ( $rule['scope'] as $scope ) {
					if ( empty( $candidates[ $scope ] ) ) {
						continue;
					}

					foreach ( $candidates[ $scope ] as $where => $value ) {
						if ( ! is_string( $value ) || '' === $value ) {
							continue;
						}

						if ( preg_match( $rule['pattern'], $value, $found, PREG_OFFSET_CAPTURE ) ) {
							return array(
								'type'       => $module,
								'rule_id'    => $rule['id'],
								'rule_name'  => $rule['name'],
								'matched_in' => $where,
								// Keep the part that matched, wherever it sits.
								'payload'    => substr( $value, max( 0, $found[0][1] - 100 ), 500 ),
							);
						}
					}
				}
			}
		}

		return null;
	}

	/**
	 * Flatten the request into the scopes the signatures test.
	 *
	 * @return array
	 */
	protected function candidates() {
		$uri   = self::uri();
		$query = Input::query();
		$body  = Input::body();

		// Some rules only make sense against the parameter name and its value
		// together, e.g. "roles[]=administrator".
		$pairs = array();
		foreach ( array_merge( $query, $body ) as $label => $value ) {
			$name            = trim( (string) strtok( (string) $label, ' ' ) );
			$pairs[ $label ] = $name . '=' . $value;
		}

		$candidates = array(
			'path'   => array( 'path' => rawurldecode( $uri ) ),
			'query'  => $query,
			'body'   => $body,
			'cookie' => Input::cookies(),
			'pair'   => $pairs,
		);

		$agent = Ip::user_agent();
		if ( '' !== $agent ) {
			$candidates['useragent'] = array( 'User-Agent (header)' => $agent );
		}

		$reset_key = Input::query_value( 'key' );
		if ( null !== $reset_key && false !== strpos( $uri, 'action=rp' ) ) {
			$candidates['resetkey'] = array( 'key (query)' => $reset_key );
		}

		/**
		 * Filter the request values the firewall inspects.
		 *
		 * @param array $candidates Scope => [ label => value ].
		 */
		return apply_filters( 'teksecurity_firewall_candidates', $candidates );
	}

	/**
	 * Whether a rule is excluded on a path.
	 *
	 * Public and static because an exclusion the owner added from the traffic
	 * log has to mean the same thing wherever the rule it names runs: the
	 * signature scan here, the rate limiter in Hardening and the virtual
	 * patches in Vulnerability all ask this same question.
	 *
	 * @param string $rule_id Rule identifier.
	 * @param string $path    Request path without the query string. Defaults to
	 *                        the current request.
	 * @return bool
	 */
	public static function is_excluded( $rule_id, $path = null ) {
		$path = null === $path ? Input::path() : $path;

		foreach ( self::exclusions() as $row ) {
			if ( $row['ruleId'] === $rule_id && $row['path'] === $path ) {
				return true;
			}
		}

		return false;
	}

	/**
	 * Every rule exclusion.
	 *
	 * @return array
	 */
	public static function exclusions() {
		global $wpdb;

		if ( null === self::$exclusions ) {
			$table = esc_sql( Installer::table( 'exclusions' ) );
			// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.DirectDatabaseQuery
			$rows = $wpdb->get_results( "SELECT id, rule_id, path, created_at FROM {$table} ORDER BY created_at DESC, id DESC", ARRAY_A );

			self::$exclusions = array_map(
				static function ( $row ) {
					return array(
						'id'        => (int) $row['id'],
						'ruleId'    => $row['rule_id'],
						'path'      => $row['path'],
						'createdAt' => $row['created_at'],
					);
				},
				(array) $rows
			);
		}

		return self::$exclusions;
	}

	/**
	 * Add a rule exclusion.
	 *
	 * @param string $rule_id Rule identifier.
	 * @param string $path    Path the rule should skip.
	 * @return array
	 */
	public static function add_exclusion( $rule_id, $path ) {
		global $wpdb;

		$rule_id = substr( sanitize_text_field( $rule_id ), 0, 40 );
		$path    = substr( esc_url_raw( $path ), 0, 190 );

		$table = esc_sql( Installer::table( 'exclusions' ) );

		// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.DirectDatabaseQuery
		$wpdb->query(
			$wpdb->prepare(
				"INSERT IGNORE INTO {$table} (rule_id, path, created_at) VALUES (%s, %s, %s)",
				$rule_id,
				$path,
				current_time( 'mysql' )
			)
		);
		// phpcs:enable

		self::$exclusions = null;

		return array(
			'id'        => (int) $wpdb->insert_id,
			'ruleId'    => $rule_id,
			'path'      => $path,
			'createdAt' => current_time( 'mysql' ),
		);
	}

	/**
	 * Remove a rule exclusion.
	 *
	 * @param int $id Row id.
	 * @return bool
	 */
	public static function remove_exclusion( $id ) {
		global $wpdb;

		self::$exclusions = null;

		return (bool) $wpdb->delete( Installer::table( 'exclusions' ), array( 'id' => (int) $id ), array( '%d' ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
	}

	/**
	 * Send a 403 and stop.
	 *
	 * @return void
	 */
	protected function deny() {
		/**
		 * Fires just before the firewall ends a blocked request.
		 */
		do_action( 'teksecurity_request_blocked' );

		if ( ! headers_sent() ) {
			status_header( 403 );
			nocache_headers();
			header( 'Content-Type: text/html; charset=utf-8' );
			header( 'X-TekSecurity: blocked' );
		}

		wp_die(
			esc_html( Plugin::early_text( 'This request was blocked by the site firewall. If you think this is a mistake, contact the site owner.', 'block_message' ) ),
			esc_html( Plugin::early_text( 'Request blocked', 'block_title' ) ),
			array( 'response' => 403 )
		);
	}

	/**
	 * Request method.
	 *
	 * @return string
	 */
	public static function method() {
		return Input::method();
	}

	/**
	 * Request URI.
	 *
	 * Read through Helpers\Input, which is the single place the plugin touches
	 * the raw request and which documents why a firewall cannot sanitise a
	 * value before its signatures have matched it.
	 *
	 * @return string
	 */
	public static function uri() {
		return Input::uri();
	}
}
