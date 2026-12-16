<?php
/**
 * Visitor IP resolution and CIDR matching.
 *
 * @package TekSecurity
 */

namespace TekSecurity\Helpers;

use TekSecurity\Core\Options;

defined( 'ABSPATH' ) || exit;

/**
 * Reads the real visitor IP according to the configured proxy source.
 */
class Ip {

	/**
	 * Resolved IP for this request.
	 *
	 * @var string|null
	 */
	protected static $current = null;

	/**
	 * Header to read for each proxy setting.
	 *
	 * @return array
	 */
	protected static function sources() {
		return array(
			'direct'     => 'REMOTE_ADDR',
			'cloudflare' => 'HTTP_CF_CONNECTING_IP',
			'proxy'      => 'HTTP_X_FORWARDED_FOR',
		);
	}

	/**
	 * The visitor IP for the current request.
	 *
	 * @return string
	 */
	public static function current() {
		if ( null !== self::$current ) {
			return self::$current;
		}

		$proxy   = Options::get( 'data.proxy', 'direct' );
		$sources = self::sources();
		$header  = isset( $sources[ $proxy ] ) ? $sources[ $proxy ] : 'REMOTE_ADDR';

		$raw = Input::server( $header );

		if ( '' === $raw ) {
			$raw = Input::server( 'REMOTE_ADDR' );
		}

		$chain = array_map( 'trim', explode( ',', (string) $raw ) );
		$hops  = 1;

		if ( 'HTTP_X_FORWARDED_FOR' === $header ) {
			/**
			 * Filter how many trusted proxies append to X-Forwarded-For.
			 *
			 * Entries are read from the right, because each proxy appends to
			 * whatever the visitor sent: the left-most entry can be forged.
			 *
			 * @param int $hops Number of proxies in front of the site.
			 */
			$hops = max( 1, (int) apply_filters( 'teksecurity_trusted_proxy_hops', 1 ) );
		}

		$candidate = $chain[ max( 0, count( $chain ) - $hops ) ];
		$valid     = filter_var( $candidate, FILTER_VALIDATE_IP );

		self::$current = $valid ? $valid : '0.0.0.0';

		return self::$current;
	}

	/**
	 * Validate an IPv4/IPv6 address or an IPv4 CIDR range.
	 *
	 * @param string $value Candidate.
	 * @return bool
	 */
	public static function is_valid( $value ) {
		$value = trim( (string) $value );

		if ( false !== strpos( $value, '/' ) ) {
			list( $network, $bits ) = array_pad( explode( '/', $value, 2 ), 2, '' );

			if ( ! filter_var( $network, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4 ) ) {
				return false;
			}

			return ctype_digit( $bits ) && (int) $bits >= 0 && (int) $bits <= 32;
		}

		return (bool) filter_var( $value, FILTER_VALIDATE_IP );
	}

	/**
	 * Whether an IP falls inside an address or CIDR range.
	 *
	 * @param string $ip    Address to test.
	 * @param string $range Address or CIDR range.
	 * @return bool
	 */
	public static function matches( $ip, $range ) {
		$ip    = trim( (string) $ip );
		$range = trim( (string) $range );

		if ( '' === $ip || '' === $range ) {
			return false;
		}

		if ( false === strpos( $range, '/' ) ) {
			// Compare the binary form: one IPv6 address has many spellings.
			if ( filter_var( $ip, FILTER_VALIDATE_IP ) && filter_var( $range, FILTER_VALIDATE_IP ) ) {
				return inet_pton( $ip ) === inet_pton( $range );
			}

			return $ip === $range;
		}

		list( $network, $bits ) = array_pad( explode( '/', $range, 2 ), 2, '32' );

		$ip_long  = ip2long( $ip );
		$net_long = ip2long( $network );

		if ( false === $ip_long || false === $net_long ) {
			return false;
		}

		$bits = (int) $bits;
		if ( 0 === $bits ) {
			return true;
		}

		$mask = -1 << ( 32 - $bits );

		return ( $ip_long & $mask ) === ( $net_long & $mask );
	}

	/**
	 * Two-letter country code for an IP, when a geo provider is available.
	 *
	 * Core WordPress ships no geo database, so this returns an empty string
	 * unless a host or another plugin fills it through the filter.
	 *
	 * @param string $ip Address.
	 * @return string
	 */
	public static function country( $ip ) {
		$code = Input::server( 'HTTP_CF_IPCOUNTRY' );

		/**
		 * Filter the resolved country code for an IP address.
		 *
		 * @param string $code Two-letter code, or an empty string.
		 * @param string $ip   Address.
		 */
		$code = apply_filters( 'teksecurity_ip_country', $code, $ip );

		return strtoupper( substr( (string) $code, 0, 2 ) );
	}

	/**
	 * The user agent string for the current request.
	 *
	 * @return string
	 */
	public static function user_agent() {
		return substr( Input::server( 'HTTP_USER_AGENT' ), 0, 500 );
	}
}
