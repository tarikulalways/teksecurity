<?php
/**
 * Two-factor authentication.
 *
 * @package TekSecurity
 */

namespace TekSecurity\API;

use TekSecurity\Core\Options;
use TekSecurity\Modules\TwoFactor;
use WP_Error;
use WP_REST_Request;
use WP_REST_Response;

defined( 'ABSPATH' ) || exit;

/**
 * Routes for the Two-factor auth screen and the enrolment modal.
 */
class TwoFactorController extends Controller {

	/**
	 * Register routes.
	 *
	 * @return void
	 */
	public function register_routes() {
		register_rest_route(
			$this->namespace,
			'/twofa',
			array(
				array(
					'methods'             => 'GET',
					'callback'            => array( $this, 'get_item' ),
					'permission_callback' => array( $this, 'permission' ),
				),
				array(
					'methods'             => 'POST',
					'callback'            => array( $this, 'update_item' ),
					'permission_callback' => array( $this, 'permission' ),
				),
			)
		);

		register_rest_route(
			$this->namespace,
			'/twofa/roles',
			array(
				array(
					'methods'             => 'GET',
					'callback'            => array( $this, 'get_roles' ),
					'permission_callback' => array( $this, 'list_permission' ),
				),
			)
		);

		register_rest_route(
			$this->namespace,
			'/twofa/roles/(?P<role>[\w\-]+)/users',
			array(
				array(
					'methods'             => 'GET',
					'callback'            => array( $this, 'get_available_users' ),
					'permission_callback' => array( $this, 'list_permission' ),
				),
			)
		);

		register_rest_route(
			$this->namespace,
			'/twofa/users',
			array(
				array(
					'methods'             => 'POST',
					'callback'            => array( $this, 'add_users' ),
					'permission_callback' => array( $this, 'edit_users_permission' ),
					'args'                => array(
						'userIds' => array(
							'type'     => 'array',
							'required' => true,
							'items'    => array( 'type' => 'integer' ),
						),
					),
				),
			)
		);

		register_rest_route(
			$this->namespace,
			'/twofa/users/(?P<id>\d+)',
			array(
				array(
					'methods'             => 'DELETE',
					'callback'            => array( $this, 'remove_user' ),
					'permission_callback' => array( $this, 'edit_users_permission' ),
				),
			)
		);

		register_rest_route(
			$this->namespace,
			'/twofa/users/(?P<id>\d+)/remind',
			array(
				array(
					'methods'             => 'POST',
					'callback'            => array( $this, 'remind' ),
					'permission_callback' => array( $this, 'edit_users_permission' ),
				),
			)
		);

		register_rest_route(
			$this->namespace,
			'/twofa/users/(?P<id>\d+)/reset',
			array(
				array(
					'methods'             => 'POST',
					'callback'            => array( $this, 'reset' ),
					'permission_callback' => array( $this, 'edit_users_permission' ),
				),
			)
		);

		register_rest_route(
			$this->namespace,
			'/twofa/setup',
			array(
				array(
					'methods'             => 'POST',
					'callback'            => array( $this, 'begin_setup' ),
					'permission_callback' => array( $this, 'self_permission' ),
				),
			)
		);

		register_rest_route(
			$this->namespace,
			'/twofa/setup/verify',
			array(
				array(
					'methods'             => 'POST',
					'callback'            => array( $this, 'verify_setup' ),
					'permission_callback' => array( $this, 'self_permission' ),
					'args'                => array(
						'code' => array(
							'type'     => 'string',
							'required' => true,
						),
					),
				),
			)
		);

		register_rest_route(
			$this->namespace,
			'/twofa/backup-codes',
			array(
				array(
					'methods'             => 'POST',
					'callback'            => array( $this, 'backup_codes' ),
					'permission_callback' => array( $this, 'self_permission' ),
				),
			)
		);
	}

	/**
	 * Reading user names and email addresses also needs the right to list users.
	 *
	 * @return bool
	 */
	public function list_permission() {
		return $this->permission() && current_user_can( 'list_users' );
	}

	/**
	 * Changing another account's two-factor state needs the right to edit it.
	 *
	 * Without this, an administrator of one site in a network could reset the
	 * second factor of a super admin who is also a member of that site.
	 *
	 * @param WP_REST_Request $request Request.
	 * @return bool
	 */
	public function edit_users_permission( $request ) {
		if ( ! $this->permission() ) {
			return false;
		}

		// Every id the request names is checked. Looking at only one of the two
		// parameters would let a request pass on `id` and act on `userIds`.
		$ids = (array) $request->get_param( 'userIds' );

		if ( null !== $request->get_param( 'id' ) ) {
			$ids[] = $request->get_param( 'id' );
		}

		foreach ( array_map( 'absint', $ids ) as $id ) {
			if ( ! current_user_can( 'edit_user', $id ) ) {
				return false;
			}
		}

		return true;
	}

	/**
	 * Settings, methods and the user list.
	 *
	 * @param WP_REST_Request $request Request.
	 * @return WP_REST_Response
	 */
	public function get_item( $request ) {
		unset( $request );

		$users   = current_user_can( 'list_users' ) ? TwoFactor::required_users() : array();
		$missing = count(
			array_filter(
				$users,
				static function ( $user ) {
					return 'none' === $user['status'];
				}
			)
		);

		return new WP_REST_Response(
			array(
				'enabled'  => TwoFactor::enabled(),
				'methods'  => (array) Options::get( 'twofactor.methods', array() ),
				'grace'    => (string) Options::get( 'twofactor.grace', '7' ),
				'remember' => (string) Options::get( 'twofactor.remember', '30' ),
				'users'    => $users,
				'missing'  => $missing,
			)
		);
	}

	/**
	 * Save the module settings.
	 *
	 * @param WP_REST_Request $request Request.
	 * @return WP_REST_Response|WP_Error
	 */
	public function update_item( $request ) {
		$settings = Options::all();

		if ( null !== $request->get_param( 'enabled' ) ) {
			$settings['twofactor']['on'] = $this->bool( $request, 'enabled', true );
		}

		$methods = $request->get_param( 'methods' );
		if ( is_array( $methods ) ) {
			$next = $settings['twofactor']['methods'];

			foreach ( array( 'app', 'email', 'backup' ) as $key ) {
				if ( array_key_exists( $key, $methods ) ) {
					$next[ $key ] = rest_sanitize_boolean( $methods[ $key ] );
				}
			}

			if ( empty( $next['app'] ) && empty( $next['email'] ) ) {
				return new WP_Error(
					'teksecurity_no_method',
					__( 'Keep at least one sign-in method on.', 'teksecurity' ),
					array( 'status' => 400 )
				);
			}

			$settings['twofactor']['methods'] = $next;
		}

		$choices = array(
			'grace'    => array( '0', '3', '7', '14' ),
			'remember' => array( '0', '7', '30' ),
		);

		foreach ( $choices as $key => $allowed ) {
			$value = $this->choice( $request->get_param( $key ), $allowed );

			if ( null !== $value ) {
				$settings['twofactor'][ $key ] = $value;
			}
		}

		Options::save( $settings );

		return $this->get_item( $request );
	}

	/**
	 * Every role on the site, with its user count.
	 *
	 * @param WP_REST_Request $request Request.
	 * @return WP_REST_Response
	 */
	public function get_roles( $request ) {
		unset( $request );

		$counts = count_users();
		$out    = array();

		foreach ( wp_roles()->get_names() as $key => $name ) {
			$out[] = array(
				'key'   => $key,
				'name'  => translate_user_role( $name ),
				'users' => isset( $counts['avail_roles'][ $key ] ) ? (int) $counts['avail_roles'][ $key ] : 0,
			);
		}

		return new WP_REST_Response( $out );
	}

	/**
	 * Users in a role who are not required yet.
	 *
	 * @param WP_REST_Request $request Request.
	 * @return WP_REST_Response
	 */
	public function get_available_users( $request ) {
		$users = array_filter(
			TwoFactor::available_users( sanitize_key( $request->get_param( 'role' ) ) ),
			static function ( $user ) {
				return current_user_can( 'edit_user', $user['id'] );
			}
		);

		return new WP_REST_Response( array_values( $users ) );
	}

	/**
	 * Require two-factor for a set of users.
	 *
	 * @param WP_REST_Request $request Request.
	 * @return WP_REST_Response|WP_Error
	 */
	public function add_users( $request ) {
		$ids = array_map( 'absint', (array) $request->get_param( 'userIds' ) );

		// Check every id first so a bad one changes nothing.
		foreach ( $ids as $id ) {
			if ( ! TwoFactor::can_manage_user( $id ) ) {
				return $this->unmanageable_user();
			}
		}

		foreach ( $ids as $id ) {
			TwoFactor::set_required( $id, true );
		}

		return $this->get_item( $request );
	}

	/**
	 * Release a user from the requirement.
	 *
	 * @param WP_REST_Request $request Request.
	 * @return WP_REST_Response|WP_Error
	 */
	public function remove_user( $request ) {
		$id = absint( $request->get_param( 'id' ) );

		if ( ! TwoFactor::can_manage_user( $id ) ) {
			return $this->unmanageable_user();
		}

		TwoFactor::set_required( $id, false );

		return $this->get_item( $request );
	}

	/**
	 * Mail a setup reminder.
	 *
	 * @param WP_REST_Request $request Request.
	 * @return WP_REST_Response|WP_Error
	 */
	public function remind( $request ) {
		$id = absint( $request->get_param( 'id' ) );

		if ( ! TwoFactor::can_manage_user( $id ) ) {
			return $this->unmanageable_user();
		}

		$sent = TwoFactor::send_reminder( $id );

		if ( ! $sent ) {
			return new WP_Error(
				'teksecurity_reminder_failed',
				__( 'The reminder could not be sent. Check that this site can send email.', 'teksecurity' ),
				array( 'status' => 500 )
			);
		}

		return $this->get_item( $request );
	}

	/**
	 * Clear a user's two-factor setup.
	 *
	 * @param WP_REST_Request $request Request.
	 * @return WP_REST_Response|WP_Error
	 */
	public function reset( $request ) {
		$id = absint( $request->get_param( 'id' ) );

		if ( ! TwoFactor::can_manage_user( $id ) ) {
			return $this->unmanageable_user();
		}

		TwoFactor::reset( $id );

		return $this->get_item( $request );
	}

	/**
	 * Start enrolment for the signed-in user.
	 *
	 * @param WP_REST_Request $request Request.
	 * @return WP_REST_Response|WP_Error
	 */
	public function begin_setup( $request ) {
		unset( $request );

		$user_id = get_current_user_id();

		if ( TwoFactor::is_configured( $user_id ) ) {
			return $this->already_configured();
		}

		$methods = (array) Options::get( 'twofactor.methods', array() );

		if ( empty( $methods['app'] ) ) {
			TwoFactor::enable_email( $user_id );

			return new WP_REST_Response(
				array(
					'method' => 'email',
					'done'   => true,
				)
			);
		}

		$setup = TwoFactor::begin_setup( $user_id );

		return new WP_REST_Response(
			array(
				'method'       => 'app',
				'done'         => false,
				'prettySecret' => $setup['prettySecret'],
				'uri'          => $setup['uri'],
				'steps'        => empty( $methods['backup'] ) ? 2 : 3,
			)
		);
	}

	/**
	 * Confirm enrolment with the first code.
	 *
	 * @param WP_REST_Request $request Request.
	 * @return WP_REST_Response|WP_Error
	 */
	public function verify_setup( $request ) {
		if ( TwoFactor::is_configured( get_current_user_id() ) ) {
			return $this->already_configured();
		}

		$result = TwoFactor::confirm_setup( get_current_user_id(), (string) $request->get_param( 'code' ) );

		if ( is_wp_error( $result ) ) {
			return $result;
		}

		return new WP_REST_Response( array( 'verified' => true ) );
	}

	/**
	 * Issue ten fresh backup codes for the signed-in user.
	 *
	 * @param WP_REST_Request $request Request.
	 * @return WP_REST_Response|WP_Error
	 */
	public function backup_codes( $request ) {
		unset( $request );

		// Codes are issued as the last step of enrolment only. A session that
		// is merely signed in must not be able to mint itself a new set later.
		if ( ! TwoFactor::just_enrolled( get_current_user_id() ) ) {
			return $this->already_configured();
		}

		return new WP_REST_Response( array( 'codes' => TwoFactor::generate_backup_codes( get_current_user_id() ) ) );
	}

	/**
	 * The error for changing a second factor that is already in place.
	 *
	 * @return WP_Error
	 */
	protected function already_configured() {
		return new WP_Error(
			'teksecurity_2fa_already_set_up',
			__( 'Two-factor is already set up for this account. Reset it before setting it up again.', 'teksecurity' ),
			array( 'status' => 409 )
		);
	}

	/**
	 * The error for a user this site's administrators may not manage.
	 *
	 * @return WP_Error
	 */
	protected function unmanageable_user() {
		return new WP_Error(
			'teksecurity_user_not_found',
			__( 'That user does not belong to this site.', 'teksecurity' ),
			array( 'status' => 404 )
		);
	}
}
