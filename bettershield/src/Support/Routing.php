<?php
/**
 * Whether this host hands pretty addresses to WordPress at all.
 *
 * A permalink structure says WordPress would answer `/wp-json/`; it says
 * nothing about the server in front of it. Some hosts answer every address
 * that isn't a real file with their own 404 page before WordPress runs, and
 * only `/`, real PHP files and `?rest_route=` reach it. There, every REST
 * call this plugin's screens make at `/wp-json/` came back as the host's
 * page, the MCP address it offered was the host's 404, and the diagnostics
 * said permalinks worked, because all they read was the setting.
 *
 * So the address is asked, from the site itself and without a cookie, and
 * the answer kept. Where it doesn't reach WordPress, REST addresses are
 * built the way WordPress builds them without permalinks (`?rest_route=`),
 * which every host routes. A request that could not be made says nothing,
 * and changes nothing.
 *
 * @package BetterShield
 */

declare( strict_types=1 );

namespace BetterShield\Support;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class Routing {

	/** The last answer: whether /wp-json/ reached WordPress, and when it was asked. */
	public const OPTION = 'bettershield_rest_routing';

	/** The daily task that asks again. */
	public const TASK = 'bettershield_rest_routing_check';

	/** How long an answer stands before it is asked again on a screen read. */
	private const FRESH = DAY_IN_SECONDS;

	public static function register(): void {
		add_filter( 'rest_url', array( self::class, 'rest_url' ), 10, 4 );
	}

	/**
	 * Whether pretty addresses reach WordPress here: true or false once
	 * asked, null while nothing has been asked or the last ask could not be
	 * made. False on plain permalinks, which have no pretty addresses.
	 */
	public static function pretty_works(): ?bool {
		if ( '' === (string) get_option( 'permalink_structure', '' ) ) {
			return false;
		}

		$stored = get_option( self::OPTION );

		return is_array( $stored ) && isset( $stored['pretty'] ) ? (bool) $stored['pretty'] : null;
	}

	/**
	 * Ask now, keep the answer, and return it. A request that could not be
	 * made keeps the answer before it.
	 */
	public static function check(): ?bool {
		if ( '' === (string) get_option( 'permalink_structure', '' ) ) {
			return false;
		}

		$answer = self::reaches_rest_index();

		// Nothing learned: the earlier answer stands, and so does when it was
		// asked, so a site that can't reach itself isn't asked on every read.
		if ( null === $answer ) {
			$stored = get_option( self::OPTION );

			update_option(
				self::OPTION,
				array(
					'pretty'     => is_array( $stored ) && isset( $stored['pretty'] ) ? (bool) $stored['pretty'] : null,
					'checked_at' => time(),
				) + ( is_array( $stored ) ? $stored : array() ),
				true
			);
		} else {
			update_option(
				self::OPTION,
				array(
					'pretty'     => $answer,
					'checked_at' => time(),
					// A live sign-in address is one of those addresses, and
					// the one that locks people out: asked by itself.
				) + ( $answer ? array() : array( 'sign_in' => \BetterShield\Hardening\Item\LoginUrl::asks_open() ) ),
				// Read wherever a REST address is built: see HotOptions.
				true
			);

			$address = \BetterShield\Hardening\Item\LoginUrl::unreachable_address();

			// Said now rather than at the next audit: nobody signed out can
			// sign in meanwhile (#3195). The audit closes it again.
			if ( null !== $address && false !== get_option( \BetterShield\Audit\Auditor::META_OPTION, false ) && ! \BetterShield\Audit\Auditor::is_open( 'login_url_unreachable' ) ) {
				\BetterShield\Audit\Auditor::open_now( 'login_url_unreachable', array( 'address' => $address ) );
			}
		}

		return null === $answer ? self::pretty_works() : $answer;
	}

	/**
	 * Ask again where the answer is missing or a day old: for a screen that
	 * reports it, where the owner is waiting for the truth. Re-check asks now.
	 *
	 * @param bool $now Ask whatever the age of the last answer.
	 * @param int  $age How old an answer may be, in seconds.
	 */
	public static function fresh( bool $now = false, int $age = self::FRESH ): ?bool {
		$stored = get_option( self::OPTION );

		if ( ! $now && is_array( $stored ) && isset( $stored['checked_at'] ) && time() - (int) $stored['checked_at'] < $age ) {
			return self::pretty_works();
		}

		return self::check();
	}

	/**
	 * The scheduled run.
	 */
	public static function run(): void {
		self::check();
	}

	/**
	 * Build REST addresses the way every host routes, where pretty ones were
	 * found not to reach WordPress. This site's own addresses only.
	 *
	 * @param mixed $url     The address WordPress built.
	 * @param mixed $path    The route.
	 * @param mixed $blog_id The site, null for this one.
	 * @param mixed $scheme  The scheme asked for.
	 * @return mixed
	 */
	public static function rest_url( $url, $path = '', $blog_id = null, $scheme = 'rest' ) {
		if ( ! is_string( $url ) || false !== strpos( $url, 'rest_route=' ) ) {
			return $url;
		}

		if ( null !== $blog_id && (int) $blog_id !== get_current_blog_id() ) {
			return $url;
		}

		if ( false !== self::pretty_works_unless_plain() ) {
			return $url;
		}

		$path = '/' . ltrim( is_string( $path ) ? $path : '', '/' );

		return add_query_arg( 'rest_route', $path, trailingslashit( get_home_url( null, '', is_string( $scheme ) ? $scheme : 'rest' ) ) );
	}

	/**
	 * The stored answer, where permalinks are set. On plain permalinks core
	 * builds the query form itself, so there is nothing to change.
	 */
	private static function pretty_works_unless_plain(): ?bool {
		if ( '' === (string) get_option( 'permalink_structure', '' ) ) {
			return null;
		}

		return self::pretty_works();
	}

	/**
	 * Whether `/wp-json/`, asked from the site with no cookie, reaches
	 * WordPress: true when WordPress answered (its JSON, whatever the status),
	 * false only when the host answered a 404 page of its own, and null for
	 * anything else. A sign-in wall, a firewall, a redirect or a server error
	 * says nothing about routing, and must not switch a healthy site's REST
	 * addresses or refuse its sign-in address.
	 *
	 * Only the namespaces are asked for: the full index runs to hundreds of
	 * kilobytes, past what a same-site read keeps, and a cut index did not
	 * parse.
	 */
	private static function reaches_rest_index(): ?bool {
		$url      = add_query_arg( '_fields', 'namespaces', trailingslashit( get_home_url( null, '', 'rest' ) ) . rest_get_url_prefix() . '/' );
		$response = Http::same_site_at(
			$url,
			array(
				'headers'   => array( 'Accept' => 'application/json' ),
				'sslverify' => (bool) apply_filters( 'https_local_ssl_verify', false ),
			)
		);

		if ( is_wp_error( $response ) ) {
			return null;
		}

		$code = (int) wp_remote_retrieve_response_code( $response );
		$body = json_decode( (string) wp_remote_retrieve_body( $response ), true );

		// WordPress answered: its index, or its own refusal in JSON.
		if ( is_array( $body ) && ( isset( $body['namespaces'] ) || isset( $body['code'] ) ) ) {
			return true;
		}

		// The host's own page for an address it doesn't hand on.
		if ( 404 === $code ) {
			return false;
		}

		return null;
	}
}
