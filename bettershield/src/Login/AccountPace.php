<?php
/**
 * Repeated wrong passwords for one account, slowed across a network.
 *
 * On a network every account signs in on every site, while lockouts belong
 * to one site's sign-in page and to an address: a guesser who moved from
 * site to site started each count again. Locking the address everywhere
 * would let one site lock a shared office connection out of the whole
 * network, so the address stays the site's. What is counted across the
 * network is the account: once it has drawn more wrong passwords than a
 * person types, it gets one try a minute, on every site, until the window
 * passes or it signs in.
 *
 * The owner isn't held to that minute from where they usually sign in: an
 * address that signed in to the account in the last 30 days, or a browser
 * that did and carries the account's signed cookie, goes straight to the
 * password. The cookie is what finds an owner whose phone or home
 * connection changes address, and the address is only trusted when the
 * site can tell visitors apart, since behind a proxy nobody listed every
 * visitor shares one. Neither touches an address's own lockout.
 *
 * Kept on the main site, where every site's tries meet. An account is named
 * by its ID where it exists and by the name typed where it doesn't, so a
 * name nobody holds is slowed the same way and the answer says nothing about
 * which names are accounts.
 *
 * @package BetterShield
 */

declare( strict_types=1 );

namespace BetterShield\Login;

use BetterShield\Database\Schema;
use BetterShield\Events\Writer;
use BetterShield\Support\Claim;
use BetterShield\Support\ClientIp;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class AccountPace {

	/** Wrong passwords for one account, across the network, before it is slowed. */
	public const THRESHOLD = 10;

	/** The window they are counted in. */
	public const WINDOW = 15 * MINUTE_IN_SECONDS;

	/** Once slowed, how far apart its tries are kept. */
	public const SPACING = MINUTE_IN_SECONDS;

	/** How long a sign-in vouches for the address and the browser it came from. */
	public const KNOWN_FOR = 30 * DAY_IN_SECONDS;

	/** The browser's mark for one account; the rest of the name is the account's. */
	public const COOKIE_PREFIX = 'bettershield_known_';

	/** Answered once a request: the main site is read for it. */
	private static ?bool $applies = null;

	/**
	 * Whether this site counts accounts across a network at all. A single
	 * site has no other site to move to, and the count is kept on the main
	 * site, so a network whose main site has never run the plugin has
	 * nowhere to keep it.
	 */
	public static function applies(): bool {
		if ( ! is_multisite() ) {
			return false;
		}

		if ( null === self::$applies ) {
			self::$applies = self::on_main_site(
				static function (): bool {
					return Schema::current() > 0;
				}
			);
		}

		return self::$applies;
	}

	/**
	 * Test seam: a new request.
	 */
	public static function reset_request_state(): void {
		self::$applies = null;
	}

	/**
	 * Whether this try for the account is turned away before its password is
	 * looked at: the account is slowed and its last try was under a minute
	 * ago. A try that is let through takes the next minute's place.
	 */
	public static function slowed( string $typed ): bool {
		$key = self::key( $typed );

		if ( '' === $key ) {
			return false;
		}

		return self::on_main_site(
			static function () use ( $key ): bool {
				return Claim::count( $key ) >= self::THRESHOLD && ! Claim::claim( $key . '_next', self::SPACING );
			}
		);
	}

	/**
	 * Count one wrong password for the account. The try that crosses the
	 * threshold is recorded once.
	 */
	public static function note_failure( string $typed ): void {
		$key = self::key( $typed );

		if ( '' === $key ) {
			return;
		}

		$count = self::on_main_site(
			static function () use ( $key ): int {
				return Claim::bump( $key, self::WINDOW );
			}
		);

		if ( self::THRESHOLD === $count ) {
			$user = self::account( $typed );

			Writer::instance()->record(
				'login_account_slowed',
				Writer::SEVERITY_MEDIUM,
				array(
					'object_type' => 'user',
					'object_id'   => $user instanceof \WP_User ? (string) $user->ID : '',
					'context'     => array(
						'failures' => $count,
						'minutes'  => (int) ( self::WINDOW / MINUTE_IN_SECONDS ),
					),
				)
			);
		}
	}

	/**
	 * The account signed in, so whatever was counted against it is over.
	 */
	public static function clear( string $login ): void {
		$key = self::key( $login );

		if ( '' === $key ) {
			return;
		}

		self::on_main_site(
			static function () use ( $key ): bool {
				Claim::release( $key );
				Claim::release( $key . '_next' );

				return true;
			}
		);
	}

	/**
	 * Whether this try comes from where the account's owner signs in: an
	 * address that signed in to it lately, where the site can tell visitors
	 * apart, or a browser carrying the account's mark.
	 *
	 * @param array{ip: string, confident: bool} $resolved The request's address, as the lockouts read it.
	 */
	public static function known( \WP_User $user, array $resolved ): bool {
		if ( self::marked_browser( $user ) ) {
			return true;
		}

		if ( ! self::tells_visitors_apart( $resolved ) ) {
			return false;
		}

		$key = self::address_key( $user, $resolved );

		return self::on_main_site(
			static function () use ( $key ): bool {
				return Claim::held( $key );
			}
		);
	}

	/**
	 * Remember where the account just signed in from, for the next 30 days:
	 * its address, where the site can tell visitors apart, and this browser.
	 *
	 * @param array{ip: string, confident: bool} $resolved The request's address, as the lockouts read it.
	 */
	public static function remember( \WP_User $user, array $resolved ): void {
		if ( self::tells_visitors_apart( $resolved ) ) {
			$key = self::address_key( $user, $resolved );

			// Taken afresh, so the 30 days run from this sign-in.
			self::on_main_site(
				static function () use ( $key ): bool {
					Claim::release( $key );

					return Claim::claim( $key, self::KNOWN_FOR );
				}
			);
		}

		self::mark_browser( $user );
	}

	/**
	 * Whether this request's address is the visitor's own, so an address can
	 * be remembered and trusted for one account. Not behind a public proxy
	 * nobody listed, where every visitor arrives as the proxy: its headers
	 * are ignored, and trusting the proxy's address let anyone through it
	 * skip the slowing. A host that already put the visitor's address where
	 * PHP reads it, with forwarding headers that agree, is the visitor.
	 *
	 * @param array{ip: string, confident: bool, ignored_headers?: bool, method?: string} $resolved
	 */
	private static function tells_visitors_apart( array $resolved ): bool {
		if ( empty( $resolved['confident'] ) || '' === (string) $resolved['ip'] ) {
			return false;
		}

		if ( empty( $resolved['ignored_headers'] ) ) {
			return true;
		}

		// phpcs:disable WordPress.Security.ValidatedSanitizedInput -- read as addresses by ClientIp and never stored.
		$remote    = isset( $_SERVER['REMOTE_ADDR'] ) ? (string) $_SERVER['REMOTE_ADDR'] : '';
		$claimed   = isset( $_SERVER['HTTP_CF_CONNECTING_IP'] ) ? (string) $_SERVER['HTTP_CF_CONNECTING_IP'] : '';
		$forwarded = isset( $_SERVER['HTTP_X_FORWARDED_FOR'] ) ? (string) $_SERVER['HTTP_X_FORWARDED_FOR'] : '';
		// phpcs:enable WordPress.Security.ValidatedSanitizedInput

		return ClientIp::METHOD_DIRECT === ( $resolved['method'] ?? '' ) && ClientIp::headers_agree( $remote, $claimed, $forwarded );
	}

	/**
	 * Give back the try this request took from a slowed account when it
	 * signed in: a sign-in that never reaches wp_login (XML-RPC, an
	 * application password) left the account's one try a minute used up, so
	 * an integration that polled every minute kept the owner out.
	 */
	public static function give_back( \WP_User $user ): void {
		$key = self::key( $user->user_login );

		if ( '' === $key ) {
			return;
		}

		self::on_main_site(
			static function () use ( $key ): bool {
				Claim::release( $key . '_next' );

				return true;
			}
		);
	}

	public static function register(): void {
		add_action(
			'wp_login',
			static function ( $login, $user = null ): void {
				if ( ! self::applies() ) {
					return;
				}

				if ( $user instanceof \WP_User ) {
					// Counted by the account, however it was named.
					self::clear( $user->user_login );
					$settings = Protection::instance()->settings();
					self::remember( $user, ClientIp::resolve( $settings['trusted_proxies'], $settings['cloudflare'] ) );
				} elseif ( is_string( $login ) ) {
					self::clear( $login );
				}
			},
			10,
			2
		);
	}

	/**
	 * The claim for one account and one address. Signed with the main site's
	 * key, so every site of the network names the address alike.
	 *
	 * @param array{ip: string} $resolved
	 */
	private static function address_key( \WP_User $user, array $resolved ): string {
		$address = self::on_main_site(
			static function () use ( $resolved ): string {
				return ClientIp::lockout_hmac( $resolved );
			}
		);

		// The password hash is part of the name, so a new password forgets
		// every address the account was known at.
		return 'account_known_' . substr( hash( 'sha256', $user->ID . '|' . (string) $user->user_pass . '|' . $address ), 0, 40 );
	}

	/**
	 * The browser's mark: the account, when it ends, and a signature over
	 * both and the password hash, so a new password voids every mark.
	 */
	private static function mark_browser( \WP_User $user ): void {
		$expires = time() + self::KNOWN_FOR;
		$value   = $expires . '|' . self::browser_signature( $user, $expires );
		$name    = self::cookie_name( $user );

		$_COOKIE[ $name ] = $value;

		if ( headers_sent() ) {
			return;
		}

		setcookie(
			$name,
			$value,
			array(
				'expires'  => $expires,
				'path'     => '/',
				'domain'   => defined( 'COOKIE_DOMAIN' ) && is_string( COOKIE_DOMAIN ) ? COOKIE_DOMAIN : '',
				'secure'   => is_ssl(),
				'httponly' => true,
				'samesite' => 'Lax',
			)
		);
	}

	private static function marked_browser( \WP_User $user ): bool {
		$name = self::cookie_name( $user );

		if ( ! isset( $_COOKIE[ $name ] ) || ! is_string( $_COOKIE[ $name ] ) ) {
			return false;
		}

		// phpcs:ignore WordPress.Security.ValidatedSanitizedInput -- compared against a signature and never output or stored.
		$parts = explode( '|', wp_unslash( $_COOKIE[ $name ] ), 2 );

		if ( 2 !== count( $parts ) || ! ctype_digit( $parts[0] ) ) {
			return false;
		}

		$expires = (int) $parts[0];

		return $expires > time() && $expires <= time() + self::KNOWN_FOR && hash_equals( self::browser_signature( $user, $expires ), $parts[1] );
	}

	private static function browser_signature( \WP_User $user, int $expires ): string {
		$secret = self::on_main_site(
			static function (): string {
				return ClientIp::signing_secret();
			}
		);

		return hash_hmac( 'sha256', 'known|' . $user->ID . '|' . $expires . '|' . (string) $user->user_pass, $secret );
	}

	private static function cookie_name( \WP_User $user ): string {
		$secret = self::on_main_site(
			static function (): string {
				return ClientIp::signing_secret();
			}
		);

		return self::COOKIE_PREFIX . substr( hash_hmac( 'sha256', 'name|' . $user->ID, $secret ), 0, 16 );
	}

	/**
	 * The counter for what was typed: the account's ID where one holds it,
	 * by login or email, and the name itself where none does.
	 */
	private static function key( string $typed ): string {
		$typed = strtolower( trim( $typed ) );

		if ( '' === $typed ) {
			return '';
		}

		$user = self::account( $typed );
		$name = $user instanceof \WP_User ? 'user:' . $user->ID : 'name:' . $typed;

		return 'account_pace_' . substr( hash( 'sha256', $name ), 0, 40 );
	}

	/**
	 * @return \WP_User|false
	 */
	private static function account( string $typed ) {
		// By login first: a login can itself be an email address, other than
		// the account's own, and core signs it in by login too.
		$user = get_user_by( 'login', $typed );

		return false === $user && is_email( $typed ) ? get_user_by( 'email', $typed ) : $user;
	}

	/**
	 * Run against the main site's records, where every site's tries meet.
	 *
	 * @template T
	 * @param callable(): T $work
	 * @return T
	 */
	private static function on_main_site( callable $work ) {
		$switched = is_multisite() && get_current_blog_id() !== (int) get_main_site_id() && switch_to_blog( (int) get_main_site_id() );

		try {
			return $work();
		} finally {
			if ( $switched ) {
				restore_current_blog();
			}
		}
	}
}
