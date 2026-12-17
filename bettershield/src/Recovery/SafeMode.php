<?php
/**
 * Safe mode: pauses ALL plugin enforcement without deactivating the
 * plugin or losing any configuration.
 *
 * Time-limited by default and self-expiring, so a recovery action never
 * silently leaves a site unprotected forever. Entry and exit are always
 * logged.
 *
 * On a network there are two of them, and every reader answers to either.
 * A site's own recovery credential raises the site's mode and nothing else:
 * one site's operator does not decide what the sites beside it enforce. The
 * network's own credential raises the network's mode, which every site reads
 * beside its own — because a policy set above a site cannot be stood down by
 * that site's link, and a protection nobody can stand down is a way to be
 * locked out.
 *
 * @package BetterShield
 */

declare( strict_types=1 );

namespace BetterShield\Recovery;

use BetterShield\Events\Writer;
use BetterShield\Hardening\Manager;
use BetterShield\Support\Claim;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class SafeMode {

	private const OPTION = 'bettershield_safe_mode_until';

	/**
	 * The network's own mode, in the network's options.
	 *
	 * A network option is a row read on the first ask of each request on a
	 * host with no persistent object cache — there is no autoload flag for
	 * sitemeta, so seeding it buys presence rather than a free read. That
	 * cost is why nothing here reads it on a single site, and why it is read
	 * after the site's own answer rather than before: a site already in safe
	 * mode never asks.
	 */
	public const NETWORK_OPTION = 'bettershield_network_safe_mode_until';

	/**
	 * The browser that used the recovery link or a printed code.
	 *
	 * A pause stands the sign-in protections aside for the person who was
	 * locked out, not for everyone who reaches the sign-in page in that hour:
	 * a bot guessing passwords through the pause met no limit at all, and
	 * every other account skipped its second factor. The door hands the
	 * browser that used it a random mark, and only a request carrying that
	 * mark is spared. Only the mark's hash is kept, beside the pause it
	 * belongs to, and both go when the pause ends.
	 *
	 * A pause started from WP-CLI marks nobody: whoever runs it is at the
	 * server, where the lockouts, the blocklist and an account's second
	 * factor each have a command of their own.
	 */
	private const MARK_COOKIE         = 'bettershield_recovering';
	private const NETWORK_MARK_COOKIE = 'bettershield_network_recovering';
	private const MARK_OPTION         = 'bettershield_safe_mode_marks';
	public const NETWORK_MARK_OPTION  = 'bettershield_network_safe_mode_marks';

	/** Browsers one pause can have marked: the link, then codes, used again. */
	private const MAX_MARKS = 5;

	/**
	 * Wrong tries the marked browser has before the usual limits apply to it
	 * too. Enough for a person to mistype a password they half remember, and
	 * nowhere near enough to guess one.
	 */
	public const ALLOWANCE = 5;

	public static function is_active(): bool {
		if ( (int) get_option( self::OPTION, 0 ) > time() ) {
			return true;
		}

		return self::is_network_active();
	}

	/**
	 * Whether this site's own pause is running, as against the network's.
	 * The two are ended from different places: a site ends its own, and only
	 * the network ends the network's.
	 */
	public static function is_site_active(): bool {
		return (int) get_option( self::OPTION, 0 ) > time();
	}

	/**
	 * Whether the pause stands an account's own sign-in protections aside:
	 * its second factor, its passkey-only rule.
	 *
	 * Only in the browser that used the recovery credential (holds_mark()).
	 * There, the network's pause does for every account, and a site's own
	 * pause does for every account but a super admin: a site's recovery credential is in
	 * the hands of that site's administrators, and a super admin's session
	 * opens Network Admin and every site, so standing their protections down
	 * is the network's to decide. A super admin locked out uses the network's
	 * recovery link. On a single site there is no one above the site.
	 */
	public static function stands_aside_for( \WP_User $user ): bool {
		/*
		 * Only for the browser that used the recovery link or a code. Every
		 * other browser keeps the second factor through the pause: the pause
		 * is for the person who was locked out, and another account signing
		 * in with a password alone during it kept that access afterwards.
		 */
		if ( self::marked( true ) ) {
			return true;
		}

		if ( ! self::marked( false ) ) {
			return false;
		}

		return ! is_multisite() || ! is_super_admin( (int) $user->ID );
	}

	/**
	 * Whether this request comes from the browser that used the recovery
	 * link or a printed code for the pause now running: this site's own, or
	 * the network's.
	 *
	 * @param bool|null $network The network's pause only, this site's only, or either.
	 */
	public static function holds_mark( ?bool $network = null ): bool {
		return null === $network ? self::marked( false ) || self::marked( true ) : self::marked( $network );
	}

	/**
	 * Whether the sign-in limits stand aside for this request: the lockouts,
	 * the blocklist, the attempt counts and the bot checks.
	 *
	 * Only for the marked browser, and only while its own small allowance of
	 * wrong tries lasts. Everyone else keeps the usual limits through the
	 * pause, and so does the marked browser once its allowance is used up.
	 */
	public static function stands_aside_here(): bool {
		$key = self::allowance_key();

		return '' !== $key && Claim::count( $key ) < self::ALLOWANCE;
	}

	/**
	 * Count one wrong try against the marked browser's allowance. Called
	 * where a failure would otherwise have been counted against its address.
	 */
	public static function spend_allowance(): void {
		$key   = self::allowance_key();
		$until = self::until();

		if ( '' !== $key && null !== $until ) {
			Claim::bump( $key, max( 1, $until - time() ) );
		}
	}

	/**
	 * The allowance's counter for this request's mark, or '' when the request
	 * carries no mark for the pause now running.
	 */
	private static function allowance_key(): string {
		if ( ! self::holds_mark() ) {
			return '';
		}

		return 'safe_mode_allowance_' . substr( self::digest( self::presented_mark( self::marked( true ) ) ), 0, 40 );
	}

	/**
	 * Give this browser the mark for the pause just started, and keep its
	 * hash beside that pause. A browser marked earlier in the same
	 * pause keeps its mark, up to a handful.
	 */
	private static function mark_browser( bool $network ): void {
		$token = bin2hex( random_bytes( 32 ) );
		$until = (int) ( $network ? self::network_until() : get_option( self::OPTION, 0 ) );
		$marks = self::marks( $network );

		$marks[] = self::digest( $token );
		$marks   = array_slice( $marks, -self::MAX_MARKS );

		if ( $network ) {
			update_network_option( null, self::NETWORK_MARK_OPTION, $marks );
		} else {
			update_option( self::MARK_OPTION, $marks, false );
		}

		// Each pause has its own: a site's link used after the network's
		// must not take the network's mark away from this browser.
		$cookie = $network ? self::NETWORK_MARK_COOKIE : self::MARK_COOKIE;

		$_COOKIE[ $cookie ] = $token;

		if ( ! headers_sent() ) {
			setcookie(
				$cookie,
				$token,
				array(
					'expires'  => $until,
					'path'     => '/',
					'domain'   => defined( 'COOKIE_DOMAIN' ) && COOKIE_DOMAIN ? (string) COOKIE_DOMAIN : '',
					'secure'   => is_ssl(),
					'httponly' => true,
					'samesite' => 'Lax',
				)
			);
		}
	}

	/**
	 * Whether this request carries a mark kept for the pause of that kind
	 * now running.
	 */
	private static function marked( bool $network ): bool {
		if ( $network ? ! self::is_network_active() : ! self::is_site_active() ) {
			return false;
		}

		$token = self::presented_mark( $network );

		if ( '' === $token ) {
			return false;
		}

		$digest = self::digest( $token );

		foreach ( self::marks( $network ) as $mark ) {
			if ( hash_equals( $mark, $digest ) ) {
				return true;
			}
		}

		return false;
	}

	/**
	 * The mark this request presents, or '' when it presents none that could
	 * be one.
	 */
	private static function presented_mark( bool $network ): string {
		$cookie = $network ? self::NETWORK_MARK_COOKIE : self::MARK_COOKIE;

		// phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- compared as a hash only, never stored or output.
		$token = isset( $_COOKIE[ $cookie ] ) && is_string( $_COOKIE[ $cookie ] ) ? (string) $_COOKIE[ $cookie ] : '';

		return 1 === preg_match( '/^[a-f0-9]{64}$/', $token ) ? $token : '';
	}

	/**
	 * The marks kept for one kind of pause.
	 *
	 * @return string[]
	 */
	private static function marks( bool $network ): array {
		$marks = $network
			? ( is_multisite() ? get_network_option( null, self::NETWORK_MARK_OPTION, array() ) : array() )
			: get_option( self::MARK_OPTION, array() );

		return is_array( $marks ) ? array_values( array_filter( $marks, 'is_string' ) ) : array();
	}

	/**
	 * The stored form of a mark: a plain SHA-256, as the recovery link's own
	 * token is kept. The mark is 256 random bits, so there is nothing to
	 * guess from its hash, and a per-site key would give every site of a
	 * network a different answer for the network's mark.
	 */
	private static function digest( string $token ): string {
		return hash( 'sha256', 'safe-mode-mark|' . $token );
	}

	/**
	 * Whether the network as a whole is stood down.
	 */
	public static function is_network_active(): bool {
		return self::network_until() > time();
	}

	/**
	 * One site's own pause on a network, read from Network Admin: its expiry
	 * while it runs, null otherwise. The network's pause is said apart.
	 *
	 * @param int $blog_id The site.
	 */
	public static function site_until( int $blog_id ): ?int {
		$until = is_multisite() ? (int) get_blog_option( $blog_id, self::OPTION, 0 ) : (int) get_option( self::OPTION, 0 );

		return $until > time() ? $until : null;
	}

	/**
	 * Expiry timestamp while active, null otherwise.
	 *
	 * The later of the two on a network, because it is what a reader is told
	 * enforcement comes back at, and coming back while the other mode is
	 * still running would be untrue.
	 */
	public static function until(): ?int {
		$until = max( (int) get_option( self::OPTION, 0 ), self::network_until() );

		return $until > time() ? $until : null;
	}

	/**
	 * The network's own pause: its expiry while it runs, null otherwise.
	 */
	public static function network_ends(): ?int {
		$until = self::network_until();

		return $until > time() ? $until : null;
	}

	/**
	 * The network's expiry stamp, or zero on a single site.
	 */
	private static function network_until(): int {
		if ( ! is_multisite() ) {
			return 0;
		}

		return (int) get_network_option( null, self::NETWORK_OPTION, 0 );
	}

	/**
	 * Enter safe mode, and record the one entry.
	 *
	 * The door records nothing of its own: whatever it wants beside the
	 * entry — the codes it has left, say — travels here, so that one act is
	 * one row however it was reached.
	 *
	 * @param array<string, mixed> $context What the door adds to the record.
	 */
	public static function enter( int $duration_seconds, string $via, array $context = array() ): void {
		$door = in_array( $via, array( 'recovery_link', 'recovery_code' ), true );

		/*
		 * The link or a code used while the pause already runs lets one more
		 * browser in and keeps the end: restarting the hour on every use let
		 * the pause be stretched for as long as credentials lasted (#3125).
		 */
		$joining = $door && self::is_site_active();

		// A new pause starts with no marked browser; one already running
		// keeps the browsers it marked.
		if ( ! self::is_site_active() ) {
			delete_option( self::MARK_OPTION );
		}

		if ( ! $joining ) {
			update_option( self::OPTION, time() + $duration_seconds, true );
		}

		// The browser that used the link or a code is the one the sign-in
		// protections stand aside for. WP-CLI marks nobody.
		if ( $door ) {
			self::mark_browser( false );
		}

		// Take effect in this request too, not only the next one.
		Manager::instance()->unenforce_all();

		// The sign-in form answers at /wp-login.php again while paused, so a
		// page cache's copy of the hidden page there must not (#3179).
		\BetterShield\Hardening\Item\LoginUrl::purge_sign_in_page();

		// Locked out may mean the HTTPS address is why: a switch still
		// waiting, or one reached over plain HTTP, goes back (#1289).
		if ( $door ) {
			\BetterShield\Hardening\Item\HttpsAddress::stand_down();
		}

		Writer::instance()->record(
			$joining ? 'safe_mode_joined' : 'safe_mode_entered',
			Writer::SEVERITY_HIGH,
			array(
				'object_type' => 'safe_mode',
				'context'     => array_merge(
					$context,
					$joining
						? array(
							'until' => (int) get_option( self::OPTION, 0 ),
							'via'   => $via,
						)
						: array(
							'duration_seconds' => $duration_seconds,
							'via'              => $via,
						)
				),
			)
		);
	}

	/**
	 * The sign-in address with a value of its own, for a link the owner
	 * follows to get back in: no page cache holds a copy of that address,
	 * so a stale one can't answer it (#3179).
	 */
	public static function fresh_sign_in_url(): string {
		return add_query_arg( 'bettershield_after', (string) time(), wp_login_url() );
	}

	public static function end( string $reason ): void {
		if ( 0 === (int) get_option( self::OPTION, 0 ) ) {
			return;
		}

		delete_option( self::OPTION );
		delete_option( self::MARK_OPTION );

		// Re-arm active enforcement immediately.
		Manager::instance()->enforce();

		Writer::instance()->record(
			'safe_mode_exited',
			Writer::SEVERITY_INFO,
			array(
				'object_type' => 'safe_mode',
				'context'     => array( 'reason' => $reason ),
			)
		);
	}

	/**
	 * Raise the mode for every site of the network.
	 *
	 * Reached only from the network's own recovery credential and the network
	 * dashboard, never from a site: a site's link stands down the site it was
	 * issued for, which is the boundary that keeps one operator out of another
	 * operator's posture.
	 *
	 * Enforcement on THIS site is dropped for the rest of the request the way
	 * the per-site entry does it. Every other site of the network reads the
	 * option on its own next request; there is no way to reach into a request
	 * that is not happening.
	 */
	public static function enter_network( int $duration_seconds, string $via ): void {
		// The network's link used while its pause runs joins it, as a site's does.
		$joining = 'recovery_link' === $via && self::is_network_active();

		if ( ! self::is_network_active() ) {
			delete_network_option( null, self::NETWORK_MARK_OPTION );
		}

		if ( ! $joining ) {
			update_network_option( null, self::NETWORK_OPTION, time() + $duration_seconds );
		}

		if ( 'recovery_link' === $via ) {
			self::mark_browser( true );
		}

		Manager::instance()->unenforce_all();

		self::record_for_network(
			$joining ? 'network_safe_mode_joined' : 'network_safe_mode_entered',
			Writer::SEVERITY_HIGH,
			array(
				'object_type' => 'safe_mode',
				'context'     => $joining
					? array(
						'until' => self::network_until(),
						'via'   => $via,
					)
					: array(
						'duration_seconds' => $duration_seconds,
						'via'              => $via,
					),
			)
		);
	}

	/**
	 * Record a network-wide act against the network, which is its main site,
	 * whichever site's address or URL served the request.
	 *
	 * Recorded against the serving subsite, the pause of every site went to
	 * that subsite's alert recipients only, and deleting the subsite took the
	 * network's only record of it with its rows (#2135). Flushed while
	 * switched, so the alert is the main site's too; what this request had
	 * already recorded is flushed first, under the site it belongs to.
	 *
	 * @param array<string, mixed> $args
	 */
	public static function record_for_network( string $type, int $severity, array $args ): void {
		if ( ! is_multisite() || is_main_site() ) {
			Writer::instance()->record( $type, $severity, $args );

			return;
		}

		Writer::instance()->flush();
		switch_to_blog( get_main_site_id() );

		try {
			Writer::instance()->record( $type, $severity, $args );
			Writer::instance()->flush();
		} finally {
			restore_current_blog();
		}
	}

	public static function end_network( string $reason ): void {
		if ( 0 === self::network_until() ) {
			return;
		}

		delete_network_option( null, self::NETWORK_OPTION );
		delete_network_option( null, self::NETWORK_MARK_OPTION );

		// Only where this site is not standing itself down as well; re-arming
		// under the site's own mode would undo what its own link just did.
		if ( ! self::is_active() ) {
			Manager::instance()->enforce();
		}

		self::record_for_network(
			'network_safe_mode_exited',
			Writer::SEVERITY_INFO,
			array(
				'object_type' => 'safe_mode',
				'context'     => array( 'reason' => $reason ),
			)
		);
	}

	/**
	 * Self-expiry: called at boot; logs the exit exactly once.
	 *
	 * Both modes, because a network mode that lapsed with nothing said would
	 * leave the log claiming every site was stood down for as long as nobody
	 * looked. The network row is cleared by whichever site's request notices
	 * first, and the event lands on that site — one row for the network,
	 * rather than one per site per lapse.
	 */
	public static function maybe_expire(): void {
		$until = (int) get_option( self::OPTION, 0 );

		if ( $until > 0 && $until <= time() ) {
			delete_option( self::OPTION );
			delete_option( self::MARK_OPTION );

			// At its real end and by nobody: whichever request noticed it
			// was credited with ending it, at its own time (#3125).
			Writer::instance()->record(
				'safe_mode_exited',
				Writer::SEVERITY_INFO,
				array(
					'object_type' => 'safe_mode',
					'actor_type'  => 'system',
					'actor_id'    => 0,
					'occurred_at' => $until,
					'context'     => array( 'reason' => 'expired' ),
				)
			);
		}

		$network = self::network_until();

		if ( $network > 0 && $network <= time() ) {
			delete_network_option( null, self::NETWORK_OPTION );
			delete_network_option( null, self::NETWORK_MARK_OPTION );

			self::record_for_network(
				'network_safe_mode_exited',
				Writer::SEVERITY_INFO,
				array(
					'object_type' => 'safe_mode',
					'actor_type'  => 'system',
					'actor_id'    => 0,
					'occurred_at' => $network,
					'context'     => array( 'reason' => 'expired' ),
				)
			);
		}
	}
}
