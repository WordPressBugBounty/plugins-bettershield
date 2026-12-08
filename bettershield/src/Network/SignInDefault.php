<?php
/**
 * The sign-in address a network sets once, which its sites follow until
 * they set their own.
 *
 * Unlike the two network policies beside it (Policies), this is a default and
 * not a floor: a site's own address always wins, and nothing a site chose
 * moves when the network sets or changes this one. A site without an address
 * of its own (a new site, or one that undid its own) answers at this one.
 * Manager::item_state() is where a site reads it, so enforcement, the checks
 * and the screens see one answer.
 *
 * On a single site every read answers nothing and every write refuses.
 *
 * @package BetterShield
 */

declare( strict_types=1 );

namespace BetterShield\Network;

use BetterShield\Events\Writer;
use BetterShield\Hardening\Item\LoginUrl;
use BetterShield\Undo\SettingsLedger;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class SignInDefault {

	/** The network's own option: the address, as a site's own is stored. */
	public const OPTION = 'bettershield_network_sign_in_default';

	/** The site option a site's hardening state lives in (Manager::OPTION). */
	private const SITE_STATE = 'bettershield_hardening';

	public static function register(): void {
		if ( ! is_multisite() ) {
			return;
		}

		add_filter( 'update_welcome_email', array( self::class, 'welcome_email' ), 10, 2 );
		add_filter( 'subdirectory_reserved_names', array( self::class, 'reserve_name' ) );
	}

	/** The network's address, or '' where none is set. */
	public static function slug(): string {
		if ( ! is_multisite() ) {
			return '';
		}

		// A network option the network administrator wrote: one row, read
		// where a site decides which sign-in address it answers at.
		$stored = get_site_option( self::OPTION, '' );

		return is_string( $stored ) && 1 === preg_match( '/' . LoginUrl::SLUG_PATTERN . '/', $stored ) ? $stored : '';
	}

	/**
	 * The network's address for the current site, or '' where another
	 * plugin moves this site's sign-in page (WPS Hide Login and the like).
	 * That plugin's address is one the site chose, so it wins as a site's
	 * own does: following the network's would stop it answering, which a
	 * site's own address is refused for too (#2767).
	 */
	public static function for_this_site(): string {
		$slug = self::slug();

		return '' === $slug || \BetterShield\Onboarding\Coexistence::sign_in_moved_by_another() ? '' : $slug;
	}

	/**
	 * What the network screen shows: the address, and how many sites answer
	 * at it (no address of their own) and how many have their own.
	 *
	 * @return array{slug: string, following: int, own: int, capped: bool}
	 */
	public static function describe(): array {
		$walk = self::walk();

		return array( 'slug' => self::slug() ) + $walk;
	}

	/**
	 * Every site of this network, up to the bound, by whether it has an
	 * address of its own. Read from each site's stored state, without
	 * switching into it.
	 *
	 * @return array{following: int, own: int, capped: bool}
	 */
	public static function walk(): array {
		if ( ! is_multisite() ) {
			return array( 'following' => 0, 'own' => 0, 'capped' => false );
		}

		$ids    = get_sites(
			array(
				'fields'     => 'ids',
				'number'     => Policies::MAX_SITES + 1,
				'network_id' => get_current_network_id(),
			)
		);
		$capped = count( $ids ) > Policies::MAX_SITES;
		$own    = 0;
		$ids    = array_slice( $ids, 0, Policies::MAX_SITES );

		foreach ( $ids as $id ) {
			if ( self::has_own( (int) $id ) ) {
				++$own;
			}
		}

		return array(
			'following' => count( $ids ) - $own,
			'own'       => $own,
			'capped'    => $capped,
		);
	}

	/**
	 * Whether a site of this network has set a sign-in address of its own:
	 * here, or with another plugin that moves the sign-in page.
	 */
	public static function has_own( int $blog_id ): bool {
		$state = get_blog_option( $blog_id, self::SITE_STATE, array() );

		if ( is_array( $state ) && is_array( $state['login_url'] ?? null ) && ! empty( $state['login_url']['active'] ) ) {
			return true;
		}

		return \BetterShield\Onboarding\Coexistence::sign_in_mover_active_on( $blog_id );
	}

	/**
	 * Check an address before it is saved: the rule and the reserved names a
	 * site's own address is held to, judged on the main site, and a way back
	 * on every site that would follow it.
	 *
	 * @param array<string, mixed> $input `slug`, '' to clear.
	 * @return array{slug: string}|\WP_Error
	 */
	public static function validate( array $input ) {
		$slug = is_scalar( $input['slug'] ?? null ) ? strtolower( trim( (string) $input['slug'] ) ) : '';

		if ( '' === $slug ) {
			return array( 'slug' => '' );
		}

		if ( ! is_multisite() ) {
			return array( 'slug' => $slug );
		}

		switch_to_blog( (int) get_main_site_id() );

		try {
			$checked = LoginUrl::validate( array( 'slug' => $slug ) );
		} finally {
			restore_current_blog();
		}

		if ( is_wp_error( $checked ) ) {
			$checked->add_data( array( 'status' => 400 ) );

			return $checked;
		}

		// The way back is per site, and a site following this address has
		// moved without its administrator choosing it.
		$walk = Policies::recovery_walk();

		if ( array() !== $walk['missing'] || $walk['capped'] ) {
			return new \WP_Error(
				'bettershield_sign_in_default_recovery',
				$walk['capped'] && array() === $walk['missing']
					? __( 'This network has more sites than can be checked for a recovery link. Nothing was changed.', 'bettershield' )
					: sprintf(
						/* translators: %d: how many sites have no recovery link or printed codes. */
						_n(
							'%d site has no recovery link or printed codes, so its administrators could not get back in. Create one there first. Nothing was changed.',
							'%d sites have no recovery link or printed codes, so their administrators could not get back in. Create one on each first. Nothing was changed.',
							count( $walk['missing'] ),
							'bettershield'
						),
						count( $walk['missing'] )
					),
				array( 'status' => 409 )
			);
		}

		return array( 'slug' => (string) $checked['slug'] );
	}

	/**
	 * Set, change or clear the network's address, with its undo record first
	 * and one line in the main site's log.
	 *
	 * @param array<string, mixed> $input `slug`, '' to clear.
	 * @return array{slug: string, following: int, own: int, capped: bool}|\WP_Error
	 */
	public static function update( array $input ) {
		if ( ! is_multisite() ) {
			return new \WP_Error( 'bettershield_not_a_network', __( 'This site is not on a network; use its own settings screen.', 'bettershield' ), array( 'status' => 400 ) );
		}

		if ( ! current_user_can( 'manage_network_options' ) ) {
			return new \WP_Error( 'bettershield_not_a_network_administrator', __( 'Only a network administrator can set a policy for every site.', 'bettershield' ), array( 'status' => 403 ) );
		}

		$before = self::slug();
		$next   = self::validate( $input );

		if ( is_wp_error( $next ) ) {
			return $next;
		}

		if ( $before === $next['slug'] ) {
			return self::describe();
		}

		switch_to_blog( (int) get_main_site_id() );

		try {
			if ( false === SettingsLedger::record( 'network_sign_in_default', array( 'slug' => $before ), $next ) ) {
				return new \WP_Error( 'bettershield_ledger_failed', __( 'Nothing was changed: the undo record could not be saved.', 'bettershield' ), array( 'status' => 500 ) );
			}

			if ( '' === $next['slug'] ) {
				delete_site_option( self::OPTION );
			} else {
				update_site_option( self::OPTION, $next['slug'] );
			}

			$walk = self::walk();

			Writer::instance()->record(
				'network_sign_in_default_changed',
				'' === $next['slug'] ? Writer::SEVERITY_HIGH : Writer::SEVERITY_MEDIUM,
				array(
					'object_type' => 'policy',
					'context'     => array(
						'set'       => '' !== $next['slug'],
						'was_set'   => '' !== $before,
						'following' => $walk['following'],
						'own'       => $walk['own'],
					),
				)
			);
		} finally {
			restore_current_blog();
		}

		return array( 'slug' => $next['slug'] ) + $walk;
	}

	/**
	 * The new-site email's sign-in link, at the network's address: a new
	 * site has no address of its own, so it follows the network's, and
	 * core's text names /wp-login.php.
	 *
	 * @param mixed $text    The email's text, its placeholders filled.
	 * @param mixed $blog_id The new site.
	 * @return mixed
	 */
	public static function welcome_email( $text, $blog_id = 0 ) {
		$slug = self::slug();

		if ( '' === $slug || ! is_string( $text ) || self::has_own( (int) $blog_id ) ) {
			return $text;
		}

		$url = (string) get_blogaddress_by_id( (int) $blog_id );

		return '' === $url ? $text : str_replace( $url . 'wp-login.php', $url . $slug . '/', $text );
	}

	/**
	 * The network's address is no name for a new subsite: the site's path
	 * and every site's sign-in page would be one address.
	 *
	 * @param mixed $names The names a subsite can't take.
	 * @return mixed
	 */
	public static function reserve_name( $names ) {
		$slug = self::slug();

		if ( '' === $slug || ! is_array( $names ) ) {
			return $names;
		}

		$names[] = $slug;

		return $names;
	}
}
