<?php
/**
 * Hardening item: keep site-changing abilities to administrators.
 *
 * Another plugin's ability that changes the site, is reachable over the REST
 * API and lets a subscriber through its own permission check can be run by
 * any signed-in account, or by an agent using one. The fix belongs to that
 * plugin; until it ships, this narrows the abilities the finding listed, as
 * they were when the item was applied, to accounts that can manage the site.
 *
 * WordPress 7.1 filters every permission check (`wp_ability_permission_result`),
 * so there the answer is refused on every check. Before 7.1 the only place to
 * reach an ability's gate is as it registers (`wp_register_ability_args`):
 * its permission callback is wrapped, which covers what registers after this
 * plugin loads and nothing registered earlier. Those stay open and stay
 * reported, rather than claimed fixed. A denial is a plain false, which the
 * finding's own probe reads as refused.
 *
 * An ability registered after the item was applied is not covered until the
 * covered list is updated in place (`update_covered`), which leaves the item on.
 *
 * @package BetterShield
 */

declare( strict_types=1 );

namespace BetterShield\Hardening\Item;

use BetterShield\Abilities\AgentSurface;
use BetterShield\Hardening\Manager;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class AbilityAccess {

	public const ITEM = 'ability_access';

	/**
	 * @return array{available: bool, note: ?string, reason?: string}
	 */
	public static function availability(): array {
		if ( ! \BetterShield\Abilities\Registrar::is_available() ) {
			return array(
				'available' => false,
				'note'      => __( 'Needs WordPress 6.9 or newer.', 'bettershield' ),
			);
		}

		// Nothing to keep is something this site cannot offer, not a refusal.
		if ( ! Manager::instance()->is_active( self::ITEM ) && array() === AgentSurface::low_privilege_writes() ) {
			return array(
				'available' => false,
				// Good news, not a fault: the screen says so without a warning (#2523).
				'reason'    => 'not_needed',
				'note'      => self::nothing_open(),
			);
		}

		return array(
			'available' => true,
			'note'      => null,
		);
	}

	/**
	 * The abilities to cover are read here, at apply, from the same probe
	 * the finding runs. Whatever was passed is not a list anybody may hand
	 * this item.
	 *
	 * While the item is on, what it covers reads as refused to the probe, so
	 * the probe alone finds nothing open once everything is covered: that
	 * read as "nothing to limit", and a settings copy of the site, or a
	 * comparison with one, refused the item it had just saved (#3249). The
	 * covered list stands, with anything opened since added to it.
	 *
	 * @param array<string, mixed> $options Ignored.
	 * @return array{abilities: string[]}|\WP_Error
	 */
	public static function validate( array $options ) {
		unset( $options );

		$open = AgentSurface::low_privilege_writes();

		if ( Manager::instance()->is_active( self::ITEM ) ) {
			$all = array_values( array_unique( array_merge( self::covered( Manager::instance()->item_state( self::ITEM ) ), array_values( $open ) ) ) );

			if ( array() !== $all ) {
				return array( 'abilities' => $all );
			}
		}

		if ( array() === $open ) {
			return new \WP_Error( 'bettershield_no_open_abilities', self::nothing_open() );
		}

		return array( 'abilities' => array_values( $open ) );
	}

	/**
	 * Each ability the item would cover, with the plugin it belongs to, so
	 * the card says whose feature changes for other roles.
	 */
	public static function conflict(): ?string {
		if ( Manager::instance()->is_active( self::ITEM ) || ! \BetterShield\Abilities\Registrar::is_available() ) {
			return null;
		}

		$named = self::named( AgentSurface::low_privilege_writes() );

		if ( array() === $named ) {
			return null;
		}

		return sprintf(
			/* translators: %s: a list of abilities, each with the plugin that added it, such as "shop/refund (Shop)". */
			__( 'Roles below administrator lose these, through an agent too: %s.', 'bettershield' ),
			implode( ', ', $named )
		);
	}

	/**
	 * What the item covers, while it is on.
	 *
	 * @param array<string, mixed> $state
	 */
	public static function summary( array $state ): ?string {
		$covered = self::covered( $state );

		if ( empty( $state['active'] ) || array() === $covered ) {
			return null;
		}

		$line = sprintf(
			/* translators: %s: a list of abilities, each with the plugin that added it. */
			__( 'Kept to administrators: %s.', 'bettershield' ),
			implode( ', ', self::named( $covered ) )
		);

		// Before 7.1 only what registers after this plugin loads is reached.
		if ( ! self::filters_every_check() ) {
			$line .= ' ' . __( 'On this WordPress version, any of these registered before BetterShield loads stays open, and the finding keeps saying so.', 'bettershield' );
		}

		return $line;
	}

	/**
	 * @param array<string, mixed> $state
	 */
	public static function enforce( array $state ): void {
		unset( $state );

		// The probe's answers in this request were given before the change.
		AgentSurface::forget_probes();

		if ( self::filters_every_check() ) {
			add_filter( 'wp_ability_permission_result', array( self::class, 'refuse' ), PHP_INT_MAX, 2 );

			return;
		}

		add_filter( 'wp_register_ability_args', array( self::class, 'wrap' ), PHP_INT_MAX, 2 );
	}

	/**
	 * @param array<string, mixed> $state Unused.
	 */
	public static function unenforce( array $state ): void {
		unset( $state );

		remove_filter( 'wp_ability_permission_result', array( self::class, 'refuse' ), PHP_INT_MAX );
		remove_filter( 'wp_register_ability_args', array( self::class, 'wrap' ), PHP_INT_MAX );

		/*
		 * What was covered is open again, but the probe remembers it as
		 * refused for the rest of the request. A settings copy undoes the
		 * item and applies it again in one request: read from that memory,
		 * the new list held only what had been open before, and every
		 * ability the item covered was open to non-admins again.
		 */
		AgentSurface::forget_probes();
	}

	/**
	 * @param array<string, mixed> $state Unused.
	 */
	public static function is_enforced( array $state ): bool {
		unset( $state );

		return self::filters_every_check()
			? false !== has_filter( 'wp_ability_permission_result', array( self::class, 'refuse' ) )
			: false !== has_filter( 'wp_register_ability_args', array( self::class, 'wrap' ) );
	}

	/**
	 * A covered ability, asked by an account that cannot manage the site.
	 *
	 * @param bool|\WP_Error|mixed $permission What the ability's own check answered.
	 * @param mixed                $name       The ability.
	 * @return bool|\WP_Error|mixed
	 */
	public static function refuse( $permission, $name = '' ) {
		if ( self::is_covered( (string) $name ) && ! current_user_can( 'manage_options' ) ) {
			return false;
		}

		return $permission;
	}

	/**
	 * A covered ability's own permission callback, asked only of an account
	 * that can manage the site.
	 *
	 * The wrapped callback asks, each time it runs, whether the item is on
	 * and still covers the ability, as `refuse()` does. A wrap cannot be taken
	 * back once the ability has registered, so a wrap that refused for good
	 * kept refusing after the item was turned off in the same request: a
	 * settings copy that undoes the item and applies it again then read every
	 * covered ability as refused, and applied it again without them.
	 *
	 * @param array<string, mixed>|mixed $args The registration arguments.
	 * @param mixed                      $name The ability.
	 * @return array<string, mixed>|mixed
	 */
	public static function wrap( $args, $name = '' ) {
		if ( ! is_array( $args ) || ! self::is_covered( (string) $name ) || ! isset( $args['permission_callback'] ) || ! is_callable( $args['permission_callback'] ) ) {
			return $args;
		}

		$own = $args['permission_callback'];

		$name = (string) $name;

		$args['permission_callback'] = static function ( ...$input ) use ( $own, $name ) {
			if ( Manager::instance()->is_active( self::ITEM ) && self::is_covered( $name ) && ! current_user_can( 'manage_options' ) ) {
				return false;
			}

			return $own( ...$input );
		};

		return $args;
	}

	private static function is_covered( string $name ): bool {
		return '' !== $name && in_array( $name, self::covered( Manager::instance()->item_state( self::ITEM ) ), true );
	}

	/**
	 * The abilities open now that the covered list does not hold yet.
	 *
	 * @return string[]
	 */
	public static function uncovered(): array {
		$state = Manager::instance()->item_state( self::ITEM );

		if ( empty( $state['active'] ) || ! \BetterShield\Abilities\Registrar::is_available() ) {
			return array();
		}

		return array_values( array_diff( array_values( AgentSurface::low_privilege_writes() ), self::covered( $state ) ) );
	}

	/**
	 * Offered while the item is on and an ability opened since it was
	 * applied: the covered list is updated in place, so nothing it already
	 * covers is open at any moment, as turning it off and on again left it.
	 *
	 * @return array<int, array<string, mixed>>
	 */
	public static function actions(): array {
		$new = self::uncovered();

		if ( array() === $new ) {
			return array();
		}

		return array(
			array(
				'key'         => 'update_covered',
				// Shown in the preview, beside what the item covers now.
				'preview'     => true,
				'label'       => __( 'Update the Covered Abilities', 'bettershield' ),
				'description' => sprintf(
					/* translators: %s: a list of abilities, each with the plugin that added it. */
					__( 'Opened since this was applied: %s. Adds them to what is kept to administrators. Everything already covered stays covered.', 'bettershield' ),
					implode( ', ', self::named( $new ) )
				),
			),
		);
	}

	/**
	 * Adding to what is covered only narrows who may act.
	 */
	public static function adds_protection( string $action ): bool {
		return 'update_covered' === $action;
	}

	/**
	 * @param array<string, mixed> $state The item's stored state.
	 * @param array<string, mixed> $args  Unused.
	 * @return array<string, mixed>|\WP_Error
	 */
	public static function act( string $action, array $state, array $args = array() ) {
		unset( $args );

		if ( 'update_covered' !== $action ) {
			return new \WP_Error( 'bettershield_unknown_action', __( 'This item has no such action.', 'bettershield' ), array( 'status' => 404 ) );
		}

		if ( ! current_user_can( \BetterShield\Capabilities::MANAGE ) ) {
			return new \WP_Error( 'bettershield_forbidden', __( 'Only an administrator can change this.', 'bettershield' ), array( 'status' => 403 ) );
		}

		// Read again here, not trusted from the button: the same answer the
		// item gives on apply, the covered list with anything open since.
		$validated = self::validate( array() );

		if ( is_wp_error( $validated ) ) {
			return $validated;
		}

		$before  = self::covered( $state );
		$added   = array_values( array_diff( $validated['abilities'], $before ) );
		$options = (array) ( $state['options'] ?? array() );

		if ( array() === $added ) {
			return array(
				'ledger' => false,
				'note'   => __( 'Nothing new has opened. The covered list is already up to date.', 'bettershield' ),
			);
		}

		$options['abilities'] = array_values( array_unique( array_merge( $before, $added ) ) );

		return array(
			'prior' => array( 'options' => (array) ( $state['options'] ?? array() ) ),
			'state' => array( 'options' => $options ),
			'after' => static function () use ( $added ): void {
				AgentSurface::forget_probes();

				\BetterShield\Events\Writer::instance()->record(
					'hardening_applied',
					\BetterShield\Events\Writer::SEVERITY_INFO,
					array(
						'object_type' => 'hardening',
						'object_id'   => self::ITEM,
						'context'     => array(
							'action' => 'update_covered',
							'added'  => $added,
						),
					)
				);
			},
			'note'  => sprintf(
				/* translators: %s: a list of abilities, each with the plugin that added it. */
				__( 'Now kept to administrators as well: %s.', 'bettershield' ),
				implode( ', ', self::named( $added ) )
			),
		);
	}

	/**
	 * @param array<string, mixed> $state
	 * @return string[]
	 */
	private static function covered( array $state ): array {
		return isset( $state['options']['abilities'] ) ? array_map( 'strval', (array) $state['options']['abilities'] ) : array();
	}

	/**
	 * Each ability with the plugin that added it.
	 *
	 * @param string[] $abilities
	 * @return string[]
	 */
	private static function named( array $abilities ): array {
		$sources = array();

		foreach ( AgentSurface::abilities() as $row ) {
			$sources[ $row['name'] ] = (string) $row['registering_source_label'];
		}

		$out = array();

		foreach ( $abilities as $ability ) {
			$out[] = isset( $sources[ $ability ] ) && '' !== $sources[ $ability ] ? $ability . ' (' . $sources[ $ability ] . ')' : $ability;
		}

		return $out;
	}

	private static function nothing_open(): string {
		return __( 'No plugin here lets non-admins change the site this way, so there’s nothing to limit.', 'bettershield' );
	}

	private static function filters_every_check(): bool {
		return version_compare( (string) get_bloginfo( 'version' ), '7.1-alpha', '>=' );
	}
}
