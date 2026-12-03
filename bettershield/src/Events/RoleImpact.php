<?php
/**
 * Whose access a change to a role's permissions actually changed.
 *
 * The role-change row says which permissions a role gained or lost, which is
 * not the same as who gained or lost them: an account can already hold the
 * permission through another role, through a grant on the account itself, or
 * be refused it on the account itself. So for the permissions that matter,
 * the accounts holding a changed role are read at the moment of the change
 * and sorted into gained, lost, and unchanged with the reason (#3164).
 *
 * Recorded with the event, as it was then, never worked out again later:
 * accounts and roles move, and an answer computed on reading would describe
 * today rather than the change. Account IDs only; names are given on reading,
 * and only to somebody who may list users (Query::shape()).
 *
 * @package BetterShield
 */

declare( strict_types=1 );

namespace BetterShield\Events;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class RoleImpact {

	/** Accounts named per list. Past it, they are counted. */
	public const NAMED = 50;

	/** Accounts read per permission. Past it, the answer says it is partial. */
	public const READ = 500;

	/**
	 * Why an account's access did not move.
	 */
	public const REASONS = array( 'another_role', 'direct', 'denied', 'role_denied', 'not_allowed', 'super_admin' );

	/**
	 * The permissions whose holders are worth naming: running the site,
	 * managing people and their roles, changing code, and posting code.
	 *
	 * @return array<string, string> Capability => what it lets an account do.
	 */
	public static function permissions(): array {
		return array(
			'manage_options'                  => __( 'change site settings', 'bettershield' ),
			'promote_users'                   => __( 'change people’s roles', 'bettershield' ),
			'edit_users'                      => __( 'edit other accounts', 'bettershield' ),
			'create_users'                    => __( 'create accounts', 'bettershield' ),
			'delete_users'                    => __( 'delete accounts', 'bettershield' ),
			'install_plugins'                 => __( 'install plugins', 'bettershield' ),
			'activate_plugins'                => __( 'turn plugins on and off', 'bettershield' ),
			'edit_plugins'                    => __( 'edit plugin code', 'bettershield' ),
			'edit_themes'                     => __( 'edit theme code', 'bettershield' ),
			'install_themes'                  => __( 'install themes', 'bettershield' ),
			'update_core'                     => __( 'update WordPress', 'bettershield' ),
			'unfiltered_html'                 => __( 'post code in content', 'bettershield' ),
			'unfiltered_upload'               => __( 'upload any file type', 'bettershield' ),
			\BetterShield\Capabilities::MANAGE => __( 'manage BetterShield', 'bettershield' ),
		);
	}

	/**
	 * The impact of one netted change to the role map.
	 *
	 * @param array<string, mixed> $change What the listener gathered, netted.
	 * @return array<int, array<string, mixed>> One entry per sensitive permission moved.
	 */
	public static function of( array $change ): array {
		$before = (array) $change['before'];
		$after  = (array) ( $change['after'] ?? array() );
		$known  = self::permissions();
		$moved  = array();

		foreach ( array( 'granted', 'revoked' ) as $way ) {
			foreach ( (array) $change[ $way ] as $entry ) {
				$role = (string) strstr( (string) $entry, ':', true );
				$cap  = substr( (string) strstr( (string) $entry, ':' ), 1 );

				// One granted and taken back on the same request is said by
				// the row, and moved nobody.
				if ( isset( $known[ $cap ] ) && ! empty( $before[ $role ]['capabilities'][ $cap ] ) !== ! empty( $after[ $role ]['capabilities'][ $cap ] ) ) {
					$moved[ $cap ][] = $role;
				}
			}
		}

		// A role taken away takes its permissions from whoever held it.
		foreach ( (array) $change['roles_removed'] as $role ) {
			foreach ( (array) ( $before[ $role ]['capabilities'] ?? array() ) as $cap => $on ) {
				if ( $on && isset( $known[ $cap ] ) ) {
					$moved[ $cap ][] = (string) $role;
				}
			}
		}

		$impact = array();
		$read   = array();

		foreach ( $moved as $cap => $roles ) {
			$roles    = array_values( array_unique( $roles ) );
			$impact[] = self::for_permission( (string) $cap, $roles, self::holders( $roles, $read ), $before, $after );
		}

		return $impact;
	}

	/**
	 * The accounts holding any of some roles, read once for every permission
	 * that moved on them, with their records primed: read one by one, each
	 * cost two queries in the request that changed the role.
	 *
	 * @param string[]                   $roles
	 * @param array<string, array<int>> $read What this change has read already.
	 * @return int[] One past READ where there are more.
	 */
	private static function holders( array $roles, array &$read ): array {
		sort( $roles );
		$key = implode( '|', $roles );

		if ( ! isset( $read[ $key ] ) ) {
			$query = new \WP_User_Query(
				array(
					'role__in'    => $roles,
					'fields'      => 'ID',
					'number'      => self::READ + 1,
					'orderby'     => 'ID',
					'order'       => 'ASC',
					'count_total' => false,
				)
			);

			$read[ $key ] = array_map( 'intval', (array) $query->get_results() );
			cache_users( array_slice( $read[ $key ], 0, self::READ ) );
		}

		return $read[ $key ];
	}

	/**
	 * One permission: every account holding a role it moved on, read once.
	 *
	 * @param string[]             $roles  The roles it moved on.
	 * @param int[]                $ids    The accounts holding one of them.
	 * @param array<string, mixed> $before The role map before.
	 * @param array<string, mixed> $after  The role map after.
	 * @return array<string, mixed>
	 */
	private static function for_permission( string $cap, array $roles, array $ids, array $before, array $after ): array {
		$lists = array_fill_keys( array_merge( array( 'gained', 'lost' ), self::REASONS ), array() );

		foreach ( array_slice( $ids, 0, self::READ ) as $id ) {
			$user = get_userdata( $id );

			if ( ! $user instanceof \WP_User ) {
				continue;
			}

			$needs = map_meta_cap( $cap, $id );
			$had   = self::holds( $user, $needs, $before );
			$has   = self::holds( $user, $needs, $after );

			if ( $had === $has ) {
				$lists[ self::why_unchanged( $user, $cap, $needs, $has, $after ) ][] = $id;
			} else {
				$lists[ $has ? 'gained' : 'lost' ][] = $id;
			}
		}

		return array(
			'cap'      => $cap,
			'roles'    => $roles,
			'complete' => count( $ids ) <= self::READ,
			'counts'   => array_map( 'count', $lists ),
		) + array_map( static fn( array $list ): array => array_slice( $list, 0, self::NAMED ), $lists );
	}

	/**
	 * Whether the account holds what the permission needs under one role map,
	 * as WordPress works it out: its roles in order, a later one over an
	 * earlier, its own entries over both, and nothing the site refuses
	 * everyone (a network keeps some for its own administrators, and
	 * wp-config.php can turn others off).
	 *
	 * Read from the maps rather than asked with user_can(), which answers only
	 * for now: the change is already saved by the time it is recorded.
	 *
	 * @param string[]             $needs What the permission needs, from map_meta_cap().
	 * @param array<string, mixed> $map   The role map to read the account's roles against.
	 */
	private static function holds( \WP_User $user, array $needs, array $map ): bool {
		if ( in_array( 'do_not_allow', $needs, true ) ) {
			return false;
		}

		if ( is_multisite() && is_super_admin( (int) $user->ID ) ) {
			return true;
		}

		$all = array();

		foreach ( array_keys( (array) $user->caps ) as $role ) {
			if ( isset( $map[ $role ]['capabilities'] ) && is_array( $map[ $role ]['capabilities'] ) ) {
				$all = array_merge( $all, $map[ $role ]['capabilities'] );
			}
		}

		$all          = array_merge( $all, (array) $user->caps );
		$all['exist'] = true;

		foreach ( $needs as $need ) {
			if ( empty( $all[ $need ] ) ) {
				return false;
			}
		}

		return true;
	}

	/**
	 * Why the change left an account's access as it was.
	 *
	 * @param string[]             $needs
	 * @param array<string, mixed> $map The role map after the change.
	 * @return string One of REASONS.
	 */
	private static function why_unchanged( \WP_User $user, string $cap, array $needs, bool $holds, array $map ): string {
		$own = array_key_exists( $cap, (array) $user->caps ) && ! isset( $map[ $cap ] );

		if ( $holds ) {
			if ( is_multisite() && is_super_admin( (int) $user->ID ) ) {
				return 'super_admin';
			}

			return $own ? 'direct' : 'another_role';
		}

		// Refused by the site, or needing more than this one permission.
		if ( array( $cap ) !== array_values( $needs ) ) {
			return 'not_allowed';
		}

		return $own ? 'denied' : 'role_denied';
	}

	/**
	 * The context with its account lists shortened until it fits the room a
	 * row has. Past that room the whole context is replaced by a marker, and
	 * the row stops saying which permissions moved, which matters more than
	 * who holds them: so names go first, then the counts, and a row that kept
	 * less than it knew says so.
	 *
	 * @param array<string, mixed> $context
	 * @param int                  $room    Bytes, as JSON.
	 * @return array<string, mixed>
	 */
	public static function fit( array $context, int $room ): array {
		$fits = static fn( array $tried ): bool => strlen( (string) wp_json_encode( $tried ) ) <= $room;

		if ( ! is_array( $context['impact'] ?? null ) || $fits( $context ) ) {
			return $context;
		}

		foreach ( array( self::NAMED, 20, 10, 5, 0 ) as $named ) {
			$tried = $context;

			foreach ( $tried['impact'] as $i => $entry ) {
				// Read back as empty where it isn't there.
				unset( $entry['roles'] );
				$entry['counts'] = array_filter( (array) $entry['counts'] );

				foreach ( array_merge( array( 'gained', 'lost' ), self::REASONS ) as $key ) {
					$entry[ $key ] = array_slice( (array) ( $entry[ $key ] ?? array() ), 0, $named );

					if ( array() === $entry[ $key ] ) {
						unset( $entry[ $key ] );
					}
				}

				$tried['impact'][ $i ] = $entry;
			}

			if ( $fits( $tried ) ) {
				return $tried;
			}
		}

		$context['impact']     = array();
		$context['impact_cut'] = true;

		// Never larger than the row was without any of this.
		if ( ! $fits( $context ) ) {
			unset( $context['impact'], $context['impact_cut'] );
		}

		return $context;
	}

	/**
	 * A stored role-change context as a reader gets it: each permission's
	 * words, the accounts by name where the reader may list users and by
	 * count otherwise, and how complete the record is (`impact_state`):
	 * `recorded`, `partial` where an account list was cut short, or
	 * `not_recorded` on a row from before impact was kept that moved a
	 * permission worth naming.
	 *
	 * @param array<string, mixed> $context
	 * @return array<string, mixed>
	 */
	public static function for_reader( array $context ): array {
		$known = self::permissions();

		if ( ! isset( $context['impact'] ) || ! is_array( $context['impact'] ) ) {
			foreach ( array_merge( (array) ( $context['granted'] ?? array() ), (array) ( $context['revoked'] ?? array() ) ) as $entry ) {
				if ( isset( $known[ substr( (string) strstr( (string) $entry, ':' ), 1 ) ] ) ) {
					$context['impact_state'] = 'not_recorded';
					break;
				}
			}

			return $context;
		}

		$named    = current_user_can( 'list_users' );
		$complete = true;

		foreach ( $context['impact'] as $i => $entry ) {
			if ( ! is_array( $entry ) ) {
				unset( $context['impact'][ $i ] );
				continue;
			}

			$entry['label'] = $known[ (string) ( $entry['cap'] ?? '' ) ] ?? (string) ( $entry['cap'] ?? '' );
			$complete       = $complete && ! empty( $entry['complete'] );
			$entry['counts'] = (array) ( $entry['counts'] ?? array() ) + array_fill_keys( array_merge( array( 'gained', 'lost' ), self::REASONS ), 0 );

			foreach ( array_merge( array( 'gained', 'lost' ), self::REASONS ) as $key ) {
				$ids = array_map( 'intval', (array) ( $entry[ $key ] ?? array() ) );

				if ( ! $named ) {
					unset( $entry[ $key ] );
					continue;
				}

				$entry[ $key ] = array_map(
					static function ( int $id ): array {
						$user = get_userdata( $id );

						return array(
							'id'   => $id,
							/* translators: %d: an account's number, for an account deleted since. */
							'name' => $user instanceof \WP_User ? (string) $user->display_name . ' (' . $user->user_login . ')' : sprintf( __( 'Deleted account #%d', 'bettershield' ), $id ),
						);
					},
					$ids
				);
			}

			$context['impact'][ $i ] = $entry;
		}

		$context['impact']       = array_values( $context['impact'] );
		$context['impact_named'] = $named;

		if ( ! empty( $context['impact_cut'] ) ) {
			$context['impact_state'] = 'partial';
		} elseif ( array() !== $context['impact'] ) {
			$context['impact_state'] = $complete ? 'recorded' : 'partial';
		}

		return $context;
	}
}
