<?php
/**
 * The file check's bulk and quarantine actions for an assistant.
 *
 * Writing files back, moving one into quarantine and putting a kept copy back
 * are plans a person agrees to, spent through the confirmed-plan path every
 * other such action uses. Reporting accepted changes again only makes the
 * file check say more, so those three apply directly, as reporting one
 * accepted change again does.
 *
 * @package BetterShield
 */

declare( strict_types=1 );

namespace BetterShield\Abilities;

use BetterShield\Agents\Capture;
use BetterShield\Database\Schema;
use BetterShield\Files\Quarantine;
use BetterShield\Integrity\IncomingPackage;
use BetterShield\Integrity\KeepInQuarantine;
use BetterShield\Integrity\Packages;
use BetterShield\Integrity\Report;
use BetterShield\Integrity\Restore;
use BetterShield\Undo\Ledger;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

// phpcs:disable WordPress.DB.DirectDatabaseQuery -- the plugin's own tables, read fresh right before an action on what they name.

final class WriteFiles {

	/** The direct actions: each makes the file check report more, never less. */
	public const DIRECT = array( 'stop-expecting-file-changes', 'stop-expecting-package-changes', 'drop-adopted-baseline' );

	/** How long one confirmed bulk action may spend writing, in seconds. */
	private const BUDGET = 20.0;

	/** The ledger key a package adoption is recorded under. */
	private const ADOPT_UNDO = 'integrity_package_adopt';

	/**
	 * The confirmed pairs, in the shape WriteExtensions registers.
	 *
	 * @return array<string, array<string, mixed>>
	 */
	public static function confirmed(): array {
		$string  = array( 'type' => 'string' );
		$integer = array( 'type' => 'integer' );
		$id      = array( 'type' => 'integer', 'minimum' => 1 );
		$paths   = array( 'type' => 'array', 'items' => $string );
		$skipped = array(
			'type'  => 'array',
			'items' => array(
				'type'       => 'object',
				'properties' => array( 'path' => $string, 'reason' => $string ),
			),
		);

		return array(
			'restore-files'              => array(
				'propose'         => 'propose-files-restore',
				'label'           => __( 'Restore several changed files', 'bettershield' ),
				'description'     => sprintf(
					/* translators: %d: the most changes one plan covers. */
					__( 'Writes the published copies of up to %d changed files back, each exactly as restore-file does: the file there is kept in quarantine first and the copy is checked against its published checksum. Name change ids get-integrity-status lists. The plan names every path, and confirming it restores that set only.', 'bettershield' ),
					Restore::BATCH_MAX
				),
				'target_type'     => 'file_change',
				'input_schema'    => array(
					'type'       => 'object',
					'properties' => array(
						'change_ids' => array(
							'type'        => 'array',
							'minItems'    => 1,
							'maxItems'    => Restore::BATCH_MAX,
							'uniqueItems' => true,
							'items'       => $id,
						),
					),
					'required'   => array( 'change_ids' ),
				),
				'output'          => array( 'change_ids' => array( 'type' => 'array', 'items' => $integer ), 'count' => $integer, 'paths' => $paths, 'restored' => $paths, 'skipped' => $skipped, 'left' => $paths ),
				'output_required' => array( 'count' ),
				'snapshot'        => array( self::class, 'selection' ),
				'execute'         => array( self::class, 'do_selection' ),
			),
			'restore-matching-files'     => array(
				'propose'         => 'propose-matching-files-restore',
				'label'           => __( 'Restore every changed file a filter matches', 'bettershield' ),
				'description'     => __( 'Writes the published copies back for every open change the filter matches that has one, each exactly as restore-file does. The filter takes the same place, change_type, severity and search get-integrity-status describes, and the plan carries it with the count. A change recorded after the plan is left alone, and a plan whose count has changed is refused.', 'bettershield' ),
				'target_type'     => 'file_change',
				'input_schema'    => array(
					'type'       => 'object',
					'properties' => array(
						'place'       => array( 'type' => 'string', 'enum' => array_keys( Report::PLACES ) ),
						'change_type' => array( 'type' => 'string', 'enum' => Report::CHANGE_TYPES ),
						'severity'    => array( 'type' => 'string', 'enum' => Report::SEVERITIES ),
						'search'      => array( 'type' => 'string', 'minLength' => 1, 'maxLength' => Report::SEARCH_MAX ),
					),
				),
				'output'          => array( 'place' => $string, 'change_type' => $string, 'severity' => $string, 'search' => $string, 'count' => $integer, 'through' => $integer, 'restored' => $paths, 'skipped' => $skipped, 'remaining' => $integer ),
				'output_required' => array( 'count' ),
				'snapshot'        => array( self::class, 'matching' ),
				'execute'         => array( self::class, 'do_matching' ),
			),
			'quarantine-file'            => array(
				'propose'         => 'propose-file-quarantine',
				'label'           => __( 'Move an added file into quarantine', 'bettershield' ),
				'description'     => __( 'Moves one added file, one the official release does not have, into quarantine and leaves an inert file in its place. Name a change id get-integrity-status lists with change_type added. Putting it back takes a plan from propose-quarantine-put-back.', 'bettershield' ),
				'target_type'     => 'file_quarantine',
				'input_schema'    => array(
					'type'       => 'object',
					'properties' => array( 'change_id' => $id ),
					'required'   => array( 'change_id' ),
				),
				'output'          => array( 'change_id' => $integer, 'path' => $string, 'quarantine_id' => $integer ),
				'output_required' => array( 'change_id', 'path' ),
				'snapshot'        => array( self::class, 'keep' ),
				'execute'         => array( self::class, 'do_keep' ),
			),
			'put-back-quarantined-file'  => array(
				'propose'         => 'propose-quarantine-put-back',
				'label'           => __( 'Put a quarantined file back', 'bettershield' ),
				'description'     => __( 'Puts one file kept in quarantine back where it was. Name an entry id list-quarantine returns. The file it replaced is reported by the file check again where it was a recorded change.', 'bettershield' ),
				'target_type'     => 'quarantine',
				'input_schema'    => array(
					'type'       => 'object',
					'properties' => array( 'id' => $id ),
					'required'   => array( 'id' ),
				),
				'output'          => array( 'id' => $integer, 'path' => $string, 'reported' => array( 'type' => 'boolean' ) ),
				'output_required' => array( 'id', 'path' ),
				'snapshot'        => array( self::class, 'kept' ),
				'execute'         => array( self::class, 'do_kept' ),
			),
			'put-back-quarantined-files' => array(
				'propose'         => 'propose-quarantine-batch-put-back',
				'label'           => __( 'Put several quarantined files back', 'bettershield' ),
				'description'     => sprintf(
					/* translators: %d: the most entries one plan covers. */
					__( 'Puts up to %d files kept in quarantine back where they were, each exactly as one put back alone. Name entry ids list-quarantine returns. This only puts files back: deleting from quarantine stays on the Quarantine screen.', 'bettershield' ),
					Quarantine::BATCH_MAX
				),
				'target_type'     => 'quarantine',
				'input_schema'    => array(
					'type'       => 'object',
					'properties' => array(
						'ids'    => array(
							'type'        => 'array',
							'minItems'    => 1,
							'maxItems'    => Quarantine::BATCH_MAX,
							'uniqueItems' => true,
							'items'       => $id,
						),
						'action' => array( 'type' => 'string', 'enum' => array( 'put_back', 'remove' ) ),
					),
					'required'   => array( 'ids' ),
				),
				'output'          => array( 'ids' => array( 'type' => 'array', 'items' => $integer ), 'count' => $integer, 'paths' => $paths, 'restored' => $paths, 'skipped' => $skipped, 'reported' => $integer ),
				'output_required' => array( 'count' ),
				'snapshot'        => array( self::class, 'kept_many' ),
				'execute'         => array( self::class, 'do_kept_many' ),
			),
		);
	}

	/**
	 * The direct actions' ability definitions.
	 *
	 * @return array<string, array<string, mixed>>
	 */
	public static function definitions( callable $execute, array $act_meta ): array {
		$string  = array( 'type' => 'string' );
		$integer = array( 'type' => 'integer' );
		$slug    = array( 'type' => 'string', 'minLength' => 1, 'maxLength' => 191, 'pattern' => '^[A-Za-z0-9][A-Za-z0-9._-]{0,190}$' );
		$specs   = array(
			'stop-expecting-file-changes'    => array(
				__( 'Report several accepted file changes again', 'bettershield' ),
				sprintf(
					/* translators: %d: the most changes one call takes. */
					__( 'Reports up to %d accepted file changes again, including ones accepted together from the site dashboard. Name change ids get-integrity-status lists with list set to expected. Requires write access but no confirmation. Changes no file bytes.', 'bettershield' ),
					Restore::BATCH_MAX
				),
				array(
					'change_ids' => array(
						'type'        => 'array',
						'minItems'    => 1,
						'maxItems'    => Restore::BATCH_MAX,
						'uniqueItems' => true,
						'items'       => array( 'type' => 'integer', 'minimum' => 1 ),
					),
				),
				array( 'change_ids' ),
				array(
					'reported' => array( 'type' => 'array', 'items' => $string ),
					'skipped'  => array(
						'type'  => 'array',
						'items' => array(
							'type'       => 'object',
							'properties' => array( 'change_id' => $integer, 'reason' => $string ),
						),
					),
				),
			),
			'stop-expecting-package-changes' => array(
				__( 'Report a package’s accepted changes again', 'bettershield' ),
				__( 'Takes back every marking that accepted a plugin’s or theme’s changes together, so the file check reports them again. Name the slug get-integrity-status gives for an accepted change. Requires write access but no confirmation. Changes no file bytes.', 'bettershield' ),
				array( 'slug' => $slug ),
				array( 'slug' ),
				array( 'slug' => $string, 'markings' => $integer, 'reported' => $integer ),
			),
			'drop-adopted-baseline'          => array(
				__( 'Stop treating a plugin’s files as its own copy', 'bettershield' ),
				__( 'Drops the copy of a plugin the owner adopted as its baseline, so the file check compares it with the published copy again and reports the difference. Name a slug get-integrity-status lists under adopted_packages. Requires write access but no confirmation. Changes no file bytes.', 'bettershield' ),
				array( 'slug' => $slug ),
				array( 'slug' ),
				array( 'slug' => $string, 'version' => $string ),
			),
		);

		$out = array();

		foreach ( $specs as $name => $spec ) {
			$out[ 'bettershield/' . $name ] = $act_meta + array(
				'label'            => $spec[0],
				'description'      => $spec[1],
				'input_schema'     => array(
					'type'       => 'object',
					'properties' => $spec[2],
					'required'   => $spec[3],
				),
				'output_schema'    => array(
					'type'       => 'object',
					'properties' => array( 'applied' => array( 'type' => 'boolean' ) ) + $spec[4],
					'required'   => array( 'applied' ),
				),
				'execute_callback' => static function ( $input ) use ( $execute, $name ) {
					return $execute( $name, $input );
				},
			);
		}

		return $out;
	}

	/** The direct actions take only the keys they declare, in the shape they declare. */
	public static function validate( string $name, array $input ): ?\WP_Error {
		$definition = self::definitions( static fn() => null, array() )[ 'bettershield/' . $name ] ?? null;
		$schema     = is_array( $definition ) ? $definition['input_schema'] : null;

		if ( null === $schema
			|| array() !== array_diff( array_keys( $input ), array_keys( $schema['properties'] ) )
			|| true !== rest_validate_value_from_schema( $input, $schema ) ) {
			return self::error(
				'bettershield_files_input',
				'drop-adopted-baseline' === $name || 'stop-expecting-package-changes' === $name
					? __( 'Name one plugin or theme by its slug.', 'bettershield' )
					: sprintf(
						/* translators: %d: the most changes one call takes. */
						__( 'Name 1 to %d accepted changes by their ids.', 'bettershield' ),
						Restore::BATCH_MAX
					),
				400
			);
		}

		return null;
	}

	/**
	 * Run one direct action.
	 *
	 * @return array<string, mixed>|\WP_Error
	 */
	public static function direct( string $name, array $input ) {
		if ( 'stop-expecting-file-changes' === $name ) {
			$reported = array();
			$skipped  = array();

			foreach ( array_map( 'intval', (array) $input['change_ids'] ) as $id ) {
				$row  = WriteTriage::file( $id );
				$done = is_wp_error( $row ) ? $row : Restore::unsuppress( $id );

				if ( is_wp_error( $done ) ) {
					$skipped[] = array(
						'change_id' => $id,
						'reason'    => $done->get_error_message(),
					);
					continue;
				}

				$reported[] = (string) $row->path;
			}

			if ( array() === $reported ) {
				return self::error( 'bettershield_nothing_reported', __( 'None of those changes is accepted, so nothing was reported again.', 'bettershield' ), 409 );
			}

			return array(
				'applied'  => true,
				'reported' => $reported,
				'skipped'  => $skipped,
			);
		}

		$slug = (string) $input['slug'];

		if ( 'stop-expecting-package-changes' === $name ) {
			$markings = 0;
			$reported = 0;

			foreach ( Ledger::open_tokens( Packages::EXPECT_UNDO ) as $token ) {
				$entry = Ledger::find( (string) $token );
				$prior = null !== $entry && is_array( $entry->prior_state ) ? $entry->prior_state : array();

				if ( Packages::SELECTION === (string) ( $prior['context'] ?? '' ) || $slug !== (string) ( $prior['slug'] ?? '' ) ) {
					continue;
				}

				$done = Packages::undo( (string) $token );

				if ( is_wp_error( $done ) ) {
					return 0 === $markings ? $done : array(
						'applied'  => true,
						'slug'     => $slug,
						'markings' => $markings,
						'reported' => $reported,
					);
				}

				++$markings;
				$reported += is_array( $done ) ? (int) ( $done['count'] ?? 0 ) : 0;
			}

			if ( 0 === $markings ) {
				return self::error( 'bettershield_nothing_expected', __( 'No changes of that plugin or theme are accepted together, so there is nothing to report again.', 'bettershield' ), 404 );
			}

			return array(
				'applied'  => true,
				'slug'     => $slug,
				'markings' => $markings,
				'reported' => $reported,
			);
		}

		$adoption = IncomingPackage::adoption( $slug );
		$token    = self::adoption_token( $slug );

		if ( null === $adoption || null === $token ) {
			return self::error( 'bettershield_not_adopted', __( 'That plugin has no adopted copy, so there is nothing to drop.', 'bettershield' ), 404 );
		}

		$done = IncomingPackage::revert_adoption( $token );

		if ( is_wp_error( $done ) ) {
			return $done;
		}

		return array(
			'applied' => true,
			'slug'    => $slug,
			'version' => (string) ( $adoption['version'] ?? '' ),
		);
	}

	/**
	 * The open record of a plugin's adoption, newest first.
	 */
	private static function adoption_token( string $slug ): ?string {
		foreach ( Ledger::open_tokens( self::ADOPT_UNDO ) as $token ) {
			$entry = Ledger::find( (string) $token );

			if ( null !== $entry && is_array( $entry->applied_state ) && $slug === (string) ( $entry->applied_state['slug'] ?? '' ) ) {
				return (string) $token;
			}
		}

		return null;
	}

	/**
	 * The plugins whose own copy the owner adopted, for a reader.
	 *
	 * @return array<int, array{slug: string, version: string, adopted_at: string}>
	 */
	public static function adopted(): array {
		$out = array();

		foreach ( IncomingPackage::adopted() as $slug => $entry ) {
			if ( ! is_array( $entry ) ) {
				continue;
			}

			$out[] = array(
				'slug'       => (string) $slug,
				'version'    => (string) ( $entry['version'] ?? '' ),
				'adopted_at' => (string) ( $entry['adopted_at'] ?? '' ),
			);
		}

		return $out;
	}

	/* ---- the confirmed plans ------------------------------------------------ */

	/** @return array<string, mixed>|\WP_Error */
	public static function selection( array $input ) {
		$refused = WriteFixes::gate() ?? WriteFixes::code_gate( false );

		if ( null !== $refused ) {
			return $refused;
		}

		$ids   = array_values( array_unique( array_map( 'intval', (array) ( $input['change_ids'] ?? array() ) ) ) );
		$rows  = array();
		$paths = array();

		foreach ( $ids as $id ) {
			$row = WriteTriage::file( $id );

			if ( is_wp_error( $row ) ) {
				return $row;
			}

			if ( ! in_array( (string) $row->status, array( 'new', 'acknowledged' ), true ) ) {
				return self::error(
					'bettershield_change_not_open',
					/* translators: %s: a path on the site. */
					sprintf( __( '%s is not an open change, so it is not put back. Read the open changes again.', 'bettershield' ), (string) $row->path ),
					409
				);
			}

			// The single restore's plan asks the same before it promises a file.
			$availability = Restore::availability( $row );

			if ( ! $availability['restorable'] ) {
				return self::error(
					'bettershield_not_restorable',
					/* translators: 1: a path on the site, 2: why it has no copy to put back. */
					sprintf( __( '%1$s has no published copy to put back. %2$s', 'bettershield' ), (string) $row->path, (string) $availability['reason'] ),
					409
				);
			}

			$rows[]  = array( (int) $row->id, (string) $row->path, (string) $row->hash_after, (string) $row->status );
			$paths[] = (string) $row->path;
		}

		$count = count( $ids );

		return self::live(
			self::named_set( 'changes', $ids ),
			array(
				'change_ids' => $ids,
				'count'      => $count,
				'paths'      => $paths,
			),
			array(
				/* translators: %d: how many files. */
				sprintf( _n( 'Restores %d file, each listed under paths, and no other.', 'Restores %d files, each listed under paths, and no other.', $count, 'bettershield' ), $count ),
				__( 'Each file as it is now goes into quarantine first, and each published copy is checked against its published checksum before it is written.', 'bettershield' ),
				__( 'A file that cannot be restored is named with the reason, and the rest go on.', 'bettershield' ),
			),
			false,
			array( 'rows' => $rows )
		);
	}

	/** @return array<string, mixed> */
	public static function do_selection( array $live ): array {
		$start    = microtime( true );
		$restored = array();
		$skipped  = array();
		$left     = array();
		$ids      = (array) $live['target']['change_ids'];

		foreach ( $ids as $index => $id ) {
			$row = WriteTriage::file( (int) $id );

			if ( $index > 0 && microtime( true ) - $start > self::BUDGET ) {
				$left[] = is_wp_error( $row ) ? '' : (string) $row->path;
				continue;
			}

			if ( is_wp_error( $row ) ) {
				continue;
			}

			$hash = null === $row->hash_after ? null : (string) $row->hash_after;
			$done = Restore::apply( (int) $id, $hash, (string) $row->algo );

			if ( is_wp_error( $done ) ) {
				$skipped[] = array(
					'path'   => (string) $row->path,
					'reason' => $done->get_error_message(),
				);
				continue;
			}

			$restored[] = (string) $row->path;
		}

		return array(
			'applied'  => array() !== $restored,
			'count'    => count( $ids ),
			'restored' => $restored,
			'skipped'  => $skipped,
			'left'     => array_values( array_filter( $left ) ),
		);
	}

	/** @return array<string, mixed>|\WP_Error */
	public static function matching( array $input ) {
		$refused = WriteFixes::gate() ?? WriteFixes::code_gate( false );

		if ( null !== $refused ) {
			return $refused;
		}

		$filter = Report::filter_of( $input );
		$count  = Report::open_matching( $filter + array( 'restorable' => '1' ) );

		if ( 0 === $count ) {
			return self::error( 'bettershield_nothing_matches', __( 'No open change that filter matches has a published copy to put back.', 'bettershield' ), 404 );
		}

		$through = (int) Report::matching( $filter )['through'];
		$named   = '' === implode( '', $filter ) ? __( 'every open change', 'bettershield' ) : implode( ', ', array_map( static fn( string $key, string $value ): string => $key . ': ' . $value, array_keys( $filter ), $filter ) );

		return self::live(
			'matching:' . substr( hash( 'sha256', (string) wp_json_encode( $filter ) ), 0, 16 ),
			$filter + array(
				'count'   => $count,
				'through' => $through,
			),
			array(
				/* translators: 1: how many files, 2: the filter in words. */
				sprintf( _n( 'Restores %1$d file matching %2$s that has a published copy.', 'Restores the %1$d files matching %2$s that have a published copy.', $count, 'bettershield' ), $count, $named ),
				__( 'Each file as it is now goes into quarantine first, and each published copy is checked against its published checksum before it is written.', 'bettershield' ),
				__( 'A change recorded after this plan is left alone, and the plan is refused if the count has changed.', 'bettershield' ),
			),
			false,
			array(
				'filter'  => $filter,
				'count'   => $count,
				'through' => $through,
			)
		);
	}

	/** @return array<string, mixed> */
	public static function do_matching( array $live ): array {
		$target   = $live['target'];
		$filter   = Report::filter_of( $target );
		$through  = (int) $target['through'];
		$start    = microtime( true );
		$after    = 0;
		$restored = array();
		$skipped  = array();
		$left     = (int) $target['count'];

		do {
			$spent = microtime( true ) - $start;
			$page  = Restore::apply_matching( $filter, $through, $after, Restore::BATCH_MAX, max( 1.0, self::BUDGET - $spent ) );

			if ( is_wp_error( $page ) ) {
				break;
			}

			foreach ( (array) $page['restored'] as $done ) {
				$restored[] = (string) ( $done['path'] ?? '' );
			}

			foreach ( (array) $page['skipped'] as $id => $reason ) {
				$skipped[] = array(
					'path'   => (string) ( $page['named'][ $id ] ?? '' ),
					'reason' => (string) $reason,
				);
			}

			$moved = (int) $page['after'] !== $after;
			$after = (int) $page['after'];
			$left  = (int) $page['remaining'];
		} while ( $moved && $left > 0 && microtime( true ) - $start < self::BUDGET );

		return array(
			'applied'   => array() !== $restored,
			'count'     => (int) $target['count'],
			'restored'  => $restored,
			'skipped'   => $skipped,
			'remaining' => $left,
		);
	}

	/** @return array<string, mixed>|\WP_Error */
	public static function keep( array $input ) {
		$refused = WriteFixes::gate() ?? WriteFixes::code_gate( false );

		if ( null !== $refused ) {
			return $refused;
		}

		$row = WriteTriage::file( (int) ( $input['change_id'] ?? 0 ) );

		if ( is_wp_error( $row ) ) {
			return $row;
		}

		if ( 'added' !== (string) $row->change_type || ! in_array( (string) $row->status, array( 'new', 'acknowledged' ), true ) ) {
			return self::error( 'bettershield_not_unpublished', __( 'Only an open added file, one that isn’t in the official release, can be moved into quarantine.', 'bettershield' ), 409 );
		}

		$path = (string) $row->path;

		return self::live(
			'change:' . (int) $row->id,
			array(
				'change_id' => (int) $row->id,
				'path'      => $path,
			),
			array(
				/* translators: %s: a path on the site. */
				sprintf( __( 'Moves %s into quarantine and leaves an inert file in its place.', 'bettershield' ), $path ),
				__( 'Anything that loads it stops running its code.', 'bettershield' ),
				__( 'It is put back with propose-quarantine-put-back, or from the quarantine list on the site.', 'bettershield' ),
			),
			true,
			array( 'file' => WriteTriage::file_digest( $row ) )
		);
	}

	/** @return array<string, mixed>|\WP_Error */
	public static function do_keep( array $live ) {
		$done = KeepInQuarantine::apply( (int) $live['target']['change_id'] );

		if ( is_wp_error( $done ) ) {
			return $done;
		}

		$entry = Ledger::find( (string) $done['undo'] );

		return array(
			'applied'       => true,
			'change_id'     => (int) $live['target']['change_id'],
			'path'          => (string) $done['path'],
			'quarantine_id' => null === $entry ? 0 : (int) $entry->id,
		);
	}

	/** @return array<string, mixed>|\WP_Error */
	public static function kept( array $input ) {
		$refused = WriteFixes::gate() ?? WriteFixes::code_gate( false );

		if ( null !== $refused ) {
			return $refused;
		}

		$item = self::entry( (int) ( $input['id'] ?? 0 ) );

		if ( is_wp_error( $item ) ) {
			return $item;
		}

		return self::live(
			'quarantine:' . $item['id'],
			array(
				'id'   => $item['id'],
				'path' => $item['path'],
			),
			array(
				/* translators: %s: a path on the site. */
				sprintf( __( 'Puts the copy kept in quarantine back at %s, replacing what is there now.', 'bettershield' ), $item['path'] ),
				__( 'Where the copy was taken out by a restore, the file check reports that change again.', 'bettershield' ),
			),
			false,
			array( 'items' => array( array( $item['id'], $item['path'], $item['sha256'] ) ) )
		);
	}

	/** @return array<string, mixed>|\WP_Error */
	public static function do_kept( array $live ) {
		$item = self::entry( (int) $live['target']['id'] );

		if ( is_wp_error( $item ) ) {
			return $item;
		}

		$done = Quarantine::put_back( $item['token'] );

		if ( is_wp_error( $done ) ) {
			return $done;
		}

		return array(
			'applied'  => true,
			'id'       => $item['id'],
			'path'     => $item['path'],
			'reported' => ! empty( $done['reported'] ),
		);
	}

	/** @return array<string, mixed>|\WP_Error */
	public static function kept_many( array $input ) {
		if ( 'remove' === ( $input['action'] ?? 'put_back' ) ) {
			return self::error( 'bettershield_delete_on_screen', __( 'Deleting from quarantine stays on the Quarantine screen, where a person removes the copies. An assistant only puts files back.', 'bettershield' ), 403 );
		}

		$refused = WriteFixes::gate() ?? WriteFixes::code_gate( false );

		if ( null !== $refused ) {
			return $refused;
		}

		$ids   = array_values( array_unique( array_map( 'intval', (array) ( $input['ids'] ?? array() ) ) ) );
		$state = array();
		$paths = array();

		foreach ( $ids as $id ) {
			$item = self::entry( $id );

			if ( is_wp_error( $item ) ) {
				return $item;
			}

			$state[] = array( $item['id'], $item['path'], $item['sha256'] );
			$paths[] = $item['path'];
		}

		$count = count( $ids );

		return self::live(
			self::named_set( 'quarantine', $ids ),
			array(
				'ids'   => $ids,
				'count' => $count,
				'paths' => $paths,
			),
			array(
				/* translators: %d: how many files. */
				sprintf( _n( 'Puts %d file kept in quarantine back, the one listed under paths, and no other.', 'Puts %d files kept in quarantine back, each listed under paths, and no other.', $count, 'bettershield' ), $count ),
				__( 'Each replaces what is at its path now. Where a copy was taken out by a restore, the file check reports that change again.', 'bettershield' ),
				__( 'Nothing is deleted from quarantine.', 'bettershield' ),
			),
			false,
			array( 'items' => $state )
		);
	}

	/** @return array<string, mixed>|\WP_Error */
	public static function do_kept_many( array $live ) {
		$tokens = array();
		$paths  = array();

		foreach ( (array) $live['target']['ids'] as $id ) {
			$item = self::entry( (int) $id );

			if ( is_wp_error( $item ) ) {
				return $item;
			}

			$tokens[]                 = $item['token'];
			$paths[ $item['token'] ] = $item['path'];
		}

		$done = Quarantine::put_back_many( $tokens );

		if ( is_wp_error( $done ) ) {
			return $done;
		}

		$skipped = array();

		foreach ( (array) $done['skipped'] as $token => $reason ) {
			$skipped[] = array(
				'path'   => (string) ( $paths[ $token ] ?? '' ),
				'reason' => (string) $reason,
			);
		}

		$restored = array_values( array_map( static fn( $token ): string => (string) ( $paths[ $token ] ?? '' ), (array) $done['done'] ) );

		return array(
			'applied'  => array() !== $restored,
			'count'    => count( $tokens ),
			'restored' => $restored,
			'skipped'  => $skipped,
			'reported' => (int) ( $done['reported'] ?? 0 ),
		);
	}

	/**
	 * One quarantine entry by the id list-quarantine gives it, while its copy
	 * is still kept.
	 *
	 * @return array{id: int, token: string, path: string, sha256: string}|\WP_Error
	 */
	private static function entry( int $id ) {
		global $wpdb;

		$token = $id > 0 ? $wpdb->get_var( $wpdb->prepare( 'SELECT token FROM %i WHERE site_id = 0 AND id = %d', Schema::table( 'undo' ), $id ) ) : null;
		$item  = is_string( $token ) ? Quarantine::item( $token ) : null;

		if ( null === $item ) {
			return self::error( 'bettershield_quarantine_unknown', __( 'There is no quarantined file with that id. Read list-quarantine again.', 'bettershield' ), 404 );
		}

		if ( ! empty( $item['restored'] ) || empty( $item['present'] ) ) {
			return self::error(
				'bettershield_quarantine_gone',
				/* translators: %s: a path on the site. */
				sprintf( __( 'The copy of %s is no longer kept in quarantine, so it cannot be put back.', 'bettershield' ), (string) $item['path'] ),
				409
			);
		}

		return array(
			'id'     => $id,
			'token'  => (string) $token,
			'path'   => (string) $item['path'],
			'sha256' => (string) $item['sha256'],
		);
	}

	/** A set of records as one short, stable target name: the plan itself lists them. */
	private static function named_set( string $kind, array $ids ): string {
		return $kind . ':' . count( $ids ) . ':' . substr( hash( 'sha256', implode( ',', $ids ) ), 0, 16 );
	}

	/** The plan's live state, in the shape run_extension reads. */
	private static function live( string $object_id, array $target, array $effect, bool $reversible, array $state ): array {
		return array(
			'target'             => $target,
			'effect'             => $effect,
			'reversible'         => $reversible,
			'changes_signing_in' => false,
			'digest'             => (string) Capture::digest( $state + array( 'actor' => get_current_user_id(), 'site' => get_current_blog_id(), 'object' => $object_id ) ),
			'object_id'          => $object_id,
		);
	}

	private static function error( string $code, string $message, int $status ): \WP_Error {
		return new \WP_Error( $code, $message, array( 'status' => $status ) );
	}
}
