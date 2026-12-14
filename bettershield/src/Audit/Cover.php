<?php
/**
 * What a "not applicable" mark covers.
 *
 * A mark is the owner's word about what a finding showed when they made it:
 * this WordPress release on offer, these plugins behind, these advisories,
 * these jobs. Kept once per finding with nothing more, it also hid every later
 * problem the same check found, such as the next release or another plugin's
 * advisory, and it never ended.
 *
 * So each mark keeps what the finding named when it was made, each item by
 * what identifies it (a plugin by its folder, an advisory by its source's ID,
 * a job by its hook, a file by its path, an account by its ID) and at the
 * severity it had. Each audit reads the finding again: while it names nothing
 * the mark does not cover and nothing is more severe than when it was marked,
 * it stays set aside. Anything else brings it back. Findings that keep only
 * counts are compared with the audit before, since a count higher than last
 * time is someone new on the list.
 *
 * Findings that offer "I manage this myself" are not covered: that mark is
 * the owner saying another plugin or the host does the job, and it holds
 * until they take it back.
 *
 * Kept in one option rather than in the findings table, as snoozes are, so
 * the row and every reader of it stay as they were.
 *
 * @package BetterShield
 */

declare( strict_types=1 );

namespace BetterShield\Audit;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class Cover {

	/** Where the covers are kept, by finding key. */
	public const OPTION = 'bettershield_not_applicable_covers';

	/**
	 * Findings that keep counts on purpose, because a stored list of exactly
	 * which accounts are weak would be a list worth stealing. A count higher
	 * than at the audit before is someone new.
	 */
	private const COUNTED = array( 'admin_password_storage', 'passwords_below_policy', 'application_passwords_stale', 'privileged_app_password_unlimited', 'privileged_password_only' );

	/** Severity words to the levels findings and events share. */
	private const LEVELS = array(
		'info'     => 0,
		'low'      => 1,
		'medium'   => 2,
		'high'     => 3,
		'critical' => 4,
	);

	/** Enough for any real site's list; past it the rest is not tracked. */
	private const MAX_ITEMS = 5000;

	/** How many items an Activity row names before it counts the rest. */
	public const MAX_NAMED = 10;

	/** The findings whose items are named for a person, by items_of(). */
	private const NAMED = array( 'core_update_available', 'plugin_updates_available', 'inactive_extensions', 'vulnerabilities_known', 'files_altered', 'log_seal_broken', 'cron_events_unanswered', 'privileged_account_dormant' );

	/**
	 * Whether a finding's mark is covered by what it showed. Findings that
	 * offer "I manage this myself" keep their mark until the owner takes it
	 * back, however it was made.
	 */
	public static function applies( string $key ): bool {
		return ! Auditor::is_self_managed( $key );
	}

	/**
	 * A finding's cover, or null when it has none.
	 *
	 * @return array{severity: int, items: array<string, array{level: int, label: string, cves?: string[]}>, counts: array<string, int>, at: int}|null
	 */
	public static function get( string $key ): ?array {
		$stored = get_option( self::OPTION, array() );
		$cover  = is_array( $stored ) ? ( $stored[ $key ] ?? null ) : null;

		if ( ! is_array( $cover ) || ! isset( $cover['severity'], $cover['items'] ) || ! is_array( $cover['items'] ) ) {
			return null;
		}

		return array(
			'severity' => (int) $cover['severity'],
			'items'    => $cover['items'],
			'counts'   => is_array( $cover['counts'] ?? null ) ? array_map( 'intval', $cover['counts'] ) : array(),
			'at'       => (int) ( $cover['at'] ?? 0 ),
		);
	}

	/**
	 * Keep what a finding shows now as what its mark covers.
	 *
	 * Details written before they named their items can't say what a mark
	 * covers, so nothing is kept: the next audit gives the mark its cover,
	 * as it does for a mark made before marks covered anything.
	 *
	 * @param array<string, mixed> $evidence The finding's evidence.
	 * @return array{severity: int, items: array<string, array{level: int, label: string, cves?: string[]}>, counts: array<string, int>, at: int}|null
	 */
	public static function take( string $key, int $severity, array $evidence ): ?array {
		if ( in_array( $key, array( 'plugin_updates_available', 'inactive_extensions' ), true ) && ! is_array( $evidence['identities'] ?? null ) ) {
			return null;
		}

		$now   = self::reading( $key, $severity, $evidence );
		$cover = array(
			'severity' => $severity,
			'items'    => $now['items'],
			'counts'   => $now['counts'],
			'at'       => time(),
		);

		self::put( $key, $cover );

		return $cover;
	}

	/**
	 * Carry the counts forward after an audit that found nothing new, so the
	 * next one compares with it. What the mark covers stays as it was.
	 *
	 * @param array<string, int> $counts This audit's counts.
	 */
	public static function carry( string $key, array $counts ): void {
		$cover = self::get( $key );

		if ( null === $cover || $cover['counts'] === $counts ) {
			return;
		}

		$cover['counts'] = $counts;
		self::put( $key, $cover );
	}

	/** End a finding's cover: its mark ended, or was taken back. */
	public static function forget( string $key ): void {
		$stored = get_option( self::OPTION, array() );

		if ( ! is_array( $stored ) || ! array_key_exists( $key, $stored ) ) {
			return;
		}

		unset( $stored[ $key ] );

		if ( array() === $stored ) {
			delete_option( self::OPTION );
			return;
		}

		update_option( self::OPTION, $stored, false );
	}

	/**
	 * What a finding shows now, in the cover's own terms.
	 *
	 * @param array<string, mixed> $evidence The finding's evidence.
	 * @return array{items: array<string, array{level: int, label: string, cves?: string[]}>, counts: array<string, int>}
	 */
	public static function reading( string $key, int $severity, array $evidence ): array {
		if ( in_array( $key, self::COUNTED, true ) ) {
			return array(
				'items'  => array(),
				'counts' => self::counts_in( $evidence ),
			);
		}

		try {
			$items = self::items_of( $key, $severity, $evidence );
		} catch ( \Throwable $e ) {
			$items = null;
		}

		if ( null === $items || in_array( $key, array( 'plugins_directory_unclaimed', 'network_passkey_no_way_back' ), true ) ) {
			$items  = $items ?? self::named_in( $evidence, $severity );
			$counts = array();
			foreach ( array( 'total', 'count' ) as $count_key ) {
				if ( is_int( $evidence[ $count_key ] ?? null ) ) {
					$counts[ $count_key ] = (int) $evidence[ $count_key ];
				}
			}
		} else {
			$counts = array();
		}

		return array(
			'items'  => array_slice( $items, 0, self::MAX_ITEMS, true ),
			'counts' => $counts,
		);
	}

	/**
	 * What a finding shows beyond its cover, or more severely: an empty list
	 * while the mark still covers it.
	 *
	 * @param array{severity: int, items: array<string, array{level: int, label: string, cves?: string[]}>, counts: array<string, int>} $cover The mark's cover.
	 * @param array{items: array<string, array{level: int, label: string, cves?: string[]}>, counts: array<string, int>}                $now   What the finding shows now (reading()).
	 * @return array{changed: string[], more: int, from?: int, to?: int, count_from?: int, count_to?: int}
	 */
	public static function news( array $cover, array $now, int $severity ): array {
		$changed = array();
		$covered = array();

		// Each CVE the covered advisories carry, by what they are about: an
		// advisory under another source's ID that names only those is one
		// the mark already covers.
		foreach ( $cover['items'] as $id => $item ) {
			foreach ( (array) ( $item['cves'] ?? array() ) as $cve ) {
				$covered[ self::subject_of( (string) $id ) ][ (string) $cve ] = true;
			}
		}

		foreach ( $now['items'] as $id => $item ) {
			$was = $cover['items'][ $id ] ?? null;

			if ( null === $was ) {
				$cves = (array) ( $item['cves'] ?? array() );

				if ( array() !== $cves && array() === array_diff_key( array_flip( $cves ), $covered[ self::subject_of( (string) $id ) ] ?? array() ) ) {
					continue;
				}

				$changed[] = (string) $item['label'];
				continue;
			}

			if ( (int) $item['level'] > (int) $was['level'] ) {
				$changed[] = (string) $item['label'];
			}
		}

		$news = array(
			'changed' => array_values( array_unique( array_slice( $changed, 0, self::MAX_NAMED ) ) ),
			'more'    => max( 0, count( array_unique( $changed ) ) - self::MAX_NAMED ),
		);

		foreach ( $now['counts'] as $name => $count ) {
			$before = $cover['counts'][ $name ] ?? null;

			if ( null !== $before && $count > $before && ! isset( $news['count_to'] ) ) {
				$news['count_from'] = (int) $before;
				$news['count_to']   = (int) $count;
			}
		}

		if ( $severity > $cover['severity'] ) {
			$news['from'] = $cover['severity'];
			$news['to']   = $severity;
		}

		return $news;
	}

	/**
	 * Whether news() found anything.
	 *
	 * @param array<string, mixed> $news What news() returned.
	 */
	public static function is_news( array $news ): bool {
		return array() !== $news['changed'] || isset( $news['count_to'] ) || isset( $news['to'] );
	}

	/**
	 * The names a cover's items are shown by, for the Activity row that says
	 * what a mark covers.
	 *
	 * Only for the findings whose items are named for a person (NAMED). The
	 * others are covered by the bare values in their details, such as
	 * "http" and "site_address", which read as code in a sentence. A
	 * plugin's state, active or known to be exploited, is covered too but
	 * not listed: its label says "now active", which is how it reads when
	 * it brings a finding back, and its advisories already name it.
	 *
	 * @param array{items: array<string, array{label: string}>, counts: array<string, int>} $cover A cover or a reading.
	 * @param string                                                                         $key   The finding, when known.
	 * @return string[]
	 */
	public static function labels( array $cover, string $key = '' ): array {
		if ( '' !== $key && ! in_array( $key, self::NAMED, true ) ) {
			return array();
		}

		$labels = array();

		foreach ( $cover['items'] as $id => $item ) {
			$id = (string) $id;

			if ( str_starts_with( $id, 'active:' ) || str_starts_with( $id, 'exploited:' ) ) {
				continue;
			}

			// The plugin or theme itself, where an advisory against it says its name.
			if ( str_starts_with( $id, 'item:' ) && array() !== preg_grep( '/^advisory:' . preg_quote( substr( $id, 5 ), '/' ) . ':/', array_map( 'strval', array_keys( $cover['items'] ) ) ) ) {
				continue;
			}

			$labels[] = (string) $item['label'];
		}

		return array_values( array_unique( $labels ) );
	}

	/**
	 * Save one finding's cover. Read again just before the write, so a mark
	 * made between this request's read and its write is kept.
	 *
	 * @param array<string, mixed> $cover The cover.
	 */
	private static function put( string $key, array $cover ): void {
		$stored = get_option( self::OPTION, array() );
		$stored = is_array( $stored ) ? $stored : array();

		$stored[ $key ] = $cover;

		update_option( self::OPTION, $stored, false );
	}

	/**
	 * The items a finding names, for the findings whose evidence names them
	 * by something that is not what identifies them, or names only the first
	 * few. Null for every other finding, which is read from its evidence.
	 *
	 * @param array<string, mixed> $evidence The finding's evidence.
	 * @return array<string, array{level: int, label: string, cves?: string[]}>|null
	 */
	private static function items_of( string $key, int $severity, array $evidence ): ?array {
		switch ( $key ) {
			case 'core_update_available':
				$offer = (string) ( $evidence['available'] ?? '' );

				return '' === $offer ? array() : array( 'core@' . $offer => self::item( $severity, 'WordPress ' . $offer ) );

			case 'plugin_updates_available':
			case 'inactive_extensions':
				$items = array();
				$names = is_array( $evidence['identities'] ?? null ) ? $evidence['identities'] : array();

				foreach ( $names as $id => $label ) {
					$items[ (string) $id ] = self::item( $severity, (string) $label );
				}

				return $items;

			case 'vulnerabilities_known':
				return self::advisories();

			case 'files_altered':
				return self::file_changes();

			case 'log_seal_broken':
				$items = array();

				foreach ( \BetterShield\Events\Seal::broken_days() as $day ) {
					$day = (string) ( $day['day'] ?? '' );

					if ( '' !== $day ) {
						$items[ 'day:' . $day ] = self::item( $severity, $day );
					}
				}

				return $items;

			case 'cron_events_unanswered':
				$report = Cron::report( true );

				if ( empty( $report['readable'] ) ) {
					return null;
				}

				$items = array();

				foreach ( (array) ( $report['hooks'] ?? array() ) as $hook ) {
					$items[ 'hook:' . $hook ] = self::item( $severity, (string) $hook );
				}

				return $items;

			case 'plugins_directory_unclaimed':
				// The details name only the first few paths, and a name with a
				// space in it reads as a sentence to named_in(), so a file
				// swapped in for another past the first few, or with a space in
				// its name, kept the total and stayed covered. Every path the
				// folder holds now is read, under the same ID the details give
				// it, so a mark made on the details alone still matches.
				$report = PluginsDirectory::report();

				if ( empty( $report['readable'] ) ) {
					return null;
				}

				$items = self::named_in( $evidence, $severity );

				foreach ( $report['items'] as $entry ) {
					$path = (string) ( $entry['path'] ?? '' );

					if ( '' !== $path ) {
						$items[ '/files/path=' . $path ] = self::item( $severity, $path );
					}
				}

				return $items;

			case 'network_passkey_no_way_back':
				// The details name at most ten sites, by their titles, and a
				// title with a space in it reads as a sentence to named_in(),
				// so a site that lost its way back in place of another kept
				// the count and stayed covered. Every site the walk finds now
				// is read by its ID, which a rename does not change.
				if ( ! is_multisite() ) {
					return null;
				}

				$items = self::named_in( $evidence, $severity );

				foreach ( \BetterShield\Network\Policies::recovery_walk()['missing'] as $site_id ) {
					$site = get_site( (int) $site_id );
					$name = $site instanceof \WP_Site && '' !== (string) $site->blogname ? (string) $site->blogname : (string) $site_id;

					$items[ 'site:' . (int) $site_id ] = self::item( $severity, $name );
				}

				return $items;

			case 'privileged_account_dormant':
				$items = array();

				foreach ( Dormant::accounts() as $account ) {
					$items[ 'user:' . (int) $account['id'] ] = self::item( $severity, (string) $account['login'] );
				}

				return $items;
		}

		return null;
	}

	/**
	 * Each affected plugin or theme, each advisory against it by its source's
	 * ID with the CVE numbers it carries, and whether any advisory is known to
	 * be exploited and whether the plugin or theme is active, each a thing of
	 * its own: one becoming true is something new.
	 *
	 * @return array<string, array{level: int, label: string, cves?: string[]}>
	 */
	private static function advisories(): array {
		$items = array();

		foreach ( \BetterShield\Vulnerabilities\State::affected_now() as $affected ) {
			$subject = (string) ( $affected['type'] ?? '' ) . ':' . (string) ( $affected['slug'] ?? '' );
			$name    = (string) ( '' !== (string) ( $affected['name'] ?? '' ) ? $affected['name'] : ( $affected['slug'] ?? '' ) );
			$word    = false === ( $affected['severity_known'] ?? true ) ? 'medium' : (string) ( $affected['severity'] ?? 'medium' );
			$level   = 'affected' === ( $affected['match_status'] ?? 'affected' ) ? ( self::LEVELS[ $word ] ?? 2 ) : 0;

			$items[ 'item:' . $subject ] = self::item( $level, $name );

			foreach ( (array) ( $affected['advisories'] ?? array() ) as $advisory ) {
				$id   = (string) ( $advisory['id'] ?? '' );
				$cves = array_values( array_unique( array_map( 'strval', (array) ( $advisory['cve_ids'] ?? array() ) ) ) );

				// With no ID of its own, the CVE numbers are what it is known by.
				$id = '' !== $id ? $id : implode( ',', $cves );

				if ( '' === $id ) {
					continue;
				}

				$items[ 'advisory:' . $subject . ':' . $id ] = array(
					'level' => 0,
					'label' => $name . ' (' . ( array() !== $cves ? implode( ', ', $cves ) : $id ) . ')',
					'cves'  => $cves,
				);

				if ( ! empty( $advisory['exploited'] ) ) {
					/* translators: %s: a plugin or theme's name. */
					$items[ 'exploited:' . $subject ] = self::item( 0, sprintf( __( '%s, known to be exploited', 'bettershield' ), $name ) );
				}
			}

			if ( ! empty( $affected['active'] ) ) {
				/* translators: %s: a plugin or theme's name. */
				$items[ 'active:' . $subject ] = self::item( 0, sprintf( __( '%s, now active', 'bettershield' ), $name ) );
			}
		}

		return $items;
	}

	/**
	 * Each open file change by its path and kind, at the grade the file check
	 * gives it.
	 *
	 * @return array<string, array{level: int, label: string}>|null
	 */
	private static function file_changes(): ?array {
		global $wpdb;

		// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- read fresh from this plugin's own table at each audit.
		$rows = $wpdb->get_results(
			$wpdb->prepare(
				"SELECT path, change_type, context, unconfirmed_update FROM %i WHERE site_id = 0 AND status IN ('new','acknowledged') ORDER BY id LIMIT %d",
				\BetterShield\Database\Schema::table( 'integrity_changes' ),
				self::MAX_ITEMS
			)
		);
		// phpcs:enable WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching

		if ( '' !== $wpdb->last_error || ! is_array( $rows ) ) {
			return null;
		}

		$items = array();

		foreach ( $rows as $row ) {
			$unconfirmed = (int) $row->unconfirmed_update;
			$grade       = \BetterShield\Integrity\Scanner::grade_of( (string) $row->change_type, (string) $row->context, (string) $row->path, 0 !== $unconfirmed, \BetterShield\Integrity\KnownWrites::EXPLAINED === $unconfirmed );

			$items[ 'file:' . $row->change_type . ':' . $row->path ] = self::item( self::LEVELS[ $grade ] ?? 4, (string) $row->path );
		}

		return $items;
	}

	/**
	 * The names in a finding's evidence, for a finding read from it: each
	 * word that has no space in it, with where it sits. A sentence is how
	 * something is shown, and it changes with a new release or the site's
	 * language; a slug, a path, a version or a host does not. Moments are
	 * left out by their key, as they change between any two readings.
	 *
	 * @param mixed $evidence A finding's evidence, or a part of it.
	 * @return array<string, array{level: int, label: string}>
	 */
	private static function named_in( $evidence, int $severity, string $path = '' ): array {
		$items = array();

		if ( is_array( $evidence ) ) {
			foreach ( $evidence as $name => $value ) {
				if ( is_string( $name ) && 1 === preg_match( '/(_at|_as_of|_since|_ago)$|^(behind|last_run|last_error|when|next_run|age_days|days_left)$/', $name ) ) {
					continue;
				}

				$items += self::named_in( $value, $severity, is_string( $name ) ? $path . '/' . $name : $path );
			}

			return $items;
		}

		if ( is_string( $evidence ) && '' !== $evidence && 1 !== preg_match( '/\s/u', $evidence ) ) {
			$items[ $path . '=' . $evidence ] = self::item( $severity, $evidence );
		}

		return $items;
	}

	/**
	 * A counted finding's counts: each whole number at the top of its
	 * evidence.
	 *
	 * @param array<string, mixed> $evidence The finding's evidence.
	 * @return array<string, int>
	 */
	private static function counts_in( array $evidence ): array {
		$counts = array();

		foreach ( $evidence as $name => $value ) {
			if ( is_string( $name ) && is_int( $value ) ) {
				$counts[ $name ] = $value;
			}
		}

		return $counts;
	}

	/** What an item is about: its plugin or theme, for an advisory. */
	private static function subject_of( string $id ): string {
		$parts = explode( ':', $id );

		return count( $parts ) >= 3 ? $parts[1] . ':' . $parts[2] : $id;
	}

	/**
	 * @return array{level: int, label: string}
	 */
	private static function item( int $level, string $label ): array {
		return array(
			'level' => $level,
			'label' => $label,
		);
	}
}
