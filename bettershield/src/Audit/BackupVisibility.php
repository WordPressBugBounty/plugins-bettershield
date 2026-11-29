<?php
/**
 * Backup plugin presence, and when a backup last ran where the plugin keeps
 * that in the site's own database. Never proof that a backup can be
 * restored. Host backups are outside this inventory and are reported as
 * unknown unless the host declares them.
 *
 * @package BetterShield
 */

declare( strict_types=1 );

namespace BetterShield\Audit;

use BetterShield\Vulnerabilities\Inventory;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class BackupVisibility {
	/**
	 * Slugs from the publishers' WordPress.org listings, reviewed 2026-09-08.
	 * This is a deliberately non-exhaustive presence map. Adding a provider
	 * does not certify its configuration, backup age or restore capability.
	 *
	 * @return array<string, string>
	 */
	public static function providers(): array {
		$providers = apply_filters( 'bettershield_backup_plugins', array(
			'updraftplus' => 'UpdraftPlus',
			'backwpup' => 'BackWPup',
			'duplicator' => 'Duplicator',
			// The paid editions install under folders of their own.
			'backwpup-pro' => 'BackWPup Pro',
			'duplicator-pro' => 'Duplicator Pro',
			// Dedicated backup plugins, each checked against its listing.
			'all-in-one-wp-migration' => 'All-in-One WP Migration and Backup',
			'wpvivid-backuprestore' => 'WPvivid Backup',
			'jetpack-backup' => 'Jetpack VaultPress Backup',
			'blogvault-real-time-backup' => 'BlogVault',
			'backup-backup' => 'Backup Migration',
			'boldgrid-backup' => 'Total Upkeep',
			'xcloner-backup-and-restore' => 'XCloner',
		) );
		$valid = array();
		foreach ( is_array( $providers ) ? $providers : array() as $slug => $label ) {
			if ( is_string( $slug ) && preg_match( '/^[a-z0-9_-]+$/', $slug ) && is_string( $label ) && '' !== trim( $label ) ) {
				$valid[ $slug ] = \BetterShield\Support\Text::clip( sanitize_text_field( $label ), 120 );
			}
		}
		return $valid;
	}

	/**
	 * @param array<int, array<string, mixed>>|null $inventory Existing inventory, when the caller already has it.
	 */
	public static function report( ?array $inventory = null ): array {
		$known = self::providers();
		$active = array();
		$inactive = array();
		foreach ( $inventory ?? Inventory::collect() as $item ) {
			$slug = (string) ( $item['slug'] ?? '' );
			if ( 'plugin' !== ( $item['type'] ?? '' ) || ! isset( $known[ $slug ] ) ) {
				continue;
			}
			if ( ! empty( $item['active'] ) ) {
				$active[ $slug ] = $known[ $slug ];
			} else {
				$inactive[ $slug ] = $known[ $slug ];
			}
		}
		ksort( $active );
		ksort( $inactive );
		return array(
			'active_plugins' => array_values( $active ),
			'inactive_plugins' => array_values( array_diff_key( $inactive, $active ) ),
			'host_backups' => HostProtections::provides( 'backups' ) ? 'reported_by_host' : 'unknown',
		) + self::last_backup( $active ) + array(
			'restore_test' => 'not_checked',
		);
	}

	/**
	 * The finding's evidence, or null when it passes.
	 *
	 * Open where no recognized backup plugin is active, and where every
	 * active one keeps a record this can read and none records a backup that
	 * finished: one that never ran, or whose last run failed. A plugin whose
	 * record can't be read is given the benefit of the doubt, as before.
	 */
	public static function finding(): ?array {
		$report = self::report();

		if ( array() === $report['active_plugins'] ) {
			return $report + array( 'state' => 'no_plugin' );
		}

		if ( 'none_recorded' === $report['last_backup_status'] ) {
			return $report + array( 'state' => 'never_run' );
		}

		if ( 'failed' === $report['last_backup_status'] ) {
			return $report + array( 'state' => 'last_failed' );
		}

		return null;
	}

	/**
	 * Whether a backup is in sight before something that can't be fully
	 * undone: the host keeps them, or the check above passes.
	 */
	public static function backup_seen(): bool {
		return HostProtections::provides( 'backups' ) || null === self::finding();
	}

	/**
	 * What the active plugins record about their last backup.
	 *
	 * `last_backup` is the time of the latest one recorded, in UTC, or
	 * "unknown". `last_backup_status` is "finished", "failed", or
	 * "not_reported" where the plugin records the run but not its outcome;
	 * "none_recorded" where every active plugin is read and none has a
	 * backup; "unknown" where one of them can't be read and nothing else
	 * settles it. A latest run that failed reads "finished_earlier" where
	 * another active plugin records one that finished, and "unknown" where
	 * another can't be read, so "failed" is only said when nothing does.
	 *
	 * @param array<string, string> $active Active recognized plugins, by slug.
	 * @return array{last_backup: string, last_backup_by: string, last_backup_status: string}
	 */
	private static function last_backup( array $active ): array {
		$unknown = array(
			'last_backup'        => 'unknown',
			'last_backup_by'     => '',
			'last_backup_status' => 'unknown',
		);
		$latest   = null;
		$finished = false;
		$unread   = array() === $active;

		foreach ( $active as $slug => $name ) {
			$record = self::record( (string) $slug );

			if ( null === $record ) {
				$unread = true;
				continue;
			}

			if ( null === $record['at'] ) {
				continue;
			}

			$finished = $finished || false !== $record['finished'];

			if ( null === $latest || $record['at'] > $latest['at'] ) {
				$latest = $record + array( 'by' => $name );
			}
		}

		if ( null === $latest ) {
			return $unread ? $unknown : array( 'last_backup_status' => 'none_recorded' ) + $unknown;
		}

		$status = null === $latest['finished'] ? 'not_reported' : ( $latest['finished'] ? 'finished' : 'failed' );

		// An older run that finished, under another plugin, still counts.
		if ( 'failed' === $status && ( $finished || $unread ) ) {
			$status = $unread ? 'unknown' : 'finished_earlier';
		}

		return array(
			'last_backup'        => gmdate( 'Y-m-d\TH:i:s\Z', $latest['at'] ),
			'last_backup_by'     => $latest['by'],
			'last_backup_status' => $status,
		);
	}

	/**
	 * One plugin's record of its last backup, read from its own settings,
	 * or null where this plugin has no reader for it or the record can't be
	 * read. `at` is null where it records that no backup has run.
	 *
	 * @return array{at: int|null, finished: bool|null}|null
	 */
	private static function record( string $slug ): ?array {
		switch ( $slug ) {
			case 'updraftplus':
				// Written once a backup ends, with whether it ended without errors.
				$last = self::stored( 'updraft_last_backup' );

				if ( null === $last ) {
					return self::nothing_yet();
				}

				if ( ! is_array( $last ) || ! isset( $last['backup_time'], $last['success'] ) || ! is_numeric( $last['backup_time'] ) || (int) $last['backup_time'] <= 0 ) {
					return array() === $last ? self::nothing_yet() : null;
				}

				return array(
					'at'       => (int) $last['backup_time'],
					'finished' => (bool) $last['success'] && empty( $last['errors'] ),
				);

			case 'wpvivid-backuprestore':
				// A backup is listed once it has succeeded; an uploaded one was not made here.
				$list = self::stored( 'wpvivid_backup_list' );

				if ( null === $list || array() === $list ) {
					return self::nothing_yet();
				}

				if ( ! is_array( $list ) ) {
					return null;
				}

				$times = array();

				foreach ( $list as $backup ) {
					if ( is_array( $backup ) && 'Upload' !== ( $backup['type'] ?? '' ) && isset( $backup['create_time'] ) && is_numeric( $backup['create_time'] ) && (int) $backup['create_time'] > 0 ) {
						$times[] = (int) $backup['create_time'];
					}
				}

				return array() === $times ? self::nothing_yet() : array(
					'at'       => max( $times ),
					'finished' => true,
				);

			case 'backwpup':
			case 'backwpup-pro':
				// Each job's last start, on the site's clock; its outcome is only in the log file.
				$jobs = get_site_option( 'backwpup_jobs', null );

				if ( null === $jobs || array() === $jobs ) {
					return self::nothing_yet();
				}

				if ( ! is_array( $jobs ) ) {
					return null;
				}

				$times = array();

				foreach ( $jobs as $job ) {
					if ( is_array( $job ) && isset( $job['lastrun'] ) && is_numeric( $job['lastrun'] ) && (int) $job['lastrun'] > 0 ) {
						$times[] = (int) $job['lastrun'] - (int) ( (float) get_option( 'gmt_offset' ) * HOUR_IN_SECONDS );
					}
				}

				return array() === $times ? self::nothing_yet() : array(
					'at'       => max( $times ),
					'finished' => null,
				);
		}

		return null;
	}

	/**
	 * A plugin's own setting, or null where it has none. On a network one
	 * kept per site is read from the main site too, where a network's
	 * backups usually run.
	 *
	 * @return mixed
	 */
	private static function stored( string $option ) {
		$value = get_option( $option, null );

		if ( null === $value && is_multisite() && ! is_main_site() ) {
			$value = get_blog_option( get_main_site_id(), $option, null );
		}

		return $value;
	}

	/**
	 * No backup recorded. On a network a subsite's backups can be kept
	 * where this can't read them, so there it stays unknown.
	 *
	 * @return array{at: null, finished: null}|null
	 */
	private static function nothing_yet(): ?array {
		return is_multisite() && ! is_main_site() ? null : array(
			'at'       => null,
			'finished' => null,
		);
	}
}
