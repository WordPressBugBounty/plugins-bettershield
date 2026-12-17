<?php
/**
 * The weekly summary: what changed on this site since the last one.
 *
 * A digest is a difference, not a status page. The score and the open count
 * are here because a summary that never says where the site stands is a
 * summary of nothing — but the body of it is what moved: findings that opened,
 * findings that closed, and the sign-in and account activity worth a look.
 *
 * The window is "since the last digest we sent", not "the last seven days".
 * Those are the same on a healthy schedule and different on a site whose cron
 * stopped for a fortnight, and in that case the honest report is the fortnight.
 *
 * @package BetterShield
 *
 * phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
 * -- the plugin-owned events table, for which no core API exists, read
 * uncached because a summary assembled from a stale copy would omit the most
 * recent thing that happened.
 */

declare( strict_types=1 );

namespace BetterShield\Alerts;

use BetterShield\Audit\Auditor;
use BetterShield\Database\Schema;
use BetterShield\Events\Types;
use BetterShield\Events\Writer;
use BetterShield\Support\Areas;
use BetterShield\Support\Time;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class Digest {

	/** When the last digest went out. Absent until the first one does. */
	public const LAST_SENT_OPTION = 'bettershield_digest_last_sent';

	/**
	 * When the schedule last produced a digest, which is a different fact from
	 * when a digest last went out.
	 *
	 * One value used to carry both, and the two disagree the moment somebody
	 * presses "send now": that send has reported the window, so the window must
	 * advance or the next digest counts everything twice — but it is not the
	 * weekly digest, and reading it should not cost the owner the one they
	 * asked to receive on a Friday. Kept apart, both are true: the window is
	 * owned by whoever last reported it, and the schedule is owned by the
	 * schedule.
	 */
	public const LAST_SCHEDULED_OPTION = 'bettershield_digest_last_scheduled';

	/**
	 * The update versions a summary has already named, so the next one names
	 * only those that started waiting since. Moved on where the window moves
	 * on, in `mark_sent()`, so a send and the schedule never name the same
	 * update twice. Not autoloaded.
	 */
	public const UPDATES_REPORTED_OPTION = 'bettershield_digest_updates_reported';

	/**
	 * The score the last summary gave, so the next can say how it moved.
	 * Written where the window moves on, in `mark_sent()`. Not autoloaded.
	 */
	public const LAST_SCORE_OPTION = 'bettershield_digest_last_score';

	/** How many new administrators a summary names. */
	private const MAX_ADMINS = 5;

	/** The filter an add-on answers with lines of its own for the summary. */
	public const NOTES_FILTER = 'bettershield_digest_notes';

	/** How many of those lines a summary carries. */
	private const MAX_NOTES = 10;

	/** How long one of those lines may be, in characters. */
	private const MAX_NOTE_LENGTH = 300;

	/**
	 * The window a first-ever digest covers. Seven days, so the first one a
	 * site receives reads like every one after it.
	 */
	private const DEFAULT_WINDOW_DAYS = 7;

	/**
	 * How many findings a list in the message names before it says how many
	 * more there are.
	 *
	 * An ordinary week opens one or two. The exception is the first digest on
	 * a site that has just been installed, where every open finding is new and
	 * an uncapped list is a page of links nobody reads. Truncation is never
	 * silent: the true count is stated and the whole report is one click away.
	 */
	private const MAX_LISTED = 8;

	/**
	 * Everything the digest reports, as data. Rendering is separate so a test
	 * can assert on what was found rather than on the sentence it produced.
	 *
	 * @param string|null $since Where the window opens, as a stored-column
	 *                           datetime. Null is the digest's own window —
	 *                           since the last one went out — which is what
	 *                           the schedule always wants.
	 *
	 *                           A caller passing its own is asking the same
	 *                           question over a different period, and it asks
	 *                           here rather than assembling an answer of its
	 *                           own: two definitions of "what happened on this
	 *                           site since a date" would eventually disagree,
	 *                           and the one a reader trusts would be whichever
	 *                           they happened to open.
	 * @return array<string, mixed>
	 */
	public static function build( ?string $since = null ): array {
		$since    = null === $since || '' === $since ? self::window_start() : $since;
		$since_ts = (int) strtotime( $since . ' UTC' );
		$overview = Auditor::overview();

		$opened   = array();
		$resolved = array();
		$reopened = self::reopened_since( $since );

		foreach ( Auditor::findings() as $finding ) {
			$first    = null !== $finding['first_seen_at'] ? (int) strtotime( (string) $finding['first_seen_at'] ) : 0;
			$closed   = null !== $finding['resolved_at'] ? (int) strtotime( (string) $finding['resolved_at'] ) : 0;
			$shortened = array(
				'id'       => $finding['id'],
				'title'    => $finding['title'],
				'severity' => $finding['severity'],
			);

			if ( 'open' === $finding['status'] && $first > $since_ts ) {
				$opened[] = $shortened;
			} elseif ( 'open' === $finding['status'] && isset( $reopened[ $finding['id'] ] ) ) {
				/*
				 * Back after it was fixed. Its row keeps the day it was first
				 * seen, so it was left out here and showed only in the count,
				 * though a protection that stopped working this week is the
				 * same news as one that never worked.
				 */
				$opened[] = $shortened + array( 'back' => true );
			}

			if ( 'fixed' === $finding['status'] && $closed > $since_ts ) {
				$resolved[] = $shortened;
			}
		}

		// The next thing to do is the worst finding the owner has not set
		// aside for now. Findings arrive worst-first. The ones set aside are
		// still open and still counted, so the summary says how many there
		// are and when the first comes back rather than calling them nothing.
		$worst   = null;
		$snoozed = 0;
		$back    = null;

		foreach ( (array) $overview['findings'] as $finding ) {
			if ( ! empty( $finding['snoozed_until'] ) ) {
				++$snoozed;
				$back = null === $back || strcmp( (string) $finding['snoozed_until'], $back ) < 0 ? (string) $finding['snoozed_until'] : $back;
				continue;
			}

			if ( null === $worst ) {
				$worst = $finding;
			}
		}

		$previous = get_option( self::LAST_SCORE_OPTION, null );

		return array(
			'since'         => Time::utc_iso( $since ),
			// Whether a summary went out before this one: the first covers the
			// days before it instead, so "since the last summary" is untrue.
			'first'         => '' === (string) get_option( self::LAST_SENT_OPTION, '' ),
			// The score the last summary gave, or null before there was one.
			'previous_score' => is_numeric( $previous ) ? (int) $previous : null,
			'generated_at'  => gmdate( 'c' ),
			'score'         => (int) $overview['score'],
			'grade'         => (string) $overview['grade'],
			'open_findings' => (int) $overview['open_findings'],
			'last_audit_at' => $overview['generated_at'],
			// The worst thing open and not snoozed, which is what the one next
			// action points at.
			'worst'         => null !== $worst
				? array(
					'id'       => $worst['id'],
					'title'    => $worst['title'],
					'severity' => $worst['severity'],
				)
				: null,
			// Open findings set aside for now, and when the first comes back.
			'snoozed'       => $snoozed,
			'snoozed_back'  => $back,
			'opened'        => $opened,
			'resolved'      => $resolved,
			'activity'      => self::activity_since( $since ),
			// Accounts that became administrators, by name, and who did it: a
			// count under "User created" said none of that (#3270).
			'new_admins'    => self::new_admins_since( $since ),
			// Updates that started waiting since the last summary, by name
			// and version, and how many wait in all (#2727). No finding, so
			// no score moves.
			'updates'       => self::updates(),
			// Lines an add-on adds about what it did this week, such as an
			// account it kept from signing in.
			'notes'         => self::notes( $since ),
		) + self::sign_ins_stopped( $since );
	}

	/**
	 * Updates waiting now, for WordPress, plugins and themes, read from the
	 * update checks WordPress already ran: this runs none of its own. Each
	 * that fixes a known vulnerability in what is installed says so.
	 *
	 * @return array<int, array{key: string, kind: string, name: string, version: string, security: bool}>
	 */
	public static function waiting_updates(): array {
		$waiting = array();
		$core    = get_site_transient( 'update_core' );

		foreach ( is_object( $core ) && isset( $core->updates ) ? (array) $core->updates : array() as $offer ) {
			if ( is_object( $offer ) && 'upgrade' === ( $offer->response ?? '' ) && ! empty( $offer->current ) ) {
				$waiting[] = array(
					'key'      => 'core@' . (string) $offer->current,
					'kind'     => 'core',
					'name'     => 'WordPress',
					'version'  => (string) $offer->current,
					'security' => false,
				);
				break;
			}
		}

		if ( ! function_exists( 'get_plugins' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}

		// What a waiting update fixes, as the Updates screen's note works it out.
		$fixes = array();

		foreach ( \BetterShield\Vulnerabilities\UpdateNotes::security_updates() as $update ) {
			$fixes[ (string) $update['type'] . ':' . ( 'plugin' === $update['type'] ? (string) $update['file'] : (string) $update['slug'] ) . '@' . (string) $update['new_version'] ] = true;
		}

		$installed = get_plugins();
		$plugins   = get_site_transient( 'update_plugins' );
		$offers    = is_object( $plugins ) && isset( $plugins->response ) && is_array( $plugins->response ) ? $plugins->response : array();

		foreach ( $offers as $file => $offer ) {
			$version = is_object( $offer ) ? (string) ( $offer->new_version ?? '' ) : '';

			if ( '' === $version ) {
				continue;
			}

			$waiting[] = array(
				'key'      => 'plugin:' . (string) $file . '@' . $version,
				'kind'     => 'plugin',
				'name'     => sanitize_text_field( (string) ( $installed[ $file ]['Name'] ?? $file ) ),
				'version'  => sanitize_text_field( $version ),
				'security' => isset( $fixes[ 'plugin:' . (string) $file . '@' . $version ] ),
			);
		}

		$themes = get_site_transient( 'update_themes' );
		$offers = is_object( $themes ) && isset( $themes->response ) && is_array( $themes->response ) ? $themes->response : array();

		foreach ( $offers as $stylesheet => $offer ) {
			$version = is_array( $offer ) ? (string) ( $offer['new_version'] ?? '' ) : '';

			if ( '' === $version ) {
				continue;
			}

			$waiting[] = array(
				'key'      => 'theme:' . (string) $stylesheet . '@' . $version,
				'kind'     => 'theme',
				'name'     => sanitize_text_field( (string) wp_get_theme( (string) $stylesheet )->get( 'Name' ) ?: (string) $stylesheet ),
				'version'  => sanitize_text_field( $version ),
				'security' => isset( $fixes[ 'theme:' . (string) $stylesheet . '@' . $version ] ),
			);
		}

		return $waiting;
	}

	/**
	 * The updates block: those not named by an earlier summary, and how many
	 * wait in all.
	 *
	 * @return array{new: array<int, array<string, mixed>>, waiting: int}
	 */
	private static function updates(): array {
		// A network's code is updated once, from Network Admin: its main
		// site's summary says what waits. Every site's said it, each with a
		// link a site's own administrator cannot open.
		if ( is_multisite() && ! is_main_site() ) {
			return array(
				'new'     => array(),
				'waiting' => 0,
			);
		}

		$waiting  = self::waiting_updates();
		$reported = get_option( self::UPDATES_REPORTED_OPTION, array() );
		$reported = is_array( $reported ) ? $reported : array();

		return array(
			'new'     => array_values( array_filter( $waiting, static fn( array $update ): bool => ! in_array( $update['key'], $reported, true ) ) ),
			'waiting' => count( $waiting ),
		);
	}

	/**
	 * Whether a digest built for this moment has anything to say beyond the
	 * score. Used to decide the subject line, never to decide whether to send:
	 * a weekly summary that only arrives in a bad week teaches its reader that
	 * its arrival is itself the bad news.
	 *
	 * @param array<string, mixed> $digest
	 */
	public static function has_changes( array $digest ): bool {
		return array() !== $digest['opened']
			|| array() !== $digest['resolved']
			|| $digest['activity']['total'] > 0
			// Updates newly waiting are news too: titled a quiet week, the
			// summary listed them under a line saying nothing happened.
			|| array() !== (array) ( $digest['updates']['new'] ?? array() )
			|| array() !== (array) ( $digest['notes'] ?? array() );
	}

	/**
	 * The subject: what opened or was resolved, so it differs from week to
	 * week, and calm in a quiet one. The same words every week taught the
	 * reader nothing changed (#3270).
	 *
	 * @param array<string, mixed> $digest
	 */
	public static function subject( array $digest ): string {
		$opened   = count( (array) $digest['opened'] );
		$resolved = count( (array) $digest['resolved'] );
		$critical = count( array_filter( (array) $digest['opened'], static fn( array $finding ): bool => 'critical' === (string) ( $finding['severity'] ?? '' ) ) );

		if ( 0 === $opened && 0 === $resolved ) {
			return self::has_changes( $digest )
				? __( 'Your weekly security summary', 'bettershield' )
				: __( 'Your weekly security summary: a quiet week', 'bettershield' );
		}

		$parts = array();

		if ( $opened > 0 ) {
			/* translators: %d: how many findings opened since the last summary. */
			$parts[] = sprintf( _n( '%d finding opened', '%d findings opened', $opened, 'bettershield' ), $opened );

			if ( $critical > 0 ) {
				/* translators: %d: how many of the findings that opened are critical. */
				$parts[] = sprintf( __( '%d critical', 'bettershield' ), $critical );
			}

			if ( $resolved > 0 ) {
				/* translators: %d: how many findings were resolved since the last summary. */
				$parts[] = sprintf( _n( '%d resolved', '%d resolved', $resolved, 'bettershield' ), $resolved );
			}
		} else {
			/* translators: %d: how many findings were resolved since the last summary. */
			$parts[] = sprintf( _n( '%d finding resolved', '%d findings resolved', $resolved, 'bettershield' ), $resolved );
			$parts[] = __( 'nothing new', 'bettershield' );
		}

		/* translators: %s: what changed, e.g. "2 findings opened, 1 critical". */
		return sprintf( __( 'Your week: %s', 'bettershield' ), implode( ', ', $parts ) );
	}

	/**
	 * The digest as the plain-text body of an email.
	 *
	 * What happened, why it matters, one next action, in that order, then the
	 * links. No upgrade prompt appears here or anywhere else in a message this
	 * plugin sends — that is a product principle, not a copy decision.
	 *
	 * @param array<string, mixed> $digest
	 */
	public static function render( array $digest ): string {
		$lines = array();

		// The one thing to act on comes first: near the foot, under the
		// week's counts, it was the last thing read (#3270). It is about the
		// site as it stands now rather than about the week, because that is
		// what the reader can actually do something about.
		$snoozed = (int) ( $digest['snoozed'] ?? 0 );

		if ( null !== $digest['worst'] ) {
			$lines[] = sprintf(
				$snoozed > 0
					/* translators: 1: what the finding is, 2: its severity, one of critical, high, medium, low, info. */
					? __( 'Your most serious open finding (not counting snoozed ones): %1$s (%2$s).', 'bettershield' )
					/* translators: 1: what the finding is, 2: its severity, one of critical, high, medium, low, info. */
					: __( 'Your most serious open finding: %1$s (%2$s).', 'bettershield' ),
				(string) $digest['worst']['title'],
				self::severity_word( (string) $digest['worst']['severity'] )
			);
			$lines[] = __( 'Next: open it to see what it means and how to fix it.', 'bettershield' );
			$lines[] = Links::finding( (string) $digest['worst']['id'] );

			// The rest are snoozed, and may outrank the one named: said, with
			// when the first comes back, rather than left out.
			if ( $snoozed > 0 ) {
				$lines[] = '';
				$lines[] = sprintf(
					/* translators: 1: number of open findings snoozed, 2: the date the first comes back. */
					_n(
						'%1$d more open finding is snoozed, and comes back on %2$s.',
						'%1$d more open findings are snoozed. The first comes back on %2$s.',
						$snoozed,
						'bettershield'
					),
					$snoozed,
					self::day( (string) $digest['snoozed_back'] )
				);
				$lines[] = Links::findings( 'snoozed' );
			}
		} elseif ( $snoozed > 0 ) {
			$lines[] = sprintf(
				/* translators: 1: number of open findings snoozed, 2: the date the first comes back. */
				_n(
					'The %1$d open finding is snoozed, and comes back on %2$s.',
					'All %1$d open findings are snoozed. The first comes back on %2$s.',
					$snoozed,
					'bettershield'
				),
				$snoozed,
				self::day( (string) $digest['snoozed_back'] )
			);
			$lines[] = Links::findings( 'snoozed' );
		} else {
			$lines[] = __( 'Nothing is open, so there is nothing to do.', 'bettershield' );
			$lines[] = Links::findings();
		}
		$lines[] = '';

		$from = self::day( (string) $digest['since'] );
		$to   = self::day( (string) $digest['generated_at'] );

		// A summary sent again the same day covers one date: said twice, it
		// read like a bug.
		$lines[] = $from === $to
			? sprintf(
				/* translators: %s: today's date. */
				__( 'This is what changed on your site today, %s.', 'bettershield' ),
				$to
			)
			: sprintf(
				/* translators: 1: date the summary covers from, 2: date it covers to. */
				__( 'This is what changed on your site between %1$s and %2$s.', 'bettershield' ),
				$from,
				$to
			);
		$lines[] = '';

		if ( array() !== $digest['opened'] ) {
			$lines[] = ( empty( $digest['first'] )
				? __( 'Opened since the last summary:', 'bettershield' )
				/* translators: %s: the date this summary covers from. */
				: sprintf( __( 'Opened since %s:', 'bettershield' ), $from ) );
			foreach ( array_slice( $digest['opened'], 0, self::MAX_LISTED ) as $finding ) {
				$lines[] = ! empty( $finding['back'] )
					? sprintf(
						/* translators: 1: what the finding is, 2: its severity, one of critical, high, medium, low, info. */
						__( '  %1$s (%2$s, came back after it was fixed)', 'bettershield' ),
						$finding['title'],
						$finding['severity']
					)
					: sprintf(
						/* translators: 1: what the finding is, 2: its severity, one of critical, high, medium, low, info. */
						__( '  %1$s (%2$s)', 'bettershield' ),
						$finding['title'],
						$finding['severity']
					);
				$lines[] = '    ' . Links::finding( (string) $finding['id'] );
			}
			$lines = array_merge( $lines, self::and_the_rest( count( $digest['opened'] ) ) );
			$lines[] = '';
		}

		if ( array() !== $digest['resolved'] ) {
			$lines[] = ( empty( $digest['first'] )
				? __( 'Resolved since the last summary:', 'bettershield' )
				/* translators: %s: the date this summary covers from. */
				: sprintf( __( 'Resolved since %s:', 'bettershield' ), $from ) );
			foreach ( array_slice( $digest['resolved'], 0, self::MAX_LISTED ) as $finding ) {
				$lines[] = '  ' . $finding['title'];
			}
			$lines = array_merge( $lines, self::and_the_rest( count( $digest['resolved'] ) ) );
			$lines[] = '';
		}

		$lines[] = sprintf(
			/* translators: 1: security score out of 100, 2: letter grade, 3: number of open findings. */
			_n(
				'Security score %1$d out of 100 (%2$s), with %3$d finding open.',
				'Security score %1$d out of 100 (%2$s), with %3$d findings open.',
				(int) $digest['open_findings'],
				'bettershield'
			),
			(int) $digest['score'],
			(string) $digest['grade'],
			(int) $digest['open_findings']
		) . self::score_moved( $digest );
		$lines[] = '';

		// Updates: those that started waiting since the last summary, by name
		// and version, then how many wait in all (#2727).
		$updates = (array) ( $digest['updates'] ?? array() );

		if ( ! empty( $updates['waiting'] ) ) {
			if ( ! empty( $updates['new'] ) ) {
				$lines[] = empty( $digest['first'] )
					? __( 'Updates waiting since the last summary:', 'bettershield' )
					: __( 'Updates waiting:', 'bettershield' );
				foreach ( array_slice( (array) $updates['new'], 0, self::MAX_LISTED ) as $update ) {
					$lines[] = ! empty( $update['security'] )
						? sprintf(
							/* translators: 1: a plugin's, theme's or WordPress's name, 2: the version waiting. */
							__( '  %1$s %2$s (fixes a known vulnerability)', 'bettershield' ),
							(string) $update['name'],
							(string) $update['version']
						)
						: sprintf(
							/* translators: 1: a plugin's, theme's or WordPress's name, 2: the version waiting. */
							__( '  %1$s %2$s', 'bettershield' ),
							(string) $update['name'],
							(string) $update['version']
						);
				}
				$lines = array_merge( $lines, self::and_the_rest( count( (array) $updates['new'] ) ) );
			}

			$lines[] = sprintf(
				/* translators: %d: how many updates are waiting. */
				_n( '%d update is waiting in total. Update it under Dashboard › Updates:', '%d updates are waiting in total. Update them under Dashboard › Updates:', (int) $updates['waiting'], 'bettershield' ),
				(int) $updates['waiting']
			);
			$lines[] = '  ' . ( is_multisite() ? network_admin_url( 'update-core.php' ) : admin_url( 'update-core.php' ) );
			$lines[] = '';
		}

		$stopped = (int) ( $digest['sign_ins_stopped'] ?? 0 );
		$right   = (int) ( $digest['password_right_lockouts'] ?? 0 );

		if ( $stopped > 0 && $right > 0 ) {
			// A correct password was used, and its holder was told to act, so
			// the summary can't say there is nothing to do.
			$lines[] = sprintf(
				/* translators: %d: number of sign-in attempts. */
				_n( '%d sign-in attempt was stopped.', '%d sign-in attempts were stopped.', $stopped, 'bettershield' ),
				$stopped
			) . ' ' . sprintf(
				/* translators: %d: number of lockouts that followed a correct password. */
				_n( '%d lockout came after a correct password, so that account holder was emailed.', '%d lockouts came after a correct password, so those account holders were emailed.', $right, 'bettershield' ),
				$right
			);
			$lines[] = '';
		} elseif ( $stopped > 0 ) {
			$lines[] = sprintf(
				/* translators: %d: number of sign-in attempts. */
				_n( '%d sign-in attempt was stopped. You don’t need to do anything.', '%d sign-in attempts were stopped. You don’t need to do anything.', $stopped, 'bettershield' ),
				$stopped
			);
			$lines[] = '';
		}

		// A new administrator is named, and who made it one (#3270).
		foreach ( array_slice( (array) ( $digest['new_admins'] ?? array() ), 0, self::MAX_ADMINS ) as $admin ) {
			$lines[] = '' !== (string) $admin['by']
				? sprintf(
					/* translators: 1: the account's login, 2: who created it or gave it the role. */
					__( 'New administrator: %1$s, by %2$s', 'bettershield' ),
					(string) $admin['login'],
					(string) $admin['by']
				)
				: sprintf(
					/* translators: %s: the account's login. */
					__( 'New administrator: %s', 'bettershield' ),
					(string) $admin['login']
				);
		}

		$admins = count( (array) ( $digest['new_admins'] ?? array() ) );

		// More than are named: said, with where to see them, rather than left
		// out of a list that reads as whole.
		if ( $admins > self::MAX_ADMINS ) {
			$lines[] = sprintf(
				/* translators: %d: how many more accounts became administrators than the lines above name. */
				_n( '%d more account became an administrator. See them all in BetterShield › Activity.', '%d more accounts became administrators. See them all in BetterShield › Activity.', $admins - self::MAX_ADMINS, 'bettershield' ),
				$admins - self::MAX_ADMINS
			);
		}

		if ( $admins > 0 ) {
			$lines[] = '';
		}

		$notes = (array) ( $digest['notes'] ?? array() );

		foreach ( $notes as $note ) {
			$lines[] = (string) $note['text'];

			if ( '' !== (string) $note['link'] ) {
				$lines[] = (string) $note['link'];
			}
		}

		if ( array() !== $notes ) {
			$lines[] = '';
		}

		if ( array() !== $digest['activity']['areas'] ) {
			$lines[] = ( empty( $digest['first'] )
				? __( 'Activity since the last summary:', 'bettershield' )
				/* translators: %s: the date this summary covers from. */
				: sprintf( __( 'Activity since %s:', 'bettershield' ), $from ) );
			foreach ( $digest['activity']['areas'] as $area ) {
				$lines[] = sprintf(
					/* translators: 1: area of the site, 2: number of recorded events. */
					_n( '  %1$s: %2$d event', '  %1$s: %2$d events', (int) $area['count'], 'bettershield' ),
					$area['label'],
					(int) $area['count']
				);

				foreach ( $area['types'] as $type ) {
					$lines[] = sprintf(
						/* translators: 1: what happened, 2: how many times. */
						__( '    %1$s × %2$d', 'bettershield' ),
						$type['label'],
						(int) $type['count']
					);
				}
			}
			$lines[] = '';
		}

		if ( ! self::has_changes( $digest ) ) {
			$lines[] = __( 'No findings were opened or resolved, and no security events were recorded. The score above was measured today.', 'bettershield' );
			$lines[] = '';
		}

		// One blank line before the way out, whatever the last block left.
		if ( '' !== end( $lines ) ) {
			$lines[] = '';
		}

		$lines[] = __( 'See everything that happened in BetterShield › Activity:', 'bettershield' );
		$lines[] = Links::activity();

		// How to stop receiving this is appended by the mailer, to every kind
		// of message, so it cannot be left off a new one.
		return implode( "\n", $lines ) . "\n";
	}

	/**
	 * How the score moved since the last summary, as a sentence that follows
	 * the score, or nothing before there was a last summary. The score alone
	 * said nothing about whether this was better or worse (#3270).
	 *
	 * @param array<string, mixed> $digest
	 */
	private static function score_moved( array $digest ): string {
		if ( null === ( $digest['previous_score'] ?? null ) ) {
			return '';
		}

		$was = (int) $digest['previous_score'];
		$now = (int) $digest['score'];

		if ( $was === $now ) {
			return ' ' . __( 'That’s the same as at the last summary.', 'bettershield' );
		}

		return ' ' . sprintf(
			$now < $was
				/* translators: %d: the score at the last summary. */
				? __( 'That’s down from %d at the last summary.', 'bettershield' )
				/* translators: %d: the score at the last summary. */
				: __( 'That’s up from %d at the last summary.', 'bettershield' ),
			$was
		);
	}

	/** A finding's severity in the fixed severity words. */
	private static function severity_word( string $severity ): string {
		return \BetterShield\Operator\Widget::severity_labels()[ $severity ] ?? $severity;
	}

	/**
	 * Accounts that became administrators since a moment: created as one,
	 * or given the role, alone or beside another. Named as the activity log names them, with who did
	 * it, newest last.
	 *
	 * @return array<int, array{login: string, by: string}>
	 */
	private static function new_admins_since( string $since ): array {
		global $wpdb;

		// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.NotPrepared, PluginCheck.Security.DirectDB.UnescapedDBParameter -- the plugin's own table, read once per summary; the site predicate is integers assembled by Schema::site_where(), and every value is bound.
		$rows = $wpdb->get_results(
			$wpdb->prepare(
				'SELECT event_type, object_id, actor_type, actor_label, context FROM %i WHERE ' . Schema::site_where( 'events' ) . " AND occurred_at > %s AND event_type IN ('user_created','user_role_changed','user_role_granted') AND context LIKE %s ORDER BY occurred_at ASC, id ASC LIMIT 500",
				Schema::table( 'events' ),
				$since,
				'%administrator%'
			)
		);
		// phpcs:enable WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.NotPrepared, PluginCheck.Security.DirectDB.UnescapedDBParameter

		$admins = array();
		$seen   = array();

		foreach ( is_array( $rows ) ? $rows : array() as $row ) {
			$context = json_decode( (string) $row->context, true );
			$context = is_array( $context ) ? $context : array();
			$roles   = array(
				'user_created'      => (string) ( $context['roles'] ?? '' ),
				'user_role_changed' => (string) ( $context['to'] ?? '' ),
				'user_role_granted' => (string) ( $context['role'] ?? '' ),
			)[ (string) $row->event_type ] ?? '';
			$had     = 'user_role_changed' === (string) $row->event_type ? (string) ( $context['from'] ?? '' ) : '';

			// Became one: has the role now, and did not before.
			if ( ! in_array( 'administrator', array_map( 'trim', explode( ',', $roles ) ), true ) || in_array( 'administrator', array_map( 'trim', explode( ',', $had ) ), true ) ) {
				continue;
			}

			$login = (string) \BetterShield\Events\Query::object_label( (string) $row->event_type, 'user', (string) $row->object_id, $context );
			$login = \BetterShield\Support\Text::one_line( '' !== $login ? $login : (string) ( $context['login'] ?? '' ) );

			if ( '' === $login || isset( $seen[ $login ] ) ) {
				continue;
			}

			$seen[ $login ] = true;
			$admins[]       = array(
				'login' => $login,
				'by'    => 'user' === (string) $row->actor_type ? \BetterShield\Support\Text::one_line( (string) $row->actor_label ) : '',
			);
		}

		return $admins;
	}

	/**
	 * The lines an add-on gives the summary for the window, each one line of
	 * plain text and an optional address on this site's admin. Anything else
	 * is left out: the summary is a plain-text message, and a line it cannot
	 * read as one is not guessed at.
	 *
	 * @return array<int, array{text: string, link: string}>
	 */
	private static function notes( string $since ): array {
		/**
		 * Filters the lines an add-on adds to the weekly summary.
		 *
		 * @param array<int, array{text?: string, link?: string}> $notes Lines, each with an optional link.
		 * @param string                                          $since When the window opens, as a stored-column datetime (UTC).
		 */
		$given = apply_filters( self::NOTES_FILTER, array(), $since );
		$notes = array();

		foreach ( is_array( $given ) ? $given : array() as $note ) {
			// One line, no markup, and none of the controls that reorder text
			// (right-to-left overrides and isolates), which could make a line
			// read as something other than what it says.
			$text = is_array( $note ) && isset( $note['text'] ) && is_scalar( $note['text'] ) ? trim( (string) preg_replace( array( '/[\x{202A}-\x{202E}\x{2066}-\x{2069}]/u', '/\s+/u' ), array( '', ' ' ), wp_strip_all_tags( (string) $note['text'] ) ) ) : '';
			$text = mb_substr( $text, 0, self::MAX_NOTE_LENGTH );

			if ( '' === $text ) {
				continue;
			}

			$link = isset( $note['link'] ) && is_scalar( $note['link'] ) ? esc_url_raw( (string) $note['link'], array( 'http', 'https' ) ) : '';

			$notes[] = array(
				'text' => $text,
				// Only into this site's admin: the summary goes to the
				// owner, and a link elsewhere is not one it vouches for.
				'link' => '' !== $link && 0 === strpos( $link, admin_url() ) && false === strpos( $link, '/..' ) ? $link : '',
			);

			if ( count( $notes ) >= self::MAX_NOTES ) {
				break;
			}
		}

		return $notes;
	}

	/**
	 * The line that follows a truncated list, or nothing where none was.
	 *
	 * @return string[]
	 */
	private static function and_the_rest( int $total ): array {
		if ( $total <= self::MAX_LISTED ) {
			return array();
		}

		$more = $total - self::MAX_LISTED;

		// A whole sentence, indented here rather than inside it: handed over
		// as "  and %d more, in the report:", a translator had the tail of a
		// sentence that code had begun, and no plural to work with (#1779).
		return array(
			'  ' . sprintf(
				/* translators: %d: how many more findings there are than the list above shows. */
				_n( '%d more is in the report:', '%d more are in the report:', $more, 'bettershield' ),
				$more
			),
			'    ' . Links::findings(),
		);
	}

	/**
	 * When the window this digest covers begins, as a stored-column datetime.
	 */
	public static function window_start(): string {
		$last = (string) get_option( self::LAST_SENT_OPTION, '' );

		if ( '' !== $last ) {
			return $last;
		}

		$week = ( new \DateTimeImmutable( '-' . self::DEFAULT_WINDOW_DAYS . ' days', new \DateTimeZone( 'UTC' ) ) )
			->format( 'Y-m-d H:i:s.v' );

		// Never before BetterShield was there: the first summary on a fresh
		// site said what changed in the week before it was installed (#2486).
		$activated = self::activated_at();

		return null !== $activated && $activated > strtotime( $week . ' UTC' ) ? Time::stamp( $activated ) : $week;
	}

	/**
	 * When the plugin was first activated here, or null where it never said.
	 */
	public static function activated_at(): ?int {
		$stored = (string) get_option( 'bettershield_activated_at', '' );
		$at     = '' === $stored ? false : strtotime( $stored . ' UTC' );

		return false === $at ? null : $at;
	}

	/**
	 * Move the window on. Every send does this, however it was triggered:
	 * what has been reported has been reported.
	 */
	public static function mark_sent( ?array $digest = null ): void {
		update_option( self::LAST_SENT_OPTION, self::stamp(), false );

		// The score this summary gave, which the next compares with.
		if ( null !== $digest && isset( $digest['score'] ) ) {
			update_option( self::LAST_SCORE_OPTION, (int) $digest['score'], false );
		}

		// The updates this summary named are reported, and those no longer
		// waiting drop off, so the list holds only what still waits. Read
		// from the summary that went out where there is one, so an update
		// that started waiting since it was built is named next time.
		$named   = null !== $digest && isset( $digest['updates']['new'] ) ? array_column( (array) $digest['updates']['new'], 'key' ) : array();
		$current = array_column( self::waiting_updates(), 'key' );
		$kept    = get_option( self::UPDATES_REPORTED_OPTION, array() );
		$kept    = is_array( $kept ) ? $kept : array();
		$named   = null === $digest ? $current : $named;

		update_option( self::UPDATES_REPORTED_OPTION, array_values( array_intersect( array_unique( array_merge( $kept, $named ) ), $current ) ), false );
	}

	/**
	 * Record that the *schedule* produced a digest. Only the weekly tick calls
	 * this, so a manual send never moves the owner's chosen day.
	 */
	public static function mark_scheduled(): void {
		update_option( self::LAST_SCHEDULED_OPTION, self::stamp(), false );
	}

	/** When the schedule last fired, or an empty string if it never has. */
	public static function last_scheduled(): string {
		return (string) get_option( self::LAST_SCHEDULED_OPTION, '' );
	}

	private static function stamp(): string {
		return ( new \DateTimeImmutable( 'now', new \DateTimeZone( 'UTC' ) ) )->format( 'Y-m-d H:i:s.v' );
	}

	/**
	 * The wrong sign-ins that lockouts stopped since the window opened, and
	 * how many of those lockouts followed a correct password.
	 *
	 * @return array{sign_ins_stopped: int, password_right_lockouts: int}
	 */
	private static function sign_ins_stopped( string $since ): array {
		global $wpdb;

		// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.NotPrepared, PluginCheck.Security.DirectDB.UnescapedDBParameter -- the plugin's own table, read for one summary; the site predicate is integers assembled by Schema::site_where(), and every value is bound.
		$rows = (array) $wpdb->get_col(
			$wpdb->prepare(
				"SELECT context FROM %i WHERE " . Schema::site_where( 'events' ) . " AND event_type = 'login_lockout_started' AND occurred_at > %s LIMIT 5000",
				Schema::table( 'events' ),
				$since
			)
		);
		// phpcs:enable WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.NotPrepared, PluginCheck.Security.DirectDB.UnescapedDBParameter

		$total = 0;
		$right = 0;

		foreach ( $rows as $context ) {
			$context = json_decode( (string) $context, true );
			$total  += is_array( $context ) ? max( 1, (int) ( $context['attempts'] ?? 1 ) ) : 1;
			$right  += is_array( $context ) && ! empty( $context['password_right'] ) ? 1 : 0;
		}

		return array(
			'sign_ins_stopped'        => $total,
			'password_right_lockouts' => $right,
		);
	}

	/**
	 * The findings opened since the window opened, by the record of their
	 * opening: a finding fixed and back again keeps the day it was first seen
	 * on its row, and the record is what says it came back.
	 *
	 * @return array<string, true> By finding key.
	 */
	private static function reopened_since( string $since ): array {
		global $wpdb;

		// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.NotPrepared, PluginCheck.Security.DirectDB.UnescapedDBParameter -- read fresh from this plugin's own table; the site predicate is integers assembled by Schema::site_where(); nothing from a request reaches the string.
		$keys = (array) $wpdb->get_col(
			$wpdb->prepare(
				"SELECT DISTINCT object_id FROM %i WHERE " . Schema::site_where( 'events' ) . " AND event_type = 'finding_opened' AND occurred_at > %s",
				Schema::table( 'events' ),
				$since
			)
		);
		// phpcs:enable WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.NotPrepared, PluginCheck.Security.DirectDB.UnescapedDBParameter

		return array_fill_keys( array_map( 'strval', array_filter( $keys ) ), true );
	}

	/**
	 * The occurrences coalesced rows stand for beyond themselves, by type.
	 *
	 * A burst of failed sign-ins is one row carrying how many more it stands
	 * for, and counted by rows seven failures read as "× 1" (#2077). Only the
	 * rows that carry a count are read, and the count is added in PHP rather
	 * than with JSON functions not every supported database has.
	 *
	 * @param string   $since From when.
	 * @param string[] $types The types counted.
	 * @return array<string, int>
	 */
	private static function carried_since( string $since, array $types ): array {
		global $wpdb;

		// phpcs:disable WordPress.DB.PreparedSQL.NotPrepared, WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber, PluginCheck.Security.DirectDB.UnescapedDBParameter -- the IN list is a class constant of the writer, and every value is bound.
		$rows = $wpdb->get_results(
			$wpdb->prepare(
				'SELECT event_type, context FROM %i WHERE ' . Schema::site_where( 'events' ) . ' AND occurred_at > %s AND context LIKE %s AND event_type IN ('
					. implode( ',', array_fill( 0, count( $types ), '%s' ) )
					. ') LIMIT 5000',
				array_merge( array( Schema::table( 'events' ), $since, '%' . $wpdb->esc_like( '"unlogged_attempts"' ) . '%' ), $types )
			)
		);
		// phpcs:enable WordPress.DB.PreparedSQL.NotPrepared, WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber, PluginCheck.Security.DirectDB.UnescapedDBParameter

		$carried = array();

		foreach ( is_array( $rows ) ? $rows : array() as $row ) {
			$context = json_decode( (string) $row->context, true );
			$more    = is_array( $context ) ? (int) ( $context['unlogged_attempts'] ?? 0 ) : 0;

			if ( $more > 0 ) {
				$carried[ (string) $row->event_type ] = ( $carried[ (string) $row->event_type ] ?? 0 ) + $more;
			}
		}

		return $carried;
	}

	/**
	 * What would have emailed at once since the window opened, for a site
	 * whose host takes the routine alerts: those were promised a place in
	 * this summary, whatever the log counts as security.
	 *
	 * @return string[]
	 */
	private static function held_for_host( string $since ): array {
		global $wpdb;

		// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.NotPrepared, PluginCheck.Security.DirectDB.UnescapedDBParameter -- the plugin's own table, read for one summary; the site predicate is integers assembled by Schema::site_where(), and every value is bound.
		$types = $wpdb->get_col(
			$wpdb->prepare(
				'SELECT DISTINCT event_type FROM %i WHERE ' . Schema::site_where( 'events' ) . ' AND occurred_at > %s AND severity >= %d',
				Schema::table( 'events' ),
				$since,
				Writer::SEVERITY_HIGH
			)
		);
		// phpcs:enable WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.NotPrepared, PluginCheck.Security.DirectDB.UnescapedDBParameter

		return array_values( array_filter( array_map( 'strval', (array) $types ), static fn( string $type ): bool => 'alert_' !== substr( $type, 0, 6 ) ) );
	}

	/**
	 * Security-relevant events since the window opened, counted by area and by
	 * what happened.
	 *
	 * Only the types an investigation needs are counted. The rest of the log is
	 * a fuller record than a weekly email should try to be, and it is one click
	 * away in every message.
	 *
	 * @return array{total: int, areas: array<int, array{slug: string, label: string, count: int, types: array<int, array{type: string, label: string, count: int}>}>}
	 */
	private static function activity_since( string $since ): array {
		global $wpdb;

		// And the types the owner moved here from the instant email, which
		// were promised a place in this summary whether or not they are kept
		// under load (#1973).
		$settings = Settings::instance()->settings();
		$types    = array_values( array_unique( array_merge( Writer::SECURITY_TYPES, $settings['instant_off'], $settings['host_managed'] ? self::held_for_host( $since ) : array() ) ) );

		// phpcs:disable WordPress.DB.PreparedSQL.NotPrepared, WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber, PluginCheck.Security.DirectDB.UnescapedDBParameter -- the IN list is the writer's class constant and registered type names from the settings; its length comes from that registry and never from a request, and every value is bound.
		$rows = $wpdb->get_results(
			$wpdb->prepare(
				'SELECT event_type, COUNT(*) AS total FROM %i WHERE ' . Schema::site_where( 'events' ) . ' AND occurred_at > %s AND event_type IN ('
					. implode( ',', array_fill( 0, count( $types ), '%s' ) )
					. ') GROUP BY event_type',
				array_merge( array( Schema::table( 'events' ), $since ), $types )
			)
		);
		// phpcs:enable WordPress.DB.PreparedSQL.NotPrepared, WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber, PluginCheck.Security.DirectDB.UnescapedDBParameter

		$areas_of = Types::areas();
		// The summary goes out by mail, which keeps the plugin's name.
		$labels   = Areas::all( false );
		$buckets  = array();
		$total    = 0;
		$carried  = self::carried_since( $since, $types );

		foreach ( is_array( $rows ) ? $rows : array() as $row ) {
			$type  = (string) $row->event_type;
			$count = (int) $row->total + ( $carried[ $type ] ?? 0 );
			$area  = $areas_of[ $type ] ?? Areas::PLUGIN;

			$total += $count;

			if ( ! isset( $buckets[ $area ] ) ) {
				$buckets[ $area ] = array(
					'slug'  => $area,
					'label' => $labels[ $area ] ?? $area,
					'count' => 0,
					'types' => array(),
				);
			}

			$buckets[ $area ]['count'] += $count;
			$buckets[ $area ]['types'][] = array(
				'type'  => $type,
				'label' => Types::label( $type ),
				'count' => $count,
			);
		}

		// Busiest area first, and inside it the commonest thing first: a reader
		// scanning one screen of text should meet the largest number first.
		foreach ( $buckets as &$bucket ) {
			usort(
				$bucket['types'],
				static function ( array $a, array $b ): int {
					return $b['count'] <=> $a['count'];
				}
			);
		}
		unset( $bucket );

		usort(
			$buckets,
			static function ( array $a, array $b ): int {
				return $b['count'] <=> $a['count'];
			}
		);

		return array(
			'total' => $total,
			'areas' => array_values( $buckets ),
		);
	}

	/**
	 * A date in the site's own format and timezone. Times are left off: a
	 * weekly window's precision is the day, and a timestamp would suggest
	 * otherwise.
	 */
	private static function day( string $iso ): string {
		$stamp = strtotime( $iso );

		if ( false === $stamp ) {
			return $iso;
		}

		return wp_date( (string) get_option( 'date_format', 'Y-m-d' ), $stamp );
	}
}
