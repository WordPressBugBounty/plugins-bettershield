<?php
/**
 * A way back in that does not depend on email.
 *
 * The recovery link is the owner's guaranteed way back, and it has one
 * dependency the invariant it serves does not: it arrives by email, and it is
 * replaced by email. An owner whose mail is broken, whose address has changed,
 * or whose inbox is the thing that was breached has a link they cannot receive
 * — and the whole point of a break-glass credential is that it works on the
 * day everything else does not.
 *
 * So: a small set of codes, shown once, meant to be printed and put somewhere
 * that is not this site. Each opens safe mode exactly once and is spent.
 *
 * **Nothing here weakens the link.** These are an addition rather than a
 * replacement, they enter the same safe mode through the same door, and every
 * refusal is counted by the same throttle. A site with codes still has its
 * link; a site with neither still has whatever it had before.
 *
 * **Spent means spent, decided by the database.** A code that could be
 * redeemed twice because two requests read the set before either wrote it back
 * would be a break-glass credential that is not single-use — so the write
 * carries the set it expects to replace, and the second request loses.
 *
 * **They are shown exactly once.** Only hashes are kept, which is what makes
 * a stolen copy of this site's database not a way into it.
 *
 * @package BetterShield
 */

declare( strict_types=1 );

namespace BetterShield\Recovery;

use BetterShield\Events\Writer;
use BetterShield\Login\Protection;
use BetterShield\Support\Claim;
use BetterShield\Support\ClientIp;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class OfflineCodes {

	/** How many are issued at a time. */
	public const COUNT = 8;

	private const OPTION = 'bettershield_recovery_codes';

	/** A keyed hash of the code that just started safe mode, never the code. */
	private const SPENT_OPTION = 'bettershield_recovery_code_spent';

	/**
	 * How many wrong codes one address may cost this site in an hour.
	 *
	 * Far above what somebody reading a printed card off by one hand needs,
	 * and far below what guessing sixteen hex characters would take — the cap
	 * is here for what each attempt costs, not for the odds of one landing.
	 */
	private const GUESS_CAP    = 10;
	private const GUESS_WINDOW = HOUR_IN_SECONDS;

	/**
	 * Held for the read, the verify and the write together. Short, because it
	 * is a lock over three statements rather than a rate limit, and nothing
	 * holding it is waiting on anything slower than a bcrypt loop.
	 */
	private const SPEND_CLAIM   = 'offline_code_spend';
	private const SPEND_SECONDS = 15;

	/**
	 * The bcrypt cost each code is hashed at.
	 *
	 * Each code is 64 random bits, so a slow hash adds nothing against
	 * guessing, which the cap below bounds anyway. What it did add was time:
	 * a wrong code was checked against all eight at the default cost and took
	 * one to three seconds to refuse (#3124). Sets hashed at the default
	 * before this still check as they are.
	 */
	private const COST = 4;

	/** Whether the last refusal was the guessing cap rather than the code. */
	private static bool $paused = false;

	/** This request's code was good, but another request spent it first. */
	private static bool $taken = false;

	/** This browser already holds the pause now running, so no code was spent. */
	private static bool $already = false;

	/**
	 * Issue a fresh set, replacing whatever was there.
	 *
	 * The codes come back once and are never retrievable again. Only their
	 * hashes are stored.
	 *
	 * An empty set means the store refused the write and no codes were
	 * issued. Codes handed out and never stored open nothing, and shown once
	 * they cannot be checked against anything afterward — so a refused write
	 * hands back nothing and records nothing, the way `attempt()` on the
	 * spending side of this class already refuses on its own.
	 *
	 * `update_option()` also answers false for a value that has not changed, so
	 * what is checked is that the option holds the set afterward rather than
	 * that the write reported a change.
	 *
	 * @return string[] The codes, to be shown and then forgotten, or none.
	 */
	public static function issue(): array {
		$codes  = array();
		$hashes = array();

		// Said on the row, so it reads as the old codes going too (#3124).
		$replaced = self::remaining();

		for ( $i = 0; $i < self::COUNT; $i++ ) {
			/*
			 * Sixteen hex characters — 64 bits, which is far more than a
			 * second factor needs because this is not a second factor. It is
			 * the whole credential, presented by somebody with no session, and
			 * it opens safe mode on its own. Grouped in fours so it can be
			 * read off paper and typed without losing your place.
			 */
			$raw = bin2hex( random_bytes( 8 ) );

			// Two codes of one set with the same tag would share a key.
			if ( isset( $hashes[ self::tag( $raw ) ] ) ) {
				--$i;
				continue;
			}

			$codes[]                    = implode( '-', str_split( $raw, 4 ) );
			$hashes[ self::tag( $raw ) ] = password_hash( $raw, PASSWORD_BCRYPT, array( 'cost' => self::COST ) );
		}

		if ( ! update_option( self::OPTION, $hashes, false ) && get_option( self::OPTION ) !== $hashes ) {
			return array();
		}

		Writer::instance()->record(
			'recovery_link_generated',
			Writer::SEVERITY_MEDIUM,
			array(
				'object_type' => 'recovery',
				'object_id'   => 'offline_codes',
				'context'     => array_merge(
					array(
						'count' => self::COUNT,
						// So a reader can tell this row from the emailed link's.
						'kind'  => 'offline_codes',
					),
					$replaced > 0 ? array( 'replaced' => $replaced ) : array()
				),
			)
		);

		return $codes;
	}

	/** How many are left unspent. */
	public static function remaining(): int {
		$hashes = get_option( self::OPTION, array() );

		return is_array( $hashes ) ? count( $hashes ) : 0;
	}

	/**
	 * Whether a set was ever issued here, used up or not: the last code used
	 * leaves an empty set on record, where none was ever issued leaves none.
	 * Told apart so the screens do not say "None issued" of a used-up set.
	 */
	public static function ever_issued(): bool {
		return is_array( get_option( self::OPTION, null ) );
	}

	/**
	 * Whether the unused set was issued before 1.1.6, as a plain list with
	 * no fingerprints. While strangers fill the shared guessing cap only a
	 * fingerprinted code is still checked, so the screens ask for a new set
	 * (#3124). Fingerprints come from the codes themselves, so an old set
	 * can't be given them afterward.
	 */
	public static function from_older_version(): bool {
		$hashes = get_option( self::OPTION, array() );

		if ( ! is_array( $hashes ) || array() === $hashes ) {
			return false;
		}

		foreach ( array_keys( $hashes ) as $key ) {
			if ( is_int( $key ) ) {
				return true;
			}
		}

		return false;
	}

	/** Whether this site has any at all. */
	public static function exist(): bool {
		return self::remaining() > 0;
	}

	public static function forget(): void {
		delete_option( self::OPTION );
	}

	/**
	 * Whether a value has the shape of a printed code: sixteen hex digits once
	 * the separators a person types are taken out. A recovery link's token is
	 * sixty-four, so the recovery page can tell which one it was handed
	 * without checking either.
	 */
	public static function shaped_like_code( string $submitted ): bool {
		return 1 === preg_match( '/^[a-f0-9]{16}$/', self::normalize( $submitted ) );
	}

	/**
	 * Whether a value was meant as a printed code rather than a link, even
	 * mistyped: a character short or long, or a letter O for a zero. A link
	 * is sixty-four hex characters, so anything well short of that was a
	 * code, and the page should say "code" of it (#3124).
	 */
	public static function meant_as_code( string $submitted ): bool {
		if ( 1 === preg_match( '/^[a-f0-9]{64}$/', strtolower( trim( $submitted ) ) ) ) {
			return false;
		}

		return strlen( self::normalize( $submitted ) ) <= 24;
	}

	/**
	 * A short keyed fingerprint a code's hash is filed under (#2773).
	 *
	 * Behind a proxy nobody has named, every visitor shares one guessing
	 * cap, so strangers can fill it. Past it, the bcrypt set is checked only
	 * for a code whose fingerprint is on file: a random guess matches one in
	 * about two million, so guessing still costs this site nothing, and the
	 * owner's own code is not refused for what strangers did.
	 *
	 * Six hex characters of an HMAC under this plugin's own secret. A stolen
	 * database still leaves forty bits of each code behind bcrypt.
	 */
	private static function tag( string $code ): string {
		return 't' . substr( hash_hmac( 'sha256', 'offline_code|' . $code, ClientIp::signing_secret() ), 0, 6 );
	}

	/**
	 * Whether the last refusal was the pause on guessing, not the code. The
	 * page says so then: telling an owner whose code is fine that it is not
	 * valid sends them to throw it away.
	 */
	public static function paused(): bool {
		return self::$paused;
	}

	/**
	 * Hold the spend, waiting a moment for another request that holds it:
	 * a second press of the same code arrives while the first is spending.
	 */
	private static function hold_spend(): bool {
		for ( $waited = 0; $waited < 3000000; $waited += 100000 ) {
			if ( Claim::claim( self::SPEND_CLAIM, self::SPEND_SECONDS ) ) {
				return true;
			}

			usleep( 100000 );
		}

		return false;
	}

	/**
	 * Drop this request's copies of the options a spend changes, so the next
	 * read is what another request wrote while this one waited.
	 */
	private static function read_fresh(): void {
		wp_cache_delete( 'alloptions', 'options' );
		wp_cache_delete( 'notoptions', 'options' );

		foreach ( array( self::OPTION, self::SPENT_OPTION, 'bettershield_safe_mode_until' ) as $name ) {
			wp_cache_delete( $name, 'options' );
		}
	}

	/**
	 * Whether this request's code was good but spent by another request
	 * pressing it at the same moment.
	 */
	public static function taken(): bool {
		return self::$taken;
	}

	/**
	 * Whether this request came from the browser already spared for the
	 * pause now running, so its code was left unspent (#3124).
	 */
	public static function already(): bool {
		return self::$already;
	}

	/**
	 * Whether a value is the code that started the safe mode now running,
	 * posted again by a reload or a second press. Asked before attempt(), so
	 * a code that worked is not counted as a guess. Only while that safe mode
	 * lasts; after it, the code is refused as any spent one is.
	 */
	public static function just_spent( string $submitted ): bool {
		$submitted = self::normalize( $submitted );

		if ( ! self::shaped_like_code( $submitted ) || ! SafeMode::is_site_active() ) {
			return false;
		}

		$spent = get_option( self::SPENT_OPTION );

		return is_array( $spent ) && isset( $spent['hash'], $spent['until'] ) && (int) $spent['until'] > time() && hash_equals( (string) $spent['hash'], self::spent_hash( $submitted ) );
	}

	private static function spent_hash( string $code ): string {
		return hash_hmac( 'sha256', 'offline_code_spent|' . $code, ClientIp::signing_secret() );
	}

	private static function normalize( string $submitted ): string {
		return strtolower( (string) preg_replace( '/[^0-9a-fA-F]/', '', $submitted ) );
	}

	/**
	 * Tell the site's admin address that a printed code was used, as the
	 * recovery link's own use always is.
	 *
	 * A code pauses every protection on its own, with no account and no
	 * session, so a card that was copied or stolen must not pause the site
	 * without its owner hearing of it, whatever the alert settings say. Sent
	 * once the page is in the reader's hands, so a mail server that never
	 * answers can't hold it.
	 */
	private static function mail_after_use( int $remaining, int $duration ): void {
		// Read from the request now, while it is the one that used the code.
		$from = RecoveryLink::used_from();

		add_action(
			'shutdown',
			static function () use ( $remaining, $duration, $from ): void {
				RecoveryLink::finish_response();
				self::mail_used( $remaining, $duration, $from );
			},
			1000
		);
	}

	/** The email itself, sent to the site's admin address. */
	public static function mail_used( int $remaining, int $duration, string $from = '' ): bool {
		return RecoveryMail::send(
			(string) get_option( 'admin_email' ),
			\BetterShield\Alerts\Mailer::subject( __( 'Worth a look: one of your printed recovery codes for BetterShield was used', 'bettershield' ) ),
			// The pause in the recovery link's own words, "1 hour" in both (#3271).
			/* translators: %s: how long, e.g. "1 hour". */
			sprintf( __( 'A printed recovery code was used. Protection is paused for %s.', 'bettershield' ), RecoveryLink::length_of( $duration ) ),
			// Where from, as the recovery link's email says, so an owner can
			// tell whether it was them (#3271).
			trim( $from . ' ' . __( 'If it was you, no action needed.', 'bettershield' ) ),
			admin_url( 'admin.php?page=bettershield-protect&tab=recovery' ),
			array(
				0 === $remaining
					? __( 'That was the last code of the set. Issue a new set while you’re signed in.', 'bettershield' )
					: sprintf(
						/* translators: %d: unused printed recovery codes. */
						_n( '%d unused code is left.', '%d unused codes are left.', $remaining, 'bettershield' ),
						$remaining
					),
			),
			__( 'Not you? Sign in and issue a new set in BetterShield › Protection › Recovery. That turns every unused code off at once.', 'bettershield' ),
			// The button opens the Recovery screen, not a recovery link.
			__( 'Review Recovery', 'bettershield' )
		);
	}

	/**
	 * Spend a code and enter safe mode, or refuse.
	 *
	 * The refusal is deliberately indistinguishable from the recovery link's:
	 * same throttle, same answer, so the page never says whether a code was
	 * real, spent, or never issued. A pause on guessing is said as a pause
	 * (see paused()), which tells nothing about the code either.
	 */
	public static function attempt( string $submitted ): bool {
		$submitted     = self::normalize( $submitted );
		self::$paused  = false;
		self::$taken   = false;
		self::$already = false;

		// Every code this plugin issues is sixteen hex characters, so anything
		// else was never one and is refused before it can reach the log.
		if ( ! self::shaped_like_code( $submitted ) ) {
			return false;
		}

		/*
		 * Checking a code means a bcrypt verify against every code still
		 * unspent, and this runs for anyone who can reach the site — no
		 * account, no session. A wrong sixteen-hex value matches none of them,
		 * so it costs the whole set. Counted per address in one statement, and
		 * refused before the set is even read.
		 *
		 * Per address only while the address is somebody: behind a proxy
		 * nobody has named, every visitor is one address, and eleven guesses
		 * by a stranger took the printed codes away from the owner — on the
		 * day the codes exist for. `rate_bucket()` counts that case site-wide
		 * with a cap to match, so the bound on what guessing costs holds. And
		 * past that shared cap a code is still checked when its fingerprint is
		 * on file (see tag()): strangers filled it, and the owner's valid code
		 * was refused as not valid (#2773).
		 *
		 * Per address, too, only while the address is not the request's own to
		 * write. On an edge nobody has vouched for, the client address is a
		 * header: one connection rotating it had a fresh bucket per value and
		 * guessing cost it nothing to keep doing. What counts there is the
		 * address the request really arrived from — the one half of the pair
		 * it did not choose — and everybody that edge forwards shares it, so
		 * it counts against the shared cap.
		 */
		$resolved = ClientIp::resolve( Protection::trusted_proxies(), Protection::cloudflare() );
		$bucket = ClientIp::rate_bucket( $resolved, 'ocrate', self::GUESS_CAP );

		$count = Claim::bump_or_fail( $bucket['key'], self::GUESS_WINDOW );

		if ( null === $count ) {
			RecoveryLink::record_failure( array( 'kind' => 'code' ) );

			return false;
		}

		$over = $count > $bucket['cap'];

		$tag = self::tag( $submitted );

		/*
		 * One address's own cap is that address's own doing. Past the shared
		 * one, a code with no hash filed under its fingerprint is refused
		 * here, before the spend is claimed: a flood of guesses holding the
		 * claim would turn the owner's code away just the same.
		 */
		if ( $over && ( ! $bucket['shared'] || ! array_key_exists( $tag, (array) get_option( self::OPTION, array() ) ) ) ) {
			self::$paused = true;
			RecoveryLink::record_failure( array( 'kind' => 'code', 'paused' => true ) );

			return false;
		}

		/*
		 * The whole read, verify and write is taken as one, because the write
		 * replaces the entire set: two requests spending different codes would
		 * each write back what they read, and the second would restore the
		 * code the first had just spent. A break-glass credential that is not
		 * single-use is not single-use.
		 *
		 * A caller that loses is refused, which is the same answer a wrong
		 * code gets and by design indistinguishable from it. The claim is
		 * released on every path out, so a genuine retry a moment later is not
		 * held off by a window it has no way to see.
		 */
		$held = self::hold_spend();

		/*
		 * Whatever this request read before it waited is older than the press
		 * it waited on: that press may have started the pause and spent this
		 * code since. Read both again, or the second of two presses at once
		 * is told its good code did not work (#3059).
		 */
		self::read_fresh();

		if ( ! $held ) {
			/*
			 * The same code pressed twice: the first press holds the spend,
			 * and this one finds it spent once that press lets go. It worked,
			 * so it is not a failure, and the page says the pause is on
			 * (#3059).
			 */
			if ( self::just_spent( $submitted ) ) {
				self::$taken = true;

				return false;
			}

			RecoveryLink::record_failure( array( 'kind' => 'code' ) );

			return false;
		}

		// The first press let go having spent this very code.
		if ( self::just_spent( $submitted ) ) {
			Claim::release( self::SPEND_CLAIM );
			self::$taken = true;

			return false;
		}

		$hashes = get_option( self::OPTION, array() );

		if ( ! is_array( $hashes ) || array() === $hashes ) {
			Claim::release( self::SPEND_CLAIM );
			RecoveryLink::record_failure( array( 'kind' => 'code' ) );

			return false;
		}

		// Past the shared cap, only the hash filed under this code's
		// fingerprint is checked, so a guess costs no bcrypt there.
		foreach ( $hashes as $index => $hash ) {
			if ( $over && $tag !== $index ) {
				continue;
			}

			if ( ! is_string( $hash ) || ! password_verify( $submitted, $hash ) ) {
				continue;
			}

			/*
			 * The browser that already holds this pause needs nothing more from
			 * a good code: spending it would only use up the card and move the
			 * end (#3124). Another browser still spends one and is marked,
			 * which is how a second device gets in. A browser that has used up
			 * its allowance of wrong tries is no longer spared, so its code is
			 * spent and marks it afresh, as before.
			 */
			if ( SafeMode::is_site_active() && SafeMode::holds_mark( false ) && SafeMode::stands_aside_here() ) {
				Claim::release( self::SPEND_CLAIM );
				self::$already = true;

				return false;
			}

			$remaining = $hashes;
			unset( $remaining[ $index ] );

			// A set issued before fingerprints is a plain list, kept as one.
			if ( ! update_option( self::OPTION, is_string( $index ) ? $remaining : array_values( $remaining ), false ) ) {
				Claim::release( self::SPEND_CLAIM );

				return false;
			}

			Claim::release( self::SPEND_CLAIM );

			$duration = (int) apply_filters( 'bettershield_safe_mode_duration', HOUR_IN_SECONDS );

			// One entry, recorded by the door itself. How many codes are left
			// travels with it rather than as a second row.
			SafeMode::enter( $duration, 'recovery_code', array( 'remaining' => count( $remaining ) ) );

			// A pause already running keeps its end, so the email gives the
			// time it has left rather than a fresh hour (#3125).
			$ends = SafeMode::site_until( get_current_blog_id() );
			self::mail_after_use( count( $remaining ), null !== $ends ? max( MINUTE_IN_SECONDS, $ends - time() ) : $duration );

			update_option(
				self::SPENT_OPTION,
				array(
					'hash'  => self::spent_hash( $submitted ),
					'until' => time() + $duration,
				),
				false
			);

			return true;
		}

		Claim::release( self::SPEND_CLAIM );
		self::$paused = $over;
		RecoveryLink::record_failure( $over ? array( 'kind' => 'code', 'paused' => true ) : array( 'kind' => 'code' ) );

		return false;
	}
}
