<?php
/**
 * A call whose warning is an answer, not a fault.
 *
 * Reading a file another process may have just removed, asking a resolver
 * that may not answer, parsing an address that may not be one: a warning
 * there says what the return value already says, and would only fill the
 * log. The call runs with a handler that takes warnings and notices for
 * its length alone, and the handler before it is put back however it ends.
 * Anything worse than a warning is left to PHP's own handling, and logged.
 *
 * @package BetterShield
 */

declare( strict_types=1 );

namespace BetterShield\Support;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class Quiet {

	/** The levels a quiet call takes; anything else passes through. */
	private const LEVELS = E_WARNING | E_NOTICE | E_USER_WARNING | E_USER_NOTICE;

	/**
	 * Run a call with its warnings taken, and give back what it returned.
	 *
	 * @template T
	 * @param callable():T $call
	 * @return T
	 */
	public static function run( callable $call ) {
		set_error_handler( static fn(): bool => true, self::LEVELS ); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_set_error_handler -- scoped to one call and put back below.

		try {
			return $call();
		} finally {
			restore_error_handler();
		}
	}
}
