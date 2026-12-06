<?php
/**
 * Base64, through sodium.
 *
 * The same bytes the plain functions wrote, so a value stored before reads
 * the same. Sodium decodes in constant time, refuses a malformed value
 * rather than guessing at it, and is always there: WordPress loads its
 * compatibility library on a host without the extension.
 *
 * @package BetterShield
 */

declare( strict_types=1 );

namespace BetterShield\Support;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class Base64 {

	/** Whitespace a stored or pasted value may carry, skipped when reading. */
	private const IGNORE = " \t\r\n";

	/** The standard alphabet, padded. */
	public static function encode( string $bytes ): string {
		return '' === $bytes ? '' : sodium_bin2base64( $bytes, SODIUM_BASE64_VARIANT_ORIGINAL );
	}

	/**
	 * The bytes a standard, padded value stands for, or null where it is not one.
	 */
	public static function decode( string $text ): ?string {
		return self::read( $text, SODIUM_BASE64_VARIANT_ORIGINAL );
	}

	/** The URL-safe alphabet with no padding, as WebAuthn, PKCE and JWS use. */
	public static function url( string $bytes ): string {
		return '' === $bytes ? '' : sodium_bin2base64( $bytes, SODIUM_BASE64_VARIANT_URLSAFE_NO_PADDING );
	}

	/**
	 * The bytes a URL-safe value stands for, or null where it is not one. A
	 * value sent padded, or in the standard alphabet, is read too.
	 */
	public static function from_url( string $text ): ?string {
		return self::read( rtrim( strtr( $text, '+/', '-_' ), '=' ), SODIUM_BASE64_VARIANT_URLSAFE_NO_PADDING );
	}

	private static function read( string $text, int $variant ): ?string {
		if ( '' === $text ) {
			return '';
		}

		try {
			return sodium_base642bin( $text, $variant, self::IGNORE );
		} catch ( \Throwable $e ) {
			return null;
		}
	}
}
