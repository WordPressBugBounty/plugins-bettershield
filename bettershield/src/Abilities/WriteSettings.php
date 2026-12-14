<?php
/**
 * Settings an assistant may make stricter, never weaker.
 *
 * Each area's tool calls the save its screen calls, and is refused whole when
 * that area's own weakens() says the input takes protection away: a save
 * that tightens one thing and loosens another is never half made. Each is a
 * plan a person agrees to, and the ones that change how people sign in wait
 * for proven recovery, as every sign-in change from an assistant does.
 *
 * @package BetterShield
 */

declare( strict_types=1 );

namespace BetterShield\Abilities;

use BetterShield\Agents\Capture;
use BetterShield\Alerts\Settings as AlertSettings;
use BetterShield\Fixes\SignInExtras;
use BetterShield\Login\Protection;
use BetterShield\Onboarding\QuickSetup;
use BetterShield\Passkeys\Policy as PasskeyPolicy;
use BetterShield\Password\Policy as PasswordPolicy;
use BetterShield\Recovery\Preflight;
use BetterShield\TwoFactor\Policy as TwoFactorPolicy;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class WriteSettings {

	/** Each settings area: its plan, its label, its target type and whether it changes how people sign in. */
	private const AREAS = array(
		'tighten-sign-in-limits'     => array( 'propose-sign-in-limits-change', 'login_protection', true ),
		'tighten-two-factor-policy'  => array( 'propose-two-factor-policy-change', 'two_factor_policy', true ),
		'tighten-passkey-policy'     => array( 'propose-passkey-policy-change', 'passkey_policy', true ),
		'tighten-password-policy'    => array( 'propose-password-policy-change', 'password_policy', true ),
		'tighten-alert-settings'     => array( 'propose-alert-settings-change', 'alert_settings', false ),
	);

	/** Sign-in settings a person changes on the screen, never an assistant. */
	private const SIGN_IN_ON_SCREEN = array( 'allowlist', 'blocklist', 'trusted_proxies', 'cloudflare', 'host_ban_line' );

	/** Alert settings that hold addresses, which a reader is only given a count of. */
	private const ADDRESSES = array( 'recipients', 'preferences' );

	/**
	 * The confirmed pairs, in the shape WriteExtensions registers.
	 *
	 * @return array<string, array<string, mixed>>
	 */
	public static function confirmed(): array {
		$object  = array( 'type' => 'object' );
		$strings = array( 'type' => 'array', 'items' => array( 'type' => 'string' ) );
		$texts   = array(
			'tighten-sign-in-limits'    => array(
				__( 'Make sign-in limits stricter', 'bettershield' ),
				__( 'Saves login protection settings the way the Login & Access screen does: fewer failed sign-ins before a pause, longer pauses, a form gate or switch turned on. Send only the settings to change; get-login-protection shows the current values.', 'bettershield' ),
			),
			'tighten-two-factor-policy' => array(
				__( 'Make the two-factor policy stricter', 'bettershield' ),
				__( 'Saves the two-factor policy the way its screen does: require a factor of more roles or named accounts, or shorten the grace period. Send only the settings to change; get-factor-policies shows the current values.', 'bettershield' ),
			),
			'tighten-passkey-policy'    => array(
				__( 'Make the passkey policy stricter', 'bettershield' ),
				__( 'Saves the passkey policy the way its screen does: make more roles or named accounts sign in with a passkey only. Send only the settings to change; get-factor-policies shows the current values.', 'bettershield' ),
			),
			'tighten-password-policy'   => array(
				__( 'Make the password policy stricter', 'bettershield' ),
				__( 'Saves the password policy the way its screen does: a longer minimum, the breached-password check on, more roles covered. Send only the settings to change; get-site-settings shows the current values.', 'bettershield' ),
			),
			'tighten-alert-settings'    => array(
				__( 'Make alerts reach more people or say more', 'bettershield' ),
				__( 'Saves alert settings the way the Alerts screen does: add a recipient, turn an instant alert or a summary on. Send only the settings to change; get-site-settings shows the current values.', 'bettershield' ),
			),
		);

		$out = array();

		foreach ( self::AREAS as $act => $area ) {
			$out[ $act ] = array(
				'propose'         => $area[0],
				'label'           => $texts[ $act ][0],
				'description'     => $texts[ $act ][1] . ' ' . __( 'Anything that takes protection away is refused whole and stays on the screen, even beside a stricter change.', 'bettershield' ),
				'target_type'     => $area[1],
				'input_schema'    => array(
					'type'       => 'object',
					'properties' => array( 'settings' => $object ),
					'required'   => array( 'settings' ),
				),
				'output'          => array( 'settings' => $object, 'changed' => $strings ),
				'output_required' => array( 'changed' ),
				'snapshot'        => static fn( array $input ) => self::area( $act, $input ),
				'execute'         => static fn( array $live ) => self::save( $act, $live ),
			);
		}

		$out['block-common-usernames'] = array(
			'propose'         => 'propose-common-usernames-block',
			'label'           => __( 'Block common usernames', 'bettershield' ),
			'description'     => __( 'Refuses sign-in attempts with the common usernames no account here holds, as the finding common_usernames_allowed offers. The plan names every one.', 'bettershield' ),
			'target_type'     => 'finding_fix',
			'input_schema'    => array( 'type' => 'object', 'properties' => array() ),
			'output'          => array( 'names' => $strings ),
			'output_required' => array( 'names' ),
			'snapshot'        => array( self::class, 'names' ),
			'execute'         => array( self::class, 'do_names' ),
		);

		$out['turn-on-proof-of-work'] = array(
			'propose'         => 'propose-proof-of-work-on',
			'label'           => __( 'Ask for proof of work after wrong passwords', 'bettershield' ),
			'description'     => __( 'Turns on proof of work in sign-in protection, as the finding proof_of_work_off offers: after wrong passwords, the browser solves a small puzzle before the next try. Needs sign-in protection on.', 'bettershield' ),
			'target_type'     => 'finding_fix',
			'input_schema'    => array( 'type' => 'object', 'properties' => array() ),
			'output'          => array(),
			'output_required' => array(),
			'snapshot'        => array( self::class, 'proof' ),
			'execute'         => array( self::class, 'do_proof' ),
		);

		return $out;
	}

	/** The settings object behind one area. */
	private static function store( string $act ): object {
		switch ( $act ) {
			case 'tighten-sign-in-limits':
				return Protection::instance();
			case 'tighten-two-factor-policy':
				return TwoFactorPolicy::instance();
			case 'tighten-passkey-policy':
				return PasskeyPolicy::instance();
			case 'tighten-password-policy':
				return PasswordPolicy::instance();
			default:
				return AlertSettings::instance();
		}
	}

	/** @return array<string, mixed>|\WP_Error */
	public static function area( string $act, array $input ) {
		$refused = WriteFixes::gate();

		if ( null !== $refused ) {
			return $refused;
		}

		$store   = self::store( $act );
		$body    = is_array( $input['settings'] ?? null ) ? $input['settings'] : array();
		$current = $store->settings();
		$known   = array_intersect_key( $body, $current );

		if ( array() === $known || count( $known ) !== count( $body ) ) {
			return self::error(
				'bettershield_settings_unknown',
				/* translators: %s: setting names, comma separated. */
				sprintf( __( 'Name only settings this area saves: %s. Nothing was changed.', 'bettershield' ), implode( ', ', array_keys( $current ) ) ),
				400
			);
		}

		// Who is let in or kept out by address, browser or name, which
		// connection is believed, and the server's own firewall: a save there
		// is judged against the saver's connection, and an assistant's request
		// is not the person's. A browser pattern or a name added from here
		// would lock out people the plan never asked, so these stay on the
		// screen.
		$on_screen = 'tighten-sign-in-limits' === $act ? array_intersect_key( $body, array_flip( self::SIGN_IN_ON_SCREEN ) ) : array();

		if ( array() !== $on_screen ) {
			return self::error(
				'bettershield_settings_on_screen',
				/* translators: %s: setting names, comma separated. */
				sprintf( __( 'These stay on the Login & Access screen, where a person changes them: %s. Nothing was changed.', 'bettershield' ), implode( ', ', array_keys( $on_screen ) ) ),
				403
			);
		}

		// Read the way the save reads it, so the plan names only what the save
		// would change, and a value the save refuses is refused here.
		$next = $store->validate( $body );

		if ( is_wp_error( $next ) ) {
			return $next;
		}

		$changed = array();

		foreach ( array_keys( $known ) as $key ) {
			if ( ( $next[ $key ] ?? null ) !== $current[ $key ] ) {
				$changed[] = (string) $key;
			}
		}

		if ( array() === $changed ) {
			return self::error( 'bettershield_settings_unchanged', __( 'These settings are already saved this way. Nothing was changed.', 'bettershield' ), 409 );
		}

		if ( $store->weakens( $body ) ) {
			return self::error( 'bettershield_weakens_on_screen', __( 'This takes protection away, so a person makes it on the site’s own screen. An assistant only makes these settings stricter. Nothing was changed.', 'bettershield' ), 403 );
		}

		$signs_in = self::AREAS[ $act ][2];

		if ( $signs_in ) {
			$refused = self::preflight();

			if ( null !== $refused ) {
				return $refused;
			}
		}

		return self::live(
			self::AREAS[ $act ][1],
			array(
				'settings' => $body,
				'changed'  => $changed,
			),
			array_merge(
				array(
					/* translators: %s: the setting names, comma separated. */
					sprintf( __( 'Saves %s, as the screen saves them.', 'bettershield' ), implode( ', ', $changed ) ),
				),
				// The values, so the person allowing it reads what they agree
				// to: a new alert address or a role is named, not just the key.
				array_map(
					static fn( string $key ): string => sprintf(
						/* translators: 1: a setting's name, 2: the value it is saved with. */
						__( '%1$s becomes %2$s.', 'bettershield' ),
						$key,
						self::said( in_array( $key, self::ADDRESSES, true ) ? $body[ $key ] : $next[ $key ] )
					),
					$changed
				),
				array(
					__( 'Each one makes the site stricter: nothing here takes protection away.', 'bettershield' ),
					__( 'The change is recorded with its undo in Activity, where a person can put the earlier settings back.', 'bettershield' ),
				)
			),
			true,
			array(
				'current' => $current,
				'body'    => $body,
			),
			$signs_in
		);
	}

	/** @return array<string, mixed>|\WP_Error */
	public static function save( string $act, array $live ) {
		$store = self::store( $act );
		$body  = (array) $live['target']['settings'];

		// Asked again at the moment of the write, as the screen's route asks.
		if ( $store->weakens( $body ) ) {
			return self::error( 'bettershield_weakens_on_screen', __( 'This takes protection away, so a person makes it on the site’s own screen. Nothing was changed.', 'bettershield' ), 403 );
		}

		$result = $store->update_settings( $body );

		if ( is_wp_error( $result ) ) {
			return $result;
		}

		// The checks that read these settings answer from the new ones.
		if ( in_array( $act, array( 'tighten-sign-in-limits', 'tighten-password-policy' ), true ) ) {
			\BetterShield\Audit\Auditor::run();
		}

		// What was sent and is now saved, never the rest: the alert settings
		// hold addresses a reader is only ever given a count of.
		$saved = array_intersect_key( $store->settings(), $body );

		// The saved list carries addresses the assistant never sent: echo what
		// it sent, and leave the rest to the count a reader is given.
		foreach ( self::ADDRESSES as $key ) {
			if ( 'tighten-alert-settings' === $act && isset( $saved[ $key ] ) ) {
				$saved[ $key ] = $body[ $key ];
			}
		}

		return array(
			'applied'  => true,
			'settings' => $saved,
			'changed'  => (array) $live['target']['changed'],
		);
	}

	/** @return array<string, mixed>|\WP_Error */
	public static function names( array $input ) {
		unset( $input );
		$refused = WriteFixes::gate() ?? self::preflight();

		if ( null !== $refused ) {
			return $refused;
		}

		// The fix's own gate, asked before a plan promises what it would refuse.
		if ( ! QuickSetup::recovery_ready() ) {
			return self::error( 'bettershield_recovery_first', __( 'Confirm the recovery options on the site first: the recovery email received, or the recovery codes downloaded.', 'bettershield' ), 409 );
		}

		$offered = array_values( array_map( 'strval', QuickSetup::common_names()['offered'] ) );

		if ( array() === $offered ) {
			return self::error( 'bettershield_nothing_to_block', __( 'Every common name is refused already, or an account here holds it. Nothing was changed.', 'bettershield' ), 409 );
		}

		return self::live(
			'common_usernames_allowed',
			array( 'names' => $offered ),
			array(
				/* translators: %s: usernames, comma separated. */
				sprintf( __( 'Refuses sign-in attempts with these usernames: %s.', 'bettershield' ), implode( ', ', $offered ) ),
				__( 'No account here holds any of them, so nobody who signs in today is affected.', 'bettershield' ),
				__( 'The finding’s Undo, or the settings record in Activity, takes them off the list again.', 'bettershield' ),
			),
			true,
			array( 'names' => $offered ),
			true
		);
	}

	/** @return array<string, mixed>|\WP_Error */
	public static function do_names( array $live ) {
		$done = SignInExtras::block_names();

		if ( is_wp_error( $done ) ) {
			return $done;
		}

		return array(
			'applied' => true,
			'names'   => array_values( array_map( 'strval', (array) $done['names'] ) ),
		);
	}

	/** @return array<string, mixed>|\WP_Error */
	public static function proof( array $input ) {
		unset( $input );
		$refused = WriteFixes::gate() ?? self::preflight();

		if ( null !== $refused ) {
			return $refused;
		}

		$state = SignInExtras::proof_state();

		if ( ! $state['protection_on'] ) {
			return self::error( 'bettershield_protection_off', __( 'Sign-in protection is off. Turn it on in Login & Access first.', 'bettershield' ), 409 );
		}

		if ( $state['active'] ) {
			return self::error( 'bettershield_already_on', __( 'Proof of work is on already. Nothing was changed.', 'bettershield' ), 409 );
		}

		return self::live(
			'proof_of_work_off',
			array(),
			array(
				__( 'After wrong passwords, the browser solves a small puzzle before the next try. People signing in normally don’t see it.', 'bettershield' ),
				__( 'The finding’s Undo, or the settings record in Activity, turns it off again.', 'bettershield' ),
			),
			true,
			$state,
			true
		);
	}

	/** @return array<string, mixed>|\WP_Error */
	public static function do_proof( array $live ) {
		unset( $live );
		$done = SignInExtras::turn_on_proof();

		if ( is_wp_error( $done ) ) {
			return $done;
		}

		return array( 'applied' => true );
	}

	/**
	 * A setting's value as one line of a plan: on or off, a number or a name,
	 * a list of them, or the shape the screen saves.
	 *
	 * @param mixed $value
	 */
	private static function said( $value ): string {
		if ( is_bool( $value ) ) {
			return $value ? __( 'on', 'bettershield' ) : __( 'off', 'bettershield' );
		}

		if ( is_scalar( $value ) ) {
			return (string) $value;
		}

		if ( is_array( $value ) && array() === $value ) {
			return __( 'none', 'bettershield' );
		}

		if ( is_array( $value ) && array_filter( $value, 'is_scalar' ) === $value ) {
			return implode( ', ', array_map( 'strval', $value ) );
		}

		return (string) wp_json_encode( $value );
	}

	/** The recovery pre-flight, never skipped for an assistant: there is no override to send. */
	private static function preflight(): ?\WP_Error {
		$failure = Preflight::failure();

		return null === $failure ? null : Preflight::refusal( $failure );
	}

	/** The plan's live state, in the shape run_extension reads. */
	private static function live( string $object_id, array $target, array $effect, bool $reversible, array $state, bool $signs_in ): array {
		return array(
			'target'             => $target,
			'effect'             => $effect,
			'reversible'         => $reversible,
			'changes_signing_in' => $signs_in,
			'digest'             => (string) Capture::digest( $state + array( 'actor' => get_current_user_id(), 'site' => get_current_blog_id(), 'object' => $object_id ) ),
			'object_id'          => $object_id,
		);
	}

	private static function error( string $code, string $message, int $status ): \WP_Error {
		return new \WP_Error( $code, $message, array( 'status' => $status ) );
	}
}
