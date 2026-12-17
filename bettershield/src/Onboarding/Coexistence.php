<?php
/**
 * Another security plugin on the same site, and which one does which job.
 *
 * Two plugins limiting sign-in attempts lock a person out twice, and two
 * asking for a second factor ask twice. So when one of the plugins below is
 * active, the Quick Setup shows one row per job the two of them share and
 * lets the owner say which keeps it. Every row starts on BetterShield: the
 * step never recommends keeping another plugin. A choice already saved keeps
 * its value.
 *
 * This class reads which plugins are active, and never writes to one.
 * Choosing BetterShield for a job switches on BetterShield's side of it and
 * brings over the other plugin's settings the import can read, previewed in
 * the step first (`imports()`). Switching the other plugin off stays the
 * owner's own press: the step calls WordPress's own Deactivate for it in
 * place, where core checks the nonce and the capability as it does on the
 * Plugins screen, and its Turn It Back On calls core's own Activate the
 * same way (`watch_deactivate_link()` notes both for Ready). The
 * plugin itself switches nothing off unless a site turns the setup's
 * in-place deactivation on (`deactivation_enabled()`, off by default), after
 * a confirmation naming the plugin. An agent switching plugins off is a
 * separate switch, `Registrar::deactivation_enabled()`.
 *
 * @package BetterShield
 */

declare( strict_types=1 );

namespace BetterShield\Onboarding;

use BetterShield\Hardening\Items;
use BetterShield\Login\Protection;
use BetterShield\Operator\Migrate;
use BetterShield\Operator\SettingsDocument;
use BetterShield\Recovery\Preflight;
use BetterShield\Rest\Permissions;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class Coexistence {

	/** Jobs where the owner chooses who does it. */
	public const CHOICE_JOBS = array( 'login_limits', 'two_factor', 'login_url' );

	/**
	 * The items an import brings with a sign-in address, carried only while
	 * the sign-in address is given to BetterShield.
	 */
	private const ADDRESS_ITEMS = array( 'login_url', 'admin_gate' );

	/** The held rule for who must use two-factor, among a source's held items. */
	public const HELD_RULE = 'two_factor_policy';

	/**
	 * Jobs that are stated rather than chosen. Not a firewall: the step is not
	 * where this plugin tells an owner to keep another one (#2298). A plugin
	 * running one still lists it among its jobs, so the step never offers to
	 * switch that plugin off (#2113).
	 */
	public const INFO_JOBS = array( 'vulnerabilities', 'https_redirect' );

	/** The login-protection keys that make up a source's attempt-limit numbers. */
	private const LIMIT_KEYS = array( 'enabled', 'attempt_limit', 'threshold', 'window_minutes', 'lockout_minutes' );

	/**
	 * Jobs one of the plugins below does only while a switch of its own is
	 * on, by plugin file: the job, the option that holds the switch, whether
	 * it is on when it has never been saved, and, where the option holds a
	 * plugin's settings together, the key of the one that is the switch. A
	 * job whose switch is off is not a job that plugin is doing.
	 *
	 * A fourth entry lists the values that mean on, for a setting with more
	 * than two answers, or is `set` for one that is on whenever it holds
	 * anything (a number of attempts, a moved address). A job some plugin
	 * does through either of two switches lists both, and is on while
	 * either is.
	 */
	private const SWITCHED_JOBS = array(
		// Moves the sign-in page only once a new address is saved, and has two
		// kinds of two-factor, by app and by email, each off out of the box.
		// Either runs only under its own master switch and for the roles it
		// names, which active() reads (wph_two_factor_on()).
		'wp-hide-security-enhancer/wp-hide.php' => array(
			'login_url'  => array( 'wph_settings', false, array( 'module_settings', 'new_wp_login_php' ), 'set' ),
			'two_factor' => array(
				array( 'wph_settings', false, array( 'module_settings', '2fa_app' ), array( 'yes' ) ),
				array( 'wph_settings', false, array( 'module_settings', '2fa_email' ), array( 'yes' ) ),
			),
		),
		// Its limit is a number of attempts, 0 for none, and 5 from install;
		// its two-factor is required of editors and administrators while
		// switched on; its address moves only when its type is custom.
		'sg-security/sg-security.php' => array(
			'login_limits' => array( 'sg_security_login_attempts', false, array(), 'set' ),
			'two_factor'   => array( 'sg_security_sg2fa', false ),
			'login_url'    => array( 'sg_security_login_type', false, array(), array( 'custom' ) ),
		),
		// Keeps its settings together as JSON, on the main site for a whole
		// network. Its address moves in any mode but the default one. Its
		// two-factor switch only offers it: it asks only the accounts that
		// set it up, so that is read from them (two_factor_record()).
		'hide-my-wp/index.php' => array(
			'login_limits' => array( 'hmwp_options', false, 'hmwp_bruteforce' ),
			'login_url'    => array( 'hmwp_options', false, 'hmwp_mode', array( 'lite', 'ninja' ) ),
		),
		// Locks out an address after failed sign-ins only while its lockout
		// is switched on, kept for the whole network; its two-factor is read
		// from the accounts that set it up (two_factor_record()).
		'miniorange-2-factor-authentication/miniorange_2_factor_settings.php' => array(
			'login_limits' => array( 'mo2f_brute_force_lockout_settings', false, 'enabled' ),
		),
		// Its moved address is on out of the box. Its two-factor in this
		// edition is emailed codes, asked only of the accounts that verified
		// an address while it is switched on; active() reads the switch and
		// two_factor_record() the accounts.
		'change-wp-admin-login/change-wp-admin-login.php' => array(
			'login_url' => array( 'aio_login__cwpal_enable', false ),
		),
		// Keeps every switch in one option, "t" for on and "f" for off,
		// written when it is switched on: the sign-in limit on, two-factor
		// and the moved address off. It reads a switch it can't find as off,
		// as on a network's other sites, where it turns itself off. Its
		// two-factor asks only the roles it names, which active() reads.
		'cloudsecure-wp-security/cloudsecure-wp.php' => array(
			'login_limits' => array( 'cloudsecurewp_config', false, 'disable_login', array( 't' ) ),
			'two_factor'   => array( 'cloudsecurewp_config', false, 'two_factor_authentication', array( 't' ) ),
			'login_url'    => array( 'cloudsecurewp_config', false, 'rename_login_page', array( 't' ) ),
		),
		// Each limits sign-ins only while its lockout is switched on: on out
		// of the box in the first two, off in the others. One more keeps
		// that switch in a table of its own. See active().
		// Its hidden backend moves the sign-in page, off until it is set up,
		// and kept in its settings by module and then by key.
		'better-wp-security/better-wp-security.php' => array(
			'login_limits' => array( 'itsec_active_modules', true, 'brute-force' ),
			'login_url'    => array( 'itsec-storage', false, array( 'hide-backend', 'enabled' ) ),
		),
		'ithemes-security-pro/ithemes-security-pro.php' => array(
			'login_limits' => array( 'itsec_active_modules', true, 'brute-force' ),
			'login_url'    => array( 'itsec-storage', false, array( 'hide-backend', 'enabled' ) ),
		),
		// Its moved sign-in address is off out of the box too, behind a
		// switch in the same settings.
		'all-in-one-wp-security-and-firewall/wp-security.php' => array(
			'login_limits' => array( 'aio_wp_security_configs', false, 'aiowps_enable_login_lockdown' ),
			'login_url'    => array( 'aio_wp_security_configs', false, 'aiowps_enable_rename_login_page' ),
		),
		'really-simple-ssl-pro/really-simple-ssl-pro.php' => array(
			'login_limits'   => array( 'rsssl_options', false, 'enable_limited_login_attempts' ),
			// Redirects plain HTTP in PHP or in .htaccess, or not at all.
			'https_redirect' => array( 'rsssl_options', false, 'redirect', array( 'wp_redirect', 'htaccess' ) ),
		),
		'really-simple-ssl/rlrsssl-really-simple-ssl.php' => array(
			'https_redirect' => array( 'rsssl_options', false, 'redirect', array( 'wp_redirect', 'htaccess' ) ),
		),
		// Its sign-in limit blocks only in protect mode, the third of its three,
		// and its two-factor is one switch. See active() for its firewall.
		'blogvault-real-time-backup/blogvault.php' => array(
			'login_limits' => array( 'bvconfig', false, array( 'protect', 'lp', 'mode' ), array( 3 ) ),
			'two_factor'   => array( 'bvWp2faConf', false, 'enabled', array( true ) ),
		),
		'malcare-security/malcare.php' => array(
			'login_limits' => array( 'mcconfig', false, array( 'protect', 'lp', 'mode' ), array( 3 ) ),
			'two_factor'   => array( 'mcWp2faConf', false, 'enabled', array( true ) ),
		),
		'patchstack/patchstack.php' => array(
			'login_limits'    => array( 'patchstack_block_bruteforce_ips', false ),
			'two_factor'      => array( 'patchstack_login_2fa', false ),
			'login_url'       => array( 'patchstack_mv_wp_login', false ),
			// Its firewall, which is what applies the virtual patches.
			'firewall'        => array( 'patchstack_basic_firewall', false ),
			'vulnerabilities' => array( 'patchstack_basic_firewall', false ),
		),
	);

	/**
	 * Plugins whose switches do nothing until a license is connected and
	 * paid for, by plugin file: the option saying the license is active, and
	 * the one saying it is the free tier. Patchstack's hardening, sign-in
	 * protection, firewall and activity log all stand down otherwise, and a
	 * switch read on its own credited an unconnected copy with protections
	 * none of which were running.
	 */
	private const LICENSED = array(
		'patchstack/patchstack.php' => array( 'patchstack_license_activated', 'patchstack_license_free' ),
	);

	/**
	 * Hardening items another plugin already applies with a switch of its
	 * own, by plugin file, in the same shape. Applying this plugin's copy of
	 * one of those would do the same thing twice.
	 */
	private const SWITCHED_ITEMS = array(
		'patchstack/patchstack.php' => array(
			'xmlrpc'             => array( 'patchstack_xmlrpc_is_disabled', false ),
			'user_enumeration'   => array( 'patchstack_userenum', false ),
			'version_disclosure' => array( 'patchstack_hidewpversion', false ),
			'file_editor'        => array( 'patchstack_pluginedit', true ),
			'security_headers'   => array( 'patchstack_add_security_headers', false ),
		),
		// Free or paid, kept together in one option. With no job to share it
		// gets no step of its own, so Protect credits these instead (#3119).
		'really-simple-ssl/rlrsssl-really-simple-ssl.php' => self::RSSSL_ITEMS,
		'really-simple-ssl-pro/really-simple-ssl-pro.php' => self::RSSSL_ITEMS,
	);

	/** Its switches that work through .htaccess rules. */
	private const RSSSL_SERVER_RULES = array( 'directory_browsing', 'uploads_php' );

	/** Really Simple Security's hardening switches, as its settings name them. */
	private const RSSSL_ITEMS = array(
		'file_editor'        => array( 'rsssl_options', false, 'disable_file_editing' ),
		'xmlrpc'             => array( 'rsssl_options', false, 'disable_xmlrpc' ),
		'user_enumeration'   => array( 'rsssl_options', false, 'disable_user_enumeration' ),
		'directory_browsing' => array( 'rsssl_options', false, 'disable_indexing' ),
		'version_disclosure' => array( 'rsssl_options', false, 'hide_wordpress_version' ),
		'uploads_php'        => array( 'rsssl_options', false, 'block_code_execution_uploads' ),
	);

	/**
	 * The plugins looked for, by the file WordPress knows them by, and the
	 * jobs each one does in the version most sites run. Their names are read
	 * from their own headers rather than written here, so the screen calls
	 * each one what the owner sees on the Plugins screen.
	 *
	 * @return array<string, string[]>
	 */
	private static function known(): array {
		return array(
			'wordfence/wordfence.php'                                         => array( 'login_limits', 'two_factor', 'firewall' ),
			'better-wp-security/better-wp-security.php'                       => array( 'login_limits', 'two_factor', 'login_url', 'firewall' ),
			// The paid edition under its own folder: the same jobs.
			'ithemes-security-pro/ithemes-security-pro.php'                   => array( 'login_limits', 'two_factor', 'login_url', 'firewall' ),
			'all-in-one-wp-security-and-firewall/wp-security.php'             => array( 'login_limits', 'two_factor', 'login_url', 'firewall' ),
			'really-simple-ssl/rlrsssl-really-simple-ssl.php'                 => array( 'two_factor', 'https_redirect' ),
			'really-simple-ssl-pro/really-simple-ssl-pro.php'                 => array( 'login_limits', 'two_factor', 'firewall', 'https_redirect' ),
			'wp-simple-firewall/icwp-wpsf.php'                                => array( 'login_limits', 'two_factor', 'firewall' ),
			'defender-security/wp-defender.php'                               => array( 'login_limits', 'two_factor', 'login_url', 'firewall' ),
			'wp-cerber/wp-cerber.php'                                         => array( 'login_limits', 'two_factor' ),
			// Its sign-in limit is its Login Protection, which is off until it
			// is switched on. See active().
			'ninjafirewall/ninjafirewall.php'                                 => array( 'login_limits', 'firewall' ),
			'limit-login-attempts-reloaded/limit-login-attempts-reloaded.php' => array( 'login_limits' ),
			'limit-login-attempts/limit-login-attempts.php'                   => array( 'login_limits' ),
			// Each job behind its own switch: the sign-in limit on out of the
			// box, two-factor and the moved address off. See SWITCHED_JOBS.
			'cloudsecure-wp-security/cloudsecure-wp.php'                      => array( 'login_limits', 'two_factor', 'login_url' ),
			'loginizer/loginizer.php'                                         => array( 'login_limits' ),
			// Limits from the moment it loads, with no switch to turn it off.
			'wps-limit-login/wps-limit-login.php'                             => array( 'login_limits' ),
			'wp-2fa/wp-2fa.php'                                               => array( 'two_factor' ),
			'two-factor/two-factor.php'                                       => array( 'two_factor' ),
			// Wordfence's sign-in module on its own: two-factor, and no limit
			// on attempts, which stays with the main plugin.
			'wordfence-login-security/wordfence-login-security.php'           => array( 'two_factor' ),
			'sucuri-scanner/sucuri.php'                                       => array( 'firewall' ),
			'wps-hide-login/wps-hide-login.php'                               => array( 'login_url' ),
			'wp-hide-security-enhancer/wp-hide.php'                           => array( 'login_url', 'two_factor' ),
			'sg-security/sg-security.php'                                     => array( 'login_limits', 'two_factor', 'login_url' ),
			'hide-my-wp/index.php'                                            => array( 'login_limits', 'two_factor', 'login_url' ),
			// Its limit is in its paid edition only; this one moves the
			// address and emails codes.
			'change-wp-admin-login/change-wp-admin-login.php'                 => array( 'login_url', 'two_factor' ),
			// Limits from the moment it loads, with no switch to turn it off.
			'login-lockdown/loginlockdown.php'                                => array( 'login_limits' ),
			'google-authenticator/google-authenticator.php'                   => array( 'two_factor' ),
			'miniorange-2-factor-authentication/miniorange_2_factor_settings.php' => array( 'login_limits', 'two_factor' ),
			'rename-wp-login/rename-wp-login.php'                             => array( 'login_url' ),
			// A firewall with virtual patches for known vulnerabilities, and
			// its own event log. Each counts only on a connected, paid
			// license and while its own switch is on. See active().
			'patchstack/patchstack.php'                                       => array( 'login_limits', 'two_factor', 'login_url', 'firewall', 'vulnerabilities' ),
			// Only its brute-force module does a job BetterShield does, and
			// only while that module is switched on. See active().
			'jetpack/jetpack.php'                                             => array( 'login_limits' ),
			// The same module, in the standalone plugin.
			'jetpack-protect/jetpack-protect.php'                             => array( 'login_limits' ),
			// One codebase under two names. Nothing runs until its own service
			// connects and switches it on. See active().
			'blogvault-real-time-backup/blogvault.php'                        => array( 'login_limits', 'two_factor', 'firewall' ),
			'malcare-security/malcare.php'                                    => array( 'login_limits', 'two_factor', 'firewall' ),
		);
	}

	/**
	 * A plugin's name as its header gives it, without the tagline some put
	 * after it: "WP 2FA - Two-factor authentication for WordPress" is read
	 * in every sentence it is named in, and the owner knows it by the part
	 * the Plugins screen shows first. What follows the dash is a tagline only
	 * when it is a phrase. One or two words there are the brand itself, and
	 * where what comes before them is a description ("WordPress Backup &
	 * Security Plugin - BlogVault"), the brand is the name the owner knows:
	 * the whole header, named three times in one notice, was cut off where
	 * it was listed (#3174). Beside a short name ("Solid Security - Pro"),
	 * the name stays whole.
	 */
	public static function short_name( string $name ): string {
		$name  = trim( $name );
		$parts = preg_split( '/\s+[-–—|:]\s+/u', $name, 2 );

		if ( ! is_array( $parts ) || 2 !== count( $parts ) ) {
			return $name;
		}

		$first = trim( (string) $parts[0] );

		// An edition is not a name: "Two Factor Authentication for WP - Pro"
		// stays whole rather than becoming "Pro".
		if ( 1 === preg_match( '/^(pro|premium|free|lite|basic|plus|business|agency)( edition| version)?$/iu', trim( (string) $parts[1] ) ) ) {
			return $name;
		}

		$rest = preg_split( '/\s+/u', trim( (string) $parts[1] ) );
		$words = preg_split( '/\s+/u', $first );

		if ( ! is_array( $rest ) || ! is_array( $words ) ) {
			return $name;
		}

		if ( count( $rest ) >= 3 ) {
			return mb_strlen( $first ) >= 2 ? $first : $name;
		}

		return count( $words ) >= 4 ? trim( (string) $parts[1] ) : $name;
	}

	/**
	 * The listed plugins that are active here, with the jobs they do.
	 *
	 * @return array<string, array{name: string, jobs: string[]}>
	 */
	public static function active(): array {
		if ( ! function_exists( 'is_plugin_active' ) || ! function_exists( 'get_plugins' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}

		$installed = get_plugins();
		$found     = array();

		foreach ( self::known() as $file => $jobs ) {
			if ( ! is_plugin_active( $file ) ) {
				continue;
			}

			/*
			 * Listed as active with its file gone from disk: deleted or
			 * renamed outside WordPress, over FTP or by a deploy. WordPress
			 * does not load it, and the list keeps the entry until somebody
			 * opens the Plugins screen, so it is doing none of these jobs.
			 * Counted, it kept "Nothing is limiting sign-in attempts" from
			 * being raised while nothing was.
			 */
			if ( ! file_exists( WP_PLUGIN_DIR . '/' . $file ) ) {
				continue;
			}

			if ( 'wordfence/wordfence.php' === $file && ! self::table_setting_on( 'loginSecurityEnabled', true ) ) {
				$jobs = array_diff( $jobs, array( 'login_limits' ) );
			}

			if ( in_array( $file, array( 'jetpack/jetpack.php', 'jetpack-protect/jetpack-protect.php' ), true ) && ! self::jetpack_protects() ) {
				continue;
			}

			if ( 'defender-security/wp-defender.php' === $file && ! self::defender_masks_login() ) {
				$jobs = array_diff( $jobs, array( 'login_url' ) );
			}

			// One limiter shared by both: named once, by Jetpack.
			if ( 'jetpack-protect/jetpack-protect.php' === $file && is_plugin_active( 'jetpack/jetpack.php' ) && file_exists( WP_PLUGIN_DIR . '/jetpack/jetpack.php' ) ) {
				continue;
			}

			// Its own two-factor, off until it is switched on, and then for
			// the roles it names (#3020).
			if ( 'limit-login-attempts-reloaded/limit-login-attempts-reloaded.php' === $file && array() !== self::llar_mfa_roles() ) {
				$jobs[] = 'two_factor';
			}

			if ( 'wp-hide-security-enhancer/wp-hide.php' === $file && ! self::wph_two_factor_on() ) {
				$jobs = array_diff( $jobs, array( 'two_factor' ) );
			}

			// Its own address typed in as the new one moves nothing.
			if ( 'wp-hide-security-enhancer/wp-hide.php' === $file && 'wp-login.php' === trim( (string) ( self::wph_settings()['new_wp_login_php'] ?? '' ), '/ ' ) ) {
				$jobs = array_diff( $jobs, array( 'login_url' ) );
			}

			/*
			 * Two-factor that asks nobody while its own switch is off, though
			 * the accounts that set it up keep their records: these read the
			 * accounts (two_factor_record()) and the switch together.
			 */
			if ( 'change-wp-admin-login/change-wp-admin-login.php' === $file && 'on' !== get_option( 'aio_login_pro__2fa_email_otp_enable' ) ) {
				$jobs = array_diff( $jobs, array( 'two_factor' ) );
			}

			if ( 'hide-my-wp/index.php' === $file && ! self::switched_on( array( 'hmwp_options', false, 'hmwp_2falogin' ) ) ) {
				$jobs = array_diff( $jobs, array( 'two_factor' ) );
			}

			// Asks only the roles it names, and nobody while none are: never
			// saved, as when it is switched on from its WP-CLI command, or
			// every role unticked on its screen.
			if ( 'cloudsecure-wp-security/cloudsecure-wp.php' === $file ) {
				$roles = get_option( 'cloudsecurewp_two_factor_authentication_roles', array() );

				if ( ! is_array( $roles ) || array() === array_filter( $roles, 'is_string' ) ) {
					$jobs = array_diff( $jobs, array( 'two_factor' ) );
				}
			}

			// Kept for the whole network; 0, or not yet written, until it is
			// turned on. Anything but a plain value, a corrupt option, is off:
			// cast as it was, an object warned on every read.
			if ( 'miniorange-2-factor-authentication/miniorange_2_factor_settings.php' === $file ) {
				$mo2f = get_site_option( 'mo2f_activate_plugin', 0 );

				if ( ! is_scalar( $mo2f ) || 1 !== (int) $mo2f ) {
					$jobs = array_diff( $jobs, array( 'two_factor' ) );
				}
			}

			/*
			 * Two-factor nobody has set up isn't a job it's doing. Listed as
			 * active, it closed the password-only finding, raised the score,
			 * and said it handled a job it wasn't. A plugin with a switch for
			 * this is read from that switch instead, below.
			 */
			if ( ! isset( self::SWITCHED_JOBS[ $file ]['two_factor'] ) && in_array( 'two_factor', $jobs, true ) && 0 === self::enrolled_count( $file ) ) {
				$jobs = array_diff( $jobs, array( 'two_factor' ) );
			}

			if ( 'ninjafirewall/ninjafirewall.php' === $file && ! self::login_protection_file_on() ) {
				$jobs = array_diff( $jobs, array( 'login_limits' ) );
			}

			if ( in_array( $file, array( 'blogvault-real-time-backup/blogvault.php', 'malcare-security/malcare.php' ), true ) && ! self::blogvault_firewall_installed() ) {
				$jobs = array_diff( $jobs, array( 'firewall' ) );
			}

			$jobs = array_values(
				array_filter(
					$jobs,
					static fn( string $job ): bool => ! isset( self::SWITCHED_JOBS[ $file ][ $job ] ) || ( self::licensed( $file ) && self::switched_on( self::SWITCHED_JOBS[ $file ][ $job ] ) )
				)
			);

			// Left doing none of these jobs, it has none to share.
			if ( array() === $jobs ) {
				continue;
			}

			// Not a job to share, and it stops with the plugin, so the step says so.
			if ( 'blogvault-real-time-backup/blogvault.php' === $file ) {
				$jobs[] = 'backups';
			}

			$name = isset( $installed[ $file ]['Name'] ) ? self::short_name( wp_strip_all_tags( (string) $installed[ $file ]['Name'] ) ) : '';

			$found[ $file ] = array(
				'name' => '' !== $name ? $name : dirname( $file ),
				'jobs' => $jobs,
			);
		}

		/**
		 * The security plugins the Quick Setup's coexistence check found.
		 *
		 * @param array<string, array{name: string, jobs: string[]}> $found Keyed by plugin file.
		 */
		$filtered = apply_filters( 'bettershield_coexisting_plugins', $found );

		return is_array( $filtered ) ? $filtered : $found;
	}

	/**
	 * Whether another plugin's switch is on, read the way that plugin reads
	 * it: this site's own option, or the network's where the site has none.
	 *
	 * @param array<int, mixed> $switch The option, its value when never saved, the key within it (or the path of keys, outermost first), and the values that mean on, or `set`; or a list of such switches.
	 */
	private static function switched_on( array $switch ): bool {
		// Two switches for one job: on while either is.
		if ( is_array( $switch[0] ) ) {
			foreach ( $switch as $one ) {
				if ( self::switched_on( $one ) ) {
					return true;
				}
			}

			return false;
		}

		list( $option, $default ) = $switch;

		$value = self::setting( $option );

		$path = isset( $switch[2] ) ? (array) $switch[2] : array();

		// Settings kept together as JSON are read the same way.
		if ( array() !== $path && is_string( $value ) ) {
			$value = json_decode( $value, true );
		}

		foreach ( $path as $key ) {
			$value = is_array( $value ) ? ( $value[ $key ] ?? null ) : null;
		}

		if ( null === $value ) {
			return $default;
		}

		// On whenever it holds anything: a number of attempts, an address.
		if ( 'set' === ( $switch[3] ?? null ) ) {
			return ! in_array( $value, array( '', '0', 0, false ), true );
		}

		// A setting with more than two answers names the ones that mean on.
		if ( isset( $switch[3] ) ) {
			return in_array( $value, (array) $switch[3], true );
		}

		return true === $value || 1 === $value || in_array( $value, array( '1', 'on', 'yes', 'true' ), true );
	}

	/**
	 * Whether a plugin's switches can be doing anything: true for every
	 * plugin that needs no license, and for one that does, only while it is
	 * connected and not the free tier.
	 */
	private static function licensed( string $file ): bool {
		if ( ! isset( self::LICENSED[ $file ] ) ) {
			return true;
		}

		list( $activated, $free ) = self::LICENSED[ $file ];

		return self::switched_on( array( $activated, false ) ) && ! self::switched_on( array( $free, false ) );
	}

	/**
	 * The name of an active plugin that already applies a hardening item with
	 * a switch of its own, or '' when none does.
	 */
	public static function applied_elsewhere( string $item ): string {
		$active = null;

		foreach ( self::SWITCHED_ITEMS as $file => $items ) {
			if ( ! isset( $items[ $item ] ) || ! self::licensed( $file ) || ! self::switched_on( $items[ $item ] ) ) {
				continue;
			}

			// Really Simple Security does these two with .htaccess rules, which
			// a server that doesn't read the file never applies.
			if ( self::RSSSL_ITEMS === $items && in_array( $item, self::RSSSL_SERVER_RULES, true ) && false === \BetterShield\Support\Server::honors_htaccess() ) {
				continue;
			}

			$active = $active ?? self::active();

			// Running, whether or not it shares a job: one that shares none
			// is not on the coexistence list, and still does this (#3119).
			$name = $active[ $file ]['name'] ?? self::running_name( $file );

			if ( '' !== $name ) {
				return $name;
			}
		}

		return '';
	}

	/** A known plugin's name while it is active and on disk, or ''. */
	private static function running_name( string $file ): string {
		if ( ! function_exists( 'is_plugin_active' ) || ! function_exists( 'get_plugins' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}

		if ( ! is_plugin_active( $file ) || ! file_exists( WP_PLUGIN_DIR . '/' . $file ) ) {
			return '';
		}

		$installed = get_plugins();
		$name      = isset( $installed[ $file ]['Name'] ) ? self::short_name( wp_strip_all_tags( (string) $installed[ $file ]['Name'] ) ) : '';

		return '' !== $name ? $name : dirname( $file );
	}

	/**
	 * Which plugin does which job, for the Overview: each other plugin with
	 * the jobs it keeps, and the jobs this plugin does. Null where no other
	 * security plugin is active.
	 *
	 * A job the owner kept with the other plugin is theirs; one given to this
	 * plugin is ours. What is only stated, vulnerability patching among it, is theirs,
	 * except a firewall: the panel does not credit another plugin with one,
	 * as the step does not (#2298). A job nobody chose here is still the
	 * other plugin's, whatever the step would open on.
	 *
	 * Also the plugins still keeping sign-in limits or two-factor, which the
	 * Overview offers to migrate from, and of those, the ones limiting
	 * sign-ins while this plugin's own limit is on too: only those lock
	 * people out twice. Kept by choice, this plugin's limit is off, and
	 * saying "locked out twice" would not be true. Not Patchstack, which
	 * this plugin is built to run beside, and not a plugin that only moves
	 * the sign-in address (#2755).
	 *
	 * @param array<string, string> $saved Job => choice, as last saved.
	 * @return array{others: array<int, array{name: string, jobs: string[]}>, ours: string[], migrate: string[], double: string[], plugins_url: string}|null
	 */
	public static function split( array $saved ): ?array {
		$active = self::active();

		if ( array() === $active ) {
			return null;
		}

		$labels  = self::job_labels();
		$others  = array();
		$given   = array();
		$migrate  = array();
		$double   = array();
		$still_on = false;

		/*
		 * Whether this plugin's attempt limit is running, not what the
		 * choice says. With nothing saved the choice reads as "keep", and a
		 * limit switched back on after a saved choice stays on: either way
		 * the panel said only the other plugin limited sign-ins while this
		 * one was pausing connections.
		 */
		$limits    = Protection::instance()->settings();
		$limits_on  = ! empty( $limits['enabled'] ) && ! empty( $limits['attempt_limit'] );

		foreach ( $active as $file => $plugin ) {
			$jobs = array();

			// In the order the labels are listed, whatever order the map
			// gives them in.
			foreach ( array_intersect( array_keys( $labels ), $plugin['jobs'] ) as $job ) {
				if ( 'firewall' === $job ) {
					continue;
				}

				$choice = in_array( $job, self::CHOICE_JOBS, true ) ? ( isset( $saved[ $job ] ) ? self::choice_of( $job, $saved ) : 'keep' ) : '';

				if ( 'bettershield' === $choice ) {
					$given[ $job ] = true;

					/*
					 * Handed over, and still limiting sign-ins until it is
					 * switched off: both limit at once. The panel went quiet
					 * while the Login screen said the lower limit applied
					 * (#3118).
					 */
					if ( 'login_limits' === $job && $limits_on && 'patchstack/patchstack.php' !== $file ) {
						$jobs[] = $labels[ $job ];

						if ( ! in_array( $plugin['name'], $double, true ) ) {
							$double[] = $plugin['name'];
						}

						$still_on = true;
					}

					continue;
				}

				if ( isset( $labels[ $job ] ) ) {
					$jobs[] = $labels[ $job ];
				}

				if ( 'keep' === $choice ) {
					$given[ $job ] = false;

					if ( 'patchstack/patchstack.php' !== $file && ! in_array( $plugin['name'], $migrate, true ) ) {
						$migrate[] = $plugin['name'];
					}

					// Both limiting at once: the one case where people really are locked out twice.
					if ( 'login_limits' === $job && $limits_on && 'patchstack/patchstack.php' !== $file && ! in_array( $plugin['name'], $double, true ) ) {
						$double[] = $plugin['name'];
					}
				}
			}

			if ( array() !== $jobs ) {
				$others[] = array(
					'name' => $plugin['name'],
					'jobs' => $jobs,
				);
			}
		}

		$ours = array();

		if ( $limits_on ) {
			$ours[] = __( 'sign-in protection', 'bettershield' );
		}

		if ( false !== ( $given['two_factor'] ?? true ) ) {
			$ours[] = __( 'two-factor', 'bettershield' );
		}

		$ours[] = __( 'account recovery', 'bettershield' );
		$ours[] = __( 'file change checks', 'bettershield' );
		$ours[] = __( 'the activity log', 'bettershield' );
		$ours[] = __( 'AI assistant access', 'bettershield' );

		return array(
			'others'      => $others,
			'ours'        => $ours,
			'migrate'     => $migrate,
			'double'      => $double,
			// A plugin handed the job is switched off on the Plugins screen, not in the setup.
			'plugins_url' => $still_on ? ( is_multisite() && is_network_admin() ? network_admin_url( 'plugins.php' ) : admin_url( 'plugins.php' ) ) : '',
		);
	}

	/**
	 * Each job in the words the Overview uses.
	 *
	 * @return array<string, string>
	 */
	private static function job_labels(): array {
		return array(
			'vulnerabilities' => __( 'known vulnerabilities and virtual patching', 'bettershield' ),
			'firewall'        => __( 'the firewall', 'bettershield' ),
			'backups'         => __( 'backups', 'bettershield' ),
			'login_limits'    => __( 'sign-in attempt limits', 'bettershield' ),
			'two_factor'      => __( 'two-factor', 'bettershield' ),
			'login_url'       => __( 'the sign-in address', 'bettershield' ),
			'https_redirect'  => __( 'redirecting plain HTTP to HTTPS', 'bettershield' ),
		);
	}

	/**
	 * One switch of the plugin that keeps its settings in a table of its own
	 * rather than in options. The table is the network's, named in the case
	 * that plugin chose when it made it; both spellings are asked for, and
	 * neither is written to. A switch never saved there has its default.
	 */
	private static function table_setting_on( string $name, bool $default ): bool {
		global $wpdb;

		// A table that is not there answers with an error, which is an
		// answer here and not a fault, so it is kept out of the log.
		$quiet = $wpdb->suppress_errors( true );

		try {
			foreach ( array( 'wfconfig', 'wfConfig' ) as $table ) {
				// phpcs:ignore WordPress.DB.DirectDatabaseQuery -- another plugin's own settings table, read for one switch and never written.
				$value = $wpdb->get_var( $wpdb->prepare( 'SELECT val FROM %i WHERE name = %s', $wpdb->base_prefix . $table, $name ) );

				if ( null !== $value ) {
					return '' !== $value && '0' !== $value;
				}
			}
		} finally {
			$wpdb->suppress_errors( $quiet );
		}

		return $default;
	}

	/**
	 * Whether Wordfence's two-factor is switched on, from its sign-in
	 * security settings table. A site that never saved the switch is read as
	 * on, as Wordfence reads it for an install older than the switch.
	 */
	private static function wfls_two_factor_on(): bool {
		return self::wfls_on( 'enable-2fa' );
	}

	/** One of Wordfence's sign-in security switches, on where it was never saved. */
	private static function wfls_on( string $switch ): bool {
		global $wpdb;

		$quiet = $wpdb->suppress_errors( true );

		try {
			// get_col(), not get_var(): get_var() answers null for an empty value,
			// which is how Wordfence saves the switch off.
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery -- another plugin's own settings table, read for one switch and never written.
			$values = $wpdb->get_col( $wpdb->prepare( 'SELECT value FROM %i WHERE name = %s', $wpdb->base_prefix . 'wfls_settings', $switch ) );
		} finally {
			$wpdb->suppress_errors( $quiet );
		}

		if ( array() === $values ) {
			return true;
		}

		return in_array( strtolower( trim( (string) $values[0] ) ), array( '1', 'true', 'yes', 'on' ), true );
	}

	private static function jetpack_protects(): bool {
		$modules = get_option( 'jetpack_active_modules', array() );
		$on      = ( is_array( $modules ) && in_array( 'protect', $modules, true ) ) || ( is_multisite() && get_site_option( 'jetpack_protect_active' ) );

		// It guards sign-ins only while the site is connected; disconnected,
		// the module stays listed and does nothing.
		$options = get_option( 'jetpack_options', array() );

		return $on && is_array( $options ) && ! empty( $options['id'] );
	}

	/**
	 * Whether WP Hide's two-factor asks anybody: its master switch on and at
	 * least one role named. Either kind, app or email, is read from its own
	 * switch in SWITCHED_JOBS.
	 */
	private static function wph_two_factor_on(): bool {
		return array() !== self::wph_two_factor_roles();
	}

	/**
	 * The roles WP Hide asks for a code, while its master switch is on.
	 *
	 * @return string[]
	 */
	private static function wph_two_factor_roles(): array {
		$settings = self::wph_settings();

		if ( 'yes' !== ( $settings['2fa_enabled'] ?? '' ) ) {
			return array();
		}

		return array_values( array_diff( (array) ( $settings['2fa_enable_for_roles'] ?? array() ), array( '', '--none--' ) ) );
	}

	/**
	 * WP Hide's emailed codes need no setup: every account in its roles is
	 * asked for one. The roles, while they are on; none otherwise.
	 *
	 * @return string[]
	 */
	private static function wph_email_roles(): array {
		return 'yes' === ( self::wph_settings()['2fa_email'] ?? '' ) ? self::wph_two_factor_roles() : array();
	}

	/**
	 * WP Hide's module settings.
	 *
	 * @return array<string, mixed>
	 */
	private static function wph_settings(): array {
		$saved = get_option( 'wph_settings', array() );

		return is_array( $saved ) && is_array( $saved['module_settings'] ?? null ) ? $saved['module_settings'] : array();
	}

	/**
	 * Another plugin's setting, read the way that plugin reads it: this
	 * site's own, or the network's where the site holds none. Null where
	 * neither does.
	 *
	 * @return mixed
	 */
	private static function setting( string $option ) {
		$value = self::plugin_option( $option, null );

		if ( null === $value && is_multisite() ) {
			$value = get_site_option( $option, null );
		}

		return $value;
	}

	/**
	 * The roles Limit Login Attempts Reloaded's own two-factor asks a code
	 * of, or none while it is off (#3020). It runs inside core's password
	 * check, before every gate of this plugin's, and signs the person in
	 * itself, so for these roles it is the two-factor that happens. Its
	 * roles default to administrators where none were saved.
	 *
	 * @return string[]
	 */
	private static function llar_mfa_roles(): array {
		if ( ! self::switched_on( array( 'limit_login_mfa_enabled', false ) ) ) {
			return array();
		}

		$roles = self::setting( 'limit_login_mfa_roles' );
		$roles = null === $roles ? array( 'administrator' ) : $roles;

		return is_array( $roles ) ? array_values( array_filter( $roles, 'is_string' ) ) : array();
	}

	/**
	 * The roles a plugin asks two-factor of by role rather than by what each
	 * account set up: everyone in them is covered. None for any other plugin.
	 *
	 * @return string[]
	 */
	private static function role_two_factor( string $file ): array {
		if ( 'wp-hide-security-enhancer/wp-hide.php' === $file ) {
			return self::wph_email_roles();
		}

		return 'limit-login-attempts-reloaded/limit-login-attempts-reloaded.php' === $file ? self::llar_mfa_roles() : array();
	}

	/**
	 * Another plugin's option, read where that plugin keeps it: a few keep
	 * one copy for a whole network on its main site.
	 *
	 * @param mixed $fallback The value when there is none.
	 * @return mixed
	 */
	private static function plugin_option( string $option, $fallback ) {
		// Kept for the whole network on a network, in the site's own options otherwise.
		if ( in_array( $option, array( 'itsec-storage', 'wd_masking_login_settings' ), true ) ) {
			return get_site_option( $option, $fallback );
		}

		if ( 'hmwp_options' === $option && is_multisite() ) {
			return get_blog_option( defined( 'BLOG_ID_CURRENT_SITE' ) ? (int) BLOG_ID_CURRENT_SITE : get_main_site_id(), $option, $fallback );
		}

		return get_option( $option, $fallback );
	}

	/**
	 * Whether Defender's Mask Login is on. It keeps that switch network-wide,
	 * so its sign-in address counts only while it is.
	 */
	private static function defender_masks_login(): bool {
		$saved = json_decode( (string) get_site_option( 'wd_masking_login_settings', '' ), true );

		return is_array( $saved ) && ! empty( $saved['enabled'] );
	}

	/**
	 * Whether the firewall that keeps its Login Protection switch in a file
	 * of its own, under its log folder, has it on. `bf_enable` 1 guards the
	 * sign-in form while it is under attack and 2 always; 0, or no file at
	 * all, which is how it starts out, guards nothing. A version before 4.9.1
	 * kept the same switch in an older file, in another notation.
	 *
	 * Only that one value is looked for, near the start of the file: it is
	 * read as text and never unserialized.
	 */
	private static function login_protection_file_on(): bool {
		$dir = ( defined( 'NFW_LOG_DIR' ) ? (string) constant( 'NFW_LOG_DIR' ) : WP_CONTENT_DIR ) . '/nfwlog/cache/';

		foreach ( array( 'login_protection.php', 'bf_conf.php' ) as $name ) {
			if ( ! is_file( $dir . $name ) ) {
				continue;
			}

			// phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- another plugin's settings file, read for one switch.
			$config = (string) \BetterShield\Support\Quiet::run( static fn() => file_get_contents( $dir . $name, false, null, 0, 4096 ) ); // A file that cannot be read is a switch that cannot be seen to be on.

			return 1 === preg_match( '/bf_enable(?:";i:|";s:1:"|=)[12]\b/', $config );
		}

		return false;
	}

	/**
	 * Whether BlogVault's firewall has been put in place. Its service writes
	 * these once the firewall is set up; the plugin ships neither.
	 */
	private static function blogvault_firewall_installed(): bool {
		return is_file( ABSPATH . 'malcare-waf.php' ) || is_dir( WP_CONTENT_DIR . '/mc_data' );
	}

	public static function applies(): bool {
		return array() !== self::active();
	}

	/**
	 * The names of the plugins doing one job, in the order they were found.
	 *
	 * @param array<string, array{name: string, jobs: string[]}> $active
	 * @return string[]
	 */
	private static function names_for( string $job, array $active ): array {
		$names = array();

		foreach ( $active as $plugin ) {
			if ( in_array( $job, $plugin['jobs'], true ) && ! in_array( $plugin['name'], $names, true ) ) {
				$names[] = $plugin['name'];
			}
		}

		return $names;
	}

	/**
	 * The names of the active plugins doing one job, or none.
	 *
	 * Asked again whenever it matters, never remembered from the setup: a
	 * job handed to another plugin there is still BetterShield's to cover once
	 * that plugin is deactivated or deleted.
	 *
	 * @return string[]
	 */
	public static function doing( string $job ): array {
		return self::names_for( $job, self::active() );
	}

	/**
	 * Whether another active plugin moves this site's sign-in page, as
	 * doing( 'login_url' ) answers it. Read on every request of a site that
	 * follows the network's address (#2869), so the installed plugins are
	 * listed only when one that can move the page is active at all.
	 */
	public static function sign_in_moved_by_another(): bool {
		if ( ! function_exists( 'is_plugin_active' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}

		foreach ( self::known() as $file => $jobs ) {
			if ( in_array( 'login_url', $jobs, true ) && is_plugin_active( $file ) ) {
				return array() !== self::doing( 'login_url' );
			}
		}

		return false;
	}

	/**
	 * Whether a plugin that can move the sign-in page is active on a site of
	 * this network, read from its stored plugin list without switching into
	 * it: such a site keeps the address that plugin gives it (#2869).
	 */
	public static function sign_in_mover_active_on( int $blog_id ): bool {
		$active = array_merge(
			(array) get_blog_option( $blog_id, 'active_plugins', array() ),
			array_keys( (array) get_site_option( 'active_sitewide_plugins', array() ) )
		);

		foreach ( self::known() as $file => $jobs ) {
			if ( in_array( 'login_url', $jobs, true ) && in_array( $file, $active, true ) ) {
				return true;
			}
		}

		return false;
	}

	/**
	 * The sign-in address an active plugin moved the page to, where it keeps
	 * that where it can be read, for a way back in that names one that answers.
	 *
	 * @return string[]
	 */
	public static function moved_sign_in_addresses(): array {
		return array_values( array_unique( self::moved_sign_in_by_file( self::active() ) ) );
	}

	/**
	 * WPS Hide Login's own address while it is moving the sign-in page, or
	 * null. Read for the address saved in its settings after this plugin
	 * took the page over, which no longer answers (#3120).
	 */
	public static function wps_hide_login_address(): ?string {
		return self::moved_sign_in_by_file( self::active() )['wps-hide-login/wps-hide-login.php'] ?? null;
	}

	/**
	 * The same addresses by the file of the plugin that moved the page, for
	 * the step to name the one that stops working when it is switched off.
	 *
	 * @param array<string, array{name: string, jobs: string[]}> $active
	 * @return array<string, string> Plugin file => full address.
	 */
	private static function moved_sign_in_by_file( array $active ): array {
		/*
		 * Each by its option, the path of keys within it, the address it
		 * uses while none is saved, and whether that address is under the
		 * home address or WordPress's own (one installed in a folder).
		 */
		$readable = array(
			'wps-hide-login/wps-hide-login.php'               => array( 'whl_page', array(), 'login', 'home' ),
			// It answers at /login/ while none is saved (#3120).
			'rename-wp-login/rename-wp-login.php'             => array( 'rwl_page', array(), 'login', 'home' ),
			// Three more that keep the address they moved it to (#3120).
			'all-in-one-wp-security-and-firewall/wp-security.php' => array( 'aio_wp_security_configs', array( 'aiowps_login_page_slug' ), '', 'home' ),
			'better-wp-security/better-wp-security.php'       => array( 'itsec-storage', array( 'hide-backend', 'slug' ), 'wplogin', 'home' ),
			'ithemes-security-pro/ithemes-security-pro.php'   => array( 'itsec-storage', array( 'hide-backend', 'slug' ), 'wplogin', 'home' ),
			'defender-security/wp-defender.php'               => array( 'wd_masking_login_settings', array( 'mask_url' ), '', 'home' ),
			'change-wp-admin-login/change-wp-admin-login.php' => array( 'rwl_page', array(), 'login', 'home' ),
			'wp-hide-security-enhancer/wp-hide.php'           => array( 'wph_settings', array( 'module_settings', 'new_wp_login_php' ), '', 'home' ),
			'sg-security/sg-security.php'                     => array( 'sg_security_login_url', array(), 'login', 'home' ),
			'hide-my-wp/index.php'                            => array( 'hmwp_options', array( 'hmwp_login_url' ), '', 'site' ),
		);
		$out      = array();

		foreach ( $readable as $file => $where ) {
			// Only while it is moving the address, which active() has read.
			if ( ! in_array( 'login_url', $active[ $file ]['jobs'] ?? array(), true ) ) {
				continue;
			}

			$value = self::plugin_option( $where[0], '' );

			// Network-activated, these read the network's address: one only, the other while the site has none.
			if ( 'change-wp-admin-login/change-wp-admin-login.php' === $file && is_multisite() && is_plugin_active_for_network( $file ) ) {
				$value = get_site_option( 'rwl_page', '' );
			}

			if ( 'wps-hide-login/wps-hide-login.php' === $file && '' === $value && is_multisite() && is_plugin_active_for_network( $file ) ) {
				$value = get_site_option( 'whl_page', '' );
			}

			if ( array() !== $where[1] && is_string( $value ) ) {
				$value = json_decode( $value, true );
			}

			foreach ( $where[1] as $key ) {
				$value = is_array( $value ) ? ( $value[ $key ] ?? '' ) : '';
			}

			$slug = is_string( $value ) ? trim( $value, '/ ' ) : '';
			$slug = '' !== $slug ? $slug : $where[2];

			if ( '' !== $slug && 'wp-login.php' !== $slug ) {
				$out[ $file ] = user_trailingslashit( ( 'site' === $where[3] ? site_url( '/' . $slug ) : home_url( '/' . $slug ) ) );
			}
		}

		return $out;
	}

	/**
	 * The path of WordPress's own sign-in page, where it is once no plugin
	 * moves it: under the folder WordPress is installed in, e.g.
	 * /blog/wp-login.php. Read from the saved address, not wp_login_url(),
	 * which a plugin moving the page filters to its own.
	 */
	public static function default_sign_in_path(): string {
		$path = (string) wp_parse_url( (string) get_option( 'siteurl' ), PHP_URL_PATH );

		return rtrim( $path, '/' ) . '/wp-login.php';
	}

	/**
	 * The path of a full address, e.g. /secret-door/, or '' for none.
	 */
	private static function path_of( string $url ): string {
		if ( '' === $url ) {
			return '';
		}

		$path = (string) wp_parse_url( $url, PHP_URL_PATH );

		return '' !== $path ? $path : '/';
	}

	/**
	 * The files of the active plugins limiting sign-in attempts, sorted:
	 * which plugins a choice for that job was made over, saved beside it.
	 *
	 * @return string[]
	 */
	public static function limiter_files(): array {
		$files = array();

		foreach ( self::active() as $file => $plugin ) {
			if ( in_array( 'login_limits', $plugin['jobs'], true ) ) {
				$files[] = (string) $file;
			}
		}

		sort( $files );

		return $files;
	}

	/**
	 * The names of the active plugins that limit sign-in attempts.
	 *
	 * Whatever was chosen in the setup. Choosing BetterShield for the job
	 * turns this plugin's limit on and leaves the other plugin as it was,
	 * since it is never switched off from here, so both still block people
	 * and one can't release the other's lockouts. Read as settled once
	 * chosen, the finding said Fixed while two limits ran (#3152).
	 *
	 * @return string[]
	 */
	public static function limiters(): array {
		return self::names_for( 'login_limits', self::active() );
	}

	/**
	 * One row per job the site has two plugins for, with the saved choice or
	 * the default where there is none.
	 *
	 * @param array<string, string> $saved Job => choice, as last saved.
	 * @return array<int, array<string, mixed>>
	 */
	public static function rows( array $saved = array() ): array {
		$active = self::active();
		$moved  = self::moved_sign_in_by_file( $active );
		$rows   = array();

		$reaches = null;

		foreach ( array_merge( self::CHOICE_JOBS, self::INFO_JOBS ) as $job ) {
			$names = self::names_for( $job, $active );

			// Asked once, and only where a sign-in address is on the card:
			// the owner is on this step, waiting for the true answer.
			if ( 'login_url' === $job && array() !== $names && null === $reaches ) {
				\BetterShield\Support\Routing::fresh();
				$reaches = \BetterShield\Hardening\Item\LoginUrl::host_routes_addresses();
			}

			if ( array() === $names ) {
				continue;
			}

			$choice = in_array( $job, self::CHOICE_JOBS, true ) ? self::choice_of( $job, $saved ) : '';

			$rows[] = array(
				'job'        => $job,
				'kind'       => '' === $choice ? 'info' : 'choice',
				'plugins'    => $names,
				// Each plugin by its file, for the setup's own Deactivate.
				'deactivate' => self::switchable( $job, $active, $moved ),
				'choice'     => $choice,
				'options'    => self::options_for( $job ),
				// Turned on here before that plugin came, or before this was refused.
				'ours_on'    => in_array( $job, array( 'login_url', 'https_redirect' ), true ) && \BetterShield\Hardening\Manager::instance()->is_active( $job ),
				// On at the very address that plugin answers at, as an import leaves it: both work there.
				'ours_shared' => 'login_url' === $job && \BetterShield\Hardening\Item\LoginUrl::shares_its_address(),
				// Whether choosing BetterShield keeps the address people use, for the card to say so.
				'address_carried' => 'login_url' === $job && $reaches && ( self::address_comes_over() || array() !== self::address_held() ),
				// The host answers pretty addresses itself, so BetterShield's
				// would never open: not recommended, and said why (#3177).
				'address_unreachable' => 'login_url' === $job && ! $reaches,
				// Carried only once the way back in is set up, later in the setup.
				'address_waits'   => 'login_url' === $job && ! self::address_comes_over() && array() !== self::address_held(),
			);
		}

		return $rows;
	}

	/**
	 * The sign-in address row for a plugin the setup switched off after the
	 * address was given to BetterShield. rows() reads active plugins only,
	 * so with that plugin off the closing dialog said nothing about where
	 * the address stands (#3116). Off, its address can no longer come over:
	 * BetterShield serves one of its own, or none was carried.
	 *
	 * @param array<string, string>                          $saved       The saved choices.
	 * @param array<int, array{file: string, name: string}> $deactivated The plugins the setup switched off.
	 * @return array<string, mixed>|null Null where the address was not given to BetterShield, or no plugin switched off moved it.
	 */
	public static function switched_off_address_row( array $saved, array $deactivated ): ?array {
		if ( 'bettershield' !== self::choice_of( 'login_url', $saved ) ) {
			return null;
		}

		if ( ! function_exists( 'is_plugin_active' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}

		$known = self::known();
		$names = array();

		foreach ( $deactivated as $row ) {
			if ( in_array( 'login_url', (array) ( $known[ $row['file'] ] ?? array() ), true ) && ! is_plugin_active( $row['file'] ) ) {
				$names[] = (string) $row['name'];
			}
		}

		if ( array() === $names ) {
			return null;
		}

		$ours = \BetterShield\Hardening\Manager::instance()->is_active( 'login_url' );

		return array(
			'job'                 => 'login_url',
			'kind'                => 'choice',
			'plugins'             => $names,
			'deactivate'          => array(),
			'choice'              => 'bettershield',
			'options'             => self::options_for( 'login_url' ),
			'ours_on'             => $ours,
			'ours_shared'         => false,
			'address_carried'     => $ours,
			'address_unreachable' => false,
			'address_waits'       => false,
		);
	}

	/**
	 * The active plugins doing one job, each with why the person asking may
	 * not switch it off from the setup, or '' when they may, every job it
	 * does here, and the link to WordPress's own Deactivate for it, or ''
	 * where they may not use it: switching it off stops all of its jobs, not
	 * only this one, so the step offers it only once each is handed to
	 * BetterShield. Also WordPress's own Deactivate as the Plugins screen has
	 * it, for the step to open in a new tab where it would otherwise only
	 * point to that screen, or '' where the person asking may not use it.
	 *
	 * Also, for one that moved the sign-in page, the path it moved it to,
	 * which stops working once it is off, or '' where that is not known.
	 *
	 * @param array<string, array{name: string, jobs: string[]}> $active
	 * @param array<string, string>                               $moved Plugin file => the sign-in address it moved the page to.
	 * @return array<int, array{file: string, name: string, why: string, jobs: string[], link: string, deactivate_url: string, activate_url: string, sign_in_path: string}>
	 */
	private static function switchable( string $job, array $active, array $moved = array() ): array {
		$plugins = array();

		foreach ( $active as $file => $plugin ) {
			if ( in_array( $job, $plugin['jobs'], true ) ) {
				$why = self::why_not_deactivate( (string) $file );

				// With the setup's deactivation off, the step points to the
				// Plugins screen, and carries no link it could follow to switch
				// the plugin off itself (#2993).
				$off = 'off' === $why;

				$plugins[] = array(
					'file'           => (string) $file,
					'name'           => (string) $plugin['name'],
					'why'            => $why,
					'jobs'           => array_values( $plugin['jobs'] ),
					'link'           => ! $off && self::offers_link( $plugin['jobs'] ) ? self::deactivate_link( (string) $file ) : '',
					'deactivate_url' => $off ? '' : self::deactivate_url( (string) $file ),
					// For the step's Turn It Back On, once it is off.
					'activate_url'   => self::activate_url( (string) $file ),
					'sign_in_path'   => self::path_of( $moved[ (string) $file ] ?? '' ),
					// Its sign-in address waits for the way back in, so it
					// stays on until the setup brings the address over.
					'waits'          => in_array( (string) $file, self::held_files(), true ),
				);
			}
		}

		return $plugins;
	}

	/**
	 * Whether a plugin doing these jobs may be offered the in-place link:
	 * only when every one of them is a job the step can hand to BetterShield.
	 * One that also runs a firewall, or another job with no choice here,
	 * would lose it on that press, so it keeps the Plugins-screen pointer and
	 * its warning instead (#2113).
	 *
	 * @param string[] $jobs The plugin's jobs.
	 */
	private static function offers_link( array $jobs ): bool {
		return array() === array_diff( $jobs, self::CHOICE_JOBS );
	}

	/**
	 * Whether the setup may switch another plugin off at the owner's press.
	 *
	 * Off by default (#2107): wordpress.org's guidelines say a plugin may
	 * not change the activation status of other plugins, and whether an
	 * owner's own press counts is a question the plugins team has not yet
	 * answered. Until it does, the step points to the Plugins screen. A site that
	 * turns the filter on gets the in-place Deactivate, which the owner
	 * still confirms by name. Agents never use this.
	 */
	public static function deactivation_enabled(): bool {
		return (bool) apply_filters( 'bettershield_setup_deactivation_enabled', false );
	}

	/**
	 * Why the person asking may not switch a plugin off here: `network` for
	 * one switched on for the whole network, which only the network's Plugins
	 * screen switches off, whatever else is true; `off` where the site has
	 * turned the setup's deactivation off; `capability` for an account that
	 * may not deactivate it; '' when they may.
	 */
	public static function why_not_deactivate( string $file ): string {
		if ( ! function_exists( 'is_plugin_active_for_network' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}

		if ( is_multisite() && is_plugin_active_for_network( $file ) ) {
			return 'network';
		}

		if ( ! self::deactivation_enabled() ) {
			return 'off';
		}

		return current_user_can( 'deactivate_plugin', $file ) ? '' : 'capability';
	}

	/**
	 * The link to WordPress's own Deactivate for a plugin, as its row on the
	 * Plugins screen has it, or '' where the person asking may not use it:
	 * one switched on for the whole network, which only the network's
	 * Plugins screen switches off, or one their account may not deactivate.
	 *
	 * Following it is the owner switching the plugin off, not this plugin:
	 * WordPress checks the nonce and the capability and does the rest, as it
	 * does for the Plugins screen.
	 */
	public static function deactivate_url( string $file ): string {
		if ( ! function_exists( 'is_plugin_active_for_network' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}

		if ( ( is_multisite() && is_plugin_active_for_network( $file ) ) || ! current_user_can( 'deactivate_plugin', $file ) ) {
			return '';
		}

		// Raw, not wp_nonce_url(): that escapes `&` for HTML, and the page
		// follows this as a URL, so `&amp;` cost WordPress the nonce (403).
		return add_query_arg(
			array(
				'action'   => 'deactivate',
				'plugin'   => rawurlencode( $file ),
				'_wpnonce' => wp_create_nonce( 'deactivate-plugin_' . $file ),
			),
			admin_url( 'plugins.php' )
		);
	}

	/**
	 * WordPress's own Activate for a plugin the step switched off, marked as
	 * the setup's, for its Turn It Back On; '' where the person asking may
	 * not use it. Like Deactivate, WordPress checks the nonce and the
	 * capability and does the rest.
	 */
	public static function activate_url( string $file ): string {
		if ( ! current_user_can( 'activate_plugin', $file ) ) {
			return '';
		}

		return add_query_arg(
			array(
				'action'             => 'activate',
				'plugin'             => rawurlencode( $file ),
				'_wpnonce'           => wp_create_nonce( 'activate-plugin_' . $file ),
				'bettershield_setup' => '1',
			),
			admin_url( 'plugins.php' )
		);
	}

	/**
	 * The same link, for the step to follow in place: the marker on it only
	 * brings the owner back to the setup afterwards.
	 */
	public static function deactivate_link( string $file ): string {
		$url = self::deactivate_url( $file );

		return '' === $url ? '' : add_query_arg( 'bettershield_setup', '1', $url );
	}

	/**
	 * On the Plugins screen, when the owner followed the setup's link to
	 * switch one of the plugins it found off: once WordPress has switched it
	 * off, back to the setup, with the plugin noted for Ready to name. The
	 * step follows the link in place and reads the setup again itself; a
	 * plugin it turns back on the same way is no longer named.
	 *
	 * Only the redirect after a deactivation WordPress made is changed, and
	 * only for a plugin this class names. Anything else, a refused nonce
	 * among them, goes where WordPress sends it.
	 */
	public static function watch_deactivate_link(): void {
		// phpcs:disable WordPress.Security.NonceVerification.Recommended -- WordPress checks this request's nonce itself before it deactivates anything; this only reads where to send the owner after.
		$action = sanitize_key( (string) ( $_GET['action'] ?? '' ) );

		if ( empty( $_GET['bettershield_setup'] ) || ! in_array( $action, array( 'deactivate', 'activate' ), true ) || ! isset( $_GET['plugin'] ) ) {
			return;
		}

		$file = sanitize_text_field( wp_unslash( (string) $_GET['plugin'] ) );
		// phpcs:enable WordPress.Security.NonceVerification.Recommended

		// Turned back on from the step: Ready no longer names it as switched off.
		if ( 'activate' === $action ) {
			add_filter(
				'wp_redirect',
				static function ( $location ) use ( $file ) {
					if ( is_string( $location ) && false !== strpos( $location, 'activate=true' ) && is_plugin_active( $file ) ) {
						QuickSetup::forget_deactivated( $file );

						/*
						 * It does two-factor again, so its accounts go back to it.
						 * The job goes back to the other plugins only when no
						 * other plugin's accounts are still held here, as turning
						 * it on from the Plugins screen does: handed back while
						 * they were, the screens said both that another plugin
						 * did two-factor and that two did (#3117).
						 */
						if ( in_array( 'two_factor', self::known()[ $file ] ?? array(), true ) ) {
							\BetterShield\TwoFactor\Import::take_back( $file );

							if ( array() === \BetterShield\TwoFactor\Import::open_imports() ) {
								QuickSetup::keep_two_factor_elsewhere();
							}
						}

						// It limits sign-ins again, beside this plugin's own limit.
						if ( in_array( 'login_limits', self::active()[ $file ]['jobs'] ?? array(), true ) ) {
							QuickSetup::keep_login_limits_elsewhere();
						}
					}

					return $location;
				}
			);

			return;
		}

		$active = self::active();

		if ( ! isset( $active[ $file ] ) ) {
			return;
		}

		$name = $active[ $file ]['name'];

		add_filter(
			'wp_redirect',
			static function ( $location ) use ( $file, $name ) {
				if ( ! is_string( $location ) || false === strpos( $location, 'deactivate=true' ) || is_plugin_active( $file ) ) {
					return $location;
				}

				QuickSetup::note_deactivated( $file, $name );
				\BetterShield\Integrity\FirstScan::again();

				return QuickSetup::url();
			}
		);
	}

	/**
	 * The other plugins whose settings this step can read, by name, whether or
	 * not anything is left to bring over: a plugin whose lists already came
	 * over is not one whose settings can't be read (#3116).
	 *
	 * @return string[]
	 */
	public static function readable(): array {
		$names = array();

		foreach ( Migrate::sources() as $source ) {
			if ( $source['active'] && $source['mapped'] >= 1 ) {
				$names[] = (string) $source['name'];
			}
		}

		return $names;
	}

	/**
	 * The settings each active plugin left here that the step can bring
	 * over now, as the import would: what carries over, by name, and what
	 * does not, with why. A plugin with nothing to carry is left out.
	 *
	 * The way back in is set up later in the setup, so until it is proved, a
	 * setting that changes how people sign in is held back here and said
	 * so: the import refuses it, as the same change made on its own screen
	 * waits. Settings › General brings it over afterwards.
	 *
	 * @return array<int, array{key: string, name: string, carried: string[], waits: array<string, string>, left: array<int, array{setting: string, reason: string}>, loosens: string[], limits: array{rank: int, waits: string, drops: string[], numbers: array<string, int>, current: array<string, int>, looser: string[]}|null, not_used: array{numbers: array<string, int>, waits: string}|null}>
	 */
	public static function imports(): array {
		/*
		 * What each source would carry under either login-limits answer.
		 * The card follows the answer on screen, and Save applies the new
		 * answer before it imports, so a row that only one answer carries is
		 * marked with the job it waits on, for the card to show and count
		 * only while that answer is chosen (#2498).
		 */
		$kept  = self::carried_by_source( false );
		$given = self::carried_by_source( true );
		$out   = array();

		// Strictest first, as `import()` picks among the plugins it brings,
		// with this site's own numbers in the running.
		$rank = array_flip( self::by_strictness( array_merge( array_values( $given ), array( self::limits_already_here() ) ) ) );

		foreach ( $given as $key => $source ) {
			$not_used = null;

			/*
			 * Looser than this site's own numbers, they stay behind, and the
			 * step says so: "Use BetterShield" never means less protection
			 * (#3119). Listed even with nothing else to bring, so the plugin
			 * is named.
			 */
			if ( isset( $rank[ $key ] ) && $rank[ $key ] > $rank[ self::ALREADY_HERE ] ) {
				$not_used = array(
					'numbers' => $source['limits'],
					'waits'   => null === ( $kept[ $key ]['limits'] ?? null ) ? 'login_limits' : '',
				);

				$source['carried'] = $source['without'];
				$source['limits']  = null;
			}

			$without = $kept[ $key ]['carried'] ?? array();
			$waits   = array_values( array_diff( $source['carried'], $without ) );

			$out[] = array(
				'key'     => $source['key'],
				// By the name the cards use, not its full header (#3116).
				'name'    => self::short_name( (string) $source['name'] ),
				'carried' => $source['carried'],
				// Carried only while sign-in limits, or the address, are given to BetterShield.
				'waits'   => array_fill_keys( $waits, 'login_limits' ) + array_fill_keys( array_values( array_intersect( $source['carried'], self::address_titles() ) ), 'login_url' )
					// Who must use two-factor comes over only with two-factor itself.
					+ array_fill_keys( array_values( array_intersect( $source['carried'], array( __( 'Two-factor requirement', 'bettershield' ) ) ) ), 'two_factor' ),
				'left'    => $kept[ $key ]['left'] ?? $source['left'],
				// What stays behind that leaves signing in less guarded, named
				// in the step itself; the rest is for Settings › Import (#3119).
				'loosens' => Migrate::sign_in_rules_left( (array) $source['left'] ),
				/*
				 * Its attempt-limit numbers, where it brings any: their place
				 * among the others' (0 is the strictest, the one kept when
				 * several come over), whether they wait on the login-limits
				 * answer, and the rows that go with them when another
				 * plugin's are kept instead.
				 */
				'limits'  => isset( $rank[ $key ] ) && null !== $source['limits'] ? array(
					'rank'    => $rank[ $key ],
					'waits'   => null === ( $kept[ $key ]['limits'] ?? null ) ? 'login_limits' : '',
					'drops'   => array_values( array_diff( $source['carried'], $source['without'] ) ),
					// The numbers themselves and the ones looser than this
					// site's now: the card said only "Login protection" while
					// a lockout fell from two hours to one minute (#3119).
					'numbers' => $source['limits'],
					'current' => self::current_limits(),
					'looser'  => self::looser_than_here( (array) $source['limits'] ),
				) : null,
				// Its numbers, where they are looser than this site's and so not used.
				'not_used' => $not_used,
			);
		}

		return $out;
	}

	/**
	 * What does not come over from each active plugin, whether or not
	 * anything else does: it stops working once that plugin is switched off,
	 * so the step says so before it is.
	 *
	 * Like `imports()`, it follows the login-limits answer on screen, saved or
	 * not: a row left out only while another plugin keeps that job is marked
	 * with the job, for the card to show only while that answer is not Use
	 * BetterShield. Read from the saved answer alone, a first visit listed the
	 * sign-in numbers as staying behind while Save was about to bring them
	 * over (#2839).
	 *
	 * @return array<int, array{name: string, left: array<int, array{setting: string, reason: string, unless?: string}>}>
	 */
	public static function not_carried(): array {
		$kept  = self::left_by_source( false );
		$given = self::left_by_source( true );
		$out   = array();

		foreach ( $kept as $key => $source ) {
			$both = array_column( $given[ $key ]['left'] ?? array(), 'setting' );
			$left = array_map(
				static fn( array $row ): array => in_array( $row['setting'], $both, true ) ? $row : $row + array( 'unless' => 'login_limits' ),
				$source['left']
			);

			$out[] = array(
				'name' => $source['name'],
				'left' => $left,
			);
		}

		return $out;
	}

	/**
	 * What does not come over from each active plugin, under one
	 * login-limits answer. A plugin that leaves nothing behind is left out.
	 *
	 * @return array<string, array{name: string, left: array<int, array{setting: string, reason: string}>}>
	 */
	private static function left_by_source( bool $limits_given ): array {
		$was                    = Migrate::$limits_given;
		Migrate::$limits_given = $limits_given;

		try {
			$held    = array_column( self::import_sources(), 'held', 'key' );
			$sources = Migrate::sources();
		} finally {
			Migrate::$limits_given = $was;
		}

		$out = array();

		foreach ( $sources as $source ) {
			$left = array_merge( $held[ $source['key'] ] ?? array(), $source['unmapped'] );

			if ( $source['active'] && array() !== $left ) {
				$out[ (string) $source['key'] ] = array(
					'name' => (string) $source['name'],
					'left' => $left,
				);
			}
		}

		return $out;
	}

	/**
	 * Each source that carries anything, with what it carries, under one
	 * login-limits answer.
	 *
	 * @return array<string, array{key: string, name: string, carried: string[], left: array<int, array{setting: string, reason: string}>, document: array<string, mixed>, limits: array<string, int>|null, without: string[]}>
	 */
	private static function carried_by_source( bool $limits_given ): array {
		$was                    = Migrate::$limits_given;
		Migrate::$limits_given = $limits_given;

		try {
			$sources = self::import_sources();
		} finally {
			Migrate::$limits_given = $was;
		}

		$out = array();

		foreach ( $sources as $source ) {
			$carried = self::carried_titles( $source['document'] );

			if ( null === $carried || array() === $carried ) {
				continue;
			}

			$limits = self::limits_of( $source['document'] );

			$out[ $source['key'] ] = array(
				'key'      => $source['key'],
				'name'     => $source['name'],
				'carried'  => $carried,
				'left'     => array_merge( $source['held'], $source['unmapped'] ),
				'document' => $source['document'],
				'limits'   => $limits,
				// What it still carries when another plugin's numbers are kept.
				'without'  => null === $limits ? $carried : (array) self::carried_titles( self::without_limits( $source['document'] ) ),
			);
		}

		return $out;
	}

	/**
	 * The titles of what a document would change here, as the import's
	 * preview names them, or null where it cannot be planned.
	 *
	 * @param array<string, mixed> $document
	 * @return string[]|null
	 */
	private static function carried_titles( array $document ): ?array {
		$plan = SettingsDocument::plan( $document );

		if ( is_wp_error( $plan ) ) {
			return null;
		}

		$carried = array();

		foreach ( array_merge( $plan['hardening'], $plan['settings'] ) as $row ) {
			if ( in_array( $row['action'], array( 'apply', 'reconfigure', 'change' ), true ) ) {
				$carried[] = (string) $row['title'];
			}
		}

		return $carried;
	}

	/** The key the numbers already in force are ranked under, beside the plugins'. */
	private const ALREADY_HERE = '@here';

	/**
	 * This site's attempt-limit numbers, as a source ranked beside the
	 * plugins', always: whether they came from a plugin still on, one since
	 * switched off, or this plugin's own settings. Ranked only while the
	 * plugin they came from was still on, they were replaced by a looser
	 * plugin's once it was switched off (#3119).
	 *
	 * @return array{key: string, document: array<string, mixed>}
	 */
	private static function limits_already_here(): array {
		return array(
			'key'      => self::ALREADY_HERE,
			'document' => array( 'login_protection' => self::current_limits() ),
		);
	}

	/**
	 * This site's own attempt-limit numbers now.
	 *
	 * @return array{threshold: int, window_minutes: int, lockout_minutes: int}
	 */
	private static function current_limits(): array {
		$here = \BetterShield\Login\Protection::instance()->settings();

		return array(
			'threshold'       => (int) $here['threshold'],
			'window_minutes'  => (int) $here['window_minutes'],
			'lockout_minutes' => (int) $here['lockout_minutes'],
		);
	}

	/**
	 * A document's attempt-limit numbers, or null where it carries none.
	 *
	 * @param array<string, mixed> $document
	 * @return array{threshold: int, window_minutes: int, lockout_minutes: int}|null
	 */
	private static function limits_of( array $document ): ?array {
		$login = (array) ( $document['login_protection'] ?? array() );

		if ( ! isset( $login['threshold'], $login['window_minutes'], $login['lockout_minutes'] ) ) {
			return null;
		}

		return array(
			'threshold'       => (int) $login['threshold'],
			'window_minutes'  => (int) $login['window_minutes'],
			'lockout_minutes' => (int) $login['lockout_minutes'],
		);
	}

	/**
	 * A document without its attempt-limit numbers, keeping its lists.
	 *
	 * @param array<string, mixed> $document
	 * @return array<string, mixed>
	 */
	private static function without_limits( array $document ): array {
		if ( ! isset( $document['login_protection'] ) || ! is_array( $document['login_protection'] ) ) {
			return $document;
		}

		$login = array_diff_key( $document['login_protection'], array_flip( self::LIMIT_KEYS ) );

		if ( array() === $login ) {
			unset( $document['login_protection'] );
		} else {
			$document['login_protection'] = $login;
		}

		return $document;
	}

	/**
	 * The sources that bring attempt-limit numbers, by key, strictest
	 * first.
	 *
	 * BetterShield keeps one set of numbers, so where several plugins bring
	 * theirs, one whole set is kept, never a mix: the screen can then say
	 * plainly whose. The strictest is kept: the one that lets a guesser make
	 * the fewest attempts in a day (see `guesses_a_day()`), then the fewest
	 * attempts, the longest lockout and the longest window; on a full tie,
	 * the plugin listed first. Ranked by the attempt count alone, three tries
	 * with a one-minute lockout outranked five tries locked out for a day,
	 * and the lockout fell from hours to a minute (#3119).
	 *
	 * @param array<int, array{key: string, document: array<string, mixed>}> $sources In the order the import reads them.
	 * @return string[]
	 */
	private static function by_strictness( array $sources ): array {
		$found = array();

		foreach ( array_values( $sources ) as $at => $source ) {
			$limits = self::limits_of( $source['document'] );

			if ( null !== $limits ) {
				$found[] = array(
					'key'   => (string) $source['key'],
					'order' => array( self::guesses_a_day( $limits ), $limits['threshold'], -$limits['lockout_minutes'], -$limits['window_minutes'], $at ),
				);
			}
		}

		usort( $found, static fn( array $a, array $b ): int => $a['order'] <=> $b['order'] );

		return array_column( $found, 'key' );
	}

	/**
	 * How many passwords a guesser can try in a day under these numbers, the
	 * faster of two paces: staying one short of the limit in every window,
	 * or reaching it and waiting out each lockout.
	 *
	 * The numbers kept run under BetterShield's own lockouts, which double
	 * for each repeat within a day (`Gate::escalation()`), so that is the
	 * pace counted. Counted as if each lockout stayed the same length, four
	 * tries with a twenty-minute lockout read as 288 a day and lost to twenty
	 * tries with a four-hour one, though doubling holds them to 28 against
	 * that one's 114 (#3119).
	 *
	 * @param array{threshold: int, window_minutes: int, lockout_minutes: int} $limits
	 */
	public static function guesses_a_day( array $limits ): int {
		$threshold = max( 1, (int) $limits['threshold'] );
		$lockout   = max( 1, (int) $limits['lockout_minutes'] );
		$under     = ( $threshold - 1 ) * (int) ceil( 1440 / max( 1, (int) $limits['window_minutes'] ) );

		// Each round of guesses starts when the lockout before it ends.
		$rounds = 0;

		for ( $start = 0, $pause = $lockout; $start < 1440; $start += $pause, $pause = min( \BetterShield\Login\Gate::LONGEST_LOCKOUT_MINUTES, $pause * 2 ) ) {
			++$rounds;
		}

		return max( $under, $threshold * $rounds );
	}

	/**
	 * Which of the numbers kept would let more through than this site's own
	 * do now, by name: `threshold`, `window_minutes`, `lockout_minutes`.
	 * The screen names each one before Save, as the import's preview marks
	 * a looser setting.
	 *
	 * @param array{threshold: int, window_minutes: int, lockout_minutes: int} $limits
	 * @return string[]
	 */
	private static function looser_than_here( array $limits ): array {
		/*
		 * Compared as the ranking compares: numbers that allow no more
		 * guesses a day are not less protection overall, though one of them
		 * goes up. Five tries a day replacing three in twelve hours was
		 * called "Less protection than now" (#3119).
		 */
		if ( self::guesses_a_day( $limits ) <= self::guesses_a_day( self::current_limits() ) ) {
			return array();
		}

		$here   = \BetterShield\Login\Protection::instance()->settings();
		$looser = array();

		if ( $limits['threshold'] > (int) $here['threshold'] ) {
			$looser[] = 'threshold';
		}

		foreach ( array( 'window_minutes', 'lockout_minutes' ) as $field ) {
			if ( $limits[ $field ] < (int) $here[ $field ] ) {
				$looser[] = $field;
			}
		}

		return $looser;
	}

	/**
	 * Bring over the settings `imports()` offers, from the plugins the owner
	 * left ticked, through the import's own apply: every change keeps its
	 * own undo, as an imported file's does.
	 *
	 * Lists from several plugins all join this site's, and of their
	 * attempt-limit numbers one set is kept, as `imports()` ranks them; the
	 * others' numbers are left out of what each brings and counts.
	 *
	 * @param string[] $keys The sources to bring over, by key.
	 * @return array<int, array{name: string, count: int}>|\WP_Error What each brought over, where it brought anything.
	 */
	public static function import( array $keys ) {
		$done   = array();
		$picked = array_values( array_filter( self::import_sources(), static fn( array $source ): bool => in_array( $source['key'], $keys, true ) ) );

		// One set of attempt-limit numbers is kept: the strictest (see by_strictness()),
		// counting this site's own, so a looser plugin's never replace them.
		$limits = self::by_strictness( array_merge( $picked, array( self::limits_already_here() ) ) )[0] ?? null;

		foreach ( array_column( $picked, 'key' ) as $key ) {
			/*
			 * Read again before each: a source's lists are this site's lists
			 * with its own entries added. Read once for all, each held the
			 * lists as they stood before any was applied, and the last one
			 * applied replaced the others' entries.
			 */
			$source = current( array_filter( self::import_sources(), static fn( array $source ): bool => $key === $source['key'] ) );

			if ( false === $source ) {
				continue;
			}

			$document = null !== $limits && $limits !== $key ? self::without_limits( $source['document'] ) : $source['document'];

			// Saved before this runs: kept with the other plugin, the address stays there.
			if ( 'bettershield' !== self::choice_of( 'login_url', QuickSetup::state()['coexistence'] ) ) {
				$document = self::without_address( $document );
			}

			// And two-factor kept there keeps its rule for who must use it.
			if ( 'bettershield' !== self::choice_of( 'two_factor', QuickSetup::state()['coexistence'] ) ) {
				unset( $document['two_factor_policy'] );
			}
			$result   = SettingsDocument::apply( $document, false, 'dashboard' );

			if ( is_wp_error( $result ) ) {
				return $result;
			}

			$count = (int) ( $result['counts']['applied'] ?? 0 ) + (int) ( $result['counts']['settings'] ?? 0 );

			if ( $count > 0 ) {
				$done[] = array(
					'name'  => $source['name'],
					'count' => $count,
				);
			}
		}

		return $done;
	}

	/**
	 * The import's sources from plugins active here with something to bring,
	 * each with the settings that wait for the way back in taken out of its
	 * document and listed apart.
	 *
	 * @return array<int, array{key: string, name: string, document: array<string, mixed>, held: array<int, array{setting: string, reason: string}>, held_items: string[], unmapped: array<int, array{setting: string, reason: string}>}>
	 */
	private static function import_sources(): array {
		$waiting = null !== Preflight::failure();
		$titles  = Items::all();
		$out     = array();

		foreach ( Migrate::sources() as $source ) {
			if ( ! $source['active'] || $source['mapped'] < 1 ) {
				continue;
			}

			$document = $source['document'];
			$held     = array();
			$items    = array();

			foreach ( $waiting ? array_keys( (array) ( $document['hardening'] ?? array() ) ) : array() as $item ) {
				if ( Permissions::needs_way_back( (string) $item ) ) {
					unset( $document['hardening'][ $item ] );
					$items[] = (string) $item;
					$held[]  = array(
						'setting' => (string) ( $titles[ $item ]['title'] ?? $item ),
						'reason'  => __( 'This changes how people sign in, so it waits until your way back in is set up. Bring it over from Settings › General after setup.', 'bettershield' ),
					);
				}
			}

			/*
			 * The rule for who must use two-factor changes how people sign in
			 * too, and the import's gate refused the whole document over it on
			 * a new install, where the way back in has never been checked: no
			 * accounts, codes or limits came over (#2992). It waits with the
			 * items above, and the setup brings it at its end.
			 */
			/*
			 * The rule for who must use two-factor waits until the plugin it
			 * came from is off, whatever the way back in. Applied at once, it
			 * asked the accounts set up in neither plugin for codes here while
			 * that plugin still asked for its own, and the notice said the
			 * copied settings waited for its deactivation (#3088). It also
			 * waits for the way back in, as before.
			 */
			if ( isset( $document['two_factor_policy'] ) ) {
				unset( $document['two_factor_policy'] );
				$items[] = self::HELD_RULE;
				$held[]  = array(
					'setting' => __( 'Two-factor requirement', 'bettershield' ),
					'reason'  => $waiting
						/* translators: %s: another security plugin's name. */
						? sprintf( __( 'This changes how people sign in, so it comes into use once %s is deactivated and your way back in is set up.', 'bettershield' ), (string) $source['name'] )
						/* translators: %s: another security plugin's name. */
						: sprintf( __( 'It comes into use once %s is deactivated, so the two plugins don’t both ask for codes.', 'bettershield' ), (string) $source['name'] ),
				);
			}

			$out[] = array(
				'key'      => (string) $source['key'],
				'name'     => (string) $source['name'],
				'document' => $document,
				'held'     => $held,
				// The items held, by key, for the setup to bring once it can.
				'held_items' => $items,
				'unmapped' => $source['unmapped'],
			);
		}

		return $out;
	}

	/**
	 * Switch off another security plugin the setup found doing a job, when
	 * the owner presses Deactivate for it there.
	 *
	 * Only a plugin `active()` names, so the route cannot switch off anything
	 * else, and only as the Plugins screen would: through core's own
	 * deactivation, which runs the plugin's deactivation routine and keeps
	 * its settings, and which the activity log records as any deactivation.
	 *
	 * And only once every job it does here is BetterShield's in the choices
	 * on screen (or, without them, the saved ones): switching it off stops
	 * all of them at once, so one handed over must not take the others with
	 * it, and a job BetterShield has no answer for (a firewall, say) is never
	 * handed over (#2113).
	 *
	 * @param array<string, string>|null $choices Job => choice, as on screen; null for the saved ones.
	 * @return true|\WP_Error
	 */
	public static function deactivate( string $file, ?array $choices = null ) {
		$active = self::active();

		if ( ! isset( $active[ $file ] ) ) {
			return new \WP_Error(
				'bettershield_not_coexisting',
				__( 'That plugin is not one Quick Setup found doing a security job here, so it was left as it is.', 'bettershield' ),
				array( 'status' => 404 )
			);
		}

		$name = $active[ $file ]['name'];
		$why  = self::why_not_deactivate( $file );
		$kept = self::kept_for( $active[ $file ]['jobs'], null === $choices ? QuickSetup::state()['coexistence'] : self::clean( $choices ) );

		// Off, as it is by default: another plugin's activation is the
		// owner's to change on the Plugins screen.
		if ( 'off' === $why ) {
			return new \WP_Error(
				'bettershield_deactivation_off',
				/* translators: %s: a plugin's name. */
				sprintf( __( 'BetterShield does not switch other plugins off. Deactivate %s from the Plugins screen.', 'bettershield' ), $name ),
				array( 'status' => 403 )
			);
		}

		if ( array() !== $kept ) {
			$labels = self::job_labels();

			return new \WP_Error(
				'bettershield_plugin_kept',
				sprintf(
					/* translators: 1: a plugin's name, 2: one or more of its jobs. */
					__( '%1$s also handles %2$s here, so it was left on.', 'bettershield' ),
					$name,
					wp_sprintf( '%l', array_map( static fn( string $job ): string => $labels[ $job ] ?? $job, $kept ) )
				),
				array( 'status' => 409 )
			);
		}

		if ( 'network' === $why ) {
			return new \WP_Error(
				'bettershield_network_plugin',
				/* translators: %s: a plugin's name. */
				sprintf( __( '%s is switched on for the whole network, so a network administrator switches it off from the network’s Plugins screen.', 'bettershield' ), $name ),
				array( 'status' => 409 )
			);
		}

		if ( 'capability' === $why ) {
			return new \WP_Error(
				'bettershield_cannot_deactivate',
				/* translators: %s: a plugin's name. */
				sprintf( __( 'Your account cannot deactivate %s on this site.', 'bettershield' ), $name ),
				array( 'status' => 403 )
			);
		}

		/*
		 * Two-factor first: switched off with its accounts still on their
		 * own, every one of them would sign in with a password alone. Core's
		 * deactivation would bring them over too, but this route can still
		 * refuse, so a copy that fails leaves the plugin on.
		 */
		$copied = false;

		if ( \BetterShield\TwoFactor\Import::reads( $file ) && \BetterShield\TwoFactor\Import::chosen() ) {
			$carried = \BetterShield\TwoFactor\Import::carry( $file );

			if ( is_wp_error( $carried ) ) {
				return $carried;
			}

			$copied = true;
		}

		/*
		 * Copied just now, so core's own deactivation hook is held off for
		 * this one call: run again, it recorded the accounts that could not
		 * move, and the summary, a second time.
		 */
		$hook = array( \BetterShield\TwoFactor\Import::class, 'on_deactivate' );

		if ( $copied ) {
			remove_action( 'deactivate_plugin', $hook, 5 );
		}

		try {
			deactivate_plugins( $file );
		} finally {
			if ( $copied ) {
				add_action( 'deactivate_plugin', $hook, 5, 1 );
			}
		}

		if ( is_plugin_active( $file ) ) {
			return new \WP_Error(
				'bettershield_still_active',
				/* translators: %s: a plugin's name. */
				sprintf( __( '%s is still switched on: something on this site turned it back on. Deactivate it from the Plugins screen.', 'bettershield' ), $name ),
				array( 'status' => 500 )
			);
		}

		/*
		 * The last plugin limiting sign-in attempts is gone, so this plugin's
		 * own limit is the only one left to do it. Kept off by an earlier
		 * "keep the other plugin", it would leave sign-in unlimited, which
		 * the setup's own sentence promised would not happen.
		 */
		if ( in_array( 'login_limits', $active[ $file ]['jobs'], true ) && array() === self::names_for( 'login_limits', self::active() ) && ! (bool) ( Protection::instance()->settings()['attempt_limit'] ?? true ) ) {
			$result = Protection::instance()->update_settings( array( 'attempt_limit' => true ) );

			if ( is_wp_error( $result ) ) {
				return $result;
			}
		}

		return true;
	}

	/**
	 * The jobs a plugin does here that are not BetterShield's in the given
	 * choices. A job with no choice (a firewall, the sign-in address, virtual
	 * patching) is never BetterShield's, so it always keeps the plugin.
	 *
	 * @param string[]              $jobs    The plugin's jobs.
	 * @param array<string, string> $choices Job => choice.
	 * @return string[]
	 */
	private static function kept_for( array $jobs, array $choices ): array {
		return array_values( array_filter( $jobs, static fn( string $job ): bool => 'bettershield' !== ( $choices[ $job ] ?? '' ) ) );
	}

	/** The plugins whose "deactivate it" notice the owner closed, by file. */
	public const NOTICE_DISMISSED_OPTION = 'bettershield_coexistence_notice_dismissed';

	/** The plugins whose "BetterShield can take over" notice was closed. */
	public const MIGRATE_DISMISSED_OPTION = 'bettershield_coexistence_migrate_dismissed';

	/**
	 * The plugins still active after the finished setup handed one of their
	 * jobs to BetterShield: their settings came over, and BetterShield's
	 * take over (two-factor accounts move) only once they are switched off.
	 * The setup never switches them off, so the screens say so until they
	 * are, or until the owner closes the notice for one.
	 *
	 * `deactivate_url` is WordPress's own Deactivate for it where the site has
	 * the setup's deactivation on and the person asking may use it, or ''
	 * where the notice can only open the Plugins screen.
	 *
	 * @return array<int, array{file: string, name: string, jobs: string[], also: string[], two_factor: bool, plugins_url: string, deactivate_url: string}>
	 */
	public static function awaiting_deactivation(): array {
		if ( ! class_exists( QuickSetup::class ) || ! QuickSetup::is_done() ) {
			return array();
		}

		$state = QuickSetup::state();

		if ( empty( $state['coexistence_saved'] ) ) {
			return array();
		}

		$choices   = (array) $state['coexistence'];
		$dismissed = array_map( 'strval', (array) get_option( self::NOTICE_DISMISSED_OPTION, array() ) );
		$found     = array();
		$migrating = array_flip( array_column( self::awaiting_migration(), 'file' ) );

		foreach ( self::active() as $file => $plugin ) {
			$file   = (string) $file;
			$jobs   = array_values( (array) $plugin['jobs'] );
			$handed = array_values(
				array_filter(
					$jobs,
					static fn( string $job ): bool => in_array( $job, self::CHOICE_JOBS, true ) && 'bettershield' === ( $choices[ $job ] ?? '' )
				)
			);

			if ( array() === $handed || in_array( $file, $dismissed, true ) ) {
				continue;
			}

			// Still keeping a job BetterShield could take: the migrate notice
			// speaks for it, and switching it off would end that job.
			if ( isset( $migrating[ $file ] ) ) {
				continue;
			}

			$network = is_multisite() && is_plugin_active_for_network( $file );
			$waits   = in_array( 'login_url', $handed, true ) && self::address_waits_for( $file );
			$lost    = in_array( 'login_url', $handed, true ) && ! $waits && self::address_lost_with( $file );

			$found[] = array(
				'file'        => $file,
				'name'        => (string) $plugin['name'],
				'jobs'        => $handed,
				/*
				 * Its sign-in address is held for the way back in and comes
				 * over only while it is still on. Switched off now, sign-in
				 * goes back to the usual page, so no Deactivate is offered
				 * until the address has come over.
				 */
				'address_waits' => $waits,
				/*
				 * Its address did not come over and nothing of this plugin's
				 * answers in its place: switched off, sign-in is public at
				 * the usual page. Said instead of "migrated", and no
				 * Deactivate is offered (#3120).
				 */
				'address_lost'  => $lost,
				'login_url'     => admin_url( 'admin.php?page=bettershield-protect&tab=login' ),
				'recovery_url'  => admin_url( 'admin.php?page=bettershield-protect&tab=recovery' ),
				// What else switching it off stops, which BetterShield does not take over.
				'also'        => self::kept_for( $jobs, $choices ),
				'two_factor'  => in_array( 'two_factor', $handed, true ),
				/*
				 * Whether anything was brought over from it, and whether its
				 * two-factor accounts move as it goes: "Settings have been
				 * migrated" was said for every plugin handed a job, with
				 * nothing imported from most of them (#3118).
				 */
				'brought'        => self::was_brought_from( (string) $plugin['name'] ),
				'moves_accounts' => in_array( 'two_factor', $handed, true ) && \BetterShield\TwoFactor\Import::reads( $file ) && \BetterShield\TwoFactor\Import::preview( $file )['moving'] > 0,
				'network'        => $network,
				'plugins_url'    => $network ? network_admin_url( 'plugins.php' ) : admin_url( 'plugins.php' ),
				'deactivate_url' => ! $waits && ! $lost && '' === self::why_not_deactivate( $file ) ? self::deactivate_url( $file ) : '',
			);
		}

		return array_merge( $found, self::address_left_behind( $dismissed ) );
	}

	/**
	 * Whether the setup brought anything over from this plugin, by the name
	 * it was recorded under, its full header name, read as the screens name it.
	 */
	private static function was_brought_from( string $name ): bool {
		foreach ( QuickSetup::state()['imported'] as $row ) {
			if ( (int) ( $row['count'] ?? 0 ) > 0 && self::short_name( (string) ( $row['name'] ?? '' ) ) === $name ) {
				return true;
			}
		}

		return false;
	}

	/**
	 * Whether an import from this active plugin has settings to bring now.
	 *
	 * @param array<int, array{key: string, carried: string[]}> $imports `imports()`, read once by the caller.
	 */
	private static function brings_settings( string $file, array $imports ): bool {
		foreach ( $imports as $row ) {
			if ( in_array( $file, Migrate::files_of( (string) $row['key'] ), true ) && array() !== $row['carried'] ) {
				return true;
			}
		}

		return false;
	}

	/**
	 * Where bringing this plugin's sign-in limits over would loosen this
	 * site's: each field that gets looser, with the numbers now and after.
	 *
	 * @return array{fields: string[], current: array<string, int>, numbers: array<string, int>}|null
	 */
	private static function looser_from( string $file, array $imports ): ?array {
		foreach ( $imports as $row ) {
			if ( ! in_array( $file, Migrate::files_of( (string) $row['key'] ), true ) || empty( $row['limits'] ) ) {
				continue;
			}

			$looser = (array) ( $row['limits']['looser'] ?? array() );

			if ( array() === $looser ) {
				return null;
			}

			return array(
				'fields'  => array_values( $looser ),
				'current' => (array) ( $row['limits']['current'] ?? array() ),
				'numbers' => (array) ( $row['limits']['numbers'] ?? array() ),
			);
		}

		return null;
	}

	/**
	 * Whether this active plugin's sign-in address comes over to BetterShield:
	 * an import from it carries the address now, or holds it for the way
	 * back in.
	 */
	public static function address_comes_over_from( string $file ): bool {
		foreach ( self::import_sources() as $source ) {
			if ( ! in_array( $file, Migrate::files_of( (string) $source['key'] ), true ) ) {
				continue;
			}

			if ( isset( $source['document']['hardening']['login_url'] ) || in_array( 'login_url', $source['held_items'], true ) ) {
				return true;
			}
		}

		return false;
	}

	/**
	 * Whether switching this active plugin off would leave sign-in at the
	 * usual page: it moves the address, the address does not come over,
	 * and BetterShield answers at no address of its own.
	 */
	public static function address_lost_with( string $file ): bool {
		$active = self::active();

		return in_array( 'login_url', (array) ( $active[ $file ]['jobs'] ?? array() ), true )
			&& ! self::address_comes_over_from( $file )
			&& ! \BetterShield\Hardening\Manager::instance()->is_active( 'login_url' );
	}

	/**
	 * A sign-in address held for the way back in whose plugin was switched
	 * off before it came over: sign-in is back at the usual page, and the
	 * notice that it was waiting had gone with the plugin, so nothing on
	 * these screens said so (#3120). Said until an address is set here,
	 * the plugin comes back on, or the notice is closed.
	 *
	 * @param string[] $dismissed The files whose notice was closed.
	 * @return array<int, array<string, mixed>>
	 */
	private static function address_left_behind( array $dismissed ): array {
		if ( \BetterShield\Hardening\Manager::instance()->is_active( 'login_url' ) ) {
			return array();
		}

		if ( ! function_exists( 'get_plugins' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}

		$installed = get_plugins();
		$found     = array();

		foreach ( QuickSetup::state()['held_import'] as $key ) {
			$files = Migrate::files_of( (string) $key );

			if ( array() === $files || array() !== array_filter( $files, 'is_plugin_active' ) || array() !== array_intersect( $files, $dismissed ) ) {
				continue;
			}

			$file = $files[0];

			$found[] = array(
				'file'           => $file,
				'name'           => isset( $installed[ $file ]['Name'] ) ? wp_strip_all_tags( (string) $installed[ $file ]['Name'] ) : __( 'A security plugin that is no longer installed', 'bettershield' ),
				'jobs'           => array( 'login_url' ),
				'address_waits'  => false,
				'address_lost'   => false,
				'address_left'   => true,
				'login_url'      => admin_url( 'admin.php?page=bettershield-protect&tab=login' ),
				'recovery_url'   => admin_url( 'admin.php?page=bettershield-protect&tab=recovery' ),
				'also'           => array(),
				'two_factor'     => false,
				'plugins_url'    => admin_url( 'plugins.php' ),
				'deactivate_url' => '',
			);
		}

		return $found;
	}

	/**
	 * Whether this plugin's sign-in address is held for the way back in:
	 * chosen for BetterShield, not brought over yet, and read only while the
	 * plugin is on.
	 */
	public static function address_waits_for( string $file ): bool {
		if ( ! class_exists( QuickSetup::class ) ) {
			return false;
		}

		foreach ( QuickSetup::state()['held_import'] as $key ) {
			if ( in_array( $file, Migrate::files_of( (string) $key ), true ) ) {
				return true;
			}
		}

		return false;
	}

	/**
	 * On the Plugins screen, under a plugin whose sign-in address is held for
	 * the way back in: switched off now, sign-in goes back to the usual page
	 * and the address can no longer come over. Said before Deactivate is
	 * pressed, with where to set up the way back in.
	 */
	public static function warn_held_address(): void {
		if ( is_network_admin() || ! current_user_can( \BetterShield\Capabilities::MANAGE ) || ! class_exists( QuickSetup::class ) ) {
			return;
		}

		add_action( 'after_plugin_row', array( self::class, 'held_address_row' ), 10, 1 );
	}

	/**
	 * The line itself, for one row of the Plugins screen.
	 *
	 * @param mixed $file The row's plugin file.
	 */
	public static function held_address_row( $file ): void {
		$file   = is_string( $file ) ? $file : '';
		$active = self::active();

		if ( ! isset( $active[ $file ] ) ) {
			return;
		}

		global $wp_list_table;

		$columns = is_object( $wp_list_table ) && method_exists( $wp_list_table, 'get_column_count' ) ? (int) $wp_list_table->get_column_count() : 4;

		/*
		 * BetterShield's address is on where the host never hands it to
		 * WordPress: this plugin's may be the only way to sign in, and
		 * deactivating it shut everyone out with no word (#3177).
		 */
		if ( in_array( 'login_url', (array) ( $active[ $file ]['jobs'] ?? array() ), true )
			&& null !== \BetterShield\Hardening\Item\LoginUrl::unreachable_address() ) {
			printf(
				'<tr class="plugin-update-tr active bettershield-held-address"><td colspan="%1$d" class="plugin-update colspanchange"><div class="notice inline notice-error notice-alt"><p>%2$s <a href="%3$s">%4$s</a></p></div></td></tr>',
				(int) $columns,
				esc_html(
					sprintf(
						/* translators: %s: a plugin's name. */
						__( 'BetterShield’s sign-in address doesn’t reach WordPress on this host. Deactivating %s could leave nobody able to sign in.', 'bettershield' ),
						(string) $active[ $file ]['name']
					)
				),
				esc_url( admin_url( 'admin.php?page=bettershield-protect&tab=login' ) ),
				esc_html__( 'Turn BetterShield’s address off first', 'bettershield' )
			);

			return;
		}

		/*
		 * Its address cannot come over at all: only the held address had a
		 * line here, so switching off a plugin whose address never comes
		 * over left sign-in public with no word (#3120).
		 */
		if ( ! self::address_waits_for( $file ) ) {
			if ( ! self::address_lost_with( $file ) ) {
				return;
			}

			printf(
				'<tr class="plugin-update-tr active bettershield-held-address"><td colspan="%1$d" class="plugin-update colspanchange"><div class="notice inline notice-warning notice-alt"><p>%2$s <a href="%3$s">%4$s</a></p></div></td></tr>',
				(int) $columns,
				esc_html(
					sprintf(
						/* translators: 1: a plugin's name, 2: WordPress's own sign-in address, e.g. /wp-login.php. */
						__( '%1$s’s sign-in address doesn’t come over. Deactivating it puts sign-in back at %2$s.', 'bettershield' ),
						(string) $active[ $file ]['name'],
						self::default_sign_in_path()
					)
				),
				esc_url( admin_url( 'admin.php?page=bettershield-protect&tab=login' ) ),
				esc_html__( 'Choose a new address first', 'bettershield' )
			);

			return;
		}

		printf(
			'<tr class="plugin-update-tr active bettershield-held-address"><td colspan="%1$d" class="plugin-update colspanchange"><div class="notice inline notice-warning notice-alt"><p>%2$s <a href="%3$s">%4$s</a></p></div></td></tr>',
			(int) $columns,
			esc_html(
				sprintf(
					/* translators: %s: a plugin's name. */
					__( '%s’s sign-in address hasn’t come over yet: it waits for a recovery link or recovery codes.', 'bettershield' ),
					(string) $active[ $file ]['name']
				) . ' ' . __( 'Deactivating it now puts sign-in back at the usual page.', 'bettershield' )
			),
			esc_url( admin_url( 'admin.php?page=bettershield-protect&tab=recovery' ) ),
			esc_html__( 'Set up recovery first', 'bettershield' )
		);
	}

	/**
	 * After the Quick Setup, each security plugin still doing a job
	 * BetterShield can take over that nobody was asked about — the step was
	 * skipped, or the plugin came after it — for the screens to offer the
	 * move the setup would have made. A job kept in the setup is not offered.
	 *
	 * Not Patchstack, which this plugin runs beside, and not a plugin whose
	 * notice was closed: closing it is keeping the plugin, and the Overview
	 * still offers the move.
	 *
	 * @return array<int, array{file: string, name: string, jobs: string[], accounts: int, can_deactivate: bool, also: string[], plugins_url: string}>
	 */
	public static function awaiting_migration(): array {
		if ( ! class_exists( QuickSetup::class ) || ! QuickSetup::is_done() ) {
			return array();
		}

		$state     = QuickSetup::state();
		$choices   = $state['coexistence_saved'] ? (array) $state['coexistence'] : array();
		$over      = $state['coexistence_over'];
		$unasked   = $state['coexistence_unasked'];
		$dismissed = array_map( 'strval', (array) get_option( self::MIGRATE_DISMISSED_OPTION, array() ) );
		$found     = array();
		$imports   = null;

		foreach ( self::active() as $file => $plugin ) {
			$file = (string) $file;

			if ( 'patchstack/patchstack.php' === $file || in_array( $file, $dismissed, true ) ) {
				continue;
			}

			/*
			 * A job nobody was asked about here: the step skipped, or the
			 * plugin activated since. One the owner kept with the other
			 * plugin is their answer, and offering to move it on the very
			 * next screen read as if the choice hadn't been saved (#3139).
			 * Who does which job still offers the change. An answer covers
			 * only the plugins active when it was given, and a job put back
			 * to the other plugin without asking was never answered.
			 */
			$asked = null === $over || in_array( $file, $over, true );
			$kept  = array_values(
				array_filter(
					(array) $plugin['jobs'],
					static fn( string $job ): bool => in_array( $job, self::CHOICE_JOBS, true )
						&& ( ! $asked || ! array_key_exists( $job, $choices ) || in_array( $job, $unasked, true ) )
				)
			);

			/*
			 * An address that cannot come over is not offered: Migrate took
			 * the job, imported nothing, and the notice then said the settings
			 * had been migrated while switching the plugin off left sign-in
			 * public at the usual page (#3120). Its row on the Plugins screen
			 * says so instead.
			 */
			if ( ! self::address_comes_over_from( $file ) ) {
				$kept = array_values( array_diff( $kept, array( 'login_url' ) ) );
			}

			if ( array() === $kept ) {
				continue;
			}

			$network = is_multisite() && is_plugin_active_for_network( $file );

			$found[] = array(
				'file'           => $file,
				'name'           => (string) $plugin['name'],
				'jobs'           => $kept,
				// The accounts whose authenticator moves with it, as the setup's
				// preview counts them: not one with only an emailed code, nor one
				// already set up here (#3117).
				'accounts'       => in_array( 'two_factor', $kept, true ) && \BetterShield\TwoFactor\Import::reads( $file ) ? \BetterShield\TwoFactor\Import::preview( $file )['moving'] : 0,
				'can_deactivate' => '' === self::why_not_deactivate( $file ),
				// What else switching it off stops, which BetterShield does not take over.
				'also'           => array_values( array_diff( (array) $plugin['jobs'], self::CHOICE_JOBS ) ),
				'plugins_url'    => $network ? network_admin_url( 'plugins.php' ) : admin_url( 'plugins.php' ),
				/*
				 * Whether it has settings to bring, so the offer says so only
				 * where it does: a plugin with nothing to carry was offered
				 * "and bring its settings with it" (#3118).
				 */
				'brings'         => self::brings_settings( $file, $imports ??= self::imports() ),
				/*
				 * Its sign-in limits, where taking it over would loosen this
				 * site's: Migrate on the notice gave no warning that a plugin's
				 * defaults (20 tries) replace BetterShield's (5), which the
				 * setup's own step says as "Less protection than now".
				 */
				'looser'         => self::looser_from( $file, $imports ),
				// Network-active: only a network administrator switches it off (#3118).
				'network'        => $network,
			);
		}

		return $found;
	}

	/**
	 * Hand the jobs one plugin still keeps to BetterShield and bring its
	 * settings over, as the setup's Coexistence step does for the same
	 * choices: the same save, so every guard it keeps — the two-factor rule
	 * held for the way back in, the address held until then, the undo rows
	 * and the events — holds here too.
	 *
	 * It never switches the plugin off itself. Where the person may, the
	 * answer carries WordPress's own Deactivate for them to follow, which is
	 * the owner switching it off, and moves its two-factor accounts as it
	 * goes; elsewhere it names the Plugins screen.
	 *
	 * @return array{deactivate_url: string, plugins_url: string}|\WP_Error
	 */
	public static function migrate( string $file ) {
		$offered = array_column( self::awaiting_migration(), null, 'file' );

		if ( ! isset( $offered[ $file ] ) ) {
			return new \WP_Error(
				'bettershield_nothing_to_migrate',
				__( 'That plugin has no job left for BetterShield to take over, so nothing was changed.', 'bettershield' ),
				array( 'status' => 404 )
			);
		}

		$state   = QuickSetup::state();
		$choices = $state['coexistence_saved'] ? self::clean( $state['coexistence'] ) : array();

		/*
		 * Only this plugin's jobs change. A job nobody decided stays
		 * undecided rather than becoming "keep": keeping sign-in limits
		 * elsewhere switches this plugin's own attempt limit off, which is
		 * not what moving another job asked for.
		 */
		foreach ( $offered[ $file ]['jobs'] as $job ) {
			$choices[ $job ] = 'bettershield';
		}

		$keys = array();

		foreach ( self::imports() as $row ) {
			if ( in_array( $file, \BetterShield\Operator\Migrate::files_of( (string) $row['key'] ), true ) ) {
				$keys[] = (string) $row['key'];
			}
		}

		$saved = QuickSetup::save_coexistence( self::clean( $choices ), $keys );

		if ( is_wp_error( $saved ) ) {
			return $saved;
		}

		return array(
			'deactivate_url' => $offered[ $file ]['can_deactivate'] ? self::deactivate_url( $file ) : '',
			'plugins_url'    => $offered[ $file ]['plugins_url'],
		);
	}

	/**
	 * On the Plugins screen, under another plugin that has two-factor set up
	 * for accounts here while two-factor was never handed to BetterShield:
	 * switched off now, those accounts move nowhere and sign in with a
	 * password alone, and nothing said so. A line under its row says it
	 * before the Deactivate is pressed, with the way to move them first.
	 */
	public static function warn_unmoved_two_factor(): void {
		if ( is_network_admin() || ! current_user_can( \BetterShield\Capabilities::MANAGE ) ) {
			return;
		}

		add_action( 'after_plugin_row', array( self::class, 'unmoved_two_factor_row' ), 10, 1 );
	}

	/**
	 * The line itself, for one row of the Plugins screen.
	 *
	 * @param mixed $file The row's plugin file.
	 */
	public static function unmoved_two_factor_row( $file ): void {
		$file   = is_string( $file ) ? $file : '';
		$active = self::active();

		if ( ! isset( $active[ $file ] ) || ! in_array( 'two_factor', (array) $active[ $file ]['jobs'], true ) ) {
			return;
		}

		$reads = \BetterShield\TwoFactor\Import::reads( $file );

		// Handed over, a plugin that can be read moves its accounts as it goes.
		if ( $reads && \BetterShield\TwoFactor\Import::chosen() ) {
			return;
		}

		if ( $reads ) {
			// Those that would sign in with a password alone: not one already set up here (#3117).
			$preview = \BetterShield\TwoFactor\Import::preview( $file );
			$count   = $preview['moving'] + $preview['staying'];
		} else {
			// One whose secrets can't be read had no line at all (#3117).
			$count = count( self::two_factor_left_behind_ids( $file ) );
		}

		if ( $count < 1 ) {
			return;
		}

		global $wp_list_table;

		$columns = is_object( $wp_list_table ) && method_exists( $wp_list_table, 'get_column_count' ) ? (int) $wp_list_table->get_column_count() : 4;
		$name    = (string) $active[ $file ]['name'];

		if ( ! $reads ) {
			printf(
				'<tr class="plugin-update-tr active bettershield-unmoved"><td colspan="%1$d" class="plugin-update colspanchange"><div class="notice inline notice-warning notice-alt"><p>%2$s <a href="%3$s">%4$s</a></p></div></td></tr>',
				(int) $columns,
				esc_html(
					sprintf(
						/* translators: 1: a plugin's name, 2: how many accounts. */
						_n(
							'%1$s has two-factor set up for %2$d account, and it can’t move to BetterShield. Deactivated now, that account signs in with a password only.',
							'%1$s has two-factor set up for %2$d accounts, and they can’t move to BetterShield. Deactivated now, they sign in with a password only.',
							$count,
							'bettershield'
						),
						$name,
						$count
					)
				),
				esc_url( admin_url( 'admin.php?page=bettershield-protect&tab=two-factor' ) ),
				esc_html__( 'Open Two-Factor', 'bettershield' )
			);

			return;
		}

		printf(
			'<tr class="plugin-update-tr active bettershield-unmoved"><td colspan="%1$d" class="plugin-update colspanchange"><div class="notice inline notice-warning notice-alt"><p>%2$s <a href="%3$s">%4$s</a></p></div></td></tr>',
			(int) $columns,
			esc_html(
				sprintf(
					/* translators: 1: a plugin's name, 2: how many accounts. */
					_n(
						'%1$s has two-factor set up for %2$d account. If you deactivate it now, that account signs in with a password only, because its two-factor doesn’t move to BetterShield.',
						'%1$s has two-factor set up for %2$d accounts. If you deactivate it now, they sign in with a password only, because their two-factor doesn’t move to BetterShield.',
						$count,
						'bettershield'
					),
					$name,
					$count
				)
			),
			esc_url( admin_url( 'admin.php?page=bettershield' ) ),
			esc_html__( 'Move it to BetterShield first', 'bettershield' )
		);
	}

	/** Close the migrate notice for one plugin, for every administrator. */
	public static function dismiss_migrate_notice( string $file ): void {
		$dismissed = array_map( 'strval', (array) get_option( self::MIGRATE_DISMISSED_OPTION, array() ) );

		if ( ! in_array( $file, $dismissed, true ) ) {
			$dismissed[] = $file;
			update_option( self::MIGRATE_DISMISSED_OPTION, array_values( $dismissed ), false );
		}
	}

	/** Close the notice for one plugin, for every administrator. */
	public static function dismiss_deactivation_notice( string $file ): void {
		$dismissed = array_map( 'strval', (array) get_option( self::NOTICE_DISMISSED_OPTION, array() ) );

		if ( ! in_array( $file, $dismissed, true ) ) {
			$dismissed[] = $file;
			update_option( self::NOTICE_DISMISSED_OPTION, array_values( $dismissed ), false );
		}
	}

	/**
	 * The saved choice for a job, or the default where there is none.
	 *
	 * @param array<string, string> $saved
	 */
	public static function choice_of( string $job, array $saved ): string {
		$choice = $saved[ $job ] ?? '';

		if ( in_array( $choice, self::options_for( $job ), true ) ) {
			return $choice;
		}

		/*
		 * The address is BetterShield's by default only where its import
		 * brings the one people use. Otherwise switching the other plugin
		 * off would put the sign-in page back at WordPress's own address.
		 */
		if ( 'login_url' === $job && ! self::address_comes_over() && array() === self::address_held() ) {
			return 'keep';
		}

		return self::options_for( $job )[0];
	}

	/**
	 * Whether an import from an active plugin brings its sign-in address
	 * over now: not held for the way back in, and not refused.
	 */
	private static function address_comes_over(): bool {
		foreach ( self::import_sources() as $source ) {
			if ( isset( $source['document']['hardening']['login_url'] ) ) {
				return true;
			}
		}

		return false;
	}

	/**
	 * The active sources whose sign-in address the import holds until the
	 * way back in is set up: on a new install, every one, since the
	 * recovery check has not run when Coexistence is shown (#2968).
	 *
	 * @return string[] Source keys.
	 */
	public static function address_held(): array {
		$keys = array();

		foreach ( self::import_sources() as $source ) {
			if ( in_array( 'login_url', $source['held_items'], true ) ) {
				$keys[] = $source['key'];
			}
		}

		return $keys;
	}

	/**
	 * The rule for who must use two-factor that these sources' import held
	 * for the way back in, as one rule: every role any of them requires and
	 * the shortest wait. Kept by the setup itself rather than by source,
	 * since the plugin it came from is switched off when the step finishes
	 * and has nothing to bring by the time the way back in is set up.
	 *
	 * @param string[] $keys The sources being brought over, by key.
	 * @return array{roles: string[], grace_days: int, files: string[]}|null
	 */
	public static function held_rule( array $keys ): ?array {
		$held = array_column(
			array_filter( self::import_sources(), static fn( array $source ): bool => in_array( $source['key'], $keys, true ) && in_array( self::HELD_RULE, $source['held_items'], true ) ),
			'key'
		);

		$rule = null;

		foreach ( Migrate::sources() as $source ) {
			$policy = $source['document'][ self::HELD_RULE ] ?? null;

			if ( ! in_array( $source['key'], $held, true ) || ! is_array( $policy ) ) {
				continue;
			}

			$rule = null === $rule ? $policy : array(
				'roles'      => array_values( array_unique( array_merge( $rule['roles'], $policy['roles'] ) ) ),
				'grace_days' => min( (int) $rule['grace_days'], (int) $policy['grace_days'] ),
				'files'      => $rule['files'],
			);

			// The plugins it came from: it comes into use once they are off.
			$rule['files'] = array_values( array_unique( array_merge( (array) ( $rule['files'] ?? array() ), Migrate::files_of( (string) $source['key'] ) ) ) );
		}

		return $rule;
	}

	/**
	 * The sources holding a rule for who must use two-factor that the step
	 * does not offer to tick: held for the way back in, the rule was all
	 * they carried, so `imports()` leaves them out, or lists them with
	 * nothing to carry (looser numbers not used), and the screen sends only
	 * the rows that carry something.
	 *
	 * @return string[] Source keys.
	 */
	public static function unoffered_rule_keys(): array {
		$offered = array_column( array_filter( self::imports(), static fn( array $row ): bool => array() !== (array) ( $row['carried'] ?? array() ) ), 'key' );
		$keys    = array();

		foreach ( self::import_sources() as $source ) {
			if ( in_array( self::HELD_RULE, $source['held_items'], true ) && ! in_array( $source['key'], $offered, true ) ) {
				$keys[] = (string) $source['key'];
			}
		}

		return $keys;
	}

	/** @return string[] The plugin files of the sources whose address is held. */
	private static function held_files(): array {
		$files = array();

		foreach ( self::address_held() as $key ) {
			$files = array_merge( $files, Migrate::files_of( $key ) );
		}

		return $files;
	}

	/**
	 * Bring over what the import held for the way back in, from these
	 * sources, once it is set up: the sign-in address and what comes with
	 * it, and nothing the Coexistence step already brought. Still held, or
	 * kept with the other plugin, nothing moves.
	 *
	 * @param string[] $keys Source keys, as `address_held()` gave them.
	 * @return array<int, array{name: string, count: int, files: string[]}>|\WP_Error What each brought over.
	 */
	public static function import_held( array $keys ) {
		if ( null !== Preflight::failure() || 'bettershield' !== self::choice_of( 'login_url', QuickSetup::state()['coexistence'] ) ) {
			return array();
		}

		$done = array();

		foreach ( self::import_sources() as $source ) {
			if ( ! in_array( $source['key'], $keys, true ) ) {
				continue;
			}

			$items = array_filter(
				(array) ( $source['document']['hardening'] ?? array() ),
				static fn( $item ): bool => Permissions::needs_way_back( (string) $item ),
				ARRAY_FILTER_USE_KEY
			);

			if ( array() === $items ) {
				continue;
			}

			$result = SettingsDocument::apply(
				array(
					'format'    => SettingsDocument::FORMAT,
					'version'   => SettingsDocument::VERSION,
					'hardening' => $items,
				),
				false,
				'dashboard'
			);

			if ( is_wp_error( $result ) ) {
				return $result;
			}

			$done[] = array(
				'name'  => $source['name'],
				'count' => (int) ( $result['counts']['applied'] ?? 0 ) + (int) ( $result['counts']['settings'] ?? 0 ),
				'files' => Migrate::files_of( $source['key'] ),
			);
		}

		return $done;
	}

	/**
	 * A source's document without the items that come with a sign-in
	 * address, for when another plugin keeps the address.
	 *
	 * @param array<string, mixed> $document
	 * @return array<string, mixed>
	 */
	private static function without_address( array $document ): array {
		foreach ( self::ADDRESS_ITEMS as $item ) {
			unset( $document['hardening'][ $item ] );
		}

		return $document;
	}

	/** @return string[] The titles of the items that come with a sign-in address. */
	private static function address_titles(): array {
		$titles = Items::all();

		return array_map( static fn( string $item ): string => (string) ( $titles[ $item ]['title'] ?? $item ), self::ADDRESS_ITEMS );
	}

	/**
	 * What may be chosen for a job, the default first: BetterShield, since the
	 * step never recommends keeping another plugin.
	 *
	 * Sign-in limits, two-factor and the sign-in address are either-or: two
	 * of any of them is the problem.
	 *
	 * @return string[]
	 */
	public static function options_for( string $job ): array {
		if ( in_array( $job, array( 'login_limits', 'two_factor', 'login_url' ), true ) ) {
			return array( 'bettershield', 'keep' );
		}

		return array();
	}

	/**
	 * Keep only choices that name a real job and one of its options.
	 *
	 * @param mixed $input What the request carried.
	 * @return array<string, string>
	 */
	public static function clean( $input ): array {
		$out = array();

		if ( ! is_array( $input ) ) {
			return $out;
		}

		foreach ( self::CHOICE_JOBS as $job ) {
			$choice = isset( $input[ $job ] ) && is_string( $input[ $job ] ) ? $input[ $job ] : '';

			if ( in_array( $choice, self::options_for( $job ), true ) ) {
				$out[ $job ] = $choice;
			}
		}

		return $out;
	}

	/**
	 * Put the choices into effect on BetterShield's own side.
	 *
	 * Only sign-in limits have a switch of BetterShield's to move: keeping the
	 * other plugin turns BetterShield's attempt limit off, and choosing
	 * BetterShield turns it on, with sign-in protection itself where that was
	 * off too, so the job handed over is one BetterShield does (#1964). The
	 * attempt limit is the limit's own switch, so the blocklists and the
	 * public-form throttles go on working either way. Two-factor has none,
	 * because nobody is enrolled in BetterShield's until they enroll
	 * themselves; the choice decides whether the setup offers that
	 * enrollment.
	 *
	 * The switches are written only when they would change, so saving the
	 * same choices twice records nothing twice.
	 *
	 * @param array<string, string> $choices Cleaned choices, for jobs that apply.
	 * @return true|\WP_Error
	 */
	public static function apply( array $choices ) {
		if ( isset( $choices['login_limits'] ) && array() !== self::names_for( 'login_limits', self::active() ) ) {
			$want     = 'bettershield' === $choices['login_limits'];
			$settings = Protection::instance()->settings();
			$changes  = array();

			if ( $want !== (bool) ( $settings['attempt_limit'] ?? true ) ) {
				$changes['attempt_limit'] = $want;
			}

			if ( $want && ! (bool) ( $settings['enabled'] ?? true ) ) {
				$changes['enabled'] = true;
			}

			if ( array() !== $changes ) {
				$result = Protection::instance()->update_settings( $changes );

				if ( is_wp_error( $result ) ) {
					return $result;
				}
			}
		}

		return true;
	}

	/**
	 * The active plugins that offer two-factor, by name, unless the choice
	 * given moved it to BetterShield; or ''.
	 *
	 * Reads only the choices passed in, so it is the building block, not the
	 * answer a screen shows: every screen reads two_factor_handled_by(), so
	 * the setup and Protection › Two-Factor cannot disagree (#3277).
	 *
	 * @param array<string, string> $saved
	 */
	public static function two_factor_elsewhere( array $saved ): string {
		$names = self::names_for( 'two_factor', self::active() );

		if ( array() === $names || 'bettershield' === ( $saved['two_factor'] ?? '' ) ) {
			return '';
		}

		// Joined as a sentence names them, not with commas alone (#3118).
		return wp_sprintf( '%l', $names );
	}

	/**
	 * Which plugin handles two-factor instead of BetterShield, or '': the one
	 * answer every screen reads, the setup's included (#3277).
	 *
	 * Keeping it once changed only the setup: Protect, the profile panel and the
	 * store's tab went on offering BetterShield's with nothing said, and
	 * whoever enrolled there, or whose role was required there, was asked
	 * for two codes. Said only where the owner chose it: a step skipped or
	 * never run is no answer, and the list credits a plugin with two-factor
	 * without reading whether its own is switched on, so on every profile
	 * and store account it could name a plugin that asks for nothing.
	 */
	public static function two_factor_handled_by(): string {
		$state = QuickSetup::state();

		if ( ! $state['coexistence_saved'] || 'keep' !== ( $state['coexistence']['two_factor'] ?? '' ) ) {
			return '';
		}

		return self::two_factor_elsewhere( $state['coexistence'] );
	}

	/**
	 * The other security plugin that has two-factor set up for this account,
	 * by name, or '' where none has (#2465).
	 *
	 * Such a plugin asks for its own code whenever the account signs in, a
	 * passkey sign-in included: it takes over the sign-in BetterShield
	 * completes and the browser ends signed out. So a passkey cannot sign the
	 * account in here, and is neither offered to it nor counted as the
	 * account's way in. Its check is never worked around: switching it off
	 * is the owner's choice, made in that plugin's own settings.
	 *
	 * Only plugins whose per-account record is known are read. For any other,
	 * the sign-in form says what happened when that plugin steps in.
	 */
	public static function two_factor_for_user( \WP_User $user ): string {
		foreach ( self::active() as $file => $plugin ) {
			if ( in_array( 'two_factor', $plugin['jobs'], true ) && self::two_factor_set_up( (string) $file, (int) $user->ID ) ) {
				return (string) $plugin['name'];
			}
		}

		return '';
	}

	/**
	 * Every account an active security plugin has two-factor set up for, as
	 * `two_factor_for_user()` reads each one, lowest ID first.
	 *
	 * One query per plugin, IDs only, so a caller counting a site's accounts
	 * reads these few rather than walking every account with its meta. On a
	 * network the accounts a plugin's user meta marks are the whole host's,
	 * where user meta is shared, and may include accounts not on this site:
	 * a caller keeps the ones on its own site. Accounts covered by role, and
	 * Wordfence's, are read for this site, as each account's roles are.
	 *
	 * A plugin whose per-account record is not known here is not read: the
	 * per-account filter for it can't be asked of every account at once.
	 * `two_factor_unread_elsewhere()` says when such a plugin is active.
	 *
	 * @return int[]
	 */
	public static function two_factor_set_up_accounts(): array {
		$ids = array();

		foreach ( self::active() as $file => $plugin ) {
			if ( ! in_array( 'two_factor', $plugin['jobs'], true ) ) {
				continue;
			}

			// Every account in the roles it emails codes to, not only the first it would name.
			if ( array() !== self::role_two_factor( (string) $file ) ) {
				$in_roles = get_users(
					array(
						'role__in' => self::role_two_factor( (string) $file ),
						'fields'   => 'ID',
					)
				);
				$ids      = array_merge( $ids, array_map( 'intval', $in_roles ) );
			}

			$recorded = self::two_factor_recorded_ids( (string) $file );

			if ( 'wfls_2fa_secrets' === ( self::two_factor_record( (string) $file )['table'] ?? '' ) ) {
				$recorded = self::wfls_asked( $recorded );
			}

			$ids = array_merge( $ids, $recorded );
		}

		$ids = array_values( array_unique( $ids ) );
		sort( $ids );

		return $ids;
	}

	/**
	 * Of the accounts with a Wordfence secret, those it asks for a code, as
	 * `two_factor_set_up()` reads each: none while its two-factor is switched
	 * off, else those allowed to use it, by role, by their own right, or as a
	 * network's super admins. Read by ID, never by loading each account.
	 *
	 * @param int[] $ids
	 * @return int[]
	 */
	public static function wfls_asked( array $ids ): array {
		return self::wfls_two_factor_on() ? self::wfls_allowed( $ids, 'wf2fa_activate_2fa_self' ) : array();
	}

	/**
	 * Of the accounts with a Wordfence passkey, those it lets sign in with
	 * one: none while its passkeys are switched off, else those allowed to.
	 *
	 * @param int[] $ids
	 * @return int[]
	 */
	public static function wfls_passkey_users( array $ids ): array {
		return self::wfls_on( 'enable-passkeys' ) ? self::wfls_allowed( $ids, 'wfls_manage_passkey_self' ) : array();
	}

	/**
	 * Of these accounts, those holding one of Wordfence's rights.
	 *
	 * @param int[] $ids
	 * @return int[]
	 */
	private static function wfls_allowed( array $ids, string $capability ): array {
		if ( array() === $ids ) {
			return array();
		}

		$asked = array();

		// A super admin holds every capability on each site of the network.
		if ( is_multisite() ) {
			foreach ( get_super_admins() as $login ) {
				$admin = get_user_by( 'login', $login );

				if ( $admin instanceof \WP_User && in_array( (int) $admin->ID, $ids, true ) ) {
					$asked[] = (int) $admin->ID;
				}
			}
		}

		foreach ( array_chunk( $ids, 1000 ) as $chunk ) {
			$asked = array_merge(
				$asked,
				array_map(
					'intval',
					get_users(
						array(
							'include'    => $chunk,
							'capability' => $capability,
							'fields'     => 'ID',
							'number'     => count( $chunk ),
						)
					)
				)
			);
		}

		return array_values( array_unique( $asked ) );
	}

	/**
	 * The plugin whose own two-factor this sign-in's gate leaves the account
	 * to, or '': as two_factor_for_user(), less a plugin that asks for its
	 * code inside core's password check and stops the request there.
	 *
	 * Limit Login Attempts Reloaded is that kind. Reaching this plugin's gate
	 * at all means it asked for nothing on this sign-in: its two-factor does
	 * not cover the account's role, or it let the password through while its
	 * service was out of reach, which it does unless the site opts out. So
	 * the gate never stands aside for it, and this plugin's own code is still
	 * asked of an account that has one.
	 */
	public static function two_factor_gate_owner( \WP_User $user ): string {
		foreach ( self::active() as $file => $plugin ) {
			if ( 'limit-login-attempts-reloaded/limit-login-attempts-reloaded.php' === $file ) {
				continue;
			}

			if ( in_array( 'two_factor', $plugin['jobs'], true ) && self::two_factor_set_up( (string) $file, (int) $user->ID ) ) {
				return (string) $plugin['name'];
			}
		}

		return '';
	}

	/**
	 * Accounts another security plugin has two-factor set up for, for the
	 * owner: the first such plugin and how many of its accounts a passkey
	 * cannot sign in, or null where there are none.
	 *
	 * `chosen` is true once the owner has already chosen BetterShield for
	 * two-factor in the Quick Setup: what is left then is deactivating that
	 * plugin, on the Plugins screen at `plugins_url`, not the choice again.
	 *
	 * @return array{name: string, count: int, chosen: bool, plugins_url: string}|null
	 */
	public static function two_factor_accounts_elsewhere(): ?array {
		if ( ! function_exists( 'is_plugin_active_for_network' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}

		/*
		 * Every plugin with accounts set up, not the first found: with two,
		 * the screen named one and said "two plugins" while a third asked
		 * for codes too (#3118).
		 */
		$names   = array();
		$count   = 0;
		$network = false;

		foreach ( self::active() as $file => $plugin ) {
			if ( ! in_array( 'two_factor', $plugin['jobs'], true ) ) {
				continue;
			}

			$found = self::two_factor_set_up_count( (string) $file );

			if ( $found > 0 ) {
				$names[] = (string) $plugin['name'];
				$count  += $found;
				$network = $network || ( is_multisite() && is_plugin_active_for_network( (string) $file ) );
			}
		}

		if ( array() === $names ) {
			return null;
		}

		return array(
			'name'        => wp_sprintf( '%l', $names ),
			'names'       => $names,
			'count'       => $count,
			'chosen'      => self::two_factor_handed_over(),
			'plugins_url' => $network ? network_admin_url( 'plugins.php' ) : admin_url( 'plugins.php' ),
		);
	}

	/**
	 * Whether the owner chose BetterShield for two-factor in the Quick
	 * Setup's Coexistence step. A step skipped or never run is no choice.
	 */
	public static function two_factor_handed_over(): bool {
		$state = QuickSetup::state();

		return $state['coexistence_saved'] && 'bettershield' === ( $state['coexistence']['two_factor'] ?? '' );
	}

	/**
	 * What switching each active two-factor plugin off brings over, for the
	 * card to say before it happens, by plugin file.
	 *
	 * A plugin whose secrets can't be brought over, but whose accounts are
	 * known, moves nobody: each account it has set up must set up two-factor
	 * here again. Only a plugin whose accounts can't be read is left out, so
	 * the card says what happens in general (#2847).
	 *
	 * @return array<int, array{file: string, name: string, moving: int, already: int, staying: int, named: string[], passkeys?: int, passkeys_named?: string[]}>
	 */
	public static function two_factor_moves(): array {
		$out = array();

		foreach ( self::active() as $file => $plugin ) {
			if ( ! in_array( 'two_factor', $plugin['jobs'], true ) ) {
				continue;
			}

			if ( \BetterShield\TwoFactor\Import::reads( (string) $file ) ) {
				$preview = \BetterShield\TwoFactor\Import::preview( (string) $file );
			} elseif ( array() !== self::two_factor_record( (string) $file ) ) {
				$preview = self::two_factor_left_behind( (string) $file );
			} else {
				continue;
			}

			$out[] = array(
				'file' => (string) $file,
				'name' => (string) $plugin['name'],
			) + $preview;
		}

		return $out;
	}

	/**
	 * What switching off a plugin whose secrets can't be brought over leaves
	 * behind: every account it has set up, but for those already set up
	 * here, must set up two-factor again. Named as `Import::preview()` names.
	 *
	 * @return array{moving: int, already: int, staying: int, named: string[]}
	 */
	private static function two_factor_left_behind( string $file ): array {
		$ids = self::two_factor_set_up_ids( $file );

		if ( array() !== $ids ) {
			cache_users( $ids );
		}

		$manager = \BetterShield\TwoFactor\Manager::instance();
		$already = 0;
		$staying = 0;
		$named   = array();

		foreach ( $ids as $user_id ) {
			$user = get_userdata( $user_id );

			// A row left behind by an account since deleted.
			if ( ! $user instanceof \WP_User ) {
				continue;
			}

			if ( $manager->enabled( $user_id ) ) {
				++$already;

				continue;
			}

			++$staying;

			if ( count( $named ) < \BetterShield\TwoFactor\Import::NAMED ) {
				$named[] = (string) $user->display_name;
			}
		}

		// Past the accounts walked, the rest are counted as they are, never truncated.
		$total = self::two_factor_set_up_count( $file );

		if ( $total > count( $ids ) ) {
			$staying += $total - count( $ids );
		}

		return array(
			'moving'  => 0,
			'already' => $already,
			'staying' => $staying,
			'named'   => $named,
		);
	}

	/**
	 * The accounts switching off a plugin whose secrets can't be brought
	 * over leaves without two-factor: each it has set up, but for those set
	 * up here already, as `two_factor_left_behind()` names them. Empty for
	 * a plugin whose secrets do come over, which says so itself.
	 *
	 * @return int[]
	 */
	public static function two_factor_left_behind_ids( string $file ): array {
		if ( \BetterShield\TwoFactor\Import::reads( $file ) || array() === self::two_factor_record( $file ) ) {
			return array();
		}

		$ids = self::two_factor_set_up_ids( $file );

		if ( array() !== $ids ) {
			cache_users( $ids );
		}

		$manager = \BetterShield\TwoFactor\Manager::instance();

		return array_values( array_filter( $ids, static fn( int $user_id ): bool => get_userdata( $user_id ) instanceof \WP_User && ! $manager->enabled( $user_id ) ) );
	}

	/** At most this many accounts in a plugin's two-factor roles are walked to name them. */
	private const WALKED = 1000;

	/**
	 * Where each plugin records an account's own two-factor: a user meta
	 * key, or a table of secrets by account.
	 *
	 * @return array{meta?: string|string[], field?: string, on?: string, table?: string}
	 */
	private static function two_factor_record( string $file ): array {
		$records = array(
			'wp-2fa/wp-2fa.php'                                     => array( 'meta' => 'wp_2fa_enabled_methods' ),
			'two-factor/two-factor.php'                             => array( 'meta' => '_two_factor_enabled_providers' ),
			'better-wp-security/better-wp-security.php'             => array( 'meta' => '_two_factor_enabled_providers' ),
			'ithemes-security-pro/ithemes-security-pro.php'         => array( 'meta' => '_two_factor_enabled_providers' ),
			'defender-security/wp-defender.php'                     => array( 'meta' => 'wd_2fa_enabled_providers' ),
			// Turned off, this is kept with a 0.
			'all-in-one-wp-security-and-firewall/wp-security.php'   => array( 'meta' => 'tfa_enable_tfa', 'on' => '1' ),
			'really-simple-ssl/rlrsssl-really-simple-ssl.php'       => array( 'meta' => array( 'rsssl_two_fa_status_totp', 'rsssl_two_fa_status_email' ), 'on' => 'active' ),
			'really-simple-ssl-pro/really-simple-ssl-pro.php'       => array( 'meta' => array( 'rsssl_two_fa_status_totp', 'rsssl_two_fa_status_email' ), 'on' => 'active' ),
			'wordfence/wordfence.php'                               => array( 'table' => 'wfls_2fa_secrets' ),
			'sg-security/sg-security.php'                           => array( 'meta' => 'sg_security_2fa_configured', 'on' => '1' ),
			'wp-hide-security-enhancer/wp-hide.php'                 => array( 'meta' => '_2fa_app_setup_completed', 'on' => 'true' ),
			// Any of its three kinds, each kept only once set up.
			'hide-my-wp/index.php'                                  => array( 'meta' => array( '_hmwp_totp_key', '_hmwp_email_address', '_hmwp_passkeys' ) ),
			'change-wp-admin-login/change-wp-admin-login.php'       => array( 'meta' => 'aio_login_pro__2fa_email_profile_verified', 'on' => '1' ),
			// One array per account; set up once its status says so.
			'miniorange-2-factor-authentication/miniorange_2_factor_settings.php' => array( 'meta' => 'mo2f_user_2fa_data', 'field' => 'mo_2factor_user_registration_status', 'on' => 'MO_2_FACTOR_PLUGIN_SETTINGS' ),
			// Saved for every site at once, so the key carries no prefix.
			'google-authenticator/google-authenticator.php'         => array( 'meta' => 'googleauthenticator_enabled', 'on' => 'enabled' ),
			'wordfence-login-security/wordfence-login-security.php' => array( 'table' => 'wfls_2fa_secrets' ),
			// Nothing kept per account: everyone in the roles it names is
			// asked (role_two_factor()), so each account can still be read.
			'limit-login-attempts-reloaded/limit-login-attempts-reloaded.php' => array( 'roles' => true ),
		);

		return $records[ $file ] ?? array();
	}

	private static function two_factor_set_up( string $file, int $user_id ): bool {
		$record = self::two_factor_record( $file );

		if ( array() !== self::role_two_factor( $file ) ) {
			$user = get_userdata( $user_id );

			if ( $user && array() !== array_intersect( (array) $user->roles, self::role_two_factor( $file ) ) ) {
				return true;
			}
		}

		foreach ( (array) ( $record['meta'] ?? array() ) as $key ) {
			$value = get_user_meta( $user_id, $key, true );

			// A key inside an array the plugin keeps per account.
			if ( isset( $record['field'] ) ) {
				$value = is_array( $value ) ? ( $value[ $record['field'] ] ?? '' ) : '';
			}

			if ( isset( $record['on'] ) ? $record['on'] === (string) $value : ( is_array( $value ) ? array() !== array_filter( $value ) : '' !== trim( (string) $value ) ) ) {
				return true;
			}
		}

		if ( isset( $record['meta'] ) ) {
			return false;
		}

		if ( isset( $record['table'] ) ) {
			/*
			 * Wordfence keeps an account's secret after its two-factor is
			 * switched off, and asks for a code only while that switch is on
			 * and the account's role may use it. A secret it won't ask for is
			 * not two-factor set up there: counted, it let this plugin's gate
			 * stand aside and the password alone sign in.
			 */
			if ( 'wfls_2fa_secrets' === $record['table'] && ( ! self::wfls_two_factor_on() || ! user_can( $user_id, 'wf2fa_activate_2fa_self' ) ) ) {
				return false;
			}

			return self::two_factor_rows( $record['table'], $user_id ) > 0;
		}

		/**
		 * Whether another security plugin has two-factor set up for an
		 * account, where BetterShield does not know where it keeps that.
		 *
		 * @param bool   $set_up  False: not known here.
		 * @param string $file    The other plugin's file.
		 * @param int    $user_id The account.
		 */
		return (bool) apply_filters( 'bettershield_two_factor_set_up_elsewhere', false, $file, $user_id );
	}

	/**
	 * How many accounts have a plugin's two-factor set up, once per plugin
	 * until any account's meta changes: `active()` is read often.
	 */
	private static function enrolled_count( string $file ): int {
		static $counts = array();

		$key = $file . ':' . wp_cache_get_last_changed( 'users' ) . ':' . get_current_blog_id();

		if ( ! isset( $counts[ $key ] ) ) {
			$counts[ $key ] = self::two_factor_set_up_count( $file );

			// Accounts with only a passkey there lose it when it goes off, so
			// it still has two-factor to hand over (#3196).
			if ( 0 === $counts[ $key ] ) {
				$counts[ $key ] = count( \BetterShield\TwoFactor\Import::passkey_only( $file ) );
			}
		}

		return $counts[ $key ];
	}

	/**
	 * Whether a plugin doing two-factor here can't be asked about each
	 * account, so the job can only be read as its own for the whole site.
	 *
	 * @param array<string, string> $saved Job => choice, as last saved.
	 */
	public static function two_factor_unread_elsewhere( array $saved ): bool {
		if ( 'bettershield' === ( $saved['two_factor'] ?? '' ) ) {
			return false;
		}

		foreach ( self::active() as $file => $plugin ) {
			if ( in_array( 'two_factor', $plugin['jobs'], true ) && array() === self::two_factor_record( (string) $file ) ) {
				return true;
			}
		}

		return false;
	}

	private static function two_factor_set_up_count( string $file ): int {
		global $wpdb;

		$record = self::two_factor_record( $file );

		// Every account in the roles it emails codes to, whether or not it set up the app too.
		if ( array() !== self::role_two_factor( $file ) ) {
			$query = new \WP_User_Query(
				array(
					'role__in'    => self::role_two_factor( $file ),
					'fields'      => 'ID',
					'number'      => 1,
					'count_total' => true,
				)
			);

			return (int) $query->get_total();
		}

		if ( isset( $record['meta'] ) ) {
			list( $where, $args ) = self::two_factor_meta_where( $record );

			// phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.NotPrepared, WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare -- a count of accounts another plugin has two-factor set up for; there is no API for it. Only placeholders are built here.
			return (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(DISTINCT user_id) FROM {$wpdb->usermeta} WHERE {$where}", $args ) );
		}

		// Wordfence's secrets only for the accounts it asks for a code (#3117).
		if ( 'wfls_2fa_secrets' === ( $record['table'] ?? '' ) ) {
			return count( self::wfls_asked( self::two_factor_recorded_ids( $file ) ) );
		}

		return isset( $record['table'] ) ? self::two_factor_rows( $record['table'], 0 ) : 0;
	}

	/**
	 * The accounts a plugin has two-factor set up for, read the way
	 * `two_factor_set_up_count()` counts them, lowest ID first.
	 *
	 * @return int[]
	 */
	private static function two_factor_set_up_ids( string $file ): array {
		// Every account in the roles it emails codes to, whether or not it set up the app too.
		if ( array() !== self::role_two_factor( $file ) ) {
			$query = new \WP_User_Query(
				array(
					'role__in'    => self::role_two_factor( $file ),
					'fields'      => 'ID',
					'orderby'     => 'ID',
					'order'       => 'ASC',
					// Walked to name them; past this, the rest are counted, not walked.
					'number'      => self::WALKED,
					'count_total' => false,
				)
			);

			return array_map( 'intval', (array) $query->get_results() );
		}

		if ( 'wfls_2fa_secrets' === ( self::two_factor_record( $file )['table'] ?? '' ) ) {
			return self::wfls_asked( self::two_factor_recorded_ids( $file ) );
		}

		return self::two_factor_recorded_ids( $file );
	}

	/**
	 * The accounts a plugin's own per-account record marks as set up, from
	 * its user meta or its table, lowest ID first. Not the accounts it covers
	 * by role.
	 *
	 * @return int[]
	 */
	private static function two_factor_recorded_ids( string $file ): array {
		global $wpdb;

		$record = self::two_factor_record( $file );
		$ids    = array();

		if ( isset( $record['meta'] ) ) {
			list( $where, $args ) = self::two_factor_meta_where( $record );

			// phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.NotPrepared, WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare -- the accounts another plugin has two-factor set up for; there is no API for it. Only placeholders are built here.
			$ids = $wpdb->get_col( $wpdb->prepare( "SELECT DISTINCT user_id FROM {$wpdb->usermeta} WHERE {$where} ORDER BY user_id", $args ) );
		} elseif ( isset( $record['table'] ) ) {
			$quiet = $wpdb->suppress_errors( true );

			try {
				// phpcs:ignore WordPress.DB.DirectDatabaseQuery -- another plugin's own table, read for the accounts with its two-factor set up; nothing is written.
				$ids = $wpdb->get_col( $wpdb->prepare( 'SELECT DISTINCT user_id FROM %i ORDER BY user_id', $wpdb->base_prefix . $record['table'] ) );
			} finally {
				$wpdb->suppress_errors( $quiet );
			}
		}

		return array_map( 'intval', is_array( $ids ) ? $ids : array() );
	}

	/**
	 * The user meta condition that marks a plugin's two-factor as set up,
	 * and its arguments, for a query of the user meta table.
	 *
	 * @param array{meta: string|string[], field?: string, on?: string} $record Where the plugin records it.
	 * @return array{0: string, 1: array<int, string>}
	 */
	private static function two_factor_meta_where( array $record ): array {
		global $wpdb;

		$keys   = (array) $record['meta'];
		$marks  = implode( ', ', array_fill( 0, count( $keys ), '%s' ) );
		$values = isset( $record['on'] ) ? 'meta_value = %s' : "meta_value NOT IN ('', 'a:0:{}')";
		$args   = array_merge( $keys, isset( $record['on'] ) ? array( $record['on'] ) : array() );

		// Inside a serialized array: the value, quoted as serialize() writes it.
		if ( isset( $record['field'], $record['on'] ) ) {
			$values = 'meta_value LIKE %s';
			$args   = array_merge( $keys, array( '%' . $wpdb->esc_like( '"' . $record['on'] . '"' ) . '%' ) );
		}

		return array( "meta_key IN ({$marks}) AND {$values}", $args );
	}

	/**
	 * Rows in another plugin's table of two-factor secrets, for one account
	 * or, with 0, the accounts in it. The table is the network's, and one
	 * that is not there answers 0 rather than an error in the log.
	 */
	private static function two_factor_rows( string $table, int $user_id ): int {
		global $wpdb;

		$quiet = $wpdb->suppress_errors( true );

		try {
			// phpcs:disable WordPress.DB.DirectDatabaseQuery -- another plugin's own table, read for whether an account has its two-factor set up; nothing is written.
			$count = 0 === $user_id
				? $wpdb->get_var( $wpdb->prepare( 'SELECT COUNT(DISTINCT user_id) FROM %i', $wpdb->base_prefix . $table ) )
				: $wpdb->get_var( $wpdb->prepare( 'SELECT COUNT(*) FROM %i WHERE user_id = %d', $wpdb->base_prefix . $table, $user_id ) );
			// phpcs:enable WordPress.DB.DirectDatabaseQuery
		} finally {
			$wpdb->suppress_errors( $quiet );
		}

		return (int) $count;
	}
}
