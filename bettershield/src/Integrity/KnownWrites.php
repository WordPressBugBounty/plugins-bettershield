<?php
/**
 * Files a well-known plugin writes where WordPress runs them.
 *
 * A page cache writes `advanced-cache.php` and a line or two of wp-config.php,
 * an object cache writes `object-cache.php`, and each does it on activation
 * and on many settings changes. Read as tampering, every one was a Critical
 * email. The names alone explain nothing, because those are the names a
 * backdoor would use, so what is checked is the contents:
 *
 * - A file identical to the copy its active owner ships is Medium.
 * - A generated file that only carries its owner's marker is High: the plugin
 *   is there, and a marker can be copied.
 * - wp-config.php differing only by the cache lines these plugins add is
 *   Medium. Those lines load the drop-in, which is judged on its own.
 * - .htaccess differing only inside a block an active cache plugin writes
 *   under its own marker is Medium, unless the block holds a line that runs
 *   or changes PHP or sends visitors to another host.
 * - While BlogVault or MalCare is active, its firewall's lines are Medium:
 *   the wp-config.php line that includes its firewall file from the install
 *   root, and its .htaccess and root .user.ini blocks, when every line in
 *   them only denies access or prepends that same file. The file itself is
 *   judged on its own, since its contents come from the service.
 * - A guard file a plugin writes into its own folder after install (a
 *   placeholder index, a deny-all .htaccess) is Medium when its bytes are
 *   exactly the ones that plugin writes there.
 * - Anything else keeps its grade.
 *
 * There is no filter here, because code planted on a site can reach those.
 *
 * @package BetterShield
 */

declare( strict_types=1 );

namespace BetterShield\Integrity;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class KnownWrites {

	/** The hash of wp-config.php without its cache lines, as last recorded. Never its contents. */
	public const CONFIG_OPTION = 'bettershield_integrity_config_shape';

	/** The hash of .htaccess without the blocks known plugins write, as last recorded. Never its contents. */
	public const HTACCESS_OPTION = 'bettershield_integrity_htaccess_shape';

	/** The hash of the root .user.ini without the firewall block a known plugin writes, as last recorded. Never its contents. */
	public const USER_INI_OPTION = 'bettershield_integrity_user_ini_shape';

	/** The name the root .htaccess is watched under. */
	private const HTACCESS = '.htaccess';

	/** The name the root .user.ini is watched under. */
	private const USER_INI = '.user.ini';

	/** The plugins whose firewall writes the lines below: BlogVault and MalCare share its code. */
	private const FIREWALL_OWNERS = array( 'blogvault-real-time-backup/blogvault.php', 'malcare-security/malcare.php' );

	/** The files at the install root the firewall's wp-config.php line includes. */
	private const FIREWALL_FILES = array( 'malcare-waf.php', 'bv-preload.php' );

	/**
	 * Owner's main file => the `# BEGIN` markers of the .htaccess blocks it
	 * writes, as patterns over the whole marker.
	 */
	private const BLOCKS = array(
		'xspeed/xspeed.php'                          => '~^xSpeed (?:Static Cache|GZIP|Browser Cache|CDN)$~',
		'litespeed-cache/litespeed-cache.php'        => '~^(?:NON_)?LSCACHE$~',
		'w3-total-cache/w3-total-cache.php'          => '~^W3TC [A-Za-z0-9 ]+$~',
		'wp-super-cache/wp-cache.php'                => '~^WPSuperCache$~',
		'wp-fastest-cache/wpFastestCache.php'        => '~^(?:Gzip|LBC|WEBP)?WpFastestCache$~',
		'wp-optimize/wp-optimize.php'                => '~^WP-Optimize [A-Za-z ]+$~',
		'breeze/breeze.php'                          => '~^(?:GzipofBreezeWPCache|[A-Za-z ]+ by Breeze|BreezeWPCache[A-Za-z]*)$~',
		'sg-cachepress/sg-cachepress.php'            => '~^[A-Za-z ]+ by SG-Optimizer$~',
		'hummingbird-performance/wp-hummingbird.php' => '~^WP-HUMMINGBIRD-[A-Z_-]+$~',
	);

	/**
	 * A line that keeps a known block from being explained: anything that
	 * runs PHP or changes how it runs (removing its handler serves the source
	 * as text), and anything that sends a request to an address it names.
	 */
	private const UNSAFE_LINE = '~^\s*(?:php_(?:admin_)?(?:value|flag)\b|(?:AddHandler|SetHandler|RemoveHandler|RemoveType|Action|ForceType|ScriptAlias|Include(?:Optional)?|LoadModule|SetEnv\s+PHPRC)\b|Options\b.*\bExecCGI\b|AddType\b.*(?:php|phtml|phar|x-httpd)|.*\b(?:auto_prepend_file|auto_append_file)\b)~i';

	/** A directive that sends a visitor somewhere, read for the address it names. */
	private const REDIRECT_LINE = '~^\s*(?:RewriteRule|Redirect(?:Match|Permanent|Temp)?|ErrorDocument)\b~i';

	/** The most of wp-config.php read to judge its cache lines. Far above any real one. */
	private const CONFIG_MAX_BYTES = 1048576;

	/** A row whose change is explained, held in the column that marks an unconfirmed update. */
	public const EXPLAINED = 2;

	/** File => owner's main file => the copy it ships, from the plugins directory. */
	private const SHIPPED = array(
		'advanced-cache.php'      => array(
			'wp-super-cache/wp-cache.php'       => 'wp-super-cache/advanced-cache.php',
			'w3-total-cache/w3-total-cache.php' => 'w3-total-cache/wp-content/advanced-cache.php',
		),
		'object-cache.php'        => array(
			'redis-cache/redis-cache.php'                 => 'redis-cache/includes/object-cache.php',
			'sqlite-object-cache/sqlite-object-cache.php' => 'sqlite-object-cache/assets/drop-in/object-cache.php',
			'litespeed-cache/litespeed-cache.php'         => 'litespeed-cache/lib/object-cache.php',
			'w3-total-cache/w3-total-cache.php'           => 'w3-total-cache/wp-content/object-cache.php',
			'xspeed/xspeed.php'                           => 'xspeed/includes/object-cache.php',
		),
		'elementor-safe-mode.php' => array(
			'elementor/elementor.php' => 'elementor/modules/safe-mode/mu-plugin/elementor-safe-mode.php',
		),
	);

	/**
	 * Plugin folder => path inside it => the SHA-256 of the guard file the
	 * plugin writes there, with line endings read as "\n".
	 *
	 * These are written after install, so no release lists them. Only the
	 * exact bytes count: the same name with one byte more is graded like any
	 * other file added to a plugin.
	 */
	private const GUARDS = array(
		'all-in-one-wp-migration' => array(
			// "Kangaroos cannot jump here": plain text, no PHP.
			'storage/index.php'  => 'c02d136d9137e51259a1176a978513a24e5b8247583d767b69633f69962edded',
			'storage/index.html' => 'c02d136d9137e51259a1176a978513a24e5b8247583d767b69633f69962edded',
			// Denies every request but its log.
			'storage/.htaccess'  => '14b85c5225f763763c6cc79bc85d64eb3a3f5489481de3af5f858e1c47226333',
			'storage/web.config' => 'dc66b848c9a70b2ba7d36b6d83058f916a6380887109175b08283fb57b386b23',
		),
	);

	/** The most of a guard file read. Far above any listed. */
	private const GUARD_MAX_BYTES = 4096;

	/** File => owner's main file => what the file it generates always says. */
	private const MARKED = array(
		'advanced-cache.php' => array(
			'wp-rocket/wp-rocket.php' => 'WP_ROCKET_ADVANCED_CACHE',
			'xspeed/xspeed.php'       => 'XSPEED_DROPIN',
		),
		'0-worker.php'       => array(
			'worker/init.php' => 'ManageWP - Worker Loader',
		),
	);

	/**
	 * What a change to one file comes to: self::EXPLAINED, 1 for quieter, or
	 * 0 for nothing known about it.
	 *
	 * @param array<string, mixed> $target
	 */
	public static function standing( array $target, string $relative, string $change_type ): int {
		if ( ! in_array( $change_type, array( 'added', 'modified' ), true ) ) {
			return 0;
		}

		$context = (string) $target['context'];
		$file    = (string) $target['root'] . '/' . $relative;

		if ( Unpublished::CONTEXT_CONFIG === $context ) {
			$slug = (string) $target['slug'];

			if ( ! self::keeps_shape( $slug ) ) {
				return 0;
			}

			return self::only_known_lines_changed( $file ) && self::firewall_lines_settled( $file ) ? self::EXPLAINED : 0;
		}

		if ( Manifest::CONTEXT_PLUGIN === $context ) {
			return 'added' === $change_type && self::is_own_guard( (string) $target['slug'], $relative, $file ) ? self::EXPLAINED : 0;
		}

		if ( ! in_array( $context, array( Unpublished::CONTEXT_DROPIN, Unpublished::CONTEXT_MUPLUGIN ), true ) ) {
			return 0;
		}

		$hash = Manifest::hash_file( $file, 'sha256' );

		foreach ( self::SHIPPED[ $relative ] ?? array() as $owner => $copy ) {
			$shipped = self::active( $owner ) ? Manifest::hash_file( WP_PLUGIN_DIR . '/' . $copy, 'sha256' ) : null;

			if ( null !== $hash && null !== $shipped && hash_equals( $shipped, $hash ) ) {
				return self::EXPLAINED;
			}
		}

		foreach ( self::MARKED[ $relative ] ?? array() as $owner => $marker ) {
			// phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- a local file, the first few kilobytes.
			if ( self::active( $owner ) && str_contains( (string) \BetterShield\Support\Quiet::run( static fn() => file_get_contents( $file, false, null, 0, 8192 ) ), $marker ) ) {
				return 1;
			}
		}

		return 0;
	}

	/**
	 * Whether a change standing() explains is, byte for byte, what a known
	 * plugin writes: its shipped copy of a drop-in, or its guard file. A
	 * configuration file whose only changed lines are a known plugin's is
	 * explained without this, since its other bytes are the owner's, so it is
	 * never credited to that plugin by content.
	 *
	 * @param array<string, mixed> $target
	 */
	public static function matched( array $target, string $relative, string $change_type ): bool {
		$context = (string) ( $target['context'] ?? '' );

		if ( Unpublished::CONTEXT_CONFIG === $context || ! in_array( $change_type, array( 'added', 'modified' ), true ) ) {
			return false;
		}

		return self::EXPLAINED === self::standing( $target, $relative, $change_type );
	}

	/**
	 * Hold what a watched configuration file comes to without what known
	 * plugins write in it, at the end of a pass, unless a change to it is
	 * still open that nothing explains.
	 *
	 * @param string $file The file on disk.
	 * @param string $path The path its change rows are kept under.
	 */
	public static function remember_config_if_settled( string $file, string $path ): void {
		global $wpdb;

		// While a change to the file nothing explains is still open, the shape
		// stays at what the baseline took in. Moving it then would let the next
		// cache-line edit pass the unexplained change off as explained.
		$open = (int) $wpdb->get_var(
			$wpdb->prepare(
				"SELECT COUNT(*) FROM %i WHERE site_id = 0 AND path_hash = %s AND status IN ('new','acknowledged','suppressed') AND COALESCE( unconfirmed_update, 0 ) <> %d",
				\BetterShield\Database\Schema::table( 'integrity_changes' ),
				hash( 'sha256', $path ),
				self::EXPLAINED
			)
		); // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- one indexed count on the plugin's own table, at the end of a pass.

		if ( 0 === $open ) {
			self::remember_config( $file );
		}
	}

	/**
	 * Hold what wp-config.php or .htaccess comes to without what known
	 * plugins write in it, for the next change to be held against.
	 */
	public static function remember_config( string $file ): void {
		$option = self::option_for( $file );
		$shape  = self::shape_of( $file );

		if ( null !== $shape && get_option( $option ) !== $shape ) {
			update_option( $option, $shape, false );
		}
	}

	/** Whether a configuration file has one of the shapes kept here. */
	public static function keeps_shape( string $slug ): bool {
		return in_array( $slug, array( Unpublished::SLUG_WP_CONFIG, self::HTACCESS, self::USER_INI ), true );
	}

	private static function only_known_lines_changed( string $file ): bool {
		$known = get_option( self::option_for( $file ) );
		$now   = self::shape_of( $file );

		return is_string( $known ) && null !== $now && hash_equals( $known, $now );
	}

	private static function option_for( string $file ): string {
		$name = basename( $file );

		if ( self::USER_INI === $name ) {
			return self::USER_INI_OPTION;
		}

		return self::HTACCESS === $name ? self::HTACCESS_OPTION : self::CONFIG_OPTION;
	}

	private static function shape_of( string $file ): ?string {
		$name = basename( $file );

		if ( self::USER_INI === $name ) {
			return self::user_ini_shape( $file );
		}

		return self::HTACCESS === $name ? self::htaccess_shape( $file ) : self::config_shape( $file );
	}

	/**
	 * The file's hash without the blocks an active, known plugin writes under
	 * its own marker. A block comes out only whole, between its own BEGIN and
	 * END, and only when no line in it runs or changes PHP or sends visitors
	 * to another host; anything else stays in, so a change to it is still a
	 * change. Blank lines are left out, as the markers' own spacing varies.
	 */
	private static function htaccess_shape( string $file ): ?string {
		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- the site's own server rules, hashed and never kept.
		$contents = is_file( $file ) ? \BetterShield\Support\Quiet::run( static fn() => file_get_contents( $file, false, null, 0, self::CONFIG_MAX_BYTES + 1 ) ) : false;

		if ( ! is_string( $contents ) || strlen( $contents ) > self::CONFIG_MAX_BYTES ) {
			return null;
		}

		// Apache ends a line at a line feed only. A carriage return without
		// one splits a line here that Apache reads whole, so a closing tag
		// counted here could be one Apache never reads: no block comes out.
		if ( 1 === preg_match( '~\r(?!\n)~', $contents ) ) {
			return hash( 'sha256', str_replace( "\r\n", "\n", $contents ) );
		}

		$lines    = preg_split( '~\r\n|\n~', $contents );
		$kept     = array();
		$block    = null;
		$firewall = self::firewall_active();

		foreach ( (array) $lines as $line ) {
			$line = (string) $line;

			if ( null === $block ) {
				if ( preg_match( '~^\s*# BEGIN (.+?)\s*$~', $line, $begin ) && self::known_marker( $begin[1] ) ) {
					$block = array(
						'end'      => '~^\s*# END ' . preg_quote( $begin[1], '~' ) . '\s*$~',
						'firewall' => false,
						'lines'    => array( $line ),
					);
				} elseif ( $firewall && preg_match( '~^\s*# MalCare WAF\s*$~i', $line ) ) {
					$block = array(
						'end'      => '~^\s*# END MalCare WAF\s*$~i',
						'firewall' => true,
						'lines'    => array( $line ),
					);
				} elseif ( '' !== trim( $line ) ) {
					$kept[] = rtrim( $line );
				}

				continue;
			}

			$block['lines'][] = $line;

			if ( preg_match( $block['end'], $line ) ) {
				if ( ! ( $block['firewall'] ? self::firewall_block_is_safe( $block['lines'], 'htaccess' ) : self::block_is_safe( $block['lines'] ) ) ) {
					foreach ( $block['lines'] as $held ) {
						if ( '' !== trim( $held ) ) {
							$kept[] = rtrim( $held );
						}
					}
				}

				$block = null;
			} elseif ( preg_match( '~^\s*# (?:BEGIN |MalCare WAF\s*$)~i', $line ) ) {
				// Another block opened inside this one: not a block a plugin wrote.
				foreach ( $block['lines'] as $held ) {
					if ( '' !== trim( $held ) ) {
						$kept[] = rtrim( $held );
					}
				}

				$block = null;
			}
		}

		// A block never closed is not one either.
		foreach ( null === $block ? array() : $block['lines'] as $held ) {
			if ( '' !== trim( $held ) ) {
				$kept[] = rtrim( $held );
			}
		}

		return hash( 'sha256', implode( "\n", $kept ) );
	}

	/** Whether an active plugin writes a block under this marker. */
	private static function known_marker( string $marker ): bool {
		foreach ( self::BLOCKS as $owner => $pattern ) {
			if ( preg_match( $pattern, $marker ) && self::active( $owner ) ) {
				return true;
			}
		}

		return false;
	}

	/**
	 * Whether a configuration file's firewall lines may count as known: true
	 * when it names no firewall file, or when every firewall file it names is
	 * settled. The file the line loads runs before every request, and as a
	 * file at the root it is graded below the email; a fresh one, or one
	 * changed since, leaves the line that loads it as loud as any other
	 * change, so a file planted under the firewall's name is not passed over
	 * twice.
	 *
	 * Settled means only this: the file is there, its latest change was
	 * accepted by the owner (stored as suppressed), and its bytes are still
	 * the ones accepted, compared in the row's own algorithm (MD5 for a file
	 * at the root, as core publishes its checksums). Anything else is not: no row yet (a configuration-
	 * only run meets the line before the install root is walked), a row
	 * waiting or in quarantine, one put back or replaced (the file is no
	 * longer what was judged), bytes changed since, or no file at all (the
	 * line would load whatever is planted there next). An open row is only
	 * ever lowered afterwards, so the line is judged loud until then.
	 */
	private static function firewall_lines_settled( string $file ): bool {
		if ( ! self::firewall_active() ) {
			return true;
		}

		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- the site's own configuration, read to look at, never kept.
		$contents = (string) \BetterShield\Support\Quiet::run( static fn() => file_get_contents( $file, false, null, 0, self::CONFIG_MAX_BYTES + 1 ) );
		$named    = array_filter( self::FIREWALL_FILES, static fn( string $name ): bool => str_contains( $contents, self::firewall_root() . '/' . $name ) );

		if ( array() === $named ) {
			return true;
		}

		global $wpdb;

		foreach ( $named as $name ) {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- the latest row for one path, read during a run.
			$latest = $wpdb->get_row(
				$wpdb->prepare(
					'SELECT status, algo, hash_after FROM %i WHERE site_id = 0 AND path_hash = %s ORDER BY id DESC LIMIT 1',
					\BetterShield\Database\Schema::table( 'integrity_changes' ),
					hash( 'sha256', $name )
				)
			);

			if ( ! is_object( $latest ) || 'suppressed' !== (string) $latest->status ) {
				return false;
			}

			// In the row's own algorithm: a file at the root is hashed as core publishes its checksums.
			$now = Manifest::hash_file( self::firewall_root() . '/' . $name, (string) $latest->algo );

			if ( null === $now || ! hash_equals( (string) $latest->hash_after, $now ) ) {
				return false;
			}
		}

		return true;
	}

	/** Whether the plugin whose firewall writes the lines below is active. */
	private static function firewall_active(): bool {
		foreach ( self::FIREWALL_OWNERS as $owner ) {
			if ( self::active( $owner ) ) {
				return true;
			}
		}

		return false;
	}

	/** The install root as the firewall writes it, without a trailing separator. */
	private static function firewall_root(): string {
		return rtrim( ABSPATH, '/\\' );
	}

	/**
	 * Whether every line of the firewall's .htaccess or .user.ini block only
	 * denies access or prepends its firewall file from the install root.
	 * Comments and blank lines aside, any other line keeps the block in, so
	 * a change to it is still a change.
	 *
	 * In .htaccess every section the block opens is closed inside it, in
	 * order, and a deny line stands only inside `<Files ".user.ini">`: an
	 * unpaired tag could wrap the owner's own rules between two blocks, and a
	 * deny at the top level takes the whole site down. No line may end in a
	 * backslash: Apache joins it to the next line, a comment included, so a
	 * closing tag counted here would be one Apache never reads.
	 *
	 * @param array<int, string> $lines The block, its markers included.
	 * @param string             $kind  `htaccess` or `user_ini`.
	 */
	private static function firewall_block_is_safe( array $lines, string $kind ): bool {
		$file    = preg_quote( self::firewall_root() . '/' . self::FIREWALL_FILES[0], '~' );
		$prepend = 'htaccess' === $kind
			? '~^\s*php_value\s+auto_prepend_file\s+([\'"]?)' . $file . '\1\s*$~'
			: '~^\s*auto_prepend_file\s*=\s*([\'"]?)' . $file . '\1\s*$~';
		$deny    = '~^\s*(?:</?IfModule\b[^>]*>|<Files\s+"?\.user\.ini"?\s*>|</Files>|Require\s+all\s+denied|Order\s+deny,\s*allow|Deny\s+from\s+all)\s*$~i';
		$comment = 'htaccess' === $kind ? '~^\s*#~' : '~^\s*;~';

		$open = array();

		foreach ( $lines as $line ) {
			if ( str_ends_with( rtrim( $line ), '\\' ) ) {
				return false;
			}

			if ( '' === trim( $line ) || preg_match( $comment, $line ) || preg_match( $prepend, $line ) ) {
				continue;
			}

			if ( 'htaccess' !== $kind || ! preg_match( $deny, $line ) ) {
				return false;
			}

			if ( preg_match( '~^\s*<(IfModule|Files)\b~i', $line, $tag ) ) {
				$open[] = strtolower( $tag[1] );
			} elseif ( preg_match( '~^\s*</(IfModule|Files)\s*>~i', $line, $tag ) ) {
				if ( array_pop( $open ) !== strtolower( $tag[1] ) ) {
					return false;
				}
			} elseif ( ! in_array( 'files', $open, true ) ) {
				return false;
			}
		}

		return array() === $open;
	}

	/**
	 * The root .user.ini's hash without the firewall block a known plugin
	 * writes, taken out only whole and only while that plugin is active, as
	 * the .htaccess blocks are. Blank lines are left out.
	 */
	private static function user_ini_shape( string $file ): ?string {
		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- the site's own PHP settings, hashed and never kept.
		$contents = is_file( $file ) ? \BetterShield\Support\Quiet::run( static fn() => file_get_contents( $file, false, null, 0, self::CONFIG_MAX_BYTES + 1 ) ) : false;

		if ( ! is_string( $contents ) || strlen( $contents ) > self::CONFIG_MAX_BYTES ) {
			return null;
		}

		$kept     = array();
		$block    = null;
		$firewall = self::firewall_active();

		foreach ( (array) preg_split( '~\r\n|\r|\n~', $contents ) as $line ) {
			$line = (string) $line;

			if ( null === $block ) {
				if ( $firewall && preg_match( '~^\s*; MalCare WAF\s*$~i', $line ) ) {
					$block = array( $line );
				} elseif ( '' !== trim( $line ) ) {
					$kept[] = rtrim( $line );
				}

				continue;
			}

			$block[] = $line;

			if ( preg_match( '~^\s*; END MalCare WAF\s*$~i', $line ) ) {
				if ( ! self::firewall_block_is_safe( $block, 'user_ini' ) ) {
					$kept = array_merge( $kept, array_map( 'rtrim', array_filter( $block, static fn( string $held ): bool => '' !== trim( $held ) ) ) );
				}

				$block = null;
			}
		}

		// A block never closed is not one.
		foreach ( null === $block ? array() : $block as $held ) {
			if ( '' !== trim( $held ) ) {
				$kept[] = rtrim( $held );
			}
		}

		return hash( 'sha256', implode( "\n", $kept ) );
	}

	/**
	 * Whether every line of a block is one a cache plugin's rules are made
	 * of: no PHP handling, and no redirect to a host other than this site's.
	 *
	 * @param array<int, string> $lines The block, its markers included.
	 */
	private static function block_is_safe( array $lines ): bool {
		$hosts = array_filter(
			array(
				strtolower( (string) wp_parse_url( home_url(), PHP_URL_HOST ) ),
				strtolower( (string) wp_parse_url( site_url(), PHP_URL_HOST ) ),
			)
		);

		foreach ( $lines as $line ) {
			if ( preg_match( '~^\s*#~', $line ) ) {
				continue;
			}

			if ( preg_match( self::UNSAFE_LINE, $line ) ) {
				return false;
			}

			if ( ! preg_match( self::REDIRECT_LINE, $line ) ) {
				continue;
			}

			// A proxied request goes wherever the rule says, whatever the host.
			if ( preg_match( '~\[[^\]]*\bP\b[^\]]*\]~i', $line ) ) {
				return false;
			}

			if ( preg_match_all( '~(?:[a-z][a-z0-9+.-]*:|(?<![^\s"\'=]))//([^/\s"\'?#\]]*)~i', $line, $urls ) ) {
				foreach ( $urls[1] as $authority ) {
					$host = strtolower( (string) preg_replace( '~^[^@]*@|:\d+$~', '', $authority ) );

					// The request's own host, as a variable, is this site.
					if ( '%{http_host}' === $host || '%{server_name}' === $host ) {
						continue;
					}

					if ( ! in_array( $host, $hosts, true ) ) {
						return false;
					}
				}
			}
		}

		return true;
	}

	/**
	 * The file's hash without the lines a cache plugin adds. Only these exact
	 * forms come out, with a plain value, so nothing that runs can hide in one.
	 * A trailing comment may not hold `?>`: that ends a `//` comment, and what
	 * follows it runs. A backslash in the value is read with the character
	 * after it, as PHP reads it, so an escaped quote never ends the value
	 * early and lets code pass as the comment.
	 */
	private static function config_shape( string $file ): ?string {
		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- the site's own configuration, hashed and never kept.
		$contents = is_file( $file ) ? \BetterShield\Support\Quiet::run( static fn() => file_get_contents( $file, false, null, 0, self::CONFIG_MAX_BYTES + 1 ) ) : false;

		// Too big to judge is never "only cache lines": it stays critical.
		if ( ! is_string( $contents ) || strlen( $contents ) > self::CONFIG_MAX_BYTES ) {
			return null;
		}

		$line = '~^[ \t]*(?:/\*\* Enable W3 Total Cache \*\*?/|define\s*\(\s*(?:[\'"]WP_CACHE[\'"]\s*,\s*(?:true|false|1|0)|[\'"]WPCACHEHOME[\'"]\s*,\s*(?:\'(?:[^\'\\\\\r\n]|\\\\[^\r\n])*\'|"(?:[^"$\\\\\r\n]|\\\\[^\r\n])*"))\s*\)\s*;[ \t]*(?://(?:(?!\?>)[^\r\n])*)?)[ \t]*\r?$\n?~mi';
		$patterns = array( $line );

		// xSpeed writes its object cache connection into wp-config.php as one
		// block of its own constants. The block comes out only whole, only
		// while xSpeed is active, and only when every line in it defines an
		// XSPEED_OC_ constant to a plain value: any other line keeps it in,
		// so a change to it is still a change.
		if ( self::active( 'xspeed/xspeed.php' ) ) {
			$patterns[] = '~^/\* BEGIN xSpeed Object Cache \*/[ \t]*\r?\n(?:[ \t]*define\( \'XSPEED_OC_[A-Z_]+\', (?:\'(?:[^\'\\\\\r\n]|\\\\[^\r\n])*\'|-?\d+|true|false) \);[ \t]*\r?\n)+/\* END xSpeed Object Cache \*/[ \t]*\r?$\n?~m';
		}

		// BlogVault and MalCare include their firewall file from the install
		// root with one exact line, on a line of its own or straight after
		// the opening tag. Only that line, naming that file, comes out: the
		// file is judged on its own.
		if ( self::firewall_active() ) {
			foreach ( self::FIREWALL_FILES as $name ) {
				$include  = preg_quote( "@include '" . self::firewall_root() . '/' . $name . "';", '~' );
				$contents = (string) preg_replace( '~\A<\?php[ \t]+' . $include . '[ \t]*~', '<?php', $contents );
				$patterns[] = '~^[ \t]*' . $include . '[ \t]*\r?$\n?~m';
			}
		}

		$patterns[] = '~^[ \t]*\r?\n~m';
		$kept       = preg_replace( $patterns, '', $contents );

		return is_string( $kept ) ? hash( 'sha256', $kept ) : null;
	}

	/** Whether a file added to a plugin is, byte for byte, the guard that plugin writes at that path. */
	private static function is_own_guard( string $slug, string $relative, string $file ): bool {
		$expected = self::GUARDS[ $slug ][ $relative ] ?? null;

		if ( null === $expected || ! is_file( $file ) ) {
			return false;
		}

		// Read one byte past the cap: a longer file is not the guard.
		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- a local file of a few hundred bytes, hashed and never kept.
		$contents = \BetterShield\Support\Quiet::run( static fn() => file_get_contents( $file, false, null, 0, self::GUARD_MAX_BYTES + 1 ) );

		if ( ! is_string( $contents ) || strlen( $contents ) > self::GUARD_MAX_BYTES ) {
			return false;
		}

		return hash_equals( $expected, hash( 'sha256', str_replace( "\r\n", "\n", $contents ) ) );
	}

	private static function active( string $file ): bool {
		if ( ! function_exists( 'is_plugin_active' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}

		return is_plugin_active( $file );
	}
}
