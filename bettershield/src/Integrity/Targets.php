<?php
/**
 * What there is to check, and where it lives.
 *
 * One target is one thing with a publisher: WordPress itself, or a plugin
 * installed from the WordPress.org directory. A target names the directory its
 * files are under and the manifest that says what they should be.
 *
 * **Uploads are not a target and cannot become one.** Nothing published them,
 * so there is nothing to compare them against, and walking them is how a file
 * integrity check turns into an hour of hashing somebody's photo library. The
 * exclusion is structural rather than a setting: this class only ever returns
 * core and plugin directories.
 *
 * @package BetterShield
 */

declare( strict_types=1 );

namespace BetterShield\Integrity;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class Targets {

	/**
	 * How many files one target's walk enumerates.
	 *
	 * Bounded rather than unbounded: a site with a runaway directory under a
	 * plugin folder must not turn this into an out-of-memory error.
	 */
	public const DEFAULT_WALK_LIMIT = 20000;

	/**
	 * Directories a walk does not enter by name alone, whatever the target.
	 *
	 * Build output, dependency trees and version-control metadata: tens of
	 * thousands of files that nobody edits by hand. They cost twice over — the
	 * cap is spent on them before the walk reaches the code it was looking
	 * for, and every one of them is reported as a file nobody published.
	 *
	 * The name alone does not decide, though, because publishers ship them: a
	 * directory plugin's `vendor` is code it loads like any other, and core
	 * ships one under `wp-includes`. So a folder by one of these names is
	 * walked where its publisher ships files under it, and anywhere inside a
	 * directory WordPress itself owns, where nothing belongs that core did not
	 * ship. Anywhere else it is set aside and named once, with how many files
	 * it holds, rather than walked file by file: a folder with a familiar name
	 * was the one place a dropped file was never looked for. See `walk()`.
	 */
	public const SKIP_ANYWHERE = array( 'node_modules', '.git', '.svn', '.hg', 'vendor', 'bower_components', '.idea', '.vscode' );

	/** The directories at a WordPress root that core alone fills. */
	private const CORE_OWNED = array( 'wp-admin', 'wp-includes' );

	/**
	 * How many files a set-aside folder is counted up to. Past it the count is
	 * a floor, which is all the report has to say.
	 */
	public const SET_ASIDE_COUNT_MAX = 1000;

	/**
	 * Everything worth checking on this site, core first.
	 *
	 * @return array<int, array{context: string, slug: string, version: string, root: string, prefix: string}>
	 */
	public static function all(): array {
		$targets = array(
			array(
				'context' => Manifest::CONTEXT_CORE,
				'slug'    => '',
				'version' => self::core_version(),
				// Core's manifest paths are relative to the WordPress root.
				'root'    => untrailingslashit( ABSPATH ),
				'prefix'  => '',
			),
		);

		foreach ( self::installed_plugins() as $slug => $plugin ) {
			$targets[] = array(
				'context' => Manifest::CONTEXT_PLUGIN,
				'slug'    => $slug,
				// Carried alongside the slug rather than looked up again by
				// whoever reports on this target: the report naming what could
				// not be checked runs from a saved result, long after the
				// plugin list that knows the name was read.
				'name'    => $plugin['name'],
				'version' => $plugin['version'],
				'root'    => untrailingslashit( WP_PLUGIN_DIR ) . '/' . $slug,
				// A plugin's manifest paths are relative to its own folder, so
				// the recorded path carries the folder to stay unambiguous
				// across the whole site.
				'prefix'  => 'wp-content/plugins/' . $slug . '/',
			);
		}

		/*
		 * And the three locations nobody publishes a checksum for. They are
		 * compared against a baseline rather than a manifest — a weaker claim,
		 * and the only one available for the places persistence actually
		 * hides.
		 */
		foreach ( Unpublished::all() as $unpublished ) {
			$targets[] = $unpublished;
		}

		/**
		 * Filters what the integrity check looks at.
		 *
		 * Uploads are absent by construction rather than by omission, and a
		 * filter that added them would be adding an hour of hashing to a daily
		 * job for files nobody published. Present so a test can stand a fixture
		 * in for a real target, and so a host with an unusual layout can
		 * correct one.
		 *
		 * @param array<int, array{context: string, slug: string, version: string, root: string, prefix: string, name?: string}> $targets
		 */
		return (array) apply_filters( 'bettershield_integrity_targets', $targets );
	}

	/**
	 * The version of a target installed now, or '' where this cannot say: a
	 * location nobody publishes, or a target a filter stood in for a plugin
	 * that is not installed.
	 *
	 * Asked again rather than taken from a saved run, because a plugin can be
	 * updated between two ticks of one, and so can core.
	 *
	 * @param array{context?: string, slug?: string} $target
	 */
	public static function installed_version( array $target ): string {
		$context = (string) ( $target['context'] ?? '' );

		if ( Manifest::CONTEXT_CORE === $context ) {
			return self::core_version();
		}

		if ( Manifest::CONTEXT_PLUGIN === $context ) {
			return (string) ( self::installed_plugins()[ (string) ( $target['slug'] ?? '' ) ]['version'] ?? '' );
		}

		return '';
	}

	/**
	 * The WordPress version installed on disk now, read from core's own
	 * version file.
	 *
	 * Not the `$wp_version` global: WordPress updates itself inside its
	 * scheduled update check, and leaves the global at the version being left
	 * for the rest of that process. A file check run later in the same
	 * process compared the new files with the old version's list, and every
	 * file the release changed read as tampering (#3260). The global answers
	 * only where the file can't be read.
	 */
	public static function core_version(): string {
		$file   = ABSPATH . WPINC . '/version.php';
		$source = is_readable( $file ) ? (string) \BetterShield\Support\Quiet::run( static fn() => file_get_contents( $file, false, null, 0, 16384 ) ) : ''; // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- core's version file, read as text so no cached copy of it answers.

		if ( 1 === preg_match( '/^\$wp_version\s*=\s*[\'"]([^\'"]+)[\'"]\s*;/m', $source, $match ) ) {
			return $match[1];
		}

		global $wp_version;

		return (string) $wp_version;
	}

	/**
	 * Installed plugins that live in a folder, by slug.
	 *
	 * Single-file plugins are not among them: the directory publishes
	 * checksums per folder, and a plugin that is one file has no manifest to
	 * be compared against. It is held to a baseline instead, as a plugin the
	 * directory does not list — see `Unpublished::single_file_plugins()`.
	 *
	 * @return array<string, array{version: string, name: string, file: string}>
	 */
	public static function installed_plugins(): array {
		if ( ! function_exists( 'get_plugins' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}

		$out = array();

		foreach ( get_plugins() as $file => $data ) {
			$file = (string) $file;

			if ( false === strpos( $file, '/' ) ) {
				continue; // A single-file plugin has no folder to compare.
			}

			// The real folder: lowercased or with its dots stripped, the name
			// points at a folder that isn't there, which reads as deleted.
			$slug = self::folder_name( (string) strtok( $file, '/' ) );

			if ( '' === $slug || isset( $out[ $slug ] ) ) {
				continue;
			}

			$out[ $slug ] = array(
				'version' => (string) ( $data['Version'] ?? '' ),
				'name'    => wp_strip_all_tags( (string) ( $data['Name'] ?? $slug ) ),
				'file'    => $file,
			);
		}

		return $out;
	}

	/**
	 * A plugin's folder as it is on disk, or empty for a name that isn't one
	 * folder directly under the plugins folder.
	 */
	public static function folder_name( string $name ): string {
		return Manifest::is_safe_relative_path( $name ) && 1 !== preg_match( '#[/\\\\]#', $name ) ? $name : '';
	}

	/**
	 * How many files one target's walk may enumerate.
	 */
	public static function walk_limit(): int {
		/**
		 * Filters how many files one target's walk enumerates.
		 *
		 * Reaching the cap is reported rather than hidden, so raising it is a
		 * trade between memory and how much of a large location is examined.
		 *
		 * @param int $files Paths one walk may return.
		 */
		return max( 1, (int) apply_filters( 'bettershield_integrity_walk_limit', self::DEFAULT_WALK_LIMIT ) );
	}

	/**
	 * The real path a walk of this directory is bounded by, or null when the
	 * directory does not resolve to one.
	 *
	 * Resolved once, at the top of the walk, so that every directory the walk
	 * meets can be measured against where this location actually is. A
	 * location reached through a symbolic link is ordinary — a deploy layout
	 * that links the current release into place makes every one of them one —
	 * so the bound is the resolved path rather than the path that was asked
	 * for.
	 */
	public static function walk_root( string $root ): ?string {
		$real = realpath( $root );

		return false === $real ? null : rtrim( str_replace( '\\', '/', $real ), '/' );
	}

	/**
	 * Whether a walk may descend into a directory it has reached.
	 *
	 * A directory tree is only a tree while nothing in it points back at
	 * something above it. A link that does — planted, or left behind by
	 * somebody sharing a library folder between two plugins — turns one
	 * location into an unbounded supply of paths, each of them the same files
	 * under a longer name. The walks that meet one have no budget between them
	 * and the request's own time limit, and the caller that was waiting for an
	 * answer gets a killed request instead of a report.
	 *
	 * So a directory is descended into only where all of this holds: it
	 * resolves, it resolves to somewhere inside the location being walked, and
	 * this walk has not already been there. A link to a directory inside the
	 * location is refused as well, rather than claiming that directory's real
	 * path for itself: the files are walked where they live, and the path this
	 * reports them under stays the same from one walk to the next.
	 *
	 * @param array<string, bool> $visited Real paths this walk has descended into, added to here.
	 */
	public static function may_descend( \SplFileInfo $directory, string $real_root, array &$visited ): bool {
		$real = $directory->getRealPath();

		if ( false === $real ) {
			// A link with nothing at the end of it, or a directory that went
			// away between the listing and this question.
			return false;
		}

		$real = rtrim( str_replace( '\\', '/', $real ), '/' );

		// Somebody else's tree, reached through a link inside this one. Where
		// it leads is not bounded and what is in it is not this location's to
		// report on.
		if ( $real !== $real_root && 0 !== strpos( $real . '/', $real_root . '/' ) ) {
			return false;
		}

		if ( isset( $visited[ $real ] ) || $directory->isLink() ) {
			return false;
		}

		$visited[ $real ] = true;

		return true;
	}

	/**
	 * Directories this target's walk does not descend into.
	 *
	 * The content and uploads directories are read from the constants rather
	 * than named: a site is free to move them, and a check whose exclusion is a
	 * string literal walks somebody's media library the moment they do. The
	 * literal is kept beside them, because a site that moved the constant and
	 * left the old directory in place still has files there that core does not
	 * publish.
	 *
	 * @param array<string, mixed> $target
	 * @return string[] Paths relative to the target's root.
	 */
	public static function skipped_dirs( array $target ): array {
		if ( Manifest::CONTEXT_CORE !== ( $target['context'] ?? '' ) ) {
			return array();
		}

		$root  = untrailingslashit( str_replace( '\\', '/', (string) $target['root'] ) );
		$found = array();

		$uploads = wp_upload_dir( null, false );

		foreach ( array( defined( 'WP_CONTENT_DIR' ) ? WP_CONTENT_DIR : '', $uploads['basedir'] ?? '' ) as $dir ) {
			$dir = untrailingslashit( str_replace( '\\', '/', (string) $dir ) );

			if ( '' === $dir || 0 !== strpos( $dir . '/', $root . '/' ) ) {
				continue; // Not under this root, so this walk never reaches it.
			}

			$inside = ltrim( substr( $dir, strlen( $root ) ), '/' );

			if ( '' !== $inside ) {
				$found[] = $inside;
			}
		}

		$found[] = 'wp-content';

		return array_values( array_unique( $found ) );
	}

	/**
	 * Paths that exist under a target's root, relative to it.
	 *
	 * The listing alone, for a caller with no publisher's file list to hand;
	 * the check itself uses `walk()`.
	 *
	 * @param array<string, mixed> $target
	 * @param int|null             $limit     Paths to return at most; the filtered default when null.
	 * @param bool|null            $truncated Set when the cap or a read error prevents a complete listing.
	 * @return array<int, string>
	 */
	public static function disk_paths( array $target, ?int $limit = null, ?bool &$truncated = null ): array {
		$walk      = self::walk( $target, array(), $limit );
		$truncated = $walk['truncated'];

		return $walk['paths'];
	}

	/**
	 * Paths that exist under a target's root, relative to it, and the folders
	 * the walk set aside.
	 *
	 * Enumeration only — nothing here is read or hashed, so this is cheap
	 * enough to do in one pass for a target while the hashing that follows is
	 * chunked. Directories that are somebody else's business are skipped: for
	 * core that is the content directory, which core does not publish and which
	 * holds the uploads this check must never walk. A folder by one of the names
	 * in SKIP_ANYWHERE is walked or set aside by the rule given there, which is
	 * why the publisher's own list is asked for.
	 *
	 * @param array<string, mixed> $target
	 * @param string[]             $published Paths the target's publisher ships, relative to its root.
	 * @param int|null             $limit     Paths to return at most; the filtered default when null.
	 * @return array{paths: string[], truncated: bool, set_aside: array<string, array{files: int, complete: bool}>}
	 */
	public static function walk( array $target, array $published = array(), ?int $limit = null ): array {
		$root  = (string) ( $target['root'] ?? '' );
		$limit = null !== $limit ? max( 1, $limit ) : self::walk_limit();
		$walk  = array(
			'paths'     => array(),
			'truncated' => false,
			'set_aside' => array(),
		);

		if ( ! is_dir( $root ) ) {
			return $walk;
		}

		$real_root = self::walk_root( $root );

		if ( null === $real_root ) {
			// It was a directory a moment ago. An answer this walk cannot
			// stand behind is an incomplete one rather than an empty one.
			$walk['truncated'] = true;

			return $walk;
		}

		$skip_dirs = self::skipped_dirs( $target );
		$shipped   = self::published_dirs( $published );
		$core      = Manifest::CONTEXT_CORE === ( $target['context'] ?? '' );
		$visited   = array( $real_root => true );
		$set_aside = array();
		$found     = array();
		$truncated = false;

		try {
			$iterator = new \RecursiveIteratorIterator(
				new \RecursiveCallbackFilterIterator(
					new \RecursiveDirectoryIterator( $root, \FilesystemIterator::SKIP_DOTS ),
					static function ( \SplFileInfo $file, string $key, \RecursiveDirectoryIterator $inner ) use ( $root, $real_root, $skip_dirs, $shipped, $core, &$visited, &$set_aside ): bool {
						if ( ! $inner->isDir() ) {
							return true;
						}

						$relative = ltrim( str_replace( $root, '', $file->getPathname() ), '/' );

						foreach ( $skip_dirs as $skip ) {
							if ( $relative === $skip || 0 === strpos( $relative, $skip . '/' ) ) {
								return false;
							}
						}

						// By name at any depth, because a build directory is as
						// likely to be three levels inside a plugin as at its
						// root; and then by where it is, because so is a
						// dependency folder its publisher ships.
						if ( in_array( $file->getFilename(), self::SKIP_ANYWHERE, true ) && ! isset( $shipped[ $relative ] ) && ! ( $core && self::core_owns( $relative ) ) ) {
							$set_aside[ $relative . '/' ] = self::count_files( $file, $real_root );

							return false;
						}

						return self::may_descend( $file, $real_root, $visited );
					}
				),
				\RecursiveIteratorIterator::LEAVES_ONLY
			);

			foreach ( $iterator as $file ) {
				if ( ! $file->isFile() ) {
					continue;
				}

				$found[] = ltrim( str_replace( $root, '', $file->getPathname() ), '/' );

				/*
				 * The cap is applied to the sorted set rather than to whatever
				 * the filesystem happened to hand back first, so which files a
				 * capped walk kept is the same answer every time. Compacting at
				 * twice the cap bounds the memory this holds while the walk is
				 * still running.
				 */
				if ( count( $found ) > $limit * 2 ) {
					$found     = self::capped( $found, $limit );
					$truncated = true;
				}
			}
		} catch ( \Throwable $e ) {
			// An unreadable directory is a fact about the host, not a crash.
			$truncated = true;
		}

		ksort( $set_aside );

		/*
		 * Sorted, because the caller walks this in chunks across requests and
		 * resumes where it left off. The iterator's own order is whatever the
		 * filesystem hands back, which is not stable between two enumerations
		 * of the same tree — so a scan that resumed at an offset was indexing
		 * into a differently ordered list and could step straight over a file
		 * it had never looked at.
		 */
		return array(
			'paths'     => self::capped( $found, $limit ),
			'truncated' => $truncated || count( $found ) > $limit,
			'set_aside' => $set_aside,
		);
	}

	/**
	 * Sort, then keep the first `$limit`.
	 *
	 * @param string[] $found
	 * @return string[]
	 */
	private static function capped( array $found, int $limit ): array {
		sort( $found );

		return count( $found ) > $limit ? array_slice( $found, 0, $limit ) : $found;
	}

	/**
	 * Every directory a publisher ships a file somewhere under, relative to
	 * the target's root.
	 *
	 * @param string[] $published
	 * @return array<string, true>
	 */
	private static function published_dirs( array $published ): array {
		$dirs = array();

		foreach ( $published as $path ) {
			$directory = dirname( (string) $path );

			// An ancestor already listed was listed with all of its own.
			while ( '.' !== $directory && '/' !== $directory && '' !== $directory && ! isset( $dirs[ $directory ] ) ) {
				$dirs[ $directory ] = true;
				$directory          = dirname( $directory );
			}
		}

		return $dirs;
	}

	/**
	 * Whether a path, relative to the WordPress root, lies inside a directory
	 * core alone fills.
	 */
	private static function core_owns( string $relative ): bool {
		return in_array( strstr( $relative . '/', '/', true ), self::CORE_OWNED, true );
	}

	/**
	 * How many files a folder this walk set aside holds, counted up to
	 * SET_ASIDE_COUNT_MAX and bounded the way the walk is.
	 *
	 * @return array{files: int, complete: bool}
	 */
	private static function count_files( \SplFileInfo $directory, string $real_root ): array {
		$visited = array();
		$files   = 0;

		if ( ! self::may_descend( $directory, $real_root, $visited ) ) {
			return array(
				'files'    => 0,
				'complete' => false,
			);
		}

		try {
			$iterator = new \RecursiveIteratorIterator(
				new \RecursiveCallbackFilterIterator(
					new \RecursiveDirectoryIterator( $directory->getPathname(), \FilesystemIterator::SKIP_DOTS ),
					static function ( \SplFileInfo $file, string $key, \RecursiveDirectoryIterator $inner ) use ( $real_root, &$visited ): bool {
						return ! $inner->isDir() || self::may_descend( $file, $real_root, $visited );
					}
				),
				\RecursiveIteratorIterator::LEAVES_ONLY
			);

			foreach ( $iterator as $file ) {
				if ( $file->isFile() && ++$files >= self::SET_ASIDE_COUNT_MAX ) {
					return array(
						'files'    => $files,
						'complete' => false,
					);
				}
			}
		} catch ( \Throwable $e ) {
			return array(
				'files'    => $files,
				'complete' => false,
			);
		}

		return array(
			'files'    => $files,
			'complete' => true,
		);
	}

	/**
	 * Files core does not publish and never will, which are therefore not
	 * "added" when they turn up.
	 *
	 * `wp-config.php` is written by the installer and holds this site's own
	 * secrets. The rest are written by servers, installers and WordPress
	 * itself. Reporting any of them as an unexpected file would train the
	 * reader to ignore the one that matters.
	 *
	 * An `.htaccess` or a `.user.ini` is expected at the install root only,
	 * where the config watch hashes it. Nothing in WordPress writes either one
	 * into a plugin's folder, and either can run code before every script
	 * beneath it, so one the publisher did not ship is an addition there and
	 * is graded as code (`Packages::can_run()`).
	 */
	public static function is_expected_extra( array $target, string $relative ): bool {
		if ( Manifest::CONTEXT_CORE !== $target['context'] ) {
			// Under a plugin folder, anything the directory did not publish is
			// worth reporting — except what a server or an editor drops beside
			// any file.
			return in_array( basename( $relative ), array( '.DS_Store', 'error_log' ), true );
		}

		$expected = array(
			'wp-config.php',
			'.htaccess',
			'.user.ini',
			'.maintenance',
			'php.ini',
			'.DS_Store',
			'error_log',
			'robots.txt',
			'favicon.ico',
		);

		return in_array( $relative, $expected, true ) || in_array( basename( $relative ), array( '.DS_Store', 'error_log' ), true );
	}

	/**
	 * The most of a sitemap that is read, unpacked. A bigger file is not
	 * taken for a sitemap and is reported, as any other added file is.
	 *
	 * Below the protocol's own 50 MB on purpose: the checks below hold a
	 * few copies of the document at once, about five times its size, and
	 * a 48 MB file (or an 840 KB .gz that unpacks to one) ran the hourly
	 * check out of memory at 256 MB, at the same file every hour. Writers
	 * split their sitemaps long before this.
	 */
	private const SITEMAP_MAX_BYTES = 10485760;

	/** How many times a document's size the checks may hold at once. */
	private const SITEMAP_MEMORY_FACTOR = 8;

	/**
	 * The namespaces a sitemap's first element may be in: the protocol, the
	 * https form some writers use and its older address. A browser renders
	 * nothing in any of them.
	 */
	private const SITEMAP_ROOT_NAMESPACES = array(
		'http://www.sitemaps.org/schemas/sitemap/0.9',
		'https://www.sitemaps.org/schemas/sitemap/0.9',
		'http://www.google.com/schemas/sitemap/0.84',
	);

	/**
	 * The namespaces every element of a sitemap may be in: the protocol and
	 * its image, video, news, mobile and PageMap extensions.
	 */
	private const SITEMAP_NAMESPACES = array(
		'http://www.sitemaps.org/schemas/sitemap/0.9',
		'https://www.sitemaps.org/schemas/sitemap/0.9',
		'http://www.google.com/schemas/sitemap/0.84',
		'http://www.google.com/schemas/sitemap-image/1.1',
		'http://www.google.com/schemas/sitemap-video/1.1',
		'http://www.google.com/schemas/sitemap-news/0.9',
		'http://www.google.com/schemas/sitemap-mobile/1.0',
		'http://www.google.com/schemas/sitemap-pagemap/1.0',
	);

	/**
	 * The namespaces a sitemap's attributes may be in, beyond none:
	 * declarations, `xml:lang` and the schema location.
	 */
	private const SITEMAP_ATTRIBUTE_NAMESPACES = array(
		'http://www.w3.org/2000/xmlns/',
		'http://www.w3.org/XML/1998/namespace',
		'http://www.w3.org/2001/XMLSchema-instance',
	);

	private const XHTML_NAMESPACE = 'http://www.w3.org/1999/xhtml';

	/**
	 * Whether a file at the install root is a sitemap a plugin wrote, which
	 * is expected there whatever it is called, as `sitemap.xml` is.
	 *
	 * SEO plugins write their sitemaps as files beside WordPress and rewrite
	 * them whenever content changes, so each was reported as added, and an
	 * accept lasted only until the next post was published. Only a file that
	 * is plainly one counts: directly in the root, a name holding "sitemap"
	 * and ending in .xml or .xml.gz, a first element of <urlset> or
	 * <sitemapindex>, and no script in it, neither a script element in any
	 * namespace nor a javascript: address, read after entities are decoded.
	 * A document type is refused too, since its entities could spell either
	 * one. So is anything else a browser or PHP would run: an event handler
	 * attribute, an SVG or XSLT document, a processing instruction other than
	 * the declaration and a stylesheet (a PHP open tag is one), and a name
	 * with a PHP extension inside it, which some servers hand to PHP. Beyond
	 * that, every element must be sitemap markup (see
	 * holds_only_sitemap_markup()), so page markup such as a refresh, a form
	 * or a frame is never passed over. Anything else named like a sitemap is
	 * reported as before.
	 *
	 * @param array<string, mixed> $target   The target being walked.
	 * @param string               $relative The file's path under its root.
	 * @param string               $absolute The file's path on disk.
	 */
	public static function is_root_sitemap( array $target, string $relative, string $absolute ): bool {
		if ( Manifest::CONTEXT_CORE !== ( $target['context'] ?? '' ) || false !== strpos( $relative, '/' ) ) {
			return false;
		}

		$name   = strtolower( $relative );
		$packed = '.xml.gz' === substr( $name, -7 );

		if ( false === strpos( $name, 'sitemap' ) || ( ! $packed && '.xml' !== substr( $name, -4 ) ) ) {
			return false;
		}

		// `sitemap.php.xml` runs as PHP where a server maps the extension
		// anywhere in the name.
		if ( 1 === preg_match( '#' . Packages::INNER_PHP_PATTERN . '#i', $name ) ) {
			return false;
		}

		$size = \BetterShield\Support\Quiet::run( static fn() => filesize( $absolute ) );
		$most = self::sitemap_read_ceiling();

		if ( ! is_int( $size ) || $size < 1 || $size > $most || ! is_file( $absolute ) || is_link( $absolute ) ) {
			return false;
		}

		$body = \BetterShield\Support\Quiet::run( static fn() => file_get_contents( $absolute, false, null, 0, self::SITEMAP_MAX_BYTES ) ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- a local file, read to look at, never served.

		if ( ! is_string( $body ) ) {
			return false;
		}

		if ( $packed ) {
			$body = function_exists( 'gzdecode' ) ? \BetterShield\Support\Quiet::run( static fn() => gzdecode( $body, $most ) ) : false;

			// The length gzdecode() is given bounds its work, not its answer:
			// a copy a little over it still comes back whole.
			if ( ! is_string( $body ) || strlen( $body ) > $most ) {
				return false;
			}
		}

		return self::reads_as_sitemap( $body );
	}

	/**
	 * The most of a sitemap this request can afford to read: the ceiling, or
	 * less where the memory left would not hold the copies the checks make.
	 * A file over it is reported rather than read.
	 */
	private static function sitemap_read_ceiling(): int {
		$limit = function_exists( 'wp_convert_hr_to_bytes' ) ? (int) wp_convert_hr_to_bytes( (string) ini_get( 'memory_limit' ) ) : -1;

		if ( $limit <= 0 ) {
			return self::SITEMAP_MAX_BYTES;
		}

		return (int) max( 0, min( self::SITEMAP_MAX_BYTES, intdiv( $limit - memory_get_usage(), self::SITEMAP_MEMORY_FACTOR ) ) );
	}

	/**
	 * Whether a document is a sitemap with no script in it.
	 */
	private static function reads_as_sitemap( string $body ): bool {
		// A byte-order mark, the declaration, comments and processing
		// instructions may come before the first element; nothing else may.
		$head = preg_replace( '/^\xEF\xBB\xBF/', '', $body );
		$head = is_string( $head ) ? preg_replace( '/^(?:\s+|<\?.*?\?>|<!--.*?-->)*/s', '', $head ) : null;

		if ( ! is_string( $head ) || 1 !== preg_match( '/^<(?:[A-Za-z_][\w.-]*:)?(urlset|sitemapindex)[\s>\/]/', $head ) ) {
			return false;
		}

		if ( false !== stripos( $body, '<!DOCTYPE' ) || false !== stripos( $body, '<!ENTITY' ) ) {
			return false;
		}

		// The declaration and a stylesheet are the only processing
		// instructions a sitemap has. Any other `<?` is a PHP open tag to a
		// server that maps the name to PHP and to an include.
		if ( 1 === preg_match( '/<\?(?!xml(?:-stylesheet)?[\s?])/i', $body ) ) {
			return false;
		}

		if ( ! self::stylesheets_are_checked( $body ) ) {
			return false;
		}

		$decoded = html_entity_decode( $body, ENT_QUOTES | ENT_HTML5, 'UTF-8' );

		foreach ( array( $body, $decoded ) as $text ) {
			// A script element under any prefix, including one XML allows
			// beyond ASCII letters.
			if ( 1 === preg_match( '/<\s*(?:[^\s<>\/:="\']+:)?script[\s>\/]/i', $text ) ) {
				return false;
			}

			// An event handler runs on an XHTML or SVG element in an XML
			// document. Matched anywhere, since an attribute value may hold `>`.
			if ( 1 === preg_match( '/[\s\/"\']on[a-z]+\s*=/i', $text ) ) {
				return false;
			}

			// SVG runs script of its own, and an XSLT document can build a
			// script element that is never spelled out.
			if ( false !== stripos( $text, 'http://www.w3.org/2000/svg' ) || false !== stripos( $text, 'http://www.w3.org/1999/XSL/Transform' ) ) {
				return false;
			}

			// Browsers skip whitespace and control characters inside the scheme.
			$squeezed = preg_replace( '/[\x00-\x20]+/', '', $text );

			if ( ! is_string( $squeezed ) || false !== stripos( $squeezed, 'javascript:' ) ) {
				return false;
			}
		}

		return self::holds_only_sitemap_markup( $body );
	}

	/**
	 * Whether every stylesheet line in a sitemap points at a stylesheet this
	 * check reads, on this site's own host: a `.xsl`, `.xslt` or `.css` file
	 * directly at the install root, or one a plugin's published checksums
	 * list. A browser runs an XSL stylesheet as a page on the site's origin
	 * and applies CSS to the text, so a stylesheet kept anywhere the check
	 * never compares (uploads, the content folder, a plugin folder nothing
	 * publishes, another host), or an address a script answers with a
	 * redirect, would let a sitemap stand in for any page while it is passed
	 * over. An added file at the install root is reported, and a published
	 * plugin file is compared with its checksum.
	 *
	 * Every line is judged, in any letter case, whether or not a browser would
	 * honor it. A line that cannot be read for certain fails: one left open,
	 * one with no address, more than one, or an address that is not quoted.
	 */
	private static function stylesheets_are_checked( string $body ): bool {
		$opened = preg_match_all( '/<\?xml-stylesheet(?=[\s?])/i', $body );
		$found  = preg_match_all( '/<\?xml-stylesheet(?=[\s?])(.*?)\?>/is', $body, $lines );

		if ( false === $opened || false === $found || $opened !== $found ) {
			return false;
		}

		foreach ( $lines[1] as $line ) {
			$quoted = preg_match_all( '/(?:^|\s)href\s*=\s*(?:"([^"]*)"|\'([^\']*)\')/i', $line, $hrefs, PREG_SET_ORDER );

			if ( 1 !== $quoted || 1 !== preg_match_all( '/href/i', $line ) ) {
				return false;
			}

			$href = '' !== $hrefs[0][1] ? $hrefs[0][1] : ( $hrefs[0][2] ?? '' );

			// Pseudo-attribute values may carry character references.
			$href = html_entity_decode( $href, ENT_QUOTES | ENT_XML1, 'UTF-8' );

			if ( ! self::stylesheet_is_read_here( $href ) ) {
				return false;
			}
		}

		return true;
	}

	/**
	 * Whether a stylesheet address, read the way a browser reads it from a
	 * sitemap at the install root, lands on a file this check reads.
	 *
	 * Anything a URL parser could read another way is refused rather than
	 * resolved: whitespace or control characters, a backslash, a percent
	 * escape (which can spell a dot segment), a dot segment, an empty segment,
	 * a user name in the address, or a scheme other than http or https. So is
	 * any address whose file is not a stylesheet by its name, or that names a
	 * script anywhere in its path: a script such as wp-login.php answers a
	 * query with a redirect, and one followed by more path runs with it.
	 */
	private static function stylesheet_is_read_here( string $href ): bool {
		if ( '' === $href || 1 === preg_match( '/[\x00-\x20\x7f\\\\%]/', $href ) ) {
			return false;
		}

		$sites = array( site_url( '/' ), home_url( '/' ), network_site_url( '/' ), network_home_url( '/' ), plugins_url( '/' ) );
		$hosts = array();

		foreach ( $sites as $site ) {
			$parts = wp_parse_url( (string) $site );

			if ( is_array( $parts ) && isset( $parts['host'] ) ) {
				$hosts[ strtolower( (string) $parts['host'] ) ][] = isset( $parts['port'] ) ? (int) $parts['port'] : 443;
			}
		}

		$site_path   = untrailingslashit( (string) wp_parse_url( site_url( '/' ), PHP_URL_PATH ) );
		$plugin_path = untrailingslashit( (string) wp_parse_url( plugins_url( '/' ), PHP_URL_PATH ) );
		$upload_path = untrailingslashit( (string) wp_parse_url( (string) ( wp_upload_dir( null, false )['baseurl'] ?? '' ), PHP_URL_PATH ) );

		$address = preg_split( '/[?#]/', $href, 2 );
		$address = is_array( $address ) ? (string) $address[0] : '';

		if ( 1 === preg_match( '#^[a-z][a-z0-9+.-]*:#i', $address ) || 0 === strpos( $address, '//' ) ) {
			$parts = wp_parse_url( $href );

			if ( ! is_array( $parts ) || isset( $parts['user'] ) || isset( $parts['pass'] ) || ! isset( $parts['host'] ) ) {
				return false;
			}

			$scheme = strtolower( (string) ( $parts['scheme'] ?? '' ) );

			if ( '' !== $scheme && 'http' !== $scheme && 'https' !== $scheme ) {
				return false;
			}

			$host = strtolower( (string) $parts['host'] );

			if ( ! isset( $hosts[ $host ] ) ) {
				return false;
			}

			// A site answers on both schemes' own ports; any other port must
			// be one the site's addresses name.
			if ( isset( $parts['port'] ) && ! in_array( (int) $parts['port'], array_merge( array( 80, 443 ), $hosts[ $host ] ), true ) ) {
				return false;
			}

			$path = (string) ( $parts['path'] ?? '' );
		} elseif ( 0 === strpos( $address, '/' ) ) {
			$path = $address;
		} else {
			// Relative to the sitemap, which sits at the install root.
			$path = $site_path . '/' . $address;
		}

		if ( '' === $path || '/' !== $path[0] ) {
			return false;
		}

		$segments = explode( '/', substr( $path, 1 ) );

		foreach ( $segments as $segment ) {
			if ( '' === $segment || '.' === $segment || '..' === $segment ) {
				return false;
			}

			if ( 1 === preg_match( '/\.(?:' . Packages::SERVER_PHP . '|inc)(?:\.|$)/i', $segment ) ) {
				return false;
			}
		}

		if ( 1 !== preg_match( '/\.(?:xslt?|css)$/i', (string) end( $segments ) ) ) {
			return false;
		}

		if ( '' !== $upload_path && 0 === strpos( $path . '/', $upload_path . '/' ) ) {
			return false;
		}

		// A file directly at the install root.
		if ( 0 === strpos( $path, $site_path . '/' ) && false === strpos( substr( $path, strlen( $site_path ) + 1 ), '/' ) ) {
			return true;
		}

		// A file a plugin's published checksums list, which the check
		// compares on every run.
		if ( '' === $plugin_path || 0 !== strpos( $path, $plugin_path . '/' ) ) {
			return false;
		}

		$inside = explode( '/', substr( $path, strlen( $plugin_path ) + 1 ), 2 );

		return 2 === count( $inside ) && self::plugin_publishes( $inside[0], $inside[1] );
	}

	/**
	 * Whether an installed plugin's published checksums list this file. A
	 * folder with no plugin in it is walked by no target, and a plugin that
	 * nothing publishes is held to a baseline of code files only, so a
	 * stylesheet in either is never read.
	 *
	 * @param string $slug     The plugin's folder.
	 * @param string $relative The file's path inside it.
	 */
	private static function plugin_publishes( string $slug, string $relative ): bool {
		$installed = self::installed_plugins();

		if ( ! isset( $installed[ $slug ] ) || ! Manifest::is_safe_relative_path( $relative ) ) {
			return false;
		}

		$manifest = Manifest::plugin( $slug, (string) $installed[ $slug ]['version'] );

		return is_array( $manifest ) && array() !== Manifest::hashes_for( $manifest, $relative );
	}

	/**
	 * Whether every element of a document is sitemap markup: an element in
	 * a sitemap namespace, or an XHTML `link` with rel="alternate", the one
	 * XHTML element sitemaps use. A browser renders any other XHTML element
	 * in an XML document as a page would (a refresh, a form, a frame), so a
	 * file holding one, or an element in any other namespace, is not a
	 * sitemap. Nor is a document that does not parse.
	 *
	 * The document is read as UTF-8 whatever it declares, and one that
	 * declares another encoding is refused: a browser decodes the file by
	 * its declaration, so with any other the elements read here and the
	 * elements a browser shows could differ.
	 */
	private static function holds_only_sitemap_markup( string $body ): bool {
		if ( ! class_exists( \XMLReader::class ) || ! self::declares_utf8( $body ) ) {
			return false;
		}

		$previous = libxml_use_internal_errors( true );

		// Errors other code left in the list are not this document's.
		libxml_clear_errors();

		$clean = \BetterShield\Support\Quiet::run(
			static function () use ( $body ): bool {
				$reader = new \XMLReader();

				// No entity substitution and nothing fetched: a document type
				// was refused before this.
				if ( ! $reader->XML( $body, 'UTF-8', LIBXML_NONET ) ) {
					return false;
				}

				$clean = self::walk_sitemap_markup( $reader );
				$reader->close();

				return $clean;
			}
		);

		if ( array() !== libxml_get_errors() ) {
			$clean = false;
		}

		libxml_clear_errors();
		libxml_use_internal_errors( $previous );

		return $clean;
	}

	/**
	 * Whether a document's XML declaration, if it has one, names UTF-8 by
	 * one of the labels browsers read as UTF-8. No declaration, or one
	 * without an encoding, means UTF-8.
	 */
	private static function declares_utf8( string $body ): bool {
		if ( 1 !== preg_match( '/^(?:\xEF\xBB\xBF)?<\?xml[\s][^>]*?\bencoding\s*=\s*(["\'])(.*?)\1/i', $body, $match ) ) {
			return true;
		}

		return in_array( strtolower( trim( $match[2] ) ), array( 'utf-8', 'utf8', 'unicode-1-1-utf-8', 'unicode11utf8', 'unicode20utf8', 'x-unicode20utf8' ), true );
	}

	/**
	 * Read every element and its attributes against the allowed markup.
	 */
	private static function walk_sitemap_markup( \XMLReader $reader ): bool {
		$first = true;

		while ( $reader->read() ) {
			if ( \XMLReader::ELEMENT !== $reader->nodeType ) {
				continue;
			}

			$space = (string) $reader->namespaceURI;
			$name  = (string) $reader->localName;

			if ( $first ) {
				$first = false;

				if ( ! in_array( $space, self::SITEMAP_ROOT_NAMESPACES, true ) || ! in_array( $name, array( 'urlset', 'sitemapindex' ), true ) ) {
					return false;
				}
			}

			$link = self::XHTML_NAMESPACE === $space && 'link' === $name;

			if ( ! $link && ! in_array( $space, self::SITEMAP_NAMESPACES, true ) ) {
				return false;
			}

			if ( $link && 'alternate' !== strtolower( trim( (string) $reader->getAttribute( 'rel' ) ) ) ) {
				return false;
			}

			if ( ! self::sitemap_attributes_allowed( $reader, $link ) ) {
				return false;
			}
		}

		return ! $first;
	}

	/**
	 * Whether an element's attributes are ones a sitemap carries. Namespace
	 * declarations, `xml:` and `xsi:` attributes are; one in any other
	 * namespace is not. An alternate link carries only its four plain
	 * attributes, and its address is a web address or a path.
	 */
	private static function sitemap_attributes_allowed( \XMLReader $reader, bool $link ): bool {
		if ( ! $reader->hasAttributes ) {
			return true;
		}

		$allowed = true;

		while ( $allowed && $reader->moveToNextAttribute() ) {
			$space = (string) $reader->namespaceURI;
			$name  = (string) $reader->localName;

			if ( '' !== $space ) {
				$allowed = in_array( $space, self::SITEMAP_ATTRIBUTE_NAMESPACES, true );
			} elseif ( $link ) {
				$allowed = in_array( $name, array( 'rel', 'hreflang', 'href', 'media' ), true )
					&& ( 'href' !== $name || 1 === preg_match( '#^(?:https?://|/|[^:/?\#]*(?:[/?\#]|$))#i', trim( (string) $reader->value ) ) );
			}
		}

		$reader->moveToElement();

		return $allowed;
	}
}
