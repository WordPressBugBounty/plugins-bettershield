<?php
/**
 * Facts about the site that only a web request can see.
 *
 * Two audit checks used to read the PHP process they happened to be running
 * in. Run the audit from WP-CLI and it answered about the CLI binary; run it
 * from cron and it answered about the web one. On a host where those differ —
 * common, and the reason `php -v` on a server so often surprises people — the
 * same site produced two scores in the same minute, and neither was wrong from
 * where it stood.
 *
 * So the answer is taken where it is true, and remembered. A web request
 * records what it can see; the checks read the record, whatever they are
 * running under. Until a web request has happened there is nothing recorded,
 * and the checks fall back to the running process, which is the old behavior
 * and the best available.
 *
 * What PHP is like is also read again as each audit starts (`refresh()`): an
 * audit in a web request reads its own process, and one on the command line
 * asks the site. Kept from the last dashboard visit alone, the answer stayed
 * the old one after the host changed PHP, for good where nobody signs in.
 *
 * @package BetterShield
 */

declare( strict_types=1 );

namespace BetterShield\Support;

use BetterShield\Login\Protection;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class Observed {

	private const OPTION = 'bettershield_observed';

	/**
	 * Holds the write while an answer is moving. Not the read: a record that
	 * has settled costs one option read and nothing else, which is the steady
	 * state this is protecting.
	 */
	private const RECENT = 'bettershield_observed_recent';

	/**
	 * How the record is read, as part of its basis. Raised when the reading
	 * changes, so a record kept worst-first under the old one starts over on
	 * the next screen rather than holding its old answer forever: forwarding
	 * headers that name the connecting address itself stopped counting as
	 * ignored (2), and a site that had one recorded kept the finding open.
	 */
	private const READING = 2;

	/**
	 * How many pages in a row, over how long, have to tell visitors apart
	 * before a worse answer is let go: enough that a site where only some
	 * requests come through a proxy meets one of those first, short enough
	 * that a day of using the dashboard settles it.
	 */
	private const CLEAN_PAGES = 5;
	private const CLEAN_FOR   = 12 * HOUR_IN_SECONDS;

	/** Carries the token that asks a page what PHP it is served with. */
	private const ASK_HEADER = 'X-BetterShield-Runtime';

	/**
	 * What the site answered when this process asked it. Asked once: PHP is
	 * the server's, so a walk over a network's sites needs one answer, and a
	 * site that refuses requests to itself is not waited for at each of them.
	 *
	 * @var array{php: string, display: bool, debug: string|null, server: string|null}|null|false False before it is asked.
	 */
	private static $answered = false;

	/**
	 * Record what this request can see, if this request can see anything.
	 *
	 * Cheap and idempotent: one option read, and a write only when the answer
	 * actually changed — a version does not change between page views, so the
	 * steady state is a read and nothing else.
	 */
	public static function record(): void {
		if ( ( defined( 'WP_CLI' ) && WP_CLI ) || wp_doing_cron() || wp_doing_ajax() ) {
			return;
		}

		/*
		 * Being in the admin is not being a person on a screen. admin-ajax.php
		 * and admin-post.php both define WP_ADMIN before WordPress loads, and
		 * the second answers requests carrying no session at all — so without
		 * the second condition anybody on the internet decides what this record
		 * says, one uncached option write at a time, simply by choosing which
		 * headers to send. The caller keeps this to screens for the same
		 * reason; the guard is repeated here so a future caller cannot
		 * reintroduce either cost by accident.
		 */
		if ( ! is_admin() || ! is_user_logged_in() ) {
			return;
		}

		self::note_visit();
	}

	/**
	 * Record this request as a visit: a person's own, which is the caller's
	 * to have settled. A dashboard page is one, and so is the proxy Fix's
	 * Check again, whose answer the finding has to share (#3187).
	 */
	public static function note_visit(): void {
		if ( ( defined( 'WP_CLI' ) && WP_CLI ) || wp_doing_cron() ) {
			return;
		}

		$stored = get_option( self::OPTION );
		$stored = is_array( $stored ) ? $stored : array();

		$proxies    = Protection::trusted_proxies();
		$cloudflare = Protection::cloudflare();

		// Whether a real request can be attributed to a client at all. The audit
		// cannot ask this for itself: under WP-CLI there is no connecting
		// address, and from a cron tick the address is the loopback, so the
		// answer would depend on which request happened to run the audit — the
		// same inconsistency this class exists to remove for the PHP version.
		$resolved = ClientIp::resolve( $proxies, $cloudflare );

		// phpcs:ignore WordPress.Security.ValidatedSanitizedInput -- compared against the named ranges only, never stored.
		$remote      = isset( $_SERVER['REMOTE_ADDR'] ) ? (string) $_SERVER['REMOTE_ADDR'] : '';
		$named_proxy = ClientIp::named_proxy_without_header( $resolved, $remote, $proxies );
		$no_visitor  = ClientIp::named_proxy_without_visitor( $resolved, $remote, $proxies );

		/*
		 * What the two client answers are derived from, besides the request
		 * itself. They are kept worst-first below, and a worst-first answer
		 * with no way back would report a site as unable to attribute requests
		 * forever — including after the owner did the one thing the finding
		 * asks of them. Changing what the answer is derived from is what starts
		 * the record over.
		 */
		$basis = self::basis( $proxies, $cloudflare );
		$moved = $basis !== ( $stored['basis'] ?? '' );
		$same  = ! $moved;

		/*
		 * And so does the site being fixed where no setting here changes: the
		 * proxy told to send its header, the host passing the visitor on. The
		 * finding asks for exactly that, so a run of pages that tell visitors
		 * apart, long enough to be the site's own doing, starts the record
		 * over as well. One page that doesn't ends the run.
		 */
		$clean       = $resolved['confident'] && ! $resolved['ignored_headers'];
		$clean_since = 0;
		$clean_pages = 0;

		if ( $same && $clean && ( empty( $stored['client_resolved'] ) || ! empty( $stored['ignored_headers'] ) ) ) {
			$clean_pages = min( self::CLEAN_PAGES, (int) ( $stored['clean_pages'] ?? 0 ) + 1 );
			$clean_since = $clean_pages > 1 ? (int) ( $stored['clean_since'] ?? 0 ) : time();

			if ( $clean_pages >= self::CLEAN_PAGES && time() - $clean_since >= self::CLEAN_FOR ) {
				$same        = false;
				$clean_since = 0;
				$clean_pages = 0;
			}
		}

		/*
		 * Worst wins. One request in ten arriving with a header nothing
		 * vouches for still means this site cannot attribute one request in
		 * ten, and lockouts are only as good as the worst of them. Keeping
		 * whatever the most recent screen load happened to see made the
		 * finding appear and disappear as somebody clicked around.
		 */
		$now = array(
			'php_version'     => PHP_VERSION,
			'client_resolved' => $same
				? ( (bool) ( $stored['client_resolved'] ?? true ) && (bool) $resolved['confident'] )
				: (bool) $resolved['confident'],
			'ignored_headers' => $same
				? ( (bool) ( $stored['ignored_headers'] ?? false ) || (bool) $resolved['ignored_headers'] )
				: (bool) $resolved['ignored_headers'],
			// Which of the two reasons it was, when it was not the headers:
			// the named proxy sending none, or an address nothing names.
			'named_proxy'     => $same
				? ( (bool) ( $stored['named_proxy'] ?? false ) || $named_proxy )
				: $named_proxy,
			// And when it was the headers, whether they came from the named
			// proxy and named nobody usable rather than from nothing named.
			'named_proxy_no_visitor' => $same
				? ( (bool) ( $stored['named_proxy_no_visitor'] ?? false ) || $no_visitor )
				: $no_visitor,
			// Whether a request came from Cloudflare's published ranges while
			// the owner has not said the site is behind it: read from the
			// connection, never from a header, so the proxy panel can offer
			// that one setting (#2205). Kept worst-first like the rest.
			'cloudflare_seen' => $same
				? ( (bool) ( $stored['cloudflare_seen'] ?? false ) || ClientIp::METHOD_CLOUDFLARE_UNCONFIRMED === $resolved['method'] )
				: ClientIp::METHOD_CLOUDFLARE_UNCONFIRMED === $resolved['method'],
			'basis'           => $basis,
			// The run of clean pages since the last that wasn't, while a
			// worse answer is being held.
			'clean_since'     => $clean_since,
			'clean_pages'     => $clean_pages,
			/*
			 * Whether PHP prints errors into the page, as this page is served:
			 * after WordPress applied its debug constants. With WP_DEBUG off
			 * core leaves the server's own setting alone, and the audit's
			 * process — cron, WP-CLI — often has a different one.
			 */
			'display_errors'  => self::prints_errors(),
			// The constants that answer was made under; see display_errors().
			'debug'           => self::debug_constants(),
			// The web server that serves the site, as this page names it, for
			// an audit that has no web server in front of it (#3257).
			'server_software' => self::live_server(),
			'recorded_at'     => gmdate( 'c' ),
		);

		if ( ( $stored['php_version'] ?? '' ) === $now['php_version']
			&& ( $stored['client_resolved'] ?? null ) === $now['client_resolved']
			&& ( $stored['ignored_headers'] ?? null ) === $now['ignored_headers']
			&& ( $stored['named_proxy'] ?? null ) === $now['named_proxy']
			&& ( $stored['named_proxy_no_visitor'] ?? null ) === $now['named_proxy_no_visitor']
			&& ( $stored['cloudflare_seen'] ?? null ) === $now['cloudflare_seen']
			&& ( $stored['display_errors'] ?? null ) === $now['display_errors']
			&& ( $stored['debug'] ?? null ) === $now['debug']
			&& ( $stored['server_software'] ?? null ) === $now['server_software']
			&& (int) ( $stored['clean_since'] ?? 0 ) === $now['clean_since']
			&& (int) ( $stored['clean_pages'] ?? 0 ) === $now['clean_pages']
			&& $same ) {
			return;
		}

		/*
		 * At most one write a minute. A dashboard left open re-runs this on
		 * every screen, and an answer that genuinely differs between two of
		 * them would otherwise cost an uncached option write on each — while
		 * saying nothing the audit reads any sooner. Two things don't wait: a
		 * setting just changed, which somebody is watching for, and a page
		 * that ends a clean run, which held back would let the run go on.
		 */
		$ends_run = ! $clean && ! empty( $stored['clean_pages'] );

		if ( ! $moved && ! $ends_run && false !== get_transient( self::RECENT ) ) {
			return;
		}

		set_transient( self::RECENT, 1, MINUTE_IN_SECONDS );

		update_option( self::OPTION, $now, false );
	}

	/**
	 * Read what PHP is like again, for an audit about to answer from it.
	 *
	 * Only the PHP answers: which client a request came from is a dashboard
	 * visit's to say, and an audit may be running in anybody's request.
	 */
	public static function refresh(): void {
		if ( self::in_a_web_request() ) {
			// Core turns error display off for these, so one of them can say
			// which PHP it is but not what a page prints.
			$page = ! wp_doing_ajax() && ! wp_is_json_request() && ! ( defined( 'REST_REQUEST' ) && REST_REQUEST ) && ! ( defined( 'XMLRPC_REQUEST' ) && XMLRPC_REQUEST );

			self::learn( PHP_VERSION, $page ? self::prints_errors() : null, null, self::live_server() );

			// Nothing on record answers for the constants as they are now.
			if ( $page || null !== self::display_errors() ) {
				return;
			}
		} elseif ( ! wp_doing_cron() && ! ( defined( 'WP_CLI' ) && WP_CLI ) ) {
			return;
		}

		$answer = self::ask();

		if ( null !== $answer ) {
			self::learn( $answer['php'], $answer['display'], $answer['debug'], $answer['server'] );
		}
	}

	/**
	 * Keep what was learned about PHP, beside whatever else is on record. A
	 * write only when something changed.
	 *
	 * @param bool|null   $display Whether pages print errors, or null to leave that as it is.
	 * @param string|null $server  The web server's name, or null to leave it as it is.
	 */
	private static function learn( string $php, ?bool $display, ?string $debug = null, ?string $server = null ): void {
		$stored = get_option( self::OPTION );
		$stored = is_array( $stored ) ? $stored : array();
		$now    = array( 'php_version' => $php );

		// An answer that named no server says nothing about which one it is.
		if ( null !== $server && '' !== $server ) {
			$now['server_software'] = $server;
		}

		if ( null !== $display ) {
			$now['display_errors'] = $display;
			// The constants the answering process saw, where it said: one that
			// still holds the previous wp-config.php in its opcode cache answers
			// for those, and stamping them with this process's would credit
			// its answer to the server's own setting.
			$now['debug'] = $debug ?? self::debug_constants();
		}

		if ( array() !== array_diff_assoc( $now, array_filter( $stored, 'is_scalar' ) ) ) {
			update_option( self::OPTION, array_merge( $stored, $now ), false );
		}
	}

	/**
	 * Ask the site which PHP serves its pages, and whether that one prints
	 * errors: one request to its own front page with a token only this site
	 * can make. Null where the site can't be asked, or something else (a page
	 * cache, a sign-in prompt) answered; what is on record then stands.
	 *
	 * @return array{php: string, display: bool, debug: string|null, server: string|null}|null
	 */
	private static function ask(): ?array {
		if ( false !== self::$answered ) {
			return self::$answered;
		}

		self::$answered = null;

		$token    = self::ask_token( (int) floor( time() / MINUTE_IN_SECONDS ) );
		$response = Http::same_site(
			// An address no page cache holds.
			'/?bettershield_runtime=' . md5( $token ),
			array( 'headers' => array( self::ASK_HEADER => $token ) )
		);

		if ( is_wp_error( $response ) || 200 !== (int) wp_remote_retrieve_response_code( $response ) ) {
			return null;
		}

		$answer = json_decode( (string) wp_remote_retrieve_body( $response ), true );

		if ( ! is_array( $answer ) || md5( $token ) !== ( $answer['bettershield_runtime'] ?? '' )
			|| 1 !== preg_match( '/^\d+\.\d+\.\d+/', (string) ( $answer['php'] ?? '' ) ) || ! is_bool( $answer['display'] ?? null ) ) {
			return null;
		}

		self::$answered = array(
			'php'     => (string) $answer['php'],
			'display' => $answer['display'],
			// Absent from a site still answering in the older shape.
			'debug'   => is_string( $answer['debug'] ?? null ) ? $answer['debug'] : null,
			'server'  => is_string( $answer['server'] ?? null ) ? substr( sanitize_text_field( $answer['server'] ), 0, 200 ) : null,
		);

		return self::$answered;
	}

	/**
	 * Answer that request. Hooked only where its header arrived, so every
	 * other page pays one look at the request and nothing more.
	 */
	public static function register(): void {
		if ( ! empty( $_SERVER['HTTP_X_BETTERSHIELD_RUNTIME'] ) ) {
			add_action( 'init', array( self::class, 'answer' ), 0 );
		}
	}

	public static function answer(): void {
		$said = self::what_to_answer();

		if ( null === $said ) {
			return;
		}

		nocache_headers();
		header( 'Content-Type: application/json; charset=utf-8' );
		echo wp_json_encode( $said );
		exit;
	}

	/**
	 * What a request carrying this site's own token is told, or null for any
	 * other: which PHP a site runs is not for whoever asks. This minute's
	 * token and the last one's, so a request sent on the turn is answered.
	 *
	 * @return array{bettershield_runtime: string, php: string, display: bool, debug: string, server: string}|null
	 */
	public static function what_to_answer(): ?array {
		$carried = isset( $_SERVER['HTTP_X_BETTERSHIELD_RUNTIME'] ) ? sanitize_text_field( wp_unslash( (string) $_SERVER['HTTP_X_BETTERSHIELD_RUNTIME'] ) ) : '';
		$minute  = (int) floor( time() / MINUTE_IN_SECONDS );

		if ( ! hash_equals( self::ask_token( $minute ), $carried ) && ! hash_equals( self::ask_token( $minute - 1 ), $carried ) ) {
			return null;
		}

		return array(
			'bettershield_runtime' => md5( $carried ),
			'php'                  => PHP_VERSION,
			'display'              => self::prints_errors(),
			'debug'                => self::debug_constants(),
			'server'               => self::live_server(),
		);
	}

	/** Test seam: a new process. */
	public static function reset_request_state(): void {
		self::$answered = false;
	}

	private static function ask_token( int $minute ): string {
		return wp_hash( 'bettershield_runtime|' . $minute, 'auth' );
	}

	/**
	 * Whether this process is one the web server runs to serve the site.
	 * wp-cron.php run by the server's own scheduler is not: it is the command
	 * line's PHP, or one with no request to answer.
	 */
	private static function in_a_web_request(): bool {
		return ! in_array( PHP_SAPI, array( 'cli', 'phpdbg', 'embed' ), true )
			&& ! ( defined( 'WP_CLI' ) && WP_CLI )
			&& ! empty( $_SERVER['REQUEST_METHOD'] )
			&& ! empty( $_SERVER['REMOTE_ADDR'] );
	}

	/** Whether PHP prints errors into the page this process is serving. */
	private static function prints_errors(): bool {
		return \BetterShield\Audit\Checks::display_errors_prints( (string) ini_get( 'display_errors' ) );
	}

	/** The constants core decides error display by, as they are now. */
	private static function debug_constants(): string {
		return (string) wp_json_encode(
			array(
				defined( 'WP_DEBUG' ) && WP_DEBUG,
				defined( 'WP_DEBUG_DISPLAY' ) ? WP_DEBUG_DISPLAY : 'undefined',
			)
		);
	}

	/**
	 * Whether the last real web request could be attributed to a client.
	 *
	 * Null when nothing has been recorded yet, which is not the same as false:
	 * a site nobody has opened the dashboard on has not been observed, and
	 * saying "lockouts are not running" on that basis would be a guess.
	 *
	 * Null too for a record the old reading made that is only about headers
	 * it called ignored: they may name the connecting address itself, which
	 * the reading since tells apart. Only a page can say which, and a site
	 * that updated without one kept the old answer for good (#3185).
	 *
	 * @return array{resolved: bool, ignored_headers: bool, named_proxy: bool, named_proxy_no_visitor: bool, cloudflare_seen: bool, current: bool}|null
	 */
	public static function client_resolution(): ?array {
		$stored = get_option( self::OPTION );

		if ( ! is_array( $stored ) || ! array_key_exists( 'client_resolved', $stored ) ) {
			return null;
		}

		if ( ! empty( $stored['client_resolved'] ) && ! empty( $stored['ignored_headers'] ) && self::read_the_old_way( (string) ( $stored['basis'] ?? '' ) ) ) {
			return null;
		}

		return array(
			'resolved'        => (bool) $stored['client_resolved'],
			'ignored_headers' => (bool) ( $stored['ignored_headers'] ?? false ),
			'named_proxy'     => (bool) ( $stored['named_proxy'] ?? false ),
			'named_proxy_no_visitor' => (bool) ( $stored['named_proxy_no_visitor'] ?? false ),
			'cloudflare_seen' => (bool) ( $stored['cloudflare_seen'] ?? false ),
			// Whether the record was made under the proxy settings in force
			// now. Until a request is seen after a change, it describes the
			// settings before it, and nothing is fixed on its say-so.
			'current'         => self::basis( Protection::trusted_proxies(), Protection::cloudflare() ) === ( $stored['basis'] ?? '' ),
		);
	}

	/**
	 * What the client answers are derived from: the proxy settings, and how
	 * the record is read (READING).
	 *
	 * @param string[] $proxies
	 */
	private static function basis( array $proxies, bool $cloudflare ): string {
		return md5( (string) wp_json_encode( array( $proxies, $cloudflare, self::READING ) ) );
	}

	/**
	 * Whether a record was made before how it is read was part of its basis:
	 * from the proxy settings in force now, in either form they were kept in.
	 */
	private static function read_the_old_way( string $basis ): bool {
		$proxies = Protection::trusted_proxies();

		return in_array(
			$basis,
			array(
				md5( (string) wp_json_encode( array( $proxies, Protection::cloudflare() ) ) ),
				md5( (string) wp_json_encode( $proxies ) ),
			),
			true
		);
	}

	/**
	 * Whether the site's own pages are served with PHP printing errors.
	 *
	 * Null when no page has been observed yet, which is not "off", and when
	 * the one observed was served under other debug constants: with WP_DEBUG
	 * turned off since, what it printed was WP_DEBUG's doing and says nothing
	 * about the server's own setting (#3186).
	 */
	public static function display_errors(): ?bool {
		$stored = get_option( self::OPTION );

		if ( ! is_array( $stored ) || ! array_key_exists( 'display_errors', $stored ) ) {
			return null;
		}

		if ( isset( $stored['debug'] ) && self::debug_constants() !== $stored['debug'] ) {
			return null;
		}

		return (bool) $stored['display_errors'];
	}

	/**
	 * The name of the web server that serves the site, as `SERVER_SOFTWARE`
	 * says it: this process's own where it names one, and otherwise the one
	 * the site last answered with (a dashboard page, or the site asked at
	 * the start of an audit). Empty where nothing has said.
	 *
	 * A WP-CLI or command-line cron audit has no web server in front of it,
	 * so read from its own process the quarantine finding closed on such a
	 * run and opened again on the next dashboard one (#3257).
	 */
	public static function server_software(): string {
		$live = self::live_server();

		// A process that names its server answers for it. WP-CLI, a
		// command-line cron and a php-fpm that passes no name don't.
		if ( '' !== $live ) {
			return $live;
		}

		/*
		 * This run asked the site which server answers it, and got no answer
		 * (a staging password, a firewall rule, a maintenance page). The
		 * name on record may be a server the site has since moved off, so it
		 * is not known in this run rather than answered for: a move from
		 * Apache to nginx passed the quarantine finding on "Apache" while
		 * nginx served the kept copy (#3298).
		 */
		if ( null === self::$answered ) {
			return '';
		}

		$stored = get_option( self::OPTION );

		return is_array( $stored ) && is_string( $stored['server_software'] ?? null ) ? $stored['server_software'] : '';
	}

	/** This process's own SERVER_SOFTWARE, bounded. */
	private static function live_server(): string {
		// phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- sanitized on this line.
		return isset( $_SERVER['SERVER_SOFTWARE'] ) ? substr( sanitize_text_field( wp_unslash( (string) $_SERVER['SERVER_SOFTWARE'] ) ), 0, 200 ) : '';
	}

	/**
	 * The PHP version the site actually serves pages with.
	 */
	public static function php_version(): string {
		$stored = get_option( self::OPTION );

		if ( is_array( $stored ) && ! empty( $stored['php_version'] ) ) {
			return (string) $stored['php_version'];
		}

		return PHP_VERSION;
	}
}
