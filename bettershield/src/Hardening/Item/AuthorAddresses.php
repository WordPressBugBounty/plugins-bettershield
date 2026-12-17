<?php
/**
 * Hardening item: author page addresses that do not carry the login name.
 *
 * WordPress builds an author's address, `/author/<slug>/`, from the account's
 * `user_nicename`, which it makes from the login name. Every post's author
 * link then publishes half of what signing in needs. This gives each account
 * that has published something a slug made from its display name, or a
 * neutral `author-…` one where the display name is empty, carries the
 * login or is another account's login, and answers an author archive or
 * feed still reached by a login-name slug, by name or by number, as it
 * answers a login or a number nobody holds. A redirect would keep old
 * links working and would also confirm the login to anyone who guesses it, so
 * there is none.
 *
 * While it is on, a new account is given such a slug as it is created, an
 * author as their account is saved, and an account gets one when a post of
 * its goes out, when it is made the author of a published post, or when a
 * deleted account's posts are handed to it. Nothing of this runs on the
 * store's checkout. Undo puts back the slugs this changed, where nothing has changed them
 * since.
 *
 * Accounts are shared by every site of a network, so on a network it is not
 * one site's choice and is not offered.
 *
 * @package BetterShield
 */

declare( strict_types=1 );

namespace BetterShield\Hardening\Item;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class AuthorAddresses {

	public const ITEM = 'author_addresses';

	/**
	 * The slugs this changed, by account: what each was and what it was set
	 * to, so undo can put back only what is still as it was left. Not
	 * autoloaded; deleted on undo.
	 */
	public const OPTION = 'bettershield_author_addresses';

	/**
	 * The longest slug WordPress stores.
	 */
	private const MAX = 50;

	/**
	 * Authors read at a time on apply.
	 */
	private const BATCH = 200;

	/**
	 * @return array{available: bool, reason?: string, note: ?string}
	 */
	public static function availability(): array {
		if ( is_multisite() ) {
			return array(
				'available' => false,
				// Not `network_admin`: the network's screens do not offer it
				// either, so its label and link must not send anyone there.
				'reason'    => 'network',
				'note'      => __( 'On a network, accounts and their author addresses are shared by every site, so one site can’t change them.', 'bettershield' ),
			);
		}

		return array(
			'available' => true,
			'note'      => null,
		);
	}

	/**
	 * @param array<string, mixed> $options Unused.
	 * @return array{tokens: string[], notes: string[]}|\WP_Error
	 */
	public static function apply( array $options ) {
		unset( $options );

		$plan = array();

		for ( $page = 1; ; $page++ ) {
			$batch = self::authors( $page );

			foreach ( $batch as $user ) {
				$id    = (int) $user->ID;
				$login = (string) $user->user_login;
				$was   = (string) $user->user_nicename;

				if ( ! self::reveals( $login, $was ) ) {
					continue;
				}

				$plan[ $id ] = array(
					'was' => $was,
					'now' => self::slug_for( $login, (string) $user->display_name, $id, array_column( $plan, 'now' ) ),
				);
			}

			if ( count( $batch ) < self::BATCH ) {
				break;
			}
		}

		// The way back is stored before anything changes.
		if ( array() !== $plan && ! self::keep( $plan ) ) {
			return new \WP_Error( 'bettershield_option_failed', __( 'Nothing was changed: the author addresses to come back to could not be stored.', 'bettershield' ) );
		}

		$changed = 0;

		foreach ( $plan as $id => $row ) {
			if ( self::write( (int) $id, $row['now'] ) ) {
				++$changed;
			}
		}

		return array(
			'tokens' => array(),
			'notes'  => array(
				0 === $changed
					? __( 'No author address showed a login name, so none changed. New accounts get a different name from now on.', 'bettershield' )
					: sprintf(
						/* translators: %d: number of author page addresses changed. */
						_n( '%d author address changed. Links to the old one now show “page not found”.', '%d author addresses changed. Links to the old ones now show “page not found”.', $changed, 'bettershield' ),
						$changed
					),
			),
		);
	}

	/**
	 * Put back each slug this changed that still reads as it was left.
	 *
	 * @param array<string, mixed> $state Unused.
	 * @return array{notes: string[]}
	 */
	public static function revert( array $state ): array {
		unset( $state );

		$plan = get_option( self::OPTION );
		$kept = 0;

		foreach ( is_array( $plan ) ? $plan : array() as $id => $row ) {
			$user = get_userdata( (int) $id );

			if ( ! $user instanceof \WP_User || ! is_array( $row ) ) {
				continue;
			}

			$was   = (string) ( $row['was'] ?? '' );
			$taken = get_user_by( 'slug', $was );

			// Changed since, or the old slug is someone else's now.
			if ( '' === $was || (string) ( $row['now'] ?? '' ) !== $user->user_nicename || ( $taken instanceof \WP_User && (int) $taken->ID !== (int) $id ) ) {
				++$kept;

				continue;
			}

			self::write( (int) $id, $was );
		}

		delete_option( self::OPTION );

		$notes = array();

		if ( $kept > 0 ) {
			$notes[] = sprintf(
				/* translators: %d: number of author page addresses. */
				_n( '%d author address was changed since, so it was left as it is.', '%d author addresses were changed since, so they were left as they are.', $kept, 'bettershield' ),
				$kept
			);
		}

		return array( 'notes' => $notes );
	}

	/**
	 * @param array<string, mixed> $state Unused.
	 */
	public static function enforce( array $state ): void {
		unset( $state );

		add_filter( 'wp_pre_insert_user_data', array( self::class, 'on_save' ), 10, 3 );
		add_action( 'transition_post_status', array( self::class, 'on_publish' ), 10, 3 );
		add_action( 'deleted_user', array( self::class, 'on_reassign' ), 10, 2 );
		add_filter( 'request', array( self::class, 'hide_login_name' ) );
		// Before core's 404 handling and its canonical redirect, which would
		// send an author archive reached by number to the login-name address.
		add_filter( 'pre_handle_404', array( self::class, 'refuse_login_address' ), 10, 2 );
	}

	/**
	 * @param array<string, mixed> $state Unused.
	 */
	public static function unenforce( array $state ): void {
		unset( $state );

		remove_filter( 'wp_pre_insert_user_data', array( self::class, 'on_save' ), 10 );
		remove_action( 'transition_post_status', array( self::class, 'on_publish' ), 10 );
		remove_action( 'deleted_user', array( self::class, 'on_reassign' ), 10 );
		remove_filter( 'request', array( self::class, 'hide_login_name' ), 10 );
		remove_filter( 'pre_handle_404', array( self::class, 'refuse_login_address' ), 10 );
	}

	/**
	 * @param array<string, mixed> $state Unused.
	 */
	public static function is_enforced( array $state ): bool {
		unset( $state );

		return false !== has_filter( 'wp_pre_insert_user_data', array( self::class, 'on_save' ) )
			&& false !== has_action( 'transition_post_status', array( self::class, 'on_publish' ) )
			&& false !== has_action( 'deleted_user', array( self::class, 'on_reassign' ) )
			&& false !== has_filter( 'request', array( self::class, 'hide_login_name' ) )
			&& false !== has_filter( 'pre_handle_404', array( self::class, 'refuse_login_address' ) );
	}

	/**
	 * A new account, or an author's account as it is saved, gets a slug that
	 * is not its login name. Never on the store's checkout, where nothing of
	 * ours runs; an account that has published nothing keeps its slug when
	 * saved, as it has no address a page links to.
	 *
	 * @param array<string, mixed> $data   The row about to be written.
	 * @param bool                 $update Whether the account exists already.
	 * @param int|null             $id     The account, when it exists.
	 * @return array<string, mixed>
	 */
	public static function on_save( $data, $update = false, $id = null ) {
		if ( ! is_array( $data ) || \BetterShield\Support\Checkout::is_checkout_request() ) {
			return $data;
		}

		$id = $update ? (int) $id : 0;

		if ( $update && ( $id <= 0 || ! self::has_published( $id ) ) ) {
			return $data;
		}

		$user = $id > 0 ? get_userdata( $id ) : false;

		// Core adds the login to the row for a new account only.
		$login = (string) ( $data['user_login'] ?? ( $user instanceof \WP_User ? $user->user_login : '' ) );

		if ( '' === $login || ! self::reveals( $login, (string) ( $data['user_nicename'] ?? '' ) ) ) {
			return $data;
		}

		$slug = self::slug_for( $login, (string) ( $data['display_name'] ?? '' ), $id );

		// An account that exists gets the same way back as one changed on
		// apply. A new one had no address before this.
		if ( $user instanceof \WP_User ) {
			$plan        = get_option( self::OPTION );
			$plan        = is_array( $plan ) ? $plan : array();
			$plan[ $id ] = array(
				'was' => $user->user_nicename,
				'now' => $slug,
			);

			if ( ! self::keep( $plan ) ) {
				return $data;
			}
		}

		$data['user_nicename'] = $slug;

		return $data;
	}

	/**
	 * A published post's author gets a new address as it is saved: when the
	 * post goes out, and when a post already out is given another author, so
	 * the post's author link works and does not carry the login.
	 *
	 * @param string   $new_status The status the post is moving to.
	 * @param string   $old_status The status it had.
	 * @param \WP_Post $post       The post.
	 */
	public static function on_publish( $new_status, $old_status, $post ): void {
		unset( $old_status );

		if ( 'publish' !== $new_status || ! $post instanceof \WP_Post || ! in_array( $post->post_type, self::types(), true ) ) {
			return;
		}

		self::give( (int) $post->post_author );
	}

	/**
	 * The account a deleted account's posts were handed to gets a new address,
	 * where one of them is published. Core moves the posts with one query and
	 * no post hook, then says the account is gone.
	 *
	 * @param int      $id       The deleted account.
	 * @param int|null $reassign The account given its posts, if any.
	 */
	public static function on_reassign( $id, $reassign = null ): void {
		unset( $id );

		$to = (int) $reassign;

		if ( $to > 0 && self::has_published( $to ) ) {
			self::give( $to );
		}
	}

	/**
	 * Give one account a slug that is not its login, keeping the way back.
	 */
	private static function give( int $id ): void {
		$user = get_userdata( $id );

		if ( ! $user instanceof \WP_User || ! self::reveals( $user->user_login, $user->user_nicename ) ) {
			return;
		}

		$plan                   = get_option( self::OPTION );
		$plan                   = is_array( $plan ) ? $plan : array();
		$plan[ (int) $user->ID ] = array(
			'was' => $user->user_nicename,
			'now' => self::slug_for( $user->user_login, $user->display_name, (int) $user->ID ),
		);

		if ( self::keep( $plan ) ) {
			self::write( (int) $user->ID, $plan[ (int) $user->ID ]['now'] );
		}
	}

	/**
	 * An address by name that carries an account's login is looked up as a
	 * name no account can hold, before the query runs, so every form of it
	 * (a search, a tag, a preview, a feed, a sitemap) is answered exactly as
	 * for a login that does not exist. Any difference would confirm the
	 * login. Slugs are at most 50 characters, so one longer names nobody.
	 *
	 * @param mixed $vars The query variables parsed from the request.
	 * @return mixed
	 */
	public static function hide_login_name( $vars ) {
		if ( is_admin() || ! is_array( $vars ) || ! isset( $vars['author_name'] ) || ! is_string( $vars['author_name'] ) || '' === $vars['author_name'] ) {
			return $vars;
		}

		// As the query reads it: the last part of a nested name, made into a slug.
		$parts = array_values( array_filter( explode( '/', $vars['author_name'] ) ) );
		$name  = sanitize_title_for_query( (string) end( $parts ) );
		$user  = '' !== $name ? get_user_by( 'slug', $name ) : false;

		if ( $user instanceof \WP_User && self::reveals( $user->user_login, $user->user_nicename ) ) {
			$vars['author_name'] = str_repeat( 'x', self::MAX + 1 );
		}

		return $vars;
	}

	/**
	 * An author archive or feed reached by number, for an account whose slug
	 * carries its login (core would redirect it to that address), is
	 * answered exactly as a number no account holds: core's own 404 check
	 * then reads nobody, so the page is "page not found" and the feed an
	 * empty one, with the same headers in the same order, and the number
	 * asked for stays the queried ID as it does for a missing account.
	 * Addresses by name are handled before the query, in `hide_login_name()`.
	 *
	 * Runs on `pre_handle_404`: after the query, before core's 404 handling,
	 * its headers and its canonical redirect, and has core handle the 404
	 * for what is left.
	 *
	 * @param mixed          $preempt Whether 404 handling is already taken over.
	 * @param \WP_Query|null $query   The main query.
	 * @return mixed
	 */
	public static function refuse_login_address( $preempt = false, $query = null ) {
		if ( ! $query instanceof \WP_Query ) {
			$query = $GLOBALS['wp_query'] ?? null;
		}

		if ( false !== $preempt || ! $query instanceof \WP_Query || ! $query->is_author() ) {
			return $preempt;
		}

		$asked  = (int) $query->get( 'author' );
		$object = $query->get_queried_object();
		// With a tag or a category beside it, the queried object is the
		// term, and core's 404 check still asks whether the number is an
		// account here.
		$user = $object instanceof \WP_User ? $object : ( $asked > 0 ? get_userdata( $asked ) : false );

		if ( ! $user instanceof \WP_User || ! self::reveals( $user->user_login, $user->user_nicename ) ) {
			return $preempt;
		}

		// A number no account holds, so whatever reads the variable again
		// (core's 404 check, its canonical redirect, the archive's feed
		// link) finds nobody, as for a missing account. Zero would not do:
		// core reads it as the author of the post in hand.
		$query->set( 'author', PHP_INT_MAX );
		$query->set( 'author_name', '' );

		if ( $object instanceof \WP_User ) {
			$query->queried_object    = false;
			$query->queried_object_id = $asked;
		}

		$query->posts             = array();
		$query->post              = null;
		$query->post_count        = 0;
		$query->found_posts       = 0;
		$query->max_num_pages     = 0;

		$wp = $GLOBALS['wp'] ?? null;

		if ( ! $wp instanceof \WP ) {
			return $preempt;
		}

		// Core's own 404 handling, now reading nobody (this filter steps
		// aside on the second pass). Where it answers "page not found", the
		// queried object is left as core leaves it for a number nobody holds.
		$wp->handle_404();

		if ( $query->is_404() && $object instanceof \WP_User ) {
			self::leave_as_missing( $query, $asked );
		}

		return true;
	}

	/**
	 * Leave the queried object of a refused author archive as core leaves it
	 * for a number no account holds. Versions differ: WordPress 6.7 keeps
	 * the failed lookup (false) with the number as the queried ID, and later
	 * versions keep nothing and look again, which on a 404 finds nobody and
	 * ID 0. Core itself is asked, on a query of its own for a number nobody
	 * holds, so the answer matches whichever version runs.
	 *
	 * @param \WP_Query $query The main query.
	 * @param int       $asked The number asked for.
	 */
	private static function leave_as_missing( \WP_Query $query, int $asked ): void {
		$probe            = new \WP_Query();
		$probe->is_author = true;
		$probe->set( 'author', PHP_INT_MAX );
		$probe->get_queried_object();

		if ( isset( $probe->queried_object ) ) {
			$query->queried_object    = $probe->queried_object;
			$query->queried_object_id = $asked;
			return;
		}

		$query->queried_object    = null;
		$query->queried_object_id = null;
	}

	/**
	 * Whether a slug shows the login name: it is the slug WordPress makes
	 * from that login, or, for a login of three characters or more, contains
	 * it. A shorter login is in too many words to count a match as a leak.
	 */
	public static function reveals( string $login, string $slug ): bool {
		$from_login = self::login_slug( $login );

		if ( '' === $from_login || '' === $slug ) {
			return false;
		}

		$slug = strtolower( $slug );

		return $slug === $from_login || ( strlen( $from_login ) >= 3 && str_contains( $slug, $from_login ) );
	}

	/**
	 * A slug for the account: from its display name where that does not show
	 * the login and names nobody else, otherwise `author-` and a short random
	 * string. Never one another account holds as its slug or its login.
	 *
	 * @param int      $id      The account, or 0 for one not created yet.
	 * @param string[] $planned Slugs already handed out in this run.
	 */
	public static function slug_for( string $login, string $display, int $id = 0, array $planned = array() ): string {
		$base = self::cut( sanitize_title( $display ), self::MAX - 4 );

		// A display name that is another account's login would publish that
		// login, numbered or not (`writer1-2` still reads as `writer1`).
		if ( '' !== $base && ! self::reveals( $login, $base ) && ! self::names_a_login( $base, $id ) ) {
			for ( $n = 1; $n < 100; $n++ ) {
				$slug = 1 === $n ? $base : $base . '-' . $n;

				if ( self::free( $slug, $id, $planned ) ) {
					return $slug;
				}
			}
		}

		for ( $tries = 0; $tries < 20; $tries++ ) {
			$slug = 'author-' . strtolower( wp_generate_password( 8, false ) );

			if ( ! self::reveals( $login, $slug ) && self::free( $slug, $id, $planned ) ) {
				return $slug;
			}
		}

		return 'author-' . $id . '-' . strtolower( wp_generate_password( 12, false ) );
	}

	/**
	 * A slug cut to a length on whole characters, as core cuts a post's: a
	 * byte cut can end inside an encoded character and leave a broken
	 * address.
	 */
	private static function cut( string $slug, int $length ): string {
		if ( strlen( $slug ) > $length ) {
			$decoded = urldecode( $slug );
			$slug    = $decoded === $slug ? substr( $slug, 0, $length ) : utf8_uri_encode( $decoded, $length, true );
		}

		return rtrim( $slug, '-' );
	}

	/**
	 * The slug WordPress makes from a login name.
	 */
	private static function login_slug( string $login ): string {
		return strtolower( sanitize_title( mb_substr( $login, 0, self::MAX ) ) );
	}

	/**
	 * Whether nobody else holds the slug, as a slug or as a login (which
	 * would make the address read as that person's).
	 *
	 * @param string[] $planned
	 */
	private static function free( string $slug, int $id, array $planned ): bool {
		if ( in_array( $slug, $planned, true ) ) {
			return false;
		}

		// An address this changed is kept for undo, and old links still
		// point to it: handed to someone else, they would open the wrong
		// person's page, and undo could not put it back.
		$kept = get_option( self::OPTION );

		foreach ( is_array( $kept ) ? $kept : array() as $other => $row ) {
			if ( (int) $other !== $id && is_array( $row ) && $slug === (string) ( $row['was'] ?? '' ) ) {
				return false;
			}
		}

		if ( self::names_a_login( $slug, $id ) ) {
			return false;
		}

		$other = get_user_by( 'slug', $slug );

		return ! ( $other instanceof \WP_User && (int) $other->ID !== $id );
	}

	/**
	 * Whether the slug is another account's login, or the address WordPress
	 * would make from one.
	 */
	private static function names_a_login( string $slug, int $id ): bool {
		// Core reads a login through sanitize_user(), which takes the
		// encoded characters out: with nothing left, no login can match.
		if ( '' === sanitize_user( $slug ) ) {
			return false;
		}

		$other = get_user_by( 'login', $slug );

		if ( $other instanceof \WP_User && (int) $other->ID !== $id ) {
			return true;
		}

		return self::made_from_a_login( $slug, $id );
	}

	/**
	 * Whether the slug is the address WordPress would make from another
	 * account's login. Logins that could make it are those with the slug's
	 * words in order, with any separator between them; each is then made
	 * into a slug as WordPress does and compared.
	 */
	private static function made_from_a_login( string $slug, int $id ): bool {
		if ( '' === sanitize_user( $slug ) ) {
			return false;
		}

		global $wpdb;

		$like = implode( '%', array_map( array( $wpdb, 'esc_like' ), explode( '-', $slug ) ) );

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- logins that could make one slug, read while choosing it.
		$rows = $wpdb->get_results( $wpdb->prepare( "SELECT ID, user_login FROM {$wpdb->users} WHERE user_login LIKE %s LIMIT 100", $like ) );

		foreach ( is_array( $rows ) ? $rows : array() as $row ) {
			if ( (int) $row->ID !== $id && self::login_slug( (string) $row->user_login ) === $slug ) {
				return true;
			}
		}

		return false;
	}

	/**
	 * The post types a visitor can see: the only ones whose posts link to
	 * their author's address. One list for apply, saving and publishing.
	 *
	 * @return string[]
	 */
	private static function types(): array {
		return array_values( array_filter( get_post_types(), 'is_post_type_viewable' ) );
	}

	/**
	 * One page of the accounts that have published something a visitor can
	 * see, the only ones whose address a page links to.
	 *
	 * @return array<int, object>
	 */
	private static function authors( int $page ): array {
		return get_users(
			array(
				'has_published_posts' => self::types(),
				'fields'              => array( 'ID', 'user_login', 'user_nicename', 'display_name' ),
				'orderby'             => 'ID',
				'number'              => self::BATCH,
				'paged'               => $page,
				'count_total'         => false,
			)
		);
	}

	/**
	 * Whether the account is the author of anything published a visitor can
	 * see. Counted the way core counts an author's posts, from the posts
	 * table rather than through a post query other plugins may rewrite.
	 */
	private static function has_published( int $id ): bool {
		return (int) count_user_posts( $id, self::types(), true ) > 0;
	}

	/**
	 * @param array<int, array{was: string, now: string}> $plan
	 */
	private static function keep( array $plan ): bool {
		return update_option( self::OPTION, $plan, false ) || get_option( self::OPTION ) === $plan;
	}

	/**
	 * Set one account's slug. Written directly, as core's own user update
	 * would run every profile hook for a change to one column.
	 */
	private static function write( int $id, string $slug ): bool {
		global $wpdb;

		$done = $wpdb->update( $wpdb->users, array( 'user_nicename' => $slug ), array( 'ID' => $id ), array( '%s' ), array( '%d' ) );

		clean_user_cache( $id );

		return false !== $done;
	}
}
