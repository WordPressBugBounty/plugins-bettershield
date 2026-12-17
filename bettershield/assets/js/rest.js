/**
 * Where a request goes, and what it carries.
 *
 * Two rules that belong to requests rather than to any screen, and that a
 * screen therefore cannot be the place to test: which REST root a path
 * resolves against, and how the log's filters are written onto a query string.
 *
 * ## The root
 *
 * WordPress installs its own middleware that turns a path into a URL against
 * the REST root of whichever site served the page. On a network screen that is
 * the main site, which is also where the routes carrying network state are
 * registered — so it is right today by coincidence rather than by anything
 * said out loud. This says it out loud.
 *
 * Ordering matters and is the reason the path is removed rather than merely
 * resolved. Middleware registered later runs first, so ours would set a URL
 * and core's would then recompute one from the path it left behind. Handing
 * the rest of the chain a request that has a URL and no path is what makes the
 * decision stick.
 */

import { __ } from '@wordpress/i18n';

/**
 * @param {string} root Absolute REST root, ending in a slash or a query.
 * @return {Function} An apiFetch middleware.
 */
export function rootURLMiddleware( root ) {
	return ( options, next ) => {
		if ( 'string' !== typeof options.path || options.url ) {
			return next( options );
		}

		let path = options.path.replace( /^\//, '' );

		/*
		 * A site with plain permalinks has its REST root in a query string
		 * (`…/?rest_route=/`), so the path's own `?` has to become an `&` or
		 * the route arrives with its filters attached to nothing.
		 */
		if ( -1 !== root.indexOf( '?' ) ) {
			path = path.replace( '?', '&' );
		}

		const resolved = { ...options, url: root + path };

		// Removed, not merely overridden: core's own root middleware runs
		// after this one and would rebuild the URL from whatever path it
		// still found on the request.
		delete resolved.path;

		return next( resolved );
	};
}

/**
 * A fallback for a host that answers `/wp-json/` with its own page before
 * WordPress runs: a request that comes back as something other than JSON is
 * asked again at the root every host routes (`…/?rest_route=/`), and every
 * request after it goes there first. Every screen otherwise said only that
 * it could not be loaded (#3175).
 *
 * @param {string} queryRoot The `?rest_route=` root, from the server.
 * @return {Function} An apiFetch middleware.
 */
export function queryRootFallback( queryRoot ) {
	const viaQuery = rootURLMiddleware( queryRoot );
	// Already sent the way every host routes: nothing to fall back to.
	let routed = 'undefined' !== typeof window && 'string' === typeof window.wpApiSettings?.root && window.wpApiSettings.root.includes( 'rest_route=' );

	return ( options, next ) => {
		// A read only: a write that answered with a notice may already have
		// run, and must not be sent twice.
		const method = String( options.method || 'GET' ).toUpperCase();

		if ( 'string' !== typeof options.path || options.url ) {
			return next( options );
		}

		if ( routed ) {
			return viaQuery( options, next );
		}

		return next( options ).catch( ( error ) => {
			if ( ! error || 'invalid_json' !== error.code ) {
				throw error;
			}

			// The site asks itself again now rather than a day from now, so
			// the next screen starts on the address that works and a sign-in
			// address that stopped opening is reported (#3195). Once, however
			// many of a screen's first requests were already on their way.
			if ( ! routed ) {
				Promise.resolve( viaQuery( { path: '/bettershield/v1/mcp/connection?recheck=1', method: 'GET' }, next ) ).catch( () => {} );
			}

			routed = true;

			if ( 'GET' === method ) {
				return viaQuery( options, next );
			}

			// A write is never sent twice, but the next press goes the way
			// that works, and says so plainly rather than core's "not a valid
			// JSON response", which was the first thing a screen whose data
			// came preloaded showed on such a host.
			throw {
				...error,
				message: __( 'The site’s answer couldn’t be read, so this may not have finished. Try again.', 'bettershield' ),
			};
		} );
	};
}

/**
 * The activity filters as the routes take them. The unfiltered value of each
 * is absent, so an untouched screen asks for a bare listing.
 *
 * Shared by the listing, the export and the network's union log, because all
 * three narrow the same record and a second spelling would let two of them
 * disagree about what a filter means.
 *
 * @param {Object}  filters The filter state, including `site` on a network.
 * @param {?number} cursor  Where the next page starts.
 * @return {string} A leading-`?` query string, or an empty string.
 */
/**
 * A day from the date inputs, as the instant it starts or ends at in the
 * reader's own timezone.
 *
 * The log files each row under the reader's calendar day, and a day sent as a
 * day is read in the site's timezone instead. Where the two differ, filtering
 * to a day on screen asked for other hours than the ones filed under it.
 */
function dayEdge( day, end ) {
	const date = new Date( `${ day }T${ end ? '23:59:59.999' : '00:00:00.000' }` );

	if ( Number.isNaN( date.getTime() ) ) {
		return day;
	}

	// A day the calendar does not have, February 30, rolls into the next
	// month. Sent as it is instead, so the site refuses it and the screen
	// says so, rather than filtering from a day nobody asked for.
	const same = [ date.getFullYear(), String( date.getMonth() + 1 ).padStart( 2, '0' ), String( date.getDate() ).padStart( 2, '0' ) ].join( '-' );

	return same === day ? date.toISOString() : day;
}

export function logQuery( filters, cursor ) {
	const params = new window.URLSearchParams();

	if ( cursor ) {
		params.set( 'cursor', String( cursor ) );
	}

	if ( 'all' !== filters.area ) {
		params.set( 'area', filters.area );
	}

	[ 'search', 'actor' ].forEach( ( name ) => {
		if ( filters[ name ] ) {
			params.set( name, filters[ name ] );
		}
	} );

	if ( filters.from ) {
		params.set( 'from', dayEdge( filters.from, false ) );
	}

	if ( filters.to ) {
		params.set( 'to', dayEdge( filters.to, true ) );
	}

	// One network, by the label a row shows. Sent as `prefix`: on the route,
	// `network` already means reading every site of one.
	if ( filters.network ) {
		params.set( 'prefix', filters.network );
	}

	// A list on the wire, because the route takes one. The control picks a
	// single site today; naming it this way means widening that to two is a
	// change to the control alone.
	if ( filters.site ) {
		params.set( 'sites[]', String( filters.site ) );
	}

	const query = params.toString();

	return query ? '?' + query : '';
}

/**
 * The routes whose answers are text for a person to read, and the fields of
 * those answers that hold it. Everything else a route returns is left as it
 * came: a setting the owner can edit must be saved back as it was read, and
 * the usage report's preview must show the report exactly as it is sent.
 */
const PROSE_ROUTES = /\/bettershield\/v1\/(overview|findings|hardening|log|vulnerabilities|integrity|settings\/alerts|settings\/usage(?!\/preview)|quick-setup|onboarding)(\/|\?|$)/;
const PROSE_FIELDS = new Set( [ 'title', 'why', 'why_not', 'break_note', 'description', 'summary', 'label', 'area_label', 'text', 'note', 'what', 'effect', 'changes', 'line', 'lines', 'detail', 'message', 'body', 'reason', 'headline' ] );

/**
 * Routes whose writes answer with the report the screen then shows, and hold
 * no setting to save back: their answers are named on every method.
 */
const PROSE_ANY_METHOD = /\/bettershield\/v1\/integrity(\/|\?|$)/;

/**
 * The plugin's name in a line the server wrote.
 *
 * @param {string} line The line.
 * @param {string} name The name to use.
 * @return {string} The line, the paid tier's own name left alone.
 */
export function withName( line, name ) {
	return line.replace( /BetterShield(?! Ultra)/g, () => name );
}

function nameProse( value, name, field = '' ) {
	if ( 'string' === typeof value ) {
		return PROSE_FIELDS.has( field ) ? withName( value, name ) : value;
	}

	if ( Array.isArray( value ) ) {
		return value.map( ( item ) => nameProse( item, name, field ) );
	}

	if ( value && 'object' === typeof value ) {
		return Object.fromEntries( Object.entries( value ).map( ( [ key, item ] ) => [ key, nameProse( item, name, key ) ] ) );
	}

	return value;
}

/**
 * Lines the server wrote name the plugin as the owner's label (Ultra #779).
 * The same lines feed mail and Site Health, where the plugin keeps its own
 * name, so the screens say it here, from one place, not each line from its
 * own spot in PHP.
 *
 * @param {Function} brand Returns the name the screens use.
 * @return {Function} An apiFetch middleware.
 */
export function proseMiddleware( brand ) {
	return ( options, next ) => {
		const request = next( options );
		const path = 'string' === typeof options.path ? options.path : '';

		// A raw answer (parse: false) is a Response, not lines: left as it came.
		if ( ! PROSE_ROUTES.test( path ) || ( 'GET' !== ( options.method || 'GET' ).toUpperCase() && ! PROSE_ANY_METHOD.test( path ) ) || false === options.parse ) {
			return request;
		}

		return request.then( ( data ) => {
			const name = brand();

			return 'BetterShield' === name ? data : nameProse( data, name );
		} );
	};
}
