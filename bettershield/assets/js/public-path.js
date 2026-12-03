/**
 * Where the files this bundle loads later are fetched from.
 *
 * The build works it out from wherever this script itself was loaded, so a
 * site that serves the script from somewhere else (minified or combined into
 * a cache folder) fetched the QR code encoder from that folder, got a 404,
 * and drew an empty box (#3166). The page prints the plugin's own build
 * folder before the script; with nothing printed, the build's own lookup
 * stands.
 *
 * Imported first, so it runs before anything is fetched.
 */

const base = 'undefined' !== typeof window ? window.bettershieldBuildUrl : '';

if ( 'string' === typeof base && '' !== base ) {
	// eslint-disable-next-line no-undef, camelcase -- webpack's own variable, read when a chunk is fetched.
	__webpack_public_path__ = base;
}
