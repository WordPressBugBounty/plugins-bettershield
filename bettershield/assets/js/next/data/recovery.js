/**
 * The rules behind what Protection › Recovery says about the way back in: where
 * the recovery link stands, and how each readiness check came out.
 *
 * Read by the tab's strip and by its readiness card, so the two cannot
 * disagree about a link or a count.
 */

import { __, sprintf } from '@wordpress/i18n';
import { download } from '../../ui/download';

/**
 * No printed codes, in words: none issued yet, or a set whose every code has
 * been used. "None issued" of a set used up was untrue, as "0 left" was of
 * one never issued (#1931).
 *
 * @param {boolean} issued Whether a set was ever issued here.
 * @return {string} The words.
 */
export function noCodesWord( issued ) {
	return issued ? __( 'All used', 'bettershield' ) : __( 'None issued', 'bettershield' );
}

/**
 * Where the link stands, as one word for the strip. The readiness report is
 * the fuller answer (it knows about expiry and a refused email), so it is read
 * first, and the overview's two flags only when there is no report.
 *
 * @param {Object} data The overview payload.
 * @return {string} available, missing, expired, refused or unsaved.
 */
export function linkState( data ) {
	const report = data.recovery_readiness;

	if ( report && report.link ) {
		return report.link;
	}

	if ( ! data.recovery_link_exists ) {
		return 'missing';
	}

	// A link held only from a screen counts once the owner says it was saved.
	if ( data.recovery_link_saveable ) {
		return false === data.recovery_link_mailed ? 'refused' : 'unsaved';
	}

	return false === data.recovery_link_mailed && ! data.recovery_link_saved ? 'refused' : 'available';
}

/*
 * What each check's answer means for the one question the card exists for:
 * would the way back in work today. "good" is evidence it would; "attention"
 * is something to do; "idle" is a check that has not been asked to run, which
 * is neither a pass nor a fault.
 */

/**
 * @param {Object} report The readiness report.
 * @return {string} good or attention.
 */
export function linkTone( report ) {
	return 'available' === report.link ? 'good' : 'attention';
}

/**
 * @param {Object} report The readiness report.
 * @return {string} good, idle or attention.
 */
export function mailTone( report ) {
	if ( 'accepted' === report.mail ) {
		return 'good';
	}

	return 'off' === report.mail || 'untested' === report.mail ? 'idle' : 'attention';
}

/**
 * How many of the checks answered well, for the strip.
 *
 * Out of the four the card lists, always: leaving the weekly email check out
 * while it is off read "2 of 3" above a card of four (#2574). Off counts as
 * not checked, as untested does.
 *
 * @param {?Object} report The readiness report.
 * @return {{ good: number, total: number }} The count.
 */
export function readinessCount( report ) {
	if ( ! report ) {
		return { good: 0, total: 4 };
	}

	const tones = [
		linkTone( report ),
		// As the codes row reads it: one left or an older set asks for a new set.
		report.offline_codes > 1 && ! report.offline_codes_older ? 'good' : 'attention',
		report.administrators_with_email > 0 ? 'good' : 'attention',
		mailTone( report ),
	];

	return { good: tones.filter( ( tone ) => 'good' === tone ).length, total: tones.length };
}

/**
 * How long a recovery pause lasts, in words, as the site sets it: "1 hour"
 * unless the length was changed.
 *
 * @return {string} e.g. "1 hour", "30 mins".
 */
export function pauseLength() {
	return window.bettershield?.pauseLength || __( '1 hour', 'bettershield' );
}

/**
 * The site a code address names, for a printout's or a file's title: its
 * host with any port, and the folder a subsite of a network is at. Every
 * subsite had the same title before, and the port was dropped (#3124). The
 * page's own host stands in when the address is missing or unreadable.
 *
 * @param {string} address
 * @return {string} e.g. "example.org/shop".
 */
export function codesHost( address ) {
	try {
		const url = new URL( address );

		// The code address ends at the sign-in script, which names no site.
		return url.host + url.pathname.replace( /\/wp-login\.php$/, '' ).replace( /\/+$/, '' );
	} catch ( error ) {
		return window.location.host;
	}
}

/**
 * The printed codes as text: what they are for, where to use one, and the
 * codes. What Download saves and Copy All copies.
 *
 * @param {string[]} codes   The codes.
 * @param {string}   address Where a code is added to.
 * @return {string} The sheet.
 */
export function codesSheet( codes, address ) {
	return (
		sprintf(
			/* translators: %s: the site's address, e.g. "example.org/shop". */
			__( 'BetterShield recovery codes for %s', 'bettershield' ),
			codesHost( address )
		) +
		'\n' +
		sprintf(
			/* translators: 1: the address a code is added to, 2: how long the pause lasts, e.g. "1 hour". */
			__( 'If you are locked out, open %1$s followed by one of these codes. Each works once and pauses BetterShield’s protections for %2$s. Keep this off this site.', 'bettershield' ),
			address,
			pauseLength()
		) +
		'\n\n' +
		codes.join( '\n' ) +
		'\n'
	);
}

/**
 * The printed codes as a file, as the Recovery tab and Quick Setup both
 * download them, named for the site so two sites' files don't share a name.
 *
 * @param {string[]} codes   The codes.
 * @param {string}   address Where a code is added to.
 */
export function keepSheet( codes, address ) {
	const site = codesHost( address )
		.toLowerCase()
		.replace( /[^a-z0-9]+/g, '-' )
		.replace( /^-+|-+$/g, '' );

	download( `bettershield-recovery-codes${ site ? `-${ site }` : '' }.txt`, codesSheet( codes, address ) );
}
