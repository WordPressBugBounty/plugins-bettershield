/**
 * After the Quick Setup, for each plugin it handed jobs from that is still
 * active: its settings came over, and they take effect in BetterShield once
 * it is switched off. Shown on this plugin's own screens only, until it is
 * deactivated or the notice is closed. Where the site has the setup's
 * deactivation on, its button is WordPress's own Deactivate; otherwise it
 * says it opens the Plugins screen, where the owner switches it off.
 */

import './SwitchOffNotice.css';

import { useEffect, useRef, useState } from '@wordpress/element';
import { __, _n, sprintf } from '@wordpress/i18n';
import { listOf } from '../../setup/format';
import { useStore } from '../../store';
import Alert from '../ui/Alert';
import Button from '../ui/Button';
import { focusIfLost } from '../ui/focus';
import brand from '../setup/brand';

/**
 * What else switching the plugin off stops, in words, or [] when nothing
 * BetterShield does not take over.
 *
 * @param {string[]} jobs Job slugs the plugin keeps doing.
 * @return {string[]} Each in words.
 */
export function alsoStops( jobs ) {
	const named = {
		firewall: __( 'its firewall', 'bettershield' ),
		backups: __( 'its backups', 'bettershield' ),
		login_url: __( 'its custom sign-in address', 'bettershield' ),
		vulnerabilities: __( 'its blocking of known security holes', 'bettershield' ),
		https_redirect: __( 'its HTTPS redirect', 'bettershield' ),
	};

	return ( jobs || [] ).filter( ( job ) => named[ job ] ).map( ( job ) => named[ job ] );
}

/**
 * Whether the plugin runs the site's backups while nothing of its came
 * over: then it stays, and only its own sign-in protection goes.
 * Deactivating it was the one step offered, for a plugin whose backups
 * BetterShield doesn't replace (#3174). A security plugin with only a
 * firewall besides is still offered the move.
 *
 * @param {Object} plugin One entry of onboarding.switch_off.
 * @return {boolean} Whether to keep it.
 */
export function keepsIt( plugin ) {
	return false === plugin.brought && ! plugin.moves_accounts && ( plugin.also || [] ).includes( 'backups' );
}

/**
 * The description for one plugin.
 *
 * @param {Object} plugin One entry of onboarding.switch_off.
 * @return {string} The sentences.
 */
export function switchOffText( plugin ) {
	// Switched off before its held address came over (#3120).
	if ( plugin.address_left ) {
		return [
			sprintf(
				/* translators: %s: a plugin's name. */
				__( '%s was deactivated before its sign-in address came over, so people sign in at the usual page again.', 'bettershield' ),
				plugin.name
			),
			__( 'Choose a new address under Login & Access, or turn the plugin back on to bring its address over once recovery is set up.', 'bettershield' ),
		].join( ' ' );
	}

	// Its address can't come over at all: switched off, sign-in is public at
	// the usual page, so it is not called migrated (#3120).
	if ( plugin.address_lost ) {
		return sprintf(
			/* translators: 1: a plugin's name, 2: this plugin's name, or the label the site owner gave it. */
			__( 'Its address can’t come over to %2$s. Deactivating %1$s puts sign-in back at the usual page, so choose a new address under Login & Access first.', 'bettershield' ),
			plugin.name,
			brand()
		);
	}

	// The address is held for the way back in and comes over only while the
	// plugin is on: say so, rather than asking for it to be switched off.
	if ( plugin.address_waits ) {
		return [
			__( 'Its sign-in address comes over once a recovery link or recovery codes work here.', 'bettershield' ),
			sprintf(
				/* translators: %s: a plugin's name. */
				__( 'Keep %s on until then. Deactivating it now puts sign-in back at the usual page.', 'bettershield' ),
				plugin.name
			),
		].join( ' ' );
	}

	const parts = [];

	// "Migrated" only where something was brought over (#3118).
	if ( false !== plugin.brought ) {
		parts.push(
			sprintf(
				/* translators: 1: a plugin's name, 2: this plugin's name, or the label the site owner gave it. */
				__( 'Deactivate %1$s to access and use these settings in %2$s.', 'bettershield' ),
				plugin.name,
				brand()
			)
		);
	} else if ( plugin.moves_accounts ) {
		parts.push(
			sprintf(
				/* translators: 1: a plugin's name, 2: this plugin's name, or the label the site owner gave it. */
				__( 'Deactivate %1$s to move its two-factor accounts to %2$s.', 'bettershield' ),
				plugin.name,
				brand()
			)
		);
	} else if ( keepsIt( plugin ) ) {
		// Named once, in the title: here it is "it" (#3174).
		return sprintf(
			/* translators: 1: what else it does, e.g. "its firewall and its backups", 2: this plugin's name, or the label the site owner gave it. */
			__( 'Nothing came over. Keep it for %1$s, and turn off its own sign-in protection in its settings so only %2$s does this.', 'bettershield' ),
			listOf( alsoStops( plugin.also ) ),
			brand()
		);
	} else {
		parts.push( sprintf( /* translators: %s: the plugin's name, or the label the site owner gave it. */ __( 'Nothing came over. Deactivate it so only %s does this.', 'bettershield' ), brand() ) );
	}

	if ( plugin.two_factor && false !== plugin.moves_accounts ) {
		// The line above already said the accounts move when it is deactivated.
		parts.push(
			false === plugin.brought && plugin.moves_accounts
				? __( 'They keep their authenticator app.', 'bettershield' )
				: sprintf( /* translators: %s: the plugin's name, or the label the site owner gave it. */ __( 'Accounts with two-factor there move to %s when it is deactivated, and keep their authenticator app.', 'bettershield' ), brand() )
		);
	}

	const also = alsoStops( plugin.also );

	if ( also.length ) {
		parts.push(
			sprintf(
				/* translators: %s: what else it does, e.g. "its firewall". */
				__( 'Deactivating it also switches off %s.', 'bettershield' ),
				listOf( also )
			)
		);
	}

	return parts.join( ' ' );
}

/**
 * The title for a plugin whose settings are not waiting on anything.
 *
 * @param {Object} plugin One entry of onboarding.switch_off.
 * @return {string} The title.
 */
export function switchOffTitle( plugin ) {
	if ( false !== plugin.brought ) {
		return sprintf(
			/* translators: 1: a plugin's name, 2: this plugin's name, or the label the site owner gave it. */
			__( 'Settings have been migrated from %1$s to %2$s', 'bettershield' ),
			plugin.name,
			brand()
		);
	}

	if ( plugin.moves_accounts ) {
		return sprintf(
			/* translators: %s: a plugin's name. */
			__( 'Two-factor accounts move from %s when it’s deactivated', 'bettershield' ),
			plugin.name
		);
	}

	return sprintf(
		/* translators: 1: a plugin's name, 2: this plugin's name, or the label the site owner gave it. */
		_n( '%2$s now does %1$s’s job', '%2$s now does %1$s’s jobs', ( plugin.jobs || [] ).length || 1, 'bettershield' ),
		plugin.name,
		brand()
	);
}

export default function SwitchOffNotice() {
	const { resources, dismissSwitchOff, busy } = useStore();
	const overview = resources.overview;
	const plugins = overview && 'ready' === overview.status ? overview.data?.onboarding?.switch_off || [] : [];
	/*
	 * Past the first, the notices wait behind one button, as the migrate
	 * notices do: six or seven stacked pushed the score far below the fold
	 * on a phone (#3116).
	 */
	const [ all, setAll ] = useState( false );
	const second = useRef( null );
	const shown = all ? plugins : plugins.slice( 0, 1 );
	const more = plugins.length - shown.length;

	useEffect( () => {
		if ( all ) {
			focusIfLost( second.current );
		}
	}, [ all ] );

	if ( ! plugins.length ) {
		return null;
	}

	return (
		<div className="bs-ds-switchoff">
			{ shown.map( ( plugin, index ) => (
				<Alert
					key={ plugin.file }
					alertRef={ 1 === index ? second : undefined }
					tone="info"
					layout="default"
					title={
						plugin.address_left
							? sprintf(
									/* translators: %s: a plugin's name. */
									__( '%s’s sign-in address didn’t come over', 'bettershield' ),
									plugin.name
							  )
							: plugin.address_lost
							? sprintf(
									/* translators: %s: a plugin's name. */
									__( '%s’s sign-in address doesn’t come over', 'bettershield' ),
									plugin.name
							  )
							: plugin.address_waits
							? sprintf(
									/* translators: %s: a plugin's name. */
									__( '%s’s sign-in address is waiting to come over', 'bettershield' ),
									plugin.name
							  )
							: switchOffTitle( plugin )
					}
					desc={ switchOffText( plugin ) }
					onDismiss={ 'switch-off' === busy ? undefined : () => dismissSwitchOff( plugin.file ) }
					// Several notices sit together: each names its plugin (#3116).
					/* translators: %s: a plugin's name. */
					dismissLabel={ sprintf( __( 'Dismiss the notice about %s', 'bettershield' ), plugin.name ) }
					actions={
						plugin.address_left || plugin.address_lost ? (
							<Button type="secondary" size="sm" href={ plugin.login_url }>
								{ __( 'Open Login & Access', 'bettershield' ) }
							</Button>
						) : plugin.address_waits ? (
							<Button type="secondary" size="sm" href={ plugin.recovery_url }>
								{ __( 'Set Up Recovery', 'bettershield' ) }
							</Button>
						) : plugin.deactivate_url && ! keepsIt( plugin ) ? (
							<Button type="secondary" size="sm" href={ plugin.deactivate_url }>
								{ __( 'Deactivate', 'bettershield' ) }
							</Button>
						) : (
							<Button type="secondary" size="sm" href={ plugin.plugins_url }>
								{ __( 'Open Plugins', 'bettershield' ) }
							</Button>
						)
					}
				/>
			) ) }
			{ more > 0 ? (
				<div className="bs-ds-switchoff__more">
					<Button type="link" size="sm" onClick={ () => setAll( true ) }>
						{ sprintf(
							/* translators: %d: how many more plugins are left to switch off. */
							_n( 'Show %d More Plugin', 'Show %d More Plugins', more, 'bettershield' ),
							more
						) }
					</Button>
				</div>
			) : null }
		</div>
	);
}
