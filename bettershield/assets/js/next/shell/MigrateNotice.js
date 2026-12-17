/**
 * After the Quick Setup, for each security plugin still doing a job
 * BetterShield can take over that nobody was asked about — the step was
 * skipped, or the plugin came after it: what BetterShield would take, and one
 * press to move it. A job kept in the setup is not offered (#3139).
 *
 * The press is the setup's own save for those choices, so the same guards
 * hold. It never switches the plugin off itself: where the person may, it
 * then follows WordPress's own Deactivate, which moves the two-factor
 * accounts as the plugin goes; elsewhere the deactivate notice that follows
 * names the Plugins screen. Closing the notice is keeping the plugin; the
 * Overview still offers the move.
 */

import './MigrateNotice.css';

import { useEffect, useRef, useState } from '@wordpress/element';
import { __, _n, sprintf } from '@wordpress/i18n';
import { listOf } from '../../setup/format';
import { formatCount } from '../../ui/count';
import { useStore } from '../../store';
import { announce } from '../../ui/announce';
import Alert from '../ui/Alert';
import Button from '../ui/Button';
import { focusIfLost } from '../ui/focus';
import { alsoStops } from './SwitchOffNotice';
import brand from '../setup/brand';

/**
 * Each job in words.
 *
 * @param {string[]} jobs Job slugs.
 * @return {string} The jobs, joined.
 */
function jobsText( jobs ) {
	const named = {
		two_factor: __( 'two-factor', 'bettershield' ),
		login_limits: __( 'sign-in limits', 'bettershield' ),
		login_url: __( 'the custom sign-in address', 'bettershield' ),
	};
	return listOf( ( jobs || [] ).filter( ( job ) => named[ job ] ).map( ( job ) => named[ job ] ) );
}

/**
 * The description for one plugin.
 *
 * @param {Object} plugin One entry of onboarding.migrate.
 * @return {string} The sentences.
 */
export function migrateText( plugin ) {
	const parts = [
		// Its settings are offered only where it has some to bring (#3118).
		false !== plugin.brings
			? sprintf(
					/* translators: 1: a plugin's name, 2: jobs, e.g. "two-factor and sign-in limits", 3: this plugin's name, or the label the site owner gave it. */
					__( '%1$s still handles %2$s here. %3$s can take this over and bring its settings with it.', 'bettershield' ),
					plugin.name,
					jobsText( plugin.jobs ),
					brand()
			  )
			: sprintf(
					/* translators: 1: a plugin's name, 2: jobs, e.g. "two-factor and sign-in limits", 3: this plugin's name, or the label the site owner gave it. */
					__( '%1$s still handles %2$s here. %3$s can take this over with its own settings; nothing comes over from %1$s.', 'bettershield' ),
					plugin.name,
					jobsText( plugin.jobs ),
					brand()
			  ),
	];

	// Its sign-in limits would loosen this site's, said before Migrate as the
	// setup's own step says it: the notice moved Wordfence's 20 tries over
	// BetterShield's 5 with no word.
	if ( plugin.looser && ( plugin.looser.fields || [] ).length ) {
		const current = plugin.looser.current || {};
		const numbers = plugin.looser.numbers || {};
		const said = {
			/* translators: 1: attempts allowed now, 2: attempts allowed after. */
			threshold: sprintf( __( 'attempts allowed go from %1$s to %2$s', 'bettershield' ), formatCount( current.threshold ), formatCount( numbers.threshold ) ),
			/* translators: 1: minutes now, 2: minutes after. */
			window_minutes: sprintf( __( 'failures are counted over %2$s minutes instead of %1$s', 'bettershield' ), formatCount( current.window_minutes ), formatCount( numbers.window_minutes ) ),
			/* translators: 1: minutes now, 2: minutes after. */
			lockout_minutes: sprintf( __( 'the lockout drops from %1$s minutes to %2$s', 'bettershield' ), formatCount( current.lockout_minutes ), formatCount( numbers.lockout_minutes ) ),
		};

		parts.push(
			sprintf(
				/* translators: %s: what gets looser, e.g. "the lockout drops from 120 minutes to 1". */
				__( 'Less protection than now: %s.', 'bettershield' ),
				listOf( plugin.looser.fields.map( ( field ) => said[ field ] ).filter( Boolean ) )
			)
		);
	}

	if ( plugin.accounts > 0 ) {
		parts.push(
			sprintf(
				/* translators: %d: how many accounts. */
				_n(
					'%d account with two-factor there keeps its authenticator app.',
					'%d accounts with two-factor there keep their authenticator app.',
					plugin.accounts,
					'bettershield'
				),
				plugin.accounts
			)
		);
	}

	const also = alsoStops( plugin.also );

	parts.push(
		plugin.can_deactivate
			? sprintf(
					/* translators: %s: a plugin's name. */
					_n( 'Migrate & Deactivate moves this job, then switches %s off.', 'Migrate & Deactivate moves these jobs, then switches %s off.', ( plugin.jobs || [] ).length || 1, 'bettershield' ),
					plugin.name
			  )
			: plugin.network
			? // A site's administrator can't switch off a network-active plugin (#3118).
			  sprintf(
					/* translators: %s: a plugin's name. */
					_n( 'Migrate moves this job. Then a network administrator deactivates %s from Network Admin › Plugins to finish.', 'Migrate moves these jobs. Then a network administrator deactivates %s from Network Admin › Plugins to finish.', ( plugin.jobs || [] ).length || 1, 'bettershield' ),
					plugin.name
			  )
			: sprintf(
					/* translators: %s: a plugin's name. */
					_n( 'Migrate moves this job. Then deactivate %s from the Plugins screen to finish.', 'Migrate moves these jobs. Then deactivate %s from the Plugins screen to finish.', ( plugin.jobs || [] ).length || 1, 'bettershield' ),
					plugin.name
			  )
	);

	// Deactivating it ends more than the jobs moved: said before anyone presses.
	if ( also.length ) {
		parts.push(
			sprintf(
				/* translators: 1: a plugin's name, 2: what else it does, e.g. "its firewall, its backups", 3: this plugin's name, or the label the site owner gave it. */
				__( 'Deactivating %1$s also switches off %2$s, which %3$s doesn’t take over.', 'bettershield' ),
				plugin.name,
				listOf( also ),
				brand()
			)
		);
	}

	return parts.join( ' ' );
}

/**
 * Where the keyboard goes once a notice it pressed Migrate in is gone: the
 * notice that took its place (switch it off now), the next plugin's, or the
 * screen's heading. Left alone, focus fell back to the page itself (#3116).
 *
 * @param {Object} fallback A ref to the screen's heading.
 */
function focusAfterMigrate( fallback ) {
	const next = document.querySelector( '.bs-ds-switchoff .bs-ds-alert' ) || document.querySelector( '.bs-ds-migrate .bs-ds-alert' );

	if ( next ) {
		next.setAttribute( 'tabindex', '-1' );
		focusIfLost( next );
		return;
	}

	focusIfLost( fallback && fallback.current );
}

export default function MigrateNotice( { fallback = null } ) {
	const { resources, migrateFrom, dismissMigrate, reopenSetup, busy } = useStore();
	const overview = resources.overview;
	const ready = Boolean( overview && 'ready' === overview.status );
	const plugins = ready ? overview.data?.onboarding?.migrate || [] : [];
	const files = plugins.map( ( plugin ) => plugin.file ).join( '\n' );
	// The plugin whose Migrate was pressed, until its notice is gone.
	const moving = useRef( '' );
	// Past the first, the notices wait behind one button: four stacked pushed
	// the score below the fold on a phone (#3116).
	const [ all, setAll ] = useState( false );
	const second = useRef( null );
	const shown = all ? plugins : plugins.slice( 0, 1 );
	const more = plugins.length - shown.length;

	useEffect( () => {
		if ( all ) {
			focusIfLost( second.current );
		}
	}, [ all ] );

	useEffect( () => {
		// Not while the Overview is read again: the list is empty then, and
		// the switch-off notice that takes this one's place is not drawn
		// yet, so focus went to the heading instead (#3116).
		if ( ! ready || '' === moving.current || files.split( '\n' ).includes( moving.current ) ) {
			return;
		}

		moving.current = '';
		focusAfterMigrate( fallback );
	}, [ ready, files, fallback ] );

	if ( ! plugins.length ) {
		return null;
	}

	const working = 'migrate' === busy || 'migrate-dismiss' === busy;

	return (
		<div className="bs-ds-migrate">
			{ shown.map( ( plugin, index ) => (
				<Alert
					key={ plugin.file }
					alertRef={ 1 === index ? second : undefined }
					tone="info"
					layout="default"
					title={ sprintf(
						/* translators: 1: a plugin's name, 2: this plugin's name, or the label the site owner gave it. */
						__( 'Move %1$s’s jobs to %2$s', 'bettershield' ),
						plugin.name,
						brand()
					) }
					desc={ migrateText( plugin ) }
					onDismiss={ working ? undefined : () => {
						moving.current = plugin.file;
						dismissMigrate( plugin.file );
					} }
					// Several notices sit together: each control names its plugin (#3116).
					/* translators: %s: a plugin's name. */
					dismissLabel={ sprintf( __( 'Dismiss the notice about %s', 'bettershield' ), plugin.name ) }
					actions={
						<>
							<Button
								type="primary"
								size="sm"
								isBusy={ 'migrate' === busy }
								disabled={ working }
								aria-label={
									plugin.can_deactivate
										? /* translators: %s: a plugin's name. */
										  sprintf( __( 'Migrate & Deactivate %s', 'bettershield' ), plugin.name )
										: /* translators: %s: a plugin's name. */
										  sprintf( __( 'Migrate %s', 'bettershield' ), plugin.name )
								}
								onClick={ () => {
									announce(
										sprintf(
											/* translators: 1: a plugin's name, 2: this plugin's name, or the label the site owner gave it. */
											__( 'Moving %1$s’s jobs to %2$s…', 'bettershield' ),
											plugin.name,
											brand()
										)
									);
									moving.current = plugin.file;
									migrateFrom( plugin.file );
								} }>
								{ plugin.can_deactivate ? __( 'Migrate & Deactivate', 'bettershield' ) : __( 'Migrate', 'bettershield' ) }
							</Button>
							<Button
								type="secondary"
								size="sm"
								disabled={ working }
								/* translators: %s: a plugin's name. */
								aria-label={ sprintf( __( 'Review %s in Quick Setup', 'bettershield' ), plugin.name ) }
								onClick={ () => reopenSetup( 'coexistence' ) }
							>
								{ __( 'Review in Quick Setup', 'bettershield' ) }
							</Button>
						</>
					}
				/>
			) ) }
			{ more > 0 ? (
				<div className="bs-ds-migrate__more">
					<Button type="link" size="sm" onClick={ () => setAll( true ) }>
						{ sprintf(
							/* translators: %d: how many more plugins could hand their jobs over. */
							_n( 'Show %d More Plugin', 'Show %d More Plugins', more, 'bettershield' ),
							more
						) }
					</Button>
				</div>
			) : null }
		</div>
	);
}
