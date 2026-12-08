/**
 * Ready, the Ecosystem step: what is in place on this site now, kept short,
 * then the plugins.
 *
 * Every line is read from the site after the setup finished, never from what
 * the setup remembers doing, and a line appears only when it applies here. The
 * grade is the audit's, as it stands, with where this run of the setup found
 * it and the points the setup earned; there is no meter and no distance to a
 * perfect score.
 *
 * The grade's move at the heading's other end; then everything the setup
 * changed in one folded list, every undo inside it: the
 * fixes as switches with the set's own undo, who handles sign-in and
 * two-factor, what was brought over or switched off, the names refused, and
 * the options it left off. What was chosen a step earlier and changed nothing
 * (usage data, where alerts go) is not said again. Then the plugins, each with
 * its own switch. The ways on are the footer's, as every step's way on is: no
 * offer, no upgrade, no sharing (#2297).
 */

import './Ready.css';

import { createInterpolateElement, useEffect, useRef, useState } from '@wordpress/element';
import { __, _n, sprintf } from '@wordpress/i18n';
import { keepSheet } from '../../data/recovery';
import Alert from '../../ui/Alert';
import Badge from '../../ui/Badge';
import Button from '../../ui/Button';
import { Card } from '../../ui/Card';
import { useFocusAfter } from '../../ui/focus';
import Icon, { NOTE_ICON } from '../../ui/Icon';
import { Toggle } from '../../ui/Setting';
import Skeleton, { CardBone } from '../../ui/Skeleton';
import Disclosure from '../Disclosure';
import Frame, { Footer } from '../Frame';
import ScoreMove from '../ScoreMove';
import { useSetup } from '../context';
import { ROUTES } from '../api';
import viaCore from '../core';
import RecommendedPlugins from './Ecosystem';
import { keepHyphenated, listOf } from '../../../setup/format';
import { announce } from '../../../ui/announce';
import brand from '../brand';

function Line( { on = true, children, extra, headRef } ) {
	return (
		<li className={ `bs-ds-setup-ready__line${ on ? '' : ' is-off' }` }>
			<Icon name={ on ? 'circle-check' : 'circle-dashed' } size={ 16 } tone={ on ? 'ok' : '3' } className="bs-ds-setup-ready__mark" />
			<div className="bs-ds-setup-ready__text">
				{ headRef ? (
					<span ref={ headRef } tabIndex={ -1 } className="bs-ds-setup-ready__head">
						{ children }
					</span>
				) : (
					children
				) }
				{ extra }
			</div>
		</li>
	);
}

/**
 * How many safe fixes setup turned on.
 *
 * Counted from what setup applied: a fix already on was counted as applied,
 * "5 of 5" under "what setup turned on" while the set's own undo named four
 * (#2059). Not from the set alone, which undoing the set clears: a fix
 * switched back on here after that was counted as already on (#2248). An
 * answer with neither counts what is on.
 *
 * @param {Object} fixes The summary's fixes: on, total, the set and what setup applied.
 * @return {{applied: number, already: number}} Turned on by setup, and on before it.
 */
function fixCounts( fixes ) {
	let record = null;

	if ( Array.isArray( fixes.applied ) ) {
		record = fixes.applied;
	} else if ( Array.isArray( fixes.set ) ) {
		record = fixes.set;
	}

	const applied = record ? record.length : fixes.on;

	return { applied, already: record ? Math.max( 0, fixes.on - applied ) : 0 };
}

/**
 * How many safe fixes setup turned on, and how many were on before it.
 *
 * @param {Object} fixes The summary's fixes.
 * @return {string} The line.
 */
function appliedLine( fixes ) {
	const { applied, already } = fixCounts( fixes );

	// None applied is said plainly: "0 of 5" read as a failed score (#2841).
	if ( ! applied ) {
		return already > 0
			? sprintf(
					/* translators: %d: safe fixes that were on before setup. */
					_n( 'No safe fixes applied. %d was already on.', 'No safe fixes applied. %d were already on.', already, 'bettershield' ),
					already
			  )
			: __( 'No safe fixes applied.', 'bettershield' );
	}

	if ( already > 0 ) {
		return sprintf(
			/* translators: 1: fixes setup turned on, 2: fixes offered, 3: fixes that were on before setup. */
			_n( 'Safe fixes applied: %1$d of %2$d, and %3$d was already on', 'Safe fixes applied: %1$d of %2$d, and %3$d were already on', already, 'bettershield' ),
			applied,
			fixes.total,
			already
		);
	}

	return sprintf(
		/* translators: 1: fixes on, 2: fixes offered. */
		__( 'Safe fixes applied: %1$d of %2$d', 'bettershield' ),
		applied,
		fixes.total
	);
}

/**
 * One fix BetterShield applied, as a switch named by the fix: its state, and
 * the way to turn it off and back on, in one control.
 *
 * @param {Object}   props
 * @param {Object}   props.fix      The fix from the summary.
 * @param {boolean}  props.disabled Whether the switch is held.
 * @param {Function} props.onChange Called with the switch's new state.
 */
function FixSwitch( { fix, disabled, onChange } ) {
	const id = `bs-ds-setup-fix-${ fix.id }`;

	return (
		<>
			<span id={ id } className="bs-ds-setup-ready__fix">
				{ fix.title }
			</span>
			<Toggle checked={ !! fix.on } disabled={ disabled } labelledBy={ id } onChange={ ( event ) => onChange( Boolean( event && event.target ? event.target.checked : event ) ) } />
		</>
	);
}

function coexistenceWords( row ) {
	const names = listOf( row.plugins );
	const ours = 'bettershield' === row.choice;

	switch ( row.job ) {
		case 'login_limits':
			return ours
				? sprintf( /* translators: %s: the plugin's name. */ __( '%s limits sign-in attempts', 'bettershield' ), brand() )
				: sprintf(
						/* translators: %s: one or more plugin names. */
						_n( '%s limits sign-in attempts', '%s limit sign-in attempts', row.plugins.length, 'bettershield' ),
						names
				  );
		case 'two_factor':
			return ours
				? sprintf( /* translators: %s: the plugin's name. */ __( '%s handles two-factor', 'bettershield' ), brand() )
				: sprintf(
						/* translators: %s: one or more plugin names. */
						_n( '%s handles two-factor', '%s handle two-factor', row.plugins.length, 'bettershield' ),
						names
				  );
		case 'login_url':
			// Not handled yet: it comes over once there is a way back in (#3193).
			if ( ours && row.address_waits && ! row.ours_on ) {
				return sprintf(
					/* translators: %s: one or more plugin names. */
					__( 'Your sign-in address moves from %s once recovery works', 'bettershield' ),
					names
				);
			}

			// Nor at all, where that address can't come over.
			if ( ours && false === row.address_carried && ! row.ours_on ) {
				return '';
			}

			return ours
				? sprintf( /* translators: %s: the plugin's name. */ __( '%s handles your sign-in address', 'bettershield' ), brand() )
				: sprintf(
						/* translators: %s: one or more plugin names. */
						_n( '%s handles your sign-in address', '%s handle your sign-in address', row.plugins.length, 'bettershield' ),
						names
				  );
		default:
			return '';
	}
}

/**
 * The way back in, when the setup ends without one.
 *
 * The recovery link is mailed when the plugin is activated, and on a host
 * that cannot send mail it never arrives. The setup used to finish as
 * complete without a word about it, leaving the owner with no way back in
 * if they were locked out (#3157). Said before the setup ends, with the
 * recovery codes, which need no email, offered in place.
 *
 * @param {Object}   props
 * @param {string}   props.mail     Where the recovery email stands: sent, failed or not_sent.
 * @param {boolean}  props.lapsed   The link was mailed and has since expired.
 * @param {string}   props.address  Where a code is added to.
 * @param {string}   props.href     The Recovery tab.
 * @param {boolean}  props.saved    Codes were saved on this visit.
 * @param {boolean}  props.working  The codes are being issued.
 * @param {boolean}  props.disabled Another write is in progress.
 * @param {Function} props.onCodes  Issues the codes and downloads them.
 */
function NoWayBackIn( { mail, lapsed, address, href, saved, working, disabled, onCodes } ) {
	if ( saved ) {
		return (
			<Alert tone="success" layout="default" live title={ __( 'Recovery codes downloaded', 'bettershield' ) }>
				{ sprintf(
					/* translators: %s: the address a code is added to. */
					__( 'Keep the file somewhere off this site. If you are ever locked out, open %s followed by one of the codes.', 'bettershield' ),
					address
				) }
			</Alert>
		);
	}

	return (
		<Alert
			tone="warning"
			layout="default"
			title={ lapsed ? __( 'Your recovery link has expired', 'bettershield' ) : 'failed' === mail ? __( 'Your recovery email couldn’t be sent', 'bettershield' ) : __( 'No recovery email was sent', 'bettershield' ) }
			actions={
				<>
					<Button type="secondary" size="sm" icon="download" iconTone="2" isBusy={ working } disabled={ disabled } accessibleWhenDisabled={ working } onClick={ onCodes }>
						{ __( 'Download Recovery Codes', 'bettershield' ) }
					</Button>
					<Button type="link" size="sm" href={ href } target="_blank" rel="noopener noreferrer">
						{ __( 'Open Recovery', 'bettershield' ) }
						<span className="screen-reader-text">{ __( '(opens in a new tab)', 'bettershield' ) }</span>
					</Button>
				</>
			}
		>
			{ lapsed
				? __( 'The recovery link you were sent no longer works. Download recovery codes now, so you can still get back in if you are ever locked out.', 'bettershield' )
				: 'failed' === mail
				? __( 'This site couldn’t send email, so the recovery link never reached you. Download recovery codes now, so you can still get back in if you are ever locked out.', 'bettershield' )
				: __( 'You have no recovery link yet. Download recovery codes now, so you can still get back in if you are ever locked out.', 'bettershield' ) }
		</Alert>
	);
}

export default function Ready() {
	const { state, run, hold, busy, links, refresh, visible, next } = useSetup();
	const toHub = visible.includes( 'hub' );
	// The recommended plugins switched on, installed by Continue before it
	// moves on; how many, for its label.
	const install = useRef( null );
	const [ chosen, setChosen ] = useState( 0 );
	// Which plugin of how many is installing, while the Continue installs them.
	const [ progress, setProgress ] = useState( null );
	const summary = state.summary;
	const fixesRef = useRef( null );
	// With plugins to offer, the step is the design's "fill the gaps" list.
	const offered = Boolean( ( state.ecosystem?.recommended || [] ).length || ( state.ecosystem?.more || [] ).length );
	const heading = offered ? __( 'Fill the gaps we found', 'bettershield' ) : __( 'Ecosystem', 'bettershield' );
	const [ said, setSaid ] = useState( '' );
	// Fixes switched off here stay on the list, so they can be switched back.
	const [ offHere, setOffHere ] = useState( [] );
	const [ applying, setApplying ] = useState( null );
	const [ changesOpen, setChangesOpen ] = useState( false );
	// Codes downloaded from this step, so it can say so once they are on file.
	const [ codesSaved, setCodesSaved ] = useState( false );
	// The switch is held while it works, which takes the keyboard to the
	// page; once it lets go, the keyboard comes back to the line, as an undo
	// does. Read after that render, not in the request's finally, where the
	// line may be one that has since been drawn again (#2028).
	useFocusAfter( null !== applying, fixesRef );

	/*
	 * An Undo takes its own button away with the line it was on, so focus
	 * would fall to the page. It goes to the line that counts the fixes
	 * instead, and the change is said out loud.
	 */
	const undo = ( fix ) =>
		run( `undo-${ fix.id }`, ROUTES.undoFix( fix.id ) ).then( ( answer ) => {
			if ( answer ) {
				setOffHere( ( ids ) => ( ids.includes( fix.id ) ? ids : [ ...ids, fix.id ] ) );
				setSaid(
					sprintf(
						/* translators: %s: the fix's name. */
						__( 'Turned off: %s', 'bettershield' ),
						fix.title
					)
				);
				fixesRef.current?.focus();
			}
		} );

	/*
	 * A fix switched off here, switched back on through the same route the
	 * Safe Fixes step applies with, which answers this switch with the summary
	 * the step draws. A fix whose warning has to be read first is held by the
	 * server and stays off, and the line says where to turn it on instead.
	 *
	 * Through run(), so a refusal is said in the frame's alert as every other
	 * write's is: sent directly, a failure was swallowed and the switch only
	 * sprang back.
	 */
	const reapply = ( fix ) => {
		setApplying( fix.id );

		return run( `reapply-${ fix.id }`, ROUTES.fixes, { items: [ fix.id ], confirm: [], rejoin: true } )
			.then( ( answer ) => {
				if ( ! answer ) {
					return;
				}

				const now = ( answer?.state?.summary?.fixes?.items || [] ).find( ( item ) => item.id === fix.id );

				setSaid(
					now && now.on
						? sprintf(
								/* translators: %s: the fix's name. */
								__( 'Turned back on: %s', 'bettershield' ),
								fix.title
						  )
						: sprintf(
								/* translators: %s: the fix's name. */
								__( '%s couldn’t be turned on here. Turn it on in Hardening, which shows what it changes before you confirm.', 'bettershield' ),
								fix.title
						  )
				);
			} )
			.finally( () => setApplying( null ) );
	};

	// Printed codes, issued and downloaded in one press.
	// A refusal (codes issued since, from the Recovery tab) is said by the
	// setup, and the state is read again so the warning goes with it.
	const issueCodes = () =>
		run( 'recovery-codes', ROUTES.recoveryCodes, {} ).then( ( answer ) => {
			if ( answer && Array.isArray( answer.codes ) && answer.codes.length ) {
				keepSheet( answer.codes, ( state.recovery || {} ).code_address || '' );
				setCodesSaved( true );
			} else if ( ! answer && 'function' === typeof refresh ) {
				refresh();
			}
		} );

	/*
	 * The whole set back at once, newest first, by the token each fix was
	 * applied under. A fix left as it is is named with the server's own
	 * reason: changed since, already undone, or held by another change for a
	 * moment. One sentence for all three told an owner whose fixes were only
	 * waiting that they had changed.
	 */
	const undoSet = () =>
		run( 'undo-set', ROUTES.undoSet, {} ).then( ( answer ) => {
			if ( ! answer ) {
				return;
			}

			const title = ( id ) => ( summary.fixes.items.find( ( fix ) => fix.id === id ) || { title: id } ).title;

			// They stay on the list, switched off, as a fix undone with its
			// own switch does: they went from it and could not be put back
			// here (#1923).
			setOffHere( ( ids ) => [ ...ids, ...( answer.reverted || [] ).filter( ( id ) => ! ids.includes( id ) ) ] );
			const left = Object.entries( answer.skipped || {} ).map( ( [ id, why ] ) =>
				sprintf(
					/* translators: 1: a fix, 2: why it was left as it is. */
					__( '%1$s: %2$s', 'bettershield' ),
					title( id ),
					why
				)
			);
			const done = sprintf(
				/* translators: %d: number of fixes undone. */
				_n( 'Turned off %d fix.', 'Turned off %d fixes.', ( answer.reverted || [] ).length, 'bettershield' ),
				( answer.reverted || [] ).length
			);

			setSaid( left.length ? `${ done } ${ __( 'Not changed:', 'bettershield' ) } ${ left.join( ' ' ) }` : done );
			fixesRef.current?.focus();
		} );

	// Opened straight onto Ready — a reload — the summary is read on arrival.
	useEffect( () => {
		if ( ! summary ) {
			refresh();
		}
	}, [] ); // eslint-disable-line react-hooks/exhaustive-deps

	if ( ! summary ) {
		return (
			// Nothing is known yet about what setup turned on, so the heading
			// claims nothing either way.
			<Frame title={ heading } subtitle={ __( 'Reading what is in place on this site…', 'bettershield' ) }>
				<Skeleton label={ __( 'Reading what is in place on this site…', 'bettershield' ) }>
					<CardBone rows={ [ '40%', '65%', '55%', '70%' ] } />
				</Skeleton>
			</Frame>
		);
	}

	/*
	 * Run again, the summary is what is true now, so it listed the first
	 * run's changes as this run's: "Setup made 6 changes" after a run that
	 * changed nothing (#3219). What was in place when this run began is left
	 * out, each line by the mark the server took of it.
	 */
	const earlier = new Set( summary.earlier || [] );
	const fresh = ( mark ) => ! earlier.has( mark );
	const rerun = earlier.size > 0;
	const fixes = {
		...summary.fixes,
		applied: Array.isArray( summary.fixes.applied ) ? summary.fixes.applied.filter( ( id ) => fresh( `fix:${ id }` ) ) : summary.fixes.applied,
		set: summary.fixes.set_at && ! fresh( `set:${ summary.fixes.set_at }` ) ? [] : summary.fixes.set,
	};
	// A job kept with the other plugin is not something the setup changed,
	// so only the jobs handed to BetterShield are listed (#2997).
	// A job with no words of its own is left out rather than shown as an empty line.
	const choices = ( summary.coexistence || [] ).filter(
		( row ) => 'choice' === row.kind && 'bettershield' === row.choice && '' !== coexistenceWords( row ) && fresh( `choice:${ row.job }` )
	);

	/*
	 * Every step skipped, or left as it was: no fix on, no way back in
	 * confirmed, no two-factor of the owner's own. The heading called the
	 * site protected and the line under it pointed at what setup turned on,
	 * above "Safe fixes applied: 0 of 5".
	 */
	const refused = fresh( `names:${ ( summary.common_names || [] ).join( ',' ) }` ) ? summary.common_names || [] : [];
	// A choice that hands a job to BetterShield, and a plugin the Ecosystem
	// step installed, are things the setup did too (#2117).
	const installed = summary.installed || [];
	// What Coexistence brought over from another plugin, and the plugins
	// switched off from its Deactivate that are still off (#1964).
	// The counts add up across saves, so a run again says what it brought
	// over itself: "3 settings" after one more came over read as all three.
	const before = new Map(
		[ ...earlier ]
			.filter( ( mark ) => mark.startsWith( 'imported:' ) )
			.map( ( mark ) => {
				const cut = mark.lastIndexOf( ':' );
				return [ mark.slice( 9, cut ), Number( mark.slice( cut + 1 ) ) || 0 ];
			} )
	);
	const imported = ( summary.imported || [] )
		.filter( ( row ) => fresh( `imported:${ row.name }:${ row.count }` ) )
		.map( ( row ) => ( { ...row, count: Math.max( 0, row.count - ( before.get( row.name ) || 0 ) ) } ) )
		.filter( ( row ) => row.count > 0 );
	const deactivated = ( summary.deactivated || [] ).filter( ( name ) => fresh( `deactivated:${ name }` ) );
	const reactivate = summary.reactivate || [];
	const handedOver = choices.some( ( row ) => 'bettershield' === row.choice );
	// The other plugins two-factor is left with, as the summary lists them.
	const elsewhere = String( ( summary.two_factor || {} ).handled_by || '' )
		.split( ', ' )
		.filter( Boolean );
	// A fix that was on before setup ran is not one setup turned on: the
	// heading claimed it, and "0 of 5" carried a check (#2248).
	const { applied } = fixCounts( fixes );
	const twoFactor = summary.two_factor || {};
	const recoveryNew = Boolean( summary.recovery ) && fresh( 'recovery' );
	const enrolledNew = Boolean( twoFactor.enrolled ) && fresh( 'enrolled' );
	const requiredNew = Boolean( twoFactor.required ) && fresh( `required:${ ( twoFactor.roles || [] ).join( ',' ) }:${ twoFactor.grace_days }` );
	const nothing = ! applied && ! recoveryNew && ! enrolledNew && ! refused.length && ! handedOver && ! installed.length && ! imported.length && ! deactivated.length;

	// The first file check can still move the score, so the figure waits.
	const scanning = Boolean( summary.first_scan && summary.first_scan.running );
	// The points this run of the setup added, where it read the score first.
	const earned = summary.before ? summary.score - summary.before.score : 0;
	const gradeWords =
		earned > 0
			? sprintf(
					/* translators: 1: a letter grade, A to F, 2: points the setup added to the score. */
					__( 'Security grade: %1$s, %2$d points from Setup', 'bettershield' ),
					summary.grade,
					earned
			  )
			: sprintf(
					/* translators: %s: a letter grade, A to F. */
					__( 'Security grade: %s', 'bettershield' ),
					summary.grade
			  );

	// A plugin switched off took its protections with it, which the score the
	// setup counts from already reflects: said, so it matches what came before.
	let subtitle = null;

	if ( nothing ) {
		// Run again with nothing changed, it says so of this run (#3219).
		subtitle = rerun
			? __( 'Nothing was changed this time. See the Overview for your score and next steps.', 'bettershield' )
			: __( 'Nothing was turned on. See the Overview for your score and next steps.', 'bettershield' );
	}

	// What happened, why, then the next action, with the plugins named as
	// the Deactivated line below names them (#2841).
	if ( null !== ( summary.found ?? null ) && summary.before && ! scanning && deactivated.length ) {
		subtitle = sprintf(
			/* translators: 1: the score before, 2: the score after, 3: the plugins switched off, e.g. "Plugin One and Plugin Two". */
			_n(
				'Your score went from %1$d to %2$d because %3$s is off. See the Overview for what to do next.',
				'Your score went from %1$d to %2$d because %3$s are off. See the Overview for what to do next.',
				deactivated.length,
				'bettershield'
			),
			summary.found,
			summary.before.score,
			listOf( deactivated )
		);
	}

	// Everything the setup changed, each with its undo where it has one.
	const changes = [
		...choices.map( ( row ) => (
			// A sign-in address still to come over is not ticked off yet.
			<Line key={ `choice:${ row.job }` } on={ ! ( 'login_url' === row.job && row.address_waits && ! row.ours_on ) }>
				{ coexistenceWords( row ) }
			</Line>
		) ),
		...imported.map( ( row ) => (
			<Line key={ `imported:${ row.name }` }>
				{ sprintf(
					/* translators: 1: how many settings, 2: a plugin's name. */
					_n( 'Brought over %1$d setting from %2$s', 'Brought over %1$d settings from %2$s', row.count, 'bettershield' ),
					row.count,
					row.name
				) }
			</Line>
		) ),
		deactivated.length ? (
			<Line
				key="deactivated"
				extra={
					reactivate.some( ( entry ) => entry.activate_url ) ? (
						<div className="bs-ds-setup-ready__back">
							{ /* The way back the Coexistence card promised: WordPress's
							     own Activate, as its in-place Deactivate offers (#2610). */ }
							{ reactivate
								.filter( ( entry ) => entry.activate_url )
								.map( ( entry ) => (
									<Button
										key={ entry.file }
										type="secondary"
										size="sm"
										isBusy={ `activate:${ entry.file }` === busy }
										disabled={ null !== busy }
										accessibleWhenDisabled={ `activate:${ entry.file }` === busy }
										onClick={ () => {
											// Said as Migrate's press is (#3116).
											/* translators: %s: a plugin's name. */
											announce( sprintf( __( 'Turning %s back on…', 'bettershield' ), entry.name ) );
											hold( `activate:${ entry.file }`, () => viaCore( entry.activate_url ).then( () => refresh() ) );
										} }
										/* translators: %s: a plugin's name. */
										aria-label={ sprintf( __( 'Turn %s Back On', 'bettershield' ), entry.name ) }
									>
										{ reactivate.filter( ( other ) => other.activate_url ).length > 1
											? /* translators: %s: the plugin name. */
											  sprintf( __( 'Turn %s Back On', 'bettershield' ), entry.name )
											: __( 'Turn It Back On', 'bettershield' ) }
									</Button>
								) ) }
						</div>
					) : null
				}
			>
				{ sprintf(
					/* translators: %s: one or more plugin names. */
					__( 'Deactivated: %s', 'bettershield' ),
					listOf( deactivated )
				) }
			</Line>
		) : null,
		installed.length ? (
			<Line key="installed">
				{ sprintf(
					/* translators: %s: one or more plugin names. */
					__( 'Installed and activated: %s', 'bettershield' ),
					listOf( installed )
				) }
			</Line>
		) : null,
		recoveryNew ? <Line key="recovery">{ __( 'Account recovery is set up', 'bettershield' ) }</Line> : null,
		refused.length ? (
			<Line key="names">
				{ sprintf(
					/* translators: %s: usernames, e.g. "administrator, root, test". */
					__( 'Usernames blocked at sign-in: %s', 'bettershield' ),
					refused.join( ', ' )
				) }
			</Line>
		) : null,
		/*
		 * Another plugin's two-factor is the site as it was, not a change, and
		 * a Coexistence choice to keep it has its own line above: listed alone
		 * under "Each can be undone" it read as something Setup did (#2841).
		 * Beside the owner's own enrollment it is said on that one line, so the
		 * two do not read as disagreeing about who asks for codes.
		 */
		enrolledNew ? (
			<Line key="enrolled">
				{ elsewhere.length
					? sprintf(
							/* translators: %s: one or more plugin names, e.g. "Two Factor" or "Two Factor and WP 2FA". */
							_n(
								'Two-factor set up for your account. %s also asks for codes on this site.',
								'Two-factor set up for your account. %s also ask for codes on this site.',
								elsewhere.length,
								'bettershield'
							),
							listOf( elsewhere )
					  )
					: __( 'Two-factor set up for your account', 'bettershield' ) }
			</Line>
		) : null,
		requiredNew ? (
			<Line key="required">
				{ ( summary.two_factor.roles || [] ).length > 0
					? // Every role it is required of, by name: not administrators alone,
					  // and not "administrators" for a rule on Editor only (#3118).
					  sprintf(
							/* translators: 1: role names, e.g. "Administrator and Editor", 2: number of days. */
							_n(
								'Two-factor required for %1$s within %2$d day',
								'Two-factor required for %1$s within %2$d days',
								summary.two_factor.grace_days,
								'bettershield'
							),
							listOf( summary.two_factor.roles ),
							summary.two_factor.grace_days
					  )
					: sprintf(
							/* translators: %d: number of days. */
							_n(
								'Two-factor required for administrators within %d day',
								'Two-factor required for administrators within %d days',
								summary.two_factor.grace_days,
								'bettershield'
							),
							summary.two_factor.grace_days
					  ) }
			</Line>
		) : null,
		<Line
			key="fixes"
			on={ applied > 0 }
			headRef={ fixesRef }
			extra={
				fixes.on || offHere.length ? (
					<ul className="bs-ds-setup-ready__fixes">
						{ /* Each fix as a switch that shows its state and
						     turns it off and back on in place. */ }
						{ fixes.items
							.filter( ( fix ) => fix.on || offHere.includes( fix.id ) )
							.map( ( fix ) => (
								<li key={ fix.id }>
									{ fix.ours || offHere.includes( fix.id ) ? (
										<FixSwitch fix={ fix } disabled={ null !== busy || null !== applying } onChange={ ( on ) => ( on ? reapply( fix ) : undo( fix ) ) } />
									) : (
										<>
											<span className="bs-ds-setup-ready__fix">{ fix.title }</span>
											<Badge>{ __( 'Already on', 'bettershield' ) }</Badge>
										</>
									) }
								</li>
							) ) }
						{ ( fixes.set || [] ).length > 1 ? (
							<li className="bs-ds-setup-ready__set">
								<Button type="secondary" size="sm" isBusy={ 'undo-set' === busy } disabled={ null !== busy } onClick={ undoSet }>
									{ /*
									   Says what pressing it does, and how many (#1923). The names
									   are the switches just above, so the label does not repeat
									   them; "Quick Setup applied" keeps the fixes that were on
									   before it out of the count (#2306).
									*/ }
									{ sprintf(
										/* translators: %d: how many safe fixes Quick Setup turned on, always two or more. */
										_n( 'Undo This %d Fix', 'Undo These %d Fixes', fixes.set.length, 'bettershield' ),
										fixes.set.length
									) }
								</Button>
							</li>
						) : null }
					</ul>
				) : null
			}
		>
			{ appliedLine( fixes ) }
		</Line>,
	].filter( Boolean );

	/*
	 * How many settings the setup changed, for the fold's count: the fixes
	 * line stands for each fix it turned on, every other line for one. It
	 * counted lines, so four fixes read as "(1)" (#2631).
	 */
	const changedCount = changes.reduce( ( sum, line ) => sum + ( 'fixes' === line.key ? applied : 1 ), 0 );

	// "Nothing was turned on" only over an empty list: above "What Setup
	// changed (1)" it contradicted the count (#2841).
	if ( nothing && changedCount > 0 && subtitle ) {
		subtitle = __( 'See the Overview for your score and next steps.', 'bettershield' );
	}

	// Otherwise the design's line on what the list is.
	if ( ! subtitle && offered ) {
		subtitle = sprintf(
			/* translators: %s: the plugin maker's name. */
			__( 'Free %s plugins for what your site is missing. Nothing installs until you switch it on.', 'bettershield' ),
			'WPDeveloper'
		);
	}

	return (
		<Frame
			title={ heading }
			subtitle={ subtitle }
			note={
				changedCount > 0
					? sprintf(
							/* translators: %d: how many things the setup changed. */
							_n( 'Setup made %d change to protect your site.', 'Setup made %d changes to protect your site.', changedCount, 'bettershield' ),
							changedCount
					  )
					: null
			}
			aside={
				<span className="bs-ds-setup-ready__grade">
					{ scanning ? (
						<span role="status">{ __( 'Your first scan is running. Your score appears when it finishes.', 'bettershield' ) }</span>
					) : (
						<ScoreMove from={ summary.before || { score: summary.score, grade: summary.grade } } to={ { score: summary.score, grade: summary.grade } } label={ gradeWords } />
					) }
					{ earned > 0 ? (
						<span className="bs-ds-setup__head-note" aria-hidden="true">
							{ sprintf(
								/* translators: %d: points the setup added to the score. */
								__( '+%d from Setup', 'bettershield' ),
								earned
							) }
						</span>
					) : null }
				</span>
			}
			footer={
				<Footer
					noSkip
					primary={
						toHub
							? {
									label: progress
										? sprintf(
												/* translators: 1: the plugin being installed, counted from 1, 2: how many are being installed. */
												__( 'Installing %1$d of %2$d…', 'bettershield' ),
												progress.at,
												progress.total
										  )
										: chosen ? __( 'Install & Continue', 'bettershield' ) : __( 'Continue', 'bettershield' ),
									onClick: () => ( install.current ? install.current() : Promise.resolve( true ) ).then( ( done ) => done && next() ),
									busy: 'ecosystem' === busy,
							  }
							: null
					}
				>
					{ toHub ? null : (
						<Button type="primary" size="md" href={ links.dashboard }>
							{ __( 'Go to Overview', 'bettershield' ) }
						</Button>
					) }
				</Footer>
			}
		>
			{ /* No way back in is said before anything else on the last step. */ }
			{ codesSaved || ( ! summary.recovery && ! ( ( state.recovery || {} ).codes_left > 0 ) && ( 'sent' !== ( state.recovery || {} ).mail || false === ( state.recovery || {} ).usable ) ) ? (
				<NoWayBackIn
					mail={ ( state.recovery || {} ).mail }
					lapsed={ 'sent' === ( state.recovery || {} ).mail && false === ( state.recovery || {} ).usable }
					address={ ( state.recovery || {} ).code_address || '' }
					href={ links.recovery }
					saved={ codesSaved }
					working={ 'recovery-codes' === busy }
					disabled={ null !== busy }
					onCodes={ issueCodes }
				/>
			) : null }

			{ /* The list first, as the design opens the step; what Setup changed under it. */ }
			<RecommendedPlugins
				register={ ( installChosen ) => {
					install.current = installChosen;
				} }
				onChosen={ setChosen }
				onProgress={ setProgress }
			/>

			<p className="screen-reader-text" role="status">
				{ said }
			</p>

			<Card as="div" className="bs-ds-setup-ready__block">
				<Disclosure
					className="bs-ds-setup-ready__changes"
					label={ sprintf(
						/* translators: %d: how many things the setup changed. */
						__( 'What Setup changed (%d)', 'bettershield' ),
						changedCount
					) }
					open={ changesOpen }
					onToggle={ setChangesOpen }
				>
					<ul className="bs-ds-setup-ready__lines bs-ds-setup-ready__lines--plain">{ changes }</ul>

					<p className="bs-ds-setup-ready__off">
						<Icon name={ NOTE_ICON } size={ 14 } tone="3" />
						{ /*
						   What Setup left alone, where each is, and why (#2291); "sign-in"
						   kept on one line (#2304). Short, since Protect said it a screen
						   earlier (#2841).
						*/ }
						<span>
							{ createInterpolateElement(
								keepHyphenated(
									summary.address_on
										? /* translators: <hardening> wraps a link to that screen; <new /> is "(opens in a new tab)" for screen readers. */
										  __( 'Left off: Strict HTTPS (HSTS) on <hardening>Hardening<new /></hardening>. A mistake with it can lock people out.', 'bettershield' )
										: /* translators: <login> and <hardening> wrap links to those screens; <new /> is "(opens in a new tab)" for screen readers. */
										  __( 'Left off: a custom sign-in address on <login>Login & Access<new /></login>, and Strict HTTPS (HSTS) on <hardening>Hardening<new /></hardening>. A mistake with either can lock people out.', 'bettershield' )
								),
								{
									// In a new tab, as the other in-step links: the
									// same tab left the setup before the Hub step (#2656).
									login: <a href={ links.login } target="_blank" rel="noopener noreferrer" />,
									hardening: <a href={ links.hardening } target="_blank" rel="noopener noreferrer" />,
									new: <span className="screen-reader-text">{ __( '(opens in a new tab)', 'bettershield' ) }</span>,
								}
							) }
						</span>
					</p>
				</Disclosure>
			</Card>
		</Frame>
	);
}
