/**
 * Activity › File changes: what differs from the copies WordPress published.
 *
 * The screen's job is to let somebody tell a developer's deliberate edit from
 * code they did not put there, which is a judgment no plugin should make for
 * them. So it shows the difference rather than a verdict: the path, when it
 * was noticed, what kind of change it is, and — on request — the actual lines.
 *
 * Two things it must never do. It must never present a stale answer as a
 * current one: when the check last ran is the first line on the screen, and an
 * old one says so. And it must never imply that a target nothing published was
 * found clean; those are listed by name, because "two things could not be
 * checked" is not actionable and "your commercial plugin could not be checked"
 * is.
 *
 * The status strip, then the report as one card: the check's state under its
 * header, the notes, a group row per plugin and version, and the changed
 * files as a table grouped by what can be done about them, each opening its
 * difference under it. What was displaced is kept in a second card.
 */

import './Files.css';

import apiFetch from '@wordpress/api-fetch';
import { useCallback, useEffect, useMemo, useRef, useState } from '@wordpress/element';
import { __, _n, sprintf } from '@wordpress/i18n';
import { mayChangeSharedCode, mayManage } from '../../nav';
import { formatTime, isWorking, useStore } from '../../store';
import { downloadBytes } from '../../ui/download';
import { atLeast, SCAN_HOLD, SLICE_GAP } from '../../ui/hold';
import { BreakablePath } from '../../ui/path';
import { announce } from '../../ui/announce';
import useMutationFocus from '../../ui/useMutationFocus';
import { whenPhrase } from '../../ui/when';
import Alert from '../ui/Alert';
import Armed from '../ui/Armed';
import Badge from '../ui/Badge';
import Button from '../ui/Button';
import { Card, CardHead, Tray } from '../ui/Card';
import { focusIfLost, useFocusAfter } from '../ui/focus';
import Skeleton, { CardBone, StatsBone } from '../ui/Skeleton';
import { ErrorState } from '../ui/States';
import Stats from '../ui/Stats';
import { changeLabel, changeSeverity, chunk, claimFor, filteredAnswer, filterOptions, filterParams, filterQuery, GROUP_SHOWN, GROUP_RUN, groupChanges, isFiltered, KEPT_AT_ONCE, MARK_AT_ONCE, MATCHING_AT_ONCE, NAMED_CODE, NO_FILTER, packageCounts, REMOVE_AT_ONCE, RESTORE_AT_ONCE, RESTORE_CHUNK, screenOrder, selectableChange, selectionCounts, selectionPhrase, toggled } from '../data/files';
import Checkbox from '../ui/Checkbox';
import Menu from '../ui/Menu';
import Tabs from '../ui/Tabs';
import { panelProps } from '../ui/tabKeys';
import { AcceptDialog, CheckProgress, FileDetail, FilterChip, GroupBand, PluginTable, SeverityMeter, fileName, folderOf } from './FileCheck';
import Icon from '../ui/Icon';
import { formatCount } from '../../ui/count';
import { SelectionBar, SelectionDock, SelectionQuestion, SelectionReceipt } from './Selection';
import brand from '../setup/brand';

/**
 * One named sign of compromise an added file showed, in words (#685).
 *
 * @param {Object} sign The sign: its test and line.
 * @return {string} The words.
 */
export function signWords( sign ) {
	if ( 'php_decodes_and_runs' === sign.test ) {
		return sprintf(
			/* translators: %d: a line number in a file. */
			__( 'Worth a look: line %d decodes text and runs it', 'bettershield' ),
			sign.line
		);
	}

	return __( 'Worth a look: its name starts with a dot, so file lists hide it', 'bettershield' );
}

/** A path as the design sets it: its own type, breaking only at its separators. */
function Path( { path } ) {
	return (
		<span className="bs-ds-files__path">
			<BreakablePath path={ path } />
		</span>
	);
}

/**
 * The line-by-line comparison, under the row it belongs to.
 *
 * The diff is markup WordPress generated from two strings it was given, which
 * is why it is injected rather than rendered: it is a table of escaped lines,
 * produced by core's own differ.
 *
 * Only the part that differs is drawn at first, with the lines around it;
 * the whole file is one press away.
 *
 * @param {Object}   props
 * @param {string}   props.html    The comparison core drew.
 * @param {boolean}  props.partial Whether only the part that differs is drawn.
 * @param {Function} props.onWhole Asks for the whole file.
 * @param {boolean}  props.working Whether it is on its way.
 */
function Difference( { html, partial = false, onWhole = null, working = false } ) {
	return (
		<>
			<div className="bs-ds-files__diff" dangerouslySetInnerHTML={ { __html: html } } />
			{ partial && onWhole ? (
				<p className="bs-ds-files__line">
					<Button type="secondary" size="sm" isBusy={ working } disabled={ working } onClick={ onWhole }>
						{ __( 'Show the Whole File', 'bettershield' ) }
					</Button>
				</p>
			) : null }
		</>
	);
}

/**
 * A row's checkbox, in selection mode: empty on a row that cannot be picked,
 * so every row keeps the list's columns.
 *
 * @param {Object}   props
 * @param {boolean}  props.column   Whether the list is in selection mode.
 * @param {string}   props.label    Which row the checkbox picks.
 * @param {?boolean} props.state    Whether the row is picked; null for a row that cannot be.
 * @param {Function} props.onChange Picks the row, or lets it go.
 */
function SelectCell( { column, label = '', state = null, onChange } ) {
	if ( ! column ) {
		return null;
	}

	return (
		<span className="bs-ds-fcrow__pick" role="cell">
			{ null === state ? null : <Checkbox label={ label } state={ state } onChange={ onChange } /> }
		</span>
	);
}

/**
 * A file's size as people read it: bytes, then KB, then MB.
 *
 * @param {number} bytes The size in bytes.
 * @return {string} The size, e.g. "12 KB".
 */
function fileSize( bytes ) {
	const size = Number( bytes ) || 0;

	if ( size < 1024 ) {
		/* translators: %d: a file size in bytes. */
		return sprintf( _n( '%d byte', '%d bytes', size, 'bettershield' ), size );
	}

	const kb = size / 1024;

	return kb < 1024
		? /* translators: %s: a file size in kilobytes, e.g. "12". */
		  sprintf( __( '%s KB', 'bettershield' ), Math.round( kb ).toLocaleString() )
		: /* translators: %s: a file size in megabytes, e.g. "1.4". */
		  sprintf( __( '%s MB', 'bettershield' ), ( Math.round( ( kb / 1024 ) * 10 ) / 10 ).toLocaleString() );
}

/**
 * What a kept copy of altered code is, said on its row: what it differs from,
 * and the incident whose response took it out.
 *
 * @param {{against: string, incident: number}} code What the copy differs from, and the incident that took it out.
 * @return {string} The line.
 */
function codeLine( code ) {
	const differs = code.against
		? /* translators: %s: the official copy, e.g. "WordPress 7.1.3". */
		  sprintf( __( 'Changed code that doesn’t match %s.', 'bettershield' ), code.against )
		: __( 'A file that isn’t part of any official release.', 'bettershield' );

	return code.incident > 0
		? /* translators: 1: what the copy is, said as a sentence, 2: an incident's own number. */
		  sprintf( __( '%1$s The response to incident #%2$d removed it.', 'bettershield' ), differs, code.incident )
		: differs;
}

/**
 * The In quarantine tab: what was displaced, and the three things an owner
 * can do about each.
 *
 * The mechanism has always kept these files; there was simply no way to look.
 * Download is the forensics path and is logged, because handing somebody the
 * bytes of a file that was displaced for being altered is a security-relevant
 * act. Delete is the one irreversible thing on this screen, so it arms first
 * and says what it means before it does it.
 */
function QuarantineRows( { items, note, hasMore, onMore, loadingMore, onDownload, onPutBack, onDelete, isBusy, column = false, canPick = false, onPickMode = () => {}, picked = new Set(), onPick = () => {} } ) {
	const [ puttingBack, setPuttingBack ] = useState( null );
	const deleteRefs = useRef( new Map() );
	// Show older quarantined files goes once the last page is in: focus
	// comes back to it, or to the tab (#2028).
	const older = useRef( null );
	const title = useRef( null );

	useFocusAfter( loadingMore, older, title );

	/* An entry put back loses the button that was pressed, so focus moves to
	   the next action on the same entry rather than dropping to the page —
	   once the entry's request has let go of it, since a control held while
	   it runs cannot take focus. */
	const settled = puttingBack ? ! isBusy( puttingBack ) : false;

	useEffect( () => {
		if ( puttingBack && settled && items.some( ( entry ) => entry.token === puttingBack && entry.restored ) ) {
			deleteRefs.current.get( puttingBack )?.focus();
			setPuttingBack( null );
		}
	}, [ items, puttingBack, settled ] );

	// Only a copy still kept can be picked: one removed has nothing left to act on.
	const choosable = column ? items.filter( ( entry ) => entry.present ) : [];
	const on = choosable.filter( ( entry ) => picked.has( entry.token ) ).length;
	const allShown = sprintf(
		/* translators: %s: how many kept copies are shown. */
		_n( 'Select the %s copy shown', 'Select all %s copies shown', choosable.length, 'bettershield' ),
		formatCount( choosable.length )
	);

	return (
		<div className="bs-ds-quarantine">
			<span ref={ title } tabIndex={ -1 } className="screen-reader-text">
				{ __( 'Quarantine', 'bettershield' ) }
			</span>

			{ /* What the buttons below answered, said beside them. Keyed on the
			     tone so a refusal replaces an outcome with a new element rather
			     than changing the role of the one already there. */ }
			{ note ? (
				<div key={ note.tone } className="bs-ds-fcnote" role={ 'alert' === note.tone ? 'alert' : 'status' }>
					<Alert tone={ 'alert' === note.tone ? 'error' : 'success' } desc={ note.text } />
				</div>
			) : null }

			<div className="bs-ds-fclist" role="table" aria-label={ __( 'Quarantine', 'bettershield' ) }>
				<div className={ `bs-ds-fcrow__summary bs-ds-fcrow__summary--head${ column ? ' bs-ds-fcrow__summary--pick' : '' }` } role="row">
					{ column ? (
						<span className="bs-ds-fcrow__pick" role="columnheader">
							{ choosable.length ? (
								<Checkbox label={ allShown } state={ on === choosable.length ? true : on > 0 && 'mixed' } onChange={ () => onPick( choosable.map( ( entry ) => entry.token ), on !== choosable.length ) } />
							) : null }
						</span>
					) : null }
					<span className="bs-ds-fcrow__slot" aria-hidden="true" />
					<span role="columnheader">{ __( 'File', 'bettershield' ) }</span>
					<span role="columnheader" />
					<span role="columnheader" className="bs-ds-fcrow__end">
						{ __( 'Actions', 'bettershield' ) }
					</span>
				</div>

				{ ! items.length ? (
					<div className="bs-ds-fcempty" role="row">
						<span role="cell">
							<span className="bs-ds-fcempty__title">{ __( 'Nothing in quarantine.', 'bettershield' ) }</span>{ ' ' }
							{ sprintf( /* translators: %s: the plugin's name, or the label the site owner gave it. */ __( 'Files %s moves or replaces are kept here, where visitors can’t open them.', 'bettershield' ), brand() ) }
						</span>
					</div>
				) : null }

				{ items.map( ( item ) => (
					<div key={ item.token } className={ `bs-ds-fcrow bs-ds-quarantine__item${ picked.has( item.token ) ? ' is-selected' : '' }` } role="rowgroup">
						<div className={ `bs-ds-fcrow__summary${ column ? ' bs-ds-fcrow__summary--pick' : '' }` } role="row">
							<SelectCell
								column={ column }
								label={ sprintf(
									/* translators: %s: a file's path. */
									__( 'Select %s', 'bettershield' ),
									item.path
								) }
								state={ item.present ? picked.has( item.token ) : null }
								onChange={ () => onPick( [ item.token ], ! picked.has( item.token ) ) }
							/>
							{ canPick && item.present ? (
								<RowMore
									name={ fileName( item.path ) }
									items={ [
										{
											key: 'select',
											label: picked.has( item.token ) ? __( 'Unselect', 'bettershield' ) : __( 'Select', 'bettershield' ),
											onClick: () => {
												onPickMode();
												onPick( [ item.token ], ! picked.has( item.token ) );
											},
										},
									] }
								/>
							) : (
								<span className="bs-ds-fcrow__slot" aria-hidden="true" />
							) }
							<span className="bs-ds-fcrow__file" role="cell">
								<span className="bs-ds-fcrow__name" title={ item.path }>
									{ fileName( item.path ) }
								</span>
								<span className="bs-ds-fcrow__meta">
									<span className="screen-reader-text">{ item.path } </span>
									{ /* What is gone is the copy kept here: a file put back first is
									     still live on the site (#3308 sweep). */ }
									{ ! item.present && ! item.restored && __( 'No copy is stored here anymore.', 'bettershield' ) }
									{ ! item.present && item.restored && sprintf(
										/* translators: %s: date and time it was put back. */
										__( 'Put back %s. No copy is stored here anymore.', 'bettershield' ),
										formatTime( item.restored_at )
									) }
									{ item.present && ! item.restored && sprintf(
										/* translators: 1: file size, e.g. "12 KB", 2: date and time. */
										__( '%1$s, moved %2$s', 'bettershield' ),
										fileSize( item.size ),
										formatTime( item.at )
									) }
									{ item.present && item.restored && sprintf(
										/* translators: 1: file size, e.g. "12 KB", 2: date and time it was moved, 3: date and time it was put back. */
										__( '%1$s, moved %2$s. Put back %3$s. A copy is still stored here.', 'bettershield' ),
										fileSize( item.size ),
										formatTime( item.at ),
										formatTime( item.restored_at )
									) }
									{ item.code ? <span className="bs-ds-quarantine__code">{ codeLine( item.code ) }</span> : null }
								</span>
							</span>
							<span role="cell" />
							<span className="bs-ds-fcrow__actions" role="cell">
								{ /* Each of these answers only an account that may manage
								     the plugin; a reader is shown what is kept, not offered
								     to move it. Each is named with its file. */ }
								{ item.present && mayChangeSharedCode() ? (
									<>
										<Button
											type="secondary"
											size="sm"
											icon="download"
											iconTone="1"
											disabled={ isBusy( item.token ) }
											aria-label={ sprintf(
												/* translators: %s: the file's path. */
												__( 'Download a copy of %s', 'bettershield' ),
												item.path
											) }
											onClick={ () => onDownload( item ) }
										>
											{ __( 'Download a Copy', 'bettershield' ) }
										</Button>

										{ /* Altered code a check or a response took out
										     is asked about first (#2244). */ }
										{ ! item.restored && item.code ? (
											<Armed
												type="secondary"
												label={ __( 'Put This File Back', 'bettershield' ) }
												aria-label={ sprintf(
													/* translators: %s: the path the file goes back to. */
													__( 'Put This File Back at %s', 'bettershield' ),
													item.path
												) }
												consequence={ __( 'This puts the changed code back in place of the current file, and that code will run on your site.', 'bettershield' ) }
												confirm={ __( 'Yes, Put the Code Back', 'bettershield' ) }
												busy={ isBusy( item.token ) }
												onConfirm={ () => {
													setPuttingBack( item.token );
													onPutBack( item );
												} }
											/>
										) : null }
										{ ! item.restored && ! item.code ? (
											<Button
												type="secondary"
												size="sm"
												icon="undo-2"
												iconTone="1"
												isBusy={ isBusy( item.token ) }
												disabled={ isBusy( item.token ) }
												aria-label={ sprintf(
													/* translators: %s: the path the file goes back to. */
													__( 'Put This File Back at %s', 'bettershield' ),
													item.path
												) }
												onClick={ () => {
													setPuttingBack( item.token );
													onPutBack( item );
												} }
											>
												{ __( 'Put This File Back', 'bettershield' ) }
											</Button>
										) : null }

										{ /* Held through the request and after a refusal,
										     so a retry is the one press it was before. */ }
										<Armed
											ref={ ( node ) => {
												if ( node ) {
													deleteRefs.current.set( item.token, node );
												} else {
													deleteRefs.current.delete( item.token );
												}
											} }
											type="secondary"
											held
											label={ __( 'Delete', 'bettershield' ) }
											aria-label={ sprintf(
												/* translators: %s: the file's path. */
												__( 'Delete %s', 'bettershield' ),
												item.path
											) }
											consequence={ __( 'This permanently deletes the stored copy. Your live site isn’t affected.', 'bettershield' ) }
											confirm={ __( 'Yes, Delete Permanently', 'bettershield' ) }
											busy={ isBusy( item.token ) }
											onConfirm={ () => onDelete( item ) }
										/>
									</>
								) : null }
							</span>
						</div>
					</div>
				) ) }

				{ /* The ledger is read a page at a time, and a page that filled up
				     is not the end of it. */ }
				{ hasMore ? (
					<div className="bs-ds-fcmore" role="row">
						<span role="cell">
							<Button ref={ older } type="ghost" size="sm" trailing="chevron-down" trailingTone="3" isBusy={ loadingMore } disabled={ loadingMore } onClick={ onMore }>
								{ __( 'Show Older Quarantined Files', 'bettershield' ) }
							</Button>
						</span>
					</div>
				) : null }
			</div>
		</div>
	);
}

/**
 * The ⋯ that opens a row's details, and in selection mode picks it too
 * (Toggle, 27:43472).
 *
 * @param {Object}   props
 * @param {string}   props.name    The row's file, for the control's name.
 * @param {Array}    props.items   The menu's choices.
 * @param {boolean}  props.disabled The row's own actions wait.
 */
function RowMore( { name, items, disabled = false } ) {
	return (
		<span className="bs-ds-fcrow__slot" role="cell">
			<Menu
				placement="bottom-start"
				items={ items }
				renderToggle={ ( { isOpen, onToggle } ) => (
					<button
						type="button"
						className="bs-ds-fmore"
						disabled={ disabled }
						aria-expanded={ isOpen }
						aria-label={ sprintf(
							/* translators: %s: a file's name. */
							__( 'More for %s', 'bettershield' ),
							name
						) }
						onClick={ onToggle }
					>
						<Icon name="ellipsis" size={ 16 } tone="2" />
					</button>
				) }
			/>
		</span>
	);
}

/**
 * A whole package that did not match the copy its publisher published.
 *
 * Noticed while an update was being unpacked, one moment before it became the
 * site. Not one file with one comparison, but a version with a list of files,
 * each of which can be looked at on its own; and its answer is not "put it
 * back" but trusting that version, which quiets exactly it and nothing else.
 */
function PackageRow( { change, onAdopt, busy, column = false } ) {
	/*
	 * The paths live beside the row rather than on it, so a row can outlive
	 * them — a half-restored database, a hand edit. The finding is still true
	 * and still has to be shown; what is missing is the list.
	 */
	const pkg = change.package || {
		slug: change.slug,
		version: change.version,
		files: [],
		total: 0,
		adopted_changed: false,
		changed: [],
	};
	// Open from the start, as the files of a release that differs always were.
	const [ open, setOpen ] = useState( true );
	const [ shown, setShown ] = useState( null );
	const [ diff, setDiff ] = useState( null );
	const [ partial, setPartial ] = useState( false );
	const [ loading, setLoading ] = useState( null );
	const [ diffError, setDiffError ] = useState( null );
	// The file a comparison failed for, so the reason is said at that file
	// rather than under the whole group (#3218).
	const [ errorFor, setErrorFor ] = useState( null );
	// A paid plugin's official copy needs a license: none of its files can be
	// compared here, so no Show Difference is offered that answers 409 (#3218).
	const comparable = 'publisher' !== pkg.source;
	const diffId = `bs-ds-filediff-${ change.id }`;
	const title = sprintf(
		/* translators: 1: a plugin name, 2: its version. */
		__( '%1$s %2$s doesn’t match the official download', 'bettershield' ),
		pkg.name || pkg.slug,
		pkg.version
	);

	const showDiff = ( path ) => {
		if ( shown === path ) {
			setShown( null );
			setDiff( null );
			return;
		}

		setLoading( path );
		setDiffError( null );
		setErrorFor( null );

		apiFetch( {
			path: `/bettershield/v1/integrity/changes/${ change.id }/preview`,
			method: 'POST',
			data: { path },
		} )
			.then( ( data ) => {
				setShown( path );
				setDiff( data.diff );
				setPartial( Boolean( data.partial ) );
			} )
			.catch( ( error ) => {
				setErrorFor( path );
				setDiffError( error && error.message ? error.message : __( 'The comparison could not be fetched.', 'bettershield' ) );
			} )
			.finally( () => setLoading( null ) );
	};

	// The whole of the file on show, where only the part that differs was drawn.
	const showWhole = () => {
		setLoading( shown );
		setDiffError( null );

		apiFetch( {
			path: `/bettershield/v1/integrity/changes/${ change.id }/preview`,
			method: 'POST',
			data: { path: shown, whole: true },
		} )
			.then( ( data ) => {
				setDiff( data.diff );
				setPartial( false );
			} )
			.catch( ( error ) => setDiffError( error && error.message ? error.message : __( 'The comparison could not be fetched.', 'bettershield' ) ) )
			.finally( () => setLoading( null ) );
	};

	return (
		<div className={ `bs-ds-fcrow${ open || diff ? ' is-open' : '' }` } role="rowgroup">
			<div id={ `bs-ds-filerow-${ change.id }` } tabIndex={ -1 } className={ `bs-ds-fcrow__summary bs-ds-filerow${ column ? ' bs-ds-fcrow__summary--pick' : '' }` } role="row">
				{ /* Answered by trusting it, never as one of a selection. */ }
				<SelectCell column={ column } />
				<RowMore
					name={ title }
					items={ [ { key: 'files', label: open ? __( 'Hide Its Files', 'bettershield' ) : __( 'Show Its Files', 'bettershield' ), onClick: () => setOpen( ( was ) => ! was ) } ] }
				/>
				<span className="bs-ds-fcrow__file" role="cell">
					<span className="bs-ds-fcrow__name">{ title }</span>
					<span className="bs-ds-fcrow__meta">
						{ [
							__( 'Whole plugin', 'bettershield' ),
							sprintf(
								/* translators: %s: date and time. */
								__( 'Found %s', 'bettershield' ),
								formatTime( change.detected_at )
							),
							pkg.total
								? sprintf(
										'publisher' === pkg.source
											? /* translators: %s: number of files. */
											  _n( '%s file differs from the publisher’s download', '%s files differ from the publisher’s download', pkg.total, 'bettershield' )
											: /* translators: %s: number of files. */
											  _n( '%s file differs from the WordPress.org download', '%s files differ from the WordPress.org download', pkg.total, 'bettershield' ),
										formatCount( pkg.total )
								  )
								: '',
						]
							.filter( Boolean )
							.join( ' · ' ) }
					</span>
				</span>
				<span role="cell">
					<SeverityMeter severity={ changeSeverity( change.change_type, change.severity || 'high' ) } />
				</span>
				<span className="bs-ds-fcrow__actions" role="cell">
					{ mayChangeSharedCode() ? (
						<Button type="secondary" size="sm" icon="check" iconTone="1" isBusy={ busy } disabled={ busy } onClick={ () => onAdopt( change ) }>
							{ __( 'Trust This Version', 'bettershield' ) }
						</Button>
					) : null }
				</span>
			</div>
			{ open || diff ? (
				<div className="bs-ds-files__under" role="row">
					<div role="cell" className="bs-ds-files__undercell" id={ diffId }>
						{ pkg.files.length ? (
							<ul className="bs-ds-files__pkgfiles">
								{ pkg.files.map( ( file ) => (
									<li key={ file.path } className="bs-ds-files__pkgfile">
										<Path path={ file.path } />
										{ /* Added by this copy, or published and not in it: named, and
										     with no two sides to compare (#3248). */ }
										{ 'added' === file.kind ? <span className="bs-ds-files__line">{ __( 'Not in the official download', 'bettershield' ) }</span> : null }
										{ 'missing' === file.kind ? <span className="bs-ds-files__line">{ __( 'Missing from this copy', 'bettershield' ) }</span> : null }
										{ mayManage() && comparable && ( ! file.kind || 'changed' === file.kind ) ? (
											<Button
												type="secondary"
												size="sm"
												icon="code"
												iconTone="1"
												isBusy={ loading === file.path }
												disabled={ null !== loading }
												aria-expanded={ shown === file.path }
												aria-label={ sprintf(
													shown === file.path
														? /* translators: %s: the file's path. */
														  __( 'Hide the difference for %s', 'bettershield' )
														: /* translators: %s: the file's path. */
														  __( 'Show the difference for %s', 'bettershield' ),
													file.path
												) }
												onClick={ () => showDiff( file.path ) }
											>
												{ shown === file.path ? __( 'Hide Difference', 'bettershield' ) : __( 'Show Difference', 'bettershield' ) }
											</Button>
										) : null }
										{ diffError && errorFor === file.path ? (
											<p className="bs-ds-files__line" role="alert">
												{ diffError }
											</p>
										) : null }
									</li>
								) ) }
							</ul>
						) : null }

						{ pkg.total > pkg.files.length ? (
							<p className="bs-ds-files__line">
								{ sprintf(
									/* translators: %s: number of files listed. */
									__( 'Showing the first %s files.', 'bettershield' ),
									formatCount( pkg.files.length )
								) }
							</p>
						) : null }

						{ /* The half a bare mismatch cannot say: this is not a copy nobody
						     looked at, it is the copy you looked at, changed since. */ }
						{ pkg.adopted_changed ? (
							<p className="bs-ds-files__line">
								{ __( 'These files changed after you trusted this version:', 'bettershield' ) } { pkg.changed.join( ', ' ) }
							</p>
						) : null }

						<p className="bs-ds-files__line">
							{ __( 'If you or your developer edited this plugin, trust this version to stop the alert. It comes back if one of its files changes.', 'bettershield' ) }
						</p>

						{ ! comparable && pkg.files.length ? (
							<p className="bs-ds-files__line">
								{ __( 'These files can’t be compared here: the official copy needs your license. Reinstall the plugin from your account to put them back.', 'bettershield' ) }
							</p>
						) : null }

						{ /* A failure that belongs to no one file: showing the whole of one. */ }
						{ diffError && null === errorFor ? <p className="bs-ds-files__line">{ diffError }</p> : null }

						{ diff ? <Difference html={ diff } partial={ partial } onWhole={ showWhole } working={ null !== loading } /> : null }
					</div>
				</div>
			) : null }
		</div>
	);
}

/**
 * One changed file (Table/Row, 27:43471): the ⋯ that opens its details, its
 * name over what kind of change it is and where it sits, its severity, and
 * what can be done about it. The four cards and the lines that differ open
 * under it.
 */
function FileRow( {
	change,
	name = '',
	older = false,
	checked = null,
	onRestore,
	onSuppress,
	onQuarantine = null,
	busy,
	column = false,
	canPick = false,
	picked = false,
	onPick = () => {},
	onPickMode = () => {},
} ) {
	const [ open, setOpen ] = useState( false );
	const [ diff, setDiff ] = useState( null );
	// Move to quarantine asks once, under the row, before it moves anything.
	const [ keeping, setKeeping ] = useState( false );
	// Cancel takes the question away, and focus back to what asked it.
	const keepToggle = useRef( null );
	const keepId = `bs-ds-filekeep-${ change.id }`;
	const keepable = null !== onQuarantine && 'added' === change.change_type;
	const [ partial, setPartial ] = useState( false );
	const [ loadingDiff, setLoadingDiff ] = useState( false );
	const [ diffError, setDiffError ] = useState( null );
	const diffId = `bs-ds-filediff-${ change.id }`;
	const detailId = `bs-ds-filedetail-${ change.id }`;
	const severity = changeSeverity( change.change_type, change.severity );
	const file = fileName( change.path );
	const pickable = canPick && selectableChange( change );

	const showDiff = () => {
		if ( diff ) {
			setDiff( null );
			return;
		}

		setLoadingDiff( true );
		setDiffError( null );

		apiFetch( { path: `/bettershield/v1/integrity/changes/${ change.id }/preview`, method: 'POST' } )
			.then( ( data ) => {
				setDiff( data.diff );
				setPartial( Boolean( data.partial ) );
			} )
			.catch( ( error ) => setDiffError( error && error.message ? error.message : __( 'The comparison could not be fetched.', 'bettershield' ) ) )
			.finally( () => setLoadingDiff( false ) );
	};

	// The whole file, where only the part that differs was drawn.
	const showWhole = () => {
		setLoadingDiff( true );
		setDiffError( null );

		apiFetch( { path: `/bettershield/v1/integrity/changes/${ change.id }/preview`, method: 'POST', data: { whole: true } } )
			.then( ( data ) => {
				setDiff( data.diff );
				setPartial( false );
			} )
			.catch( ( error ) => setDiffError( error && error.message ? error.message : __( 'The comparison could not be fetched.', 'bettershield' ) ) )
			.finally( () => setLoadingDiff( false ) );
	};

	// One sentence per shape, so a translator can reorder it.
	let when = sprintf(
		/* translators: %s: date and time. */
		__( 'Found %s', 'bettershield' ),
		formatTime( change.detected_at )
	);

	if ( claimFor( change.context ) ) {
		when = sprintf(
			/* translators: 1: date and time, 2: what the file was compared with, e.g. "compared with what it was here before". */
			__( 'Found %1$s · %2$s', 'bettershield' ),
			formatTime( change.detected_at ),
			claimFor( change.context )
		);
	} else if ( older && change.version ) {
		when = sprintf(
			/* translators: %s: a version number. */
			__( 'compared with %s', 'bettershield' ),
			change.version
		);
	}

	const meta = [
		changeLabel( change.change_type ),
		// Which rows the Overview's "added files can run as code" counts (#1968).
		change.can_run ? __( 'Can run as code', 'bettershield' ) : '',
		// What an added file was seen doing, by line, never its text (#685).
		...( change.signals || [] ).map( signWords ),
		name,
		folderOf( change ),
		when,
	].filter( Boolean );

	return (
		<div className={ `bs-ds-fcrow${ open ? ' is-open' : '' }${ picked ? ' is-selected' : '' }` } role="rowgroup">
			<div id={ `bs-ds-filerow-${ change.id }` } tabIndex={ -1 } className={ `bs-ds-fcrow__summary bs-ds-filerow${ column ? ' bs-ds-fcrow__summary--pick' : '' }` } role="row">
				<SelectCell
					column={ column }
					label={ sprintf(
						/* translators: %s: a file's path. */
						__( 'Select %s', 'bettershield' ),
						change.path
					) }
					state={ pickable ? picked : null }
					onChange={ onPick }
				/>
				{ /* The design's disclosure: a chevron that opens the row's
				     details in place. Selecting starts from "Select Files"
				     beside the filters, so the row needs no menu for it. */ }
				<span className="bs-ds-fcrow__slot" role="cell">
					<button
						type="button"
						className="bs-ds-fmore bs-ds-fdisclose"
						aria-expanded={ open }
						aria-controls={ open ? detailId : undefined }
						aria-label={ sprintf(
							open
								? /* translators: %s: a file's name. */
								  __( 'Hide details for %s', 'bettershield' )
								: /* translators: %s: a file's name. */
								  __( 'Show details for %s', 'bettershield' ),
							file
						) }
						onClick={ () => setOpen( ( was ) => ! was ) }
					>
						<Icon name={ open ? 'chevron-down' : 'chevron-right' } size={ 16 } tone="2" />
					</button>
				</span>
				<span className="bs-ds-fcrow__file" role="cell">
					{ /* The file's own name, the path behind it for anybody who
					     needs it: a path is one long word, and on every row it
					     pushed the actions off the line. */ }
					<span className="bs-ds-fcrow__name" title={ change.path }>
						{ file }
					</span>
					<span className="bs-ds-fcrow__meta">
						<span className="screen-reader-text">{ change.path } </span>
						{ meta.join( ' · ' ) }
					</span>
				</span>
				<span role="cell">
					<SeverityMeter severity={ severity } />
				</span>
				<span className="bs-ds-fcrow__actions" role="cell">
					{ /* Every action here answers only an account that may manage
					     the plugin; a reader is shown the change and offered none.
					     Each is named with its file: the same buttons sit on every
					     row, and by ear "Accept Change" eleven times named nothing. */ }
					{ mayManage() && change.restorable ? (
						<Button
							type="secondary"
							size="sm"
							icon="code"
							iconTone="1"
							onClick={ showDiff }
							isBusy={ loadingDiff }
							disabled={ loadingDiff }
							aria-expanded={ Boolean( diff ) }
							aria-controls={ diff ? diffId : undefined }
							aria-label={ sprintf(
								diff
									? /* translators: %s: the file's path. */
									  __( 'Hide the difference for %s', 'bettershield' )
									: /* translators: %s: the file's path. */
									  __( 'Show the difference for %s', 'bettershield' ),
								change.path
							) }
						>
							{ diff ? __( 'Hide Difference', 'bettershield' ) : __( 'Show Difference', 'bettershield' ) }
						</Button>
					) : null }
					{ change.restorable && mayChangeSharedCode() ? (
						<Button
							type="secondary"
							size="sm"
							icon="undo-2"
							iconTone="1"
							isBusy={ busy }
							disabled={ busy }
							aria-label={ sprintf(
								/* translators: %s: the file's path. */
								__( 'Restore the official file at %s', 'bettershield' ),
								change.path
							) }
							onClick={ () => onRestore( change ) }
						>
							{ __( 'Restore Official File', 'bettershield' ) }
						</Button>
					) : null }
					{ /* A file nobody published: its own way out of the site,
					     kept rather than deleted (#1971). */ }
					{ keepable && mayChangeSharedCode() ? (
						<Button
							ref={ keepToggle }
							type="secondary"
							size="sm"
							icon="folder"
							iconTone="1"
							disabled={ busy }
							aria-expanded={ keeping }
							aria-controls={ keeping ? keepId : undefined }
							aria-label={ sprintf(
								/* translators: %s: the file's path. */
								__( 'Move %s to quarantine', 'bettershield' ),
								change.path
							) }
							onClick={ () => setKeeping( ( was ) => ! was ) }
						>
							{ __( 'Move to Quarantine', 'bettershield' ) }
						</Button>
					) : null }
					{ mayChangeSharedCode() ? (
						<Button
							type="secondary"
							size="sm"
							icon="check"
							iconTone="1"
							isBusy={ busy }
							disabled={ busy }
							aria-label={ sprintf(
								/* translators: %s: the file's path. */
								__( 'Accept the change to %s', 'bettershield' ),
								change.path
							) }
							title={ __( 'Stop listing it until the file changes again', 'bettershield' ) }
							onClick={ () => onSuppress( change ) }
						>
							{ __( 'Accept Change', 'bettershield' ) }
						</Button>
					) : null }
				</span>
			</div>
			{ open ? <FileDetail change={ change } name={ name || __( 'WordPress', 'bettershield' ) } severity={ severity } checked={ checked } id={ detailId } /> : null }
			{ keepable && keeping ? (
				<div className="bs-ds-files__under" role="row">
					<div role="cell" className="bs-ds-files__undercell" id={ keepId }>
						<p className="bs-ds-files__line">
							{ __( 'Moves this file to quarantine and leaves an empty placeholder. Anything that uses the file may stop working. You can put it back anytime.', 'bettershield' ) }
						</p>
						<div className="bs-ds-files__keep">
							<Button
								type="primary"
								size="sm"
								isBusy={ busy }
								disabled={ busy }
								onClick={ () => {
									setKeeping( false );
									onQuarantine( change );
								} }
							>
								{ __( 'Move to Quarantine', 'bettershield' ) }
							</Button>
							<Button
								type="ghost"
								size="sm"
								disabled={ busy }
								onClick={ () => {
									setKeeping( false );
									if ( keepToggle.current ) {
										keepToggle.current.focus();
									}
								} }
							>
								{ __( 'Cancel', 'bettershield' ) }
							</Button>
						</div>
					</div>
				</div>
			) : null }
			{ diffError || diff ? (
				<div className="bs-ds-files__under" role="row">
					<div role="cell" className="bs-ds-files__undercell" id={ diffId }>
						{ diffError ? <p className="bs-ds-files__line">{ diffError }</p> : null }
						{ diff ? <Difference html={ diff } partial={ partial } onWhole={ showWhole } working={ loadingDiff } /> : null }
					</div>
				</div>
			) : null }
		</div>
	);
}

/**
 * What a group's badge says.
 *
 * Every change loaded, the rows are the count. Otherwise the loaded rows are
 * part of the group, and counting them told a reader marking files expected
 * that nothing changed: the first page came back and the next change in line
 * slid into the same group. So the group's own total where the site counts
 * one — the files that can be put back, and the files nobody published when
 * they are one group — and otherwise a count that says it is of loaded rows.
 * Until the site counts an added group itself (#3207), the added total of
 * the whole site stands in for it; that total holds every added group, so
 * the count the site gives for the group replaces it.
 *
 * @param {Object}   group   One group from groupChanges().
 * @param {Object[]} changes Every change loaded.
 * @param {Object}   report  The report, with `next_cursor` and `open_changes`.
 * @return {number|string} The badge.
 */
function groupCount( group, changes, report ) {
	const loaded = group.changes.length;
	const totals = report.open_changes || {};

	if ( ! report.next_cursor ) {
		return loaded;
	}

	// The site's totals are of every open change, not of the ones a filter
	// keeps.
	if ( Number.isInteger( report.matching ) ) {
		return sprintf(
			/* translators: 1: rows of this group on screen, 2: rows loaded in all. */
			__( '%1$s of the %2$s loaded', 'bettershield' ),
			formatCount( loaded ),
			formatCount( changes.length )
		);
	}

	if ( 'restorable' === group.key && Number.isInteger( totals.restorable ) ) {
		return totals.restorable;
	}

	const added = changes.filter( ( change ) => 'added' === change.change_type ).length;

	if ( Number.isInteger( totals.added ) && added === loaded && group.changes.every( ( change ) => 'added' === change.change_type && ! change.restorable ) ) {
		return totals.added;
	}

	return sprintf(
		/* translators: 1: rows of this group on screen, 2: rows loaded in all. */
		__( '%1$s of the %2$s loaded', 'bettershield' ),
		formatCount( loaded ),
		formatCount( changes.length )
	);
}

/**
 * A group's band as the design names it, its icon, and the note under it
 * where the design has one.
 *
 * @param {Object} group A group from groupChanges().
 * @return {{label: string, icon: string, kind: string}} How it is drawn.
 */
function groupLook( group ) {
	const first = group.changes[ 0 ] || {};

	if ( 'restorable' === group.key ) {
		return { label: __( 'Can be restored', 'bettershield' ), icon: 'undo-2', kind: 'restorable' };
	}

	if ( 'package' === group.key ) {
		return { label: group.label, icon: 'package', kind: 'package' };
	}

	if ( group.key.startsWith( 'core:' ) ) {
		return { label: group.label, icon: 'file', kind: 'core' };
	}

	if ( 'added' === first.change_type ) {
		return { label: __( 'Added, not in the official release', 'bettershield' ), icon: 'plus', kind: 'added' };
	}

	if ( 'removed' === first.change_type ) {
		return { label: __( 'Missing files', 'bettershield' ), icon: 'circle-dashed', kind: 'removed' };
	}

	if ( 'unreadable' === first.change_type ) {
		return { label: group.label, icon: 'file', kind: 'other' };
	}

	// Only files whose reason is the version: a copy behind a license, or
	// any other reason a file can't be put back, is not "older" and a check
	// again would not change it.
	if ( 'older' === first.why_code && ! claimFor( first.context ) && first.version ) {
		return { label: __( 'Compared with an older version', 'bettershield' ), icon: 'refresh-cw', kind: 'older' };
	}

	return { label: group.label, icon: 'file', kind: 'other' };
}

/** The four facts' names, shared by the strip and the tab's stand-in. */
function glanceLabels( running = false ) {
	return {
		checked: running ? __( 'File check', 'bettershield' ) : __( 'Last check', 'bettershield' ),
		open: __( 'Changed files to review', 'bettershield' ),
		restorable: __( 'Can be restored', 'bettershield' ),
		quarantine: __( 'In quarantine', 'bettershield' ),
	};
}

/**
 * The file check in four facts (File summary, 1:1667): where the check
 * stands, how much it found unresolved, how much of that can be put back,
 * and what is kept aside. Read from the report the screen already holds, so
 * it cannot disagree with the list under it.
 *
 * @param {Object}   props
 * @param {Object}   props.report         The integrity report.
 * @param {Object[]} props.changes        The changes loaded so far.
 * @param {Object[]} props.quarantined    The quarantined files loaded so far.
 * @param {boolean}  props.quarantineMore Whether more are kept than are loaded.
 * @param {string}   props.quarantineRead Where the quarantine's own read stands: loading, ready or error.
 * @param {boolean}  props.parked         The run is paused partway.
 */
function FilesGlance( { report, changes, quarantined, quarantineMore, quarantineRead = 'ready', parked = false } ) {
	const labels = glanceLabels( report.running );
	const open = report.open_changes && report.open_changes.total ? report.open_changes.total : changes.length;
	/* Counted by the server across every page. The rows loaded so far are a
	   page or a few of them, and on a site with many newer unpublished files
	   they held none of these, so the tile led with 0. */
	const counted = Number.isInteger( report.open_changes?.restorable );
	const restorable = counted ? report.open_changes.restorable : changes.filter( ( change ) => change.restorable ).length;
	const progress = report.running && report.progress && report.progress.targets ? report.progress : null;
	let checked = __( 'Never', 'bettershield' );

	if ( progress ) {
		const done = formatCount( Math.min( Number( progress.target ) || 0, Number( progress.targets ) ) );

		checked = parked
			? sprintf(
					/* translators: 1: how many parts of the site are checked, 2: how many there are. */
					__( 'Paused, %1$s of %2$s', 'bettershield' ),
					done,
					formatCount( progress.targets )
			  )
			: sprintf(
					/* translators: 1: how many parts of the site are checked, 2: how many there are. */
					__( 'Checking, %1$s of %2$s', 'bettershield' ),
					done,
					formatCount( progress.targets )
			  );
	} else if ( report.ever_run ) {
		checked = whenPhrase( report.last_run_at );
	}

	const tiles = [
		{ key: 'checked', icon: 'refresh-cw', label: labels.checked, value: checked, text: true },
		{ key: 'open', icon: 'refresh-cw', label: labels.open, value: formatCount( open ) },
		{ key: 'restorable', icon: 'refresh-cw', label: labels.restorable, value: formatCount( restorable ) },
		{
			key: 'quarantine',
			icon: 'refresh-cw',
			label: labels.quarantine,
			/*
			 * The quarantine is a read of its own. Before it lands, "0" would
			 * be a claim about files nobody has counted yet, so the tile holds
			 * its place; after a read that failed it has no number to give.
			 */
			value: 'error' === quarantineRead ? '—' : quarantineMore ? `${ quarantined.length }+` : formatCount( quarantined.length ),
			pending: 'loading' === quarantineRead,
		},
	];

	return <Stats label={ __( 'Files at a glance', 'bettershield' ) } tiles={ tiles } />;
}

/**
 * The file check before its report has landed: the four facts, with their
 * names already in place, then the report's card with rows where its rows
 * will be.
 */
export function FilesBone() {
	return (
		<Skeleton label={ __( 'Loading the file check…', 'bettershield' ) }>
			<StatsBone labels={ Object.values( glanceLabels() ) } />
			<CardBone rows={ [ '46%', '62%', '38%', '54%' ] } />
		</Skeleton>
	);
}

export default function Files() {
	const summaryHeading = useRef( null );
	const choosing = mayChangeSharedCode();
	// Why parts of the site were not compared, opened on request.
	const [ whyOpen, setWhyOpen ] = useState( false );
	// Which list is shown: the changes to review, the accepted ones, or what is in quarantine.
	const [ tab, setTab ] = useState( 'review' );
	// Selection mode, opened from a row's ⋯: the checkboxes and the bar.
	const [ selecting, setSelecting ] = useState( false );
	// The group notes put away, by the group they head.
	const [ dismissed, setDismissed ] = useState( () => new Set() );
	// What a check that just finished changed: { matched, still }.
	const [ finished, setFinished ] = useState( null );
	// The open changes when the run being watched began.
	const openAtStart = useRef( null );
	// The groups opened past their first few files, by group key.
	const [ openGroups, setOpenGroups ] = useState( () => new Set() );
	const toggleGroup = ( key ) =>
		setOpenGroups( ( current ) => {
			const next = new Set( current );

			if ( next.has( key ) ) {
				next.delete( key );
			} else {
				next.add( key );
			}

			return next;
		} );

	/*
	 * Where focus goes when a row is resolved and the control that had it
	 * goes with it.
	 *
	 * The row next to it, and the heading only when none survives. Sent
	 * straight to the heading it jumped the reader to the top of a report
	 * they were some way down — which on a site with several hundred changed
	 * files means finding their place again after every single decision.
	 *
	 * The neighbor is chosen when the action is asked for, while the list
	 * still says where the row stands, and resolved when focus is actually
	 * moved, because the node does not exist until the report has come back.
	 * `useMutationFocus` reads `.current` at that moment, so this is a getter
	 * rather than a ref somebody has to remember to update in time.
	 */
	const wantedRow = useRef( null );
	const landing = useMemo(
		() => ( {
			get current() {
				const row = wantedRow.current
					? document.getElementById( `bs-ds-filerow-${ wantedRow.current }` )
					: null;

				return row || summaryHeading.current;
			},
		} ),
		[]
	);
	const afterMutation = useMutationFocus( landing );
	const [ report, setRawReport ] = useState( null );
	/*
	 * What the open list is narrowed by, on the server, so it covers every
	 * page and not only the rows loaded. The search is kept as typed and
	 * narrows after a pause. A mirror for answers that arrive later.
	 */
	const [ filter, setFilter ] = useState( NO_FILTER );
	const [ typed, setTyped ] = useState( '' );
	const filterNow = useRef( NO_FILTER );
	const searchField = useRef( null );
	// Every change the filter matches, picked across pages not loaded: what
	// the site counted of them, or null.
	const [ everything, setEverything ] = useState( null );
	// What the last pass could not compare, and of it the plugins nothing
	// publishes, whose files are watched against the copy first seen (#1969).
	const unverifiable = ( report && report.unverifiable ) || [];
	const watched = unverifiable.filter( ( item ) => 'plugin' === item.context && 'not_published' === item.reason );
	const notCompared = unverifiable.filter( ( item ) => ! watched.includes( item ) );
	const [ status, setStatus ] = useState( 'loading' );
	/*
	 * A set rather than one value. Every control on this screen used to read
	 * the same scalar, so starting a second action overwrote it and re-enabled
	 * the first — which then read "idle" while its request was still in
	 * flight, and a second click sent a duplicate. The shared store already
	 * guards this way; this screen had its own unguarded version.
	 */
	const [ busy, setBusy ] = useState( () => new Set() );
	/*
	 * Five of this screen's actions take a protection away, so they run
	 * through the shared data layer: it is the only fetcher that recognizes
	 * "confirm your password again" and can put a field on screen to answer
	 * it. Their busy state therefore lives in the store, and both sources
	 * answer the same question here.
	 */
	const {
		markChangeExpected,
		stopExpectingChange,
		putQuarantinedBack,
		forgetQuarantined,
		quarantineBatch,
		adoptPackage,
		undoPackageAdoption,
		markPackageExpected,
		unmarkPackageExpected,
		markChangesExpected,
		unmarkChangesExpected,
		markMatchingExpected,
		busy: shared,
		notice: sharedNotice,
		setNotice: setSharedNotice,
		load: loadShared,
		resources,
	} = useStore();
	const isBusy = ( key ) => busy.has( key ) || isWorking( shared, key );

	// The re-entry guards read this mirror, not the render-scope set: two
	// clicks landing before React re-renders both saw the stale set and both
	// fired, and the second delete 404ed with a spurious failure notice.
	const busyNow = useRef( new Set() );

	const claim = ( key ) => {
		if ( busyNow.current.has( key ) ) {
			return false;
		}
		busyNow.current.add( key );
		setBusy( ( current ) => new Set( current ).add( key ) );
		return true;
	};

	const release = ( key ) => {
		busyNow.current.delete( key );
		if ( mounted.current ) {
			setBusy( ( current ) => {
				const next = new Set( current );
				next.delete( key );
				return next;
			} );
		}
	};
	/*
	 * Two slots, because they are two different things. A failure interrupts
	 * and stands until it is dismissed; an outcome is announced politely and
	 * replaced by the next one. Written into one state and rendered in the
	 * error card, "the file that was there is back, byte for byte" arrived
	 * styled as a failure and read out as an emergency.
	 */
	const [ notice, setNotice ] = useState( null );
	const [ done, setDone ] = useState( null );
	/*
	 * A row's own outcome, said in the head of the group the row was in. The
	 * slot above is at the top of the card, out of view from a row further
	 * down, while the row after it slides into the same place: from the
	 * screen it looked as if Expected or Put back had done nothing.
	 */
	const [ rowNote, setRowNote ] = useState( null );

	// One outcome on screen at a time: a later one said above replaces it.
	useEffect( () => {
		if ( done || notice ) {
			setRowNote( null );
		}
	}, [ done, notice ] );
	// The one group whose marking is being previewed, and what it would cover.
	const [ packagePreview, setPackagePreview ] = useState( null );
	/*
	 * The quarantine list keeps its own slot for both. It is the last thing on
	 * a page whose length is the length of the site's history, so an outcome
	 * rendered with the two above — which belong to controls at the top of the
	 * screen — is out of sight from the button that produced it.
	 */
	const [ quarantineNote, setQuarantineNote ] = useState( null );
	/*
	 * The way back from the one action on this screen that quiets something.
	 * It is kept beside the outcome rather than on the row, because the row it
	 * belongs to is gone the moment the adoption lands.
	 */
	const [ adopted, setAdopted ] = useState( null );
	const [ quarantined, setQuarantined ] = useState( [] );
	// What to ask for to continue the ledger, and whether there is anything
	// left to ask for. Zero means this page was the last.
	const [ quarantineNext, setQuarantineNext ] = useState( 0 );
	const [ quarantineMore, setQuarantineMore ] = useState( false );
	// Whether the first read of the quarantine has answered. Later reads keep
	// the list they have on screen while they run.
	const [ quarantineRead, setQuarantineRead ] = useState( 'loading' );
	const [ loadingMore, setLoadingMore ] = useState( false );
	/*
	 * Many rows at once. The changes are picked by id and the kept copies by
	 * token, each list on its own: they take different actions. What is
	 * picked is read against the rows on screen, so a row resolved by
	 * anything else simply stops being counted.
	 */
	const [ picked, setPicked ] = useState( () => new Set() );
	const [ pickedKept, setPickedKept ] = useState( () => new Set() );
	// The question asked before a decision about many: { list, kind, rows }.
	const [ asking, setAsking ] = useState( null );
	// What the last one did, said where it was taken: { list, kind, … }.
	const [ receipt, setReceipt ] = useState( null );
	// Kept copies going a request at a time, between the shared layer's turns.
	const [ turning, setTurning ] = useState( false );
	const askRef = useRef( null );
	const receiptRef = useRef( null );
	const barRef = useRef( null );
	/*
	 * A mirror of the list as last shown. The router below reads how many are
	 * left and must not be rebuilt when the list changes, because it is a
	 * dependency of the effect that moves a refusal down into the card.
	 *
	 * Answers that arrive after a click build on it too, not on the list the
	 * click saw: an older page loaded while a put-back was out was dropped
	 * again when the put-back answered, until a reload.
	 */
	const shown = useRef( [] );

	const showQuarantined = useCallback( ( items ) => {
		shown.current = items;
		setQuarantined( items );
	}, [] );

	const mounted = useRef( true );

	useEffect( () => {
		mounted.current = true;

		return () => {
			mounted.current = false;
		};
	}, [] );

	const load = useCallback( () => {
		const asked = filterNow.current;

		apiFetch( { path: '/bettershield/v1/integrity' + filterQuery( asked ) } )
			.then( ( data ) => {
				if ( mounted.current && asked === filterNow.current ) {
					setRawReport( data );
					setStatus( 'ready' );
				}
			} )
			.catch( () => {
				if ( mounted.current ) {
					setStatus( 'error' );
				}
			} );
	}, [] );

	useEffect( load, [ load ] );

	/*
	 * An action answers with the whole open list. Narrowed, the screen shows
	 * the rows the filter keeps of it, and reads the narrowed list again when
	 * the answer was one page of many.
	 */
	const setReport = useCallback(
		( next ) => {
			if ( 'function' === typeof next || ! isFiltered( filterNow.current ) ) {
				setRawReport( next );

				return;
			}

			setRawReport( ( current ) => filteredAnswer( current, next, filterNow.current ).report );

			if ( next && next.next_cursor ) {
				load();
			}
		},
		[ load ]
	);

	/*
	 * A progress answer while a run goes on, taken as the run's own fields
	 * only. Every answer is the first page, and replacing the whole report
	 * with it dropped the older rows the reader had brought in, every few
	 * seconds, and put back rows just resolved when an answer overtook an
	 * action. Once the run has ended, the answer is what it found, whole.
	 */
	const takeRun = useCallback( ( data, narrowed = false ) => {
		if ( ! data || ! data.running ) {
			// The run's end, read through the filter or not.
			( narrowed ? setRawReport : setReport )( data );

			return;
		}

		setRawReport( ( current ) =>
			current
				? {
						...current,
						running: data.running,
						progress: data.progress,
						stats: data.stats,
						last_run_at: data.last_run_at,
						ever_run: data.ever_run,
						next_run_at: data.next_run_at,
				  }
				: data
		);
	}, [ setReport ] );

	/*
	 * A finished run re-runs the audit on the server, so the score and the
	 * findings other screens read have moved: read again whatever of them has
	 * been read. Kept from the first report seen, so opening the screen is not
	 * taken for a run that just finished.
	 */
	const lastRun = report ? report.last_run_at || '' : null;
	const seenRun = useRef( null );

	useEffect( () => {
		if ( null === lastRun ) {
			return;
		}

		if ( null !== seenRun.current && lastRun !== seenRun.current ) {
			[ 'overview', 'findings' ].forEach( ( name ) => {
				if ( resources[ name ] && 'idle' !== resources[ name ].status ) {
					loadShared( name, { force: true } );
				}
			} );
		}

		seenRun.current = lastRun;
		// eslint-disable-next-line react-hooks/exhaustive-deps -- a run finishing is the trigger, not the resources it reads again.
	}, [ lastRun ] );

	/*
	 * A run in flight is asked about again until it stops. The bar can only
	 * appear while one is running, and a run is running because a scheduled
	 * tick left it part-finished — nothing on this screen starts or ends it.
	 * Drawn once from the load that mounted the screen, the bar stood still
	 * for as long as anybody looked at it, which is exactly what the bar
	 * exists instead of. Reading the state is a read and costs a query.
	 */
	const running = !! ( report && report.running );

	/*
	 * A run ending says what it changed: how many files now match and drop
	 * off the list, and how many still don't. Counted against the open
	 * changes when the run was first seen, which a run in progress does not
	 * move: its answers carry the run's own fields only.
	 */
	useEffect( () => {
		if ( ! report ) {
			return;
		}

		const total = Number( report.open_changes?.total ) || 0;

		if ( running ) {
			if ( null === openAtStart.current ) {
				openAtStart.current = total;
			}

			setFinished( null );

			return;
		}

		if ( null !== openAtStart.current ) {
			setFinished( { matched: Math.max( 0, openAtStart.current - total ), still: total } );
			openAtStart.current = null;
		}
		// eslint-disable-next-line react-hooks/exhaustive-deps -- the run ending is the trigger.
	}, [ running ] );

	// Whether this screen is carrying a check on: see the effect after this one.
	const [ driving, setDriving ] = useState( false );

	useEffect( () => {
		// While this screen drives the run, each slice answers with the report.
		if ( ! running || driving ) {
			return undefined;
		}

		const timer = window.setInterval( () => {
			const asked = filterNow.current;

			apiFetch( { path: '/bettershield/v1/integrity' + filterQuery( asked ) } )
				.then( ( data ) => {
					if ( mounted.current && asked === filterNow.current ) {
						takeRun( data, true );
					}
				} )
				.catch( () => {} );
		}, 4000 );

		return () => window.clearInterval( timer );
	}, [ running, driving, takeRun ] );

	/*
	 * Carrying a check on from this screen. A slice is a few seconds of
	 * work, and after the one Check now ran the run waited for the hourly
	 * task, with the bar and the line standing still for anyone watching.
	 * Once somebody asks for a check here, the next slice is asked for when
	 * the last one answers, until the run ends, the screen closes or a slice
	 * fails. A run nobody here asked for is not driven from a page view.
	 */
	const sliceOut = isBusy( 'scan' );

	useEffect( () => {
		if ( ! driving ) {
			return undefined;
		}

		if ( ! running ) {
			setDriving( false );

			return undefined;
		}

		if ( sliceOut ) {
			return undefined;
		}

		const timer = window.setTimeout( () => {
			if ( ! claim( 'scan' ) ) {
				return;
			}

			apiFetch( { path: '/bettershield/v1/integrity/scan', method: 'POST' } )
				.then( ( data ) => {
					if ( mounted.current ) {
						takeRun( data );
					}
				} )
				.catch( ( error ) => {
					if ( mounted.current ) {
						setDriving( false );
						setNotice(
							error && error.message
								? error.message
								: __( 'The check stopped partway. It resumes at the next scheduled check, or you can press Continue Check.', 'bettershield' )
						);
					}
				} )
				.finally( () => release( 'scan' ) );
		}, SLICE_GAP );

		return () => window.clearTimeout( timer );
	}, [ driving, running, sliceOut, report ] ); // eslint-disable-line react-hooks/exhaustive-deps

	const loadQuarantine = useCallback( () => {
		apiFetch( { path: '/bettershield/v1/quarantine' } )
			.then( ( data ) => {
				if ( mounted.current ) {
					showQuarantined( data.items || [] );
					setQuarantineMore( !! data.has_more );
					setQuarantineNext( Number( data.next_before_id ) || 0 );
					setQuarantineRead( 'ready' );
				}
			} )
			.catch( () => {
				if ( mounted.current ) {
					// A read that failed after one that answered keeps the
					// answer it had.
					setQuarantineRead( ( read ) => ( 'ready' === read ? read : 'error' ) );
				}
			} );
	}, [ showQuarantined ] );

	useEffect( loadQuarantine, [ loadQuarantine ] );

	// The question takes focus when it opens, so it is read before it is answered.
	useEffect( () => {
		if ( asking && askRef.current ) {
			askRef.current.focus();
		}
	}, [ asking ] );

	// What happened takes the keyboard when the control that asked has gone.
	useEffect( () => {
		if ( receipt ) {
			focusIfLost( receiptRef.current );
		}
	}, [ receipt ] );

	/*
	 * Whether the refusal the shared layer is about to announce belongs to
	 * this card. Two of the three actions here run through that layer, which
	 * says why it refused above the whole screen — the right place for an
	 * action taken at the top of one, and out of sight for these, which are
	 * taken at the bottom.
	 *
	 * Every other action on this screen that goes through the same layer
	 * clears it, so a refusal belonging to a row at the top cannot be claimed
	 * down here after a held quarantine action was abandoned.
	 */
	const fromQuarantine = useRef( false );

	/*
	 * Beside the list while there is a list. Removing the last item takes the
	 * card away with it and sends focus back to the heading at the top of the
	 * screen, so on that one action the sentence has to go back up there too
	 * rather than leave with the card that was carrying it.
	 */
	const tellQuarantine = useCallback( ( text, tone = 'status' ) => {
		if ( shown.current.length ) {
			setQuarantineNote( { tone, text } );

			return;
		}

		setQuarantineNote( null );

		if ( 'alert' === tone ) {
			setNotice( text );
		} else {
			setDone( text );
		}
	}, [] );

	// The next page, appended: the list is newest first and stays that way,
	// so what arrives goes after what is already on screen.
	const loadMoreQuarantine = useCallback( () => {
		if ( ! quarantineNext ) {
			return;
		}

		setLoadingMore( true );

		apiFetch( { path: `/bettershield/v1/quarantine?before_id=${ quarantineNext }` } )
			.then( ( data ) => {
				if ( ! mounted.current ) {
					return;
				}

				showQuarantined( [ ...shown.current, ...( data.items || [] ) ] );
				setQuarantineMore( !! data.has_more );
				setQuarantineNext( Number( data.next_before_id ) || 0 );
			} )
			// Said beside the button: an empty catch here left the list as it
			// was, which reads as "there was nothing older".
			.catch( ( error ) => {
				if ( mounted.current ) {
					tellQuarantine( error && error.message ? error.message : __( 'The older entries could not be read. Try again.', 'bettershield' ), 'alert' );
				}
			} )
			.finally( () => {
				if ( mounted.current ) {
					setLoadingMore( false );
				}
			} );
	}, [ quarantineNext, showQuarantined, tellQuarantine ] );

	useEffect( () => {
		if ( ! fromQuarantine.current || ! sharedNotice ) {
			return;
		}

		fromQuarantine.current = false;
		setSharedNotice( null );
		tellQuarantine( sharedNotice, 'alert' );
	}, [ sharedNotice, setSharedNotice, tellQuarantine ] );

	const downloadQuarantined = ( item ) => {
		if ( ! claim( item.token ) ) {
			return;
		}

		setQuarantineNote( null );

		apiFetch( { path: `/bettershield/v1/quarantine/${ item.token }/download`, method: 'POST' } )
			.then( ( data ) => {
				/*
				 * Written out in the browser rather than linked to: the folder
				 * these live in answers 404 to the web by design, and a link
				 * would be the one way back in.
				 */
				downloadBytes( data.filename, data.base64 );

				if ( mounted.current ) {
					tellQuarantine( __( 'A copy was downloaded; the activity log records it.', 'bettershield' ) );
				}
			} )
			.catch( ( error ) => {
				if ( mounted.current ) {
					tellQuarantine( error && error.message ? error.message : __( 'That copy could not be read.', 'bettershield' ), 'alert' );
				}
			} )
			.finally( () => release( item.token ) );
	};

	/*
	 * After a put-back or a delete, the entry acted on is updated where it
	 * is, and every page loaded so far stays: the answer's own first page
	 * used to replace them, so the older entries could not be reached until a
	 * reload. An entry the screen does not hold takes the answer's page, and
	 * what it says about older ones.
	 */
	const afterQuarantineAction = ( data, token ) => {
		if ( data.item && shown.current.some( ( entry ) => entry.token === token ) ) {
			showQuarantined( shown.current.map( ( entry ) => ( entry.token === token ? { ...entry, ...data.item } : entry ) ) );
			return;
		}

		showQuarantined( data.items || [] );
		setQuarantineMore( !! data.has_more );
		setQuarantineNext( Number( data.next_before_id ) || 0 );
	};

	/* The quarantine card and the package actions are not row mutations, so
	   they clear the aim rather than inherit whichever row was resolved last. */
	const aimAtSummary = () => {
		wantedRow.current = null;
	};

	const putBackQuarantined = ( item ) => {
		aimAtSummary();
		setQuarantineNote( null );
		fromQuarantine.current = true;

		putQuarantinedBack( item.token, afterMutation( ( data ) => {
			// A refusal resolves null: the shared layer has already either
			// said why or asked for the password.
			if ( ! data || ! mounted.current ) {
				return;
			}

			fromQuarantine.current = false;
			afterQuarantineAction( data, item.token );

			if ( data.integrity ) {
				setReport( data.integrity );
			}

			/* Only a change the file check had recorded is listed again at
			   once; anything else is found, if it still differs, by the next
			   check. */
			tellQuarantine(
				data.reported
					? __( 'The file is back as it was, and it is listed again under changed files.', 'bettershield' )
					: __( 'The file is back as it was. The next check compares it with the official copy.', 'bettershield' )
			);
		} ) );
	};

	const deleteQuarantined = ( item ) => {
		aimAtSummary();
		setQuarantineNote( null );
		fromQuarantine.current = true;

		forgetQuarantined( item.token, afterMutation( ( data ) => {
			if ( ! data || ! mounted.current ) {
				return;
			}

			fromQuarantine.current = false;
			afterQuarantineAction( data, item.token );
			tellQuarantine( __( 'That copy is gone. The activity log keeps a record of it.', 'bettershield' ) );
		} ) );
	};

	/* ---- many rows at once ------------------------------------------------ */

	// Any change to what is picked closes the question it raised: the
	// question named a count, and that count is no longer the one on screen.
	const pickChanges = ( ids, on ) => {
		setAsking( null );

		// Every match picked, a row let go: what stays picked is the rows
		// loaded, less that one.
		if ( everything ) {
			const loaded = ( report?.changes || [] ).filter( selectableChange ).map( ( change ) => change.id );

			setEverything( null );
			setPicked( toggled( new Set( loaded ), ids, on ) );

			return;
		}

		setPicked( ( was ) => toggled( was, ids, on ) );
	};

	/* ---- narrowing the list ------------------------------------------------ */

	/*
	 * A new filter is a new list: what was picked was picked from the old
	 * one, so it goes, with the question it raised. A decision's answer, and
	 * its Undo, stay.
	 */
	const narrow = ( change ) => {
		const next = { ...filterNow.current, ...change };

		if ( [ 'place', 'change_type', 'severity', 'search' ].every( ( key ) => next[ key ] === filterNow.current[ key ] ) ) {
			return;
		}

		filterNow.current = next;
		setFilter( next );
		setPicked( new Set() );
		setEverything( null );
		setAsking( null );
		setOpenGroups( new Set() );

		apiFetch( { path: '/bettershield/v1/integrity' + filterQuery( next ) } )
			.then( ( data ) => {
				if ( ! mounted.current || next !== filterNow.current ) {
					return;
				}

				setRawReport( data );

				const total = isFiltered( next ) ? Number( data.matching ) || 0 : Number( data.open_changes?.total ) || 0;

				announce(
					sprintf(
						/* translators: %s: how many open file changes the filter matches. */
						_n( '%s file change matches.', '%s file changes match.', total, 'bettershield' ),
						formatCount( total )
					)
				);
			} )
			.catch( ( error ) => {
				if ( mounted.current && next === filterNow.current ) {
					setNotice( error && error.message ? error.message : __( 'The file changes could not be loaded. Try again.', 'bettershield' ) );
				}
			} );
	};

	// The search narrows once typing pauses, not at every key.
	useEffect( () => {
		const timer = window.setTimeout( () => narrow( { search: typed.trim() } ), 300 );

		return () => window.clearTimeout( timer );
		// eslint-disable-next-line react-hooks/exhaustive-deps -- what was typed is the trigger.
	}, [ typed ] );

	/*
	 * The site's own count of a group whose band can only say how many of
	 * it are loaded, so its Accept All names the number it will accept
	 * (#3207). Asked once for each group, filter and open total.
	 */
	const [ groupTotals, setGroupTotals ] = useState( {} );
	const totalsAsked = useRef( new Set() );
	const totalsKey = report
		? `${ filterQuery( filter ) }|${
				Number( report.open_changes?.total ) || 0
		  }`
		: '';

	useEffect( () => {
		if ( ! report || ! report.next_cursor || ! mayChangeSharedCode() ) {
			return;
		}

		const loaded = report.changes || [];

		groupChanges( loaded ).forEach( ( group ) => {
			if (
				'package' === group.key ||
				! group.changes.some( selectableChange ) ||
				// The restorable total of the site is that group alone; the added
				// total holds every added group, so that one is asked for.
				( 'restorable' === group.key &&
					Number.isInteger( groupCount( group, loaded, report ) ) )
			) {
				return;
			}

			const key = `${ totalsKey }|${ group.key }`;

			if ( totalsAsked.current.has( key ) ) {
				return;
			}

			totalsAsked.current.add( key );

			apiFetch( {
				path:
					'/bettershield/v1/integrity/changes/matching' +
					filterQuery( filter, { group: group.key } ),
			} )
				.then( ( data ) => {
					const total = Number( data && data.total );

					if ( mounted.current && Number.isInteger( total ) ) {
						setGroupTotals( ( current ) => ( {
							...current,
							[ key ]: total,
						} ) );
					}
				} )
				// The button then says "Accept All" without a number, and the
				// question counts before anything is accepted.
				.catch( () => {} );
		} );
		// eslint-disable-next-line react-hooks/exhaustive-deps -- the key holds the filter and the open total.
	}, [ report, totalsKey ] );

	/*
	 * A group's count as the band, its box, its Show button and its Accept
	 * All say it: the site's own count of the group once it has one. The
	 * site stops counting a group one past what one Accept All takes, so a
	 * count past that isn't the group's.
	 */
	const countOf = ( group ) => {
		const onBand = groupCount( group, report.changes || [], report );
		const counted = groupTotals[ `${ totalsKey }|${ group.key }` ];

		// Every row loaded, or the restorable total of the site: already the count of the group.
		if (
			! report.next_cursor ||
			( 'restorable' === group.key && Number.isInteger( onBand ) )
		) {
			return onBand;
		}

		return Number.isInteger( counted ) && counted <= MATCHING_AT_ONCE
			? counted
			: onBand;
	};

	// Every filter off at once; the keyboard goes to the search, since the
	// control that was pressed goes with the filters.
	const clearFilters = () => {
		setTyped( '' );
		narrow( NO_FILTER );
		window.requestAnimationFrame( () => focusIfLost( searchField.current ) );
	};

	/*
	 * Every change the filter matches, on pages not loaded too. The site
	 * counts them first, by kind, with the added code among them by name and
	 * the newest one, which every decision about them is held to.
	 */
	const selectEverything = () => {
		if ( ! claim( 'matching' ) ) {
			return;
		}

		const asked = filterNow.current;

		setAsking( null );
		announce( __( 'Counting every matching change…', 'bettershield' ) );

		apiFetch( { path: '/bettershield/v1/integrity/changes/matching' + filterQuery( asked ) } )
			.then( ( data ) => {
				if ( ! mounted.current || asked !== filterNow.current ) {
					return;
				}

				const total = Number( data.total ) || 0;

				if ( total ) {
					setEverything( { ...data, filter: asked } );
				}

				announce(
					total
						? sprintf(
								/* translators: %s: how many changes are selected. */
								_n( 'All %s matching change is selected.', 'All %s matching changes are selected.', total, 'bettershield' ),
								formatCount( total )
						  )
						: __( 'None of the matching changes can be selected.', 'bettershield' )
				);
				// The control that asked goes with the answer: the keyboard
				// goes to the bar that now holds every match.
				window.requestAnimationFrame( () => focusIfLost( barRef.current && barRef.current.querySelector( 'button' ) ) );
			} )
			.catch( ( error ) => {
				if ( mounted.current ) {
					setNotice( error && error.message ? error.message : __( 'The matching changes could not be counted. Nothing was selected.', 'bettershield' ) );
				}
			} )
			.finally( () => release( 'matching' ) );
	};

	/*
	 * Every change in one group, on pages not loaded too, within the filter
	 * on screen: the site counts them first, as for every match, and the
	 * same question asks before any is accepted (#3207).
	 */
	const acceptGroup = ( group, label ) => {
		const key = `group-${ group.key }`;

		if ( ! claim( key ) ) {
			return;
		}

		const asked = filterNow.current;

		apiFetch( { path: '/bettershield/v1/integrity/changes/matching' + filterQuery( asked, { group: group.key } ) } )
			.then( ( data ) => {
				if ( ! mounted.current || asked !== filterNow.current ) {
					return;
				}

				if ( ! ( Number( data.total ) > 0 ) ) {
					setNotice( __( 'None of the changes in this group is still open.', 'bettershield' ) );

					return;
				}

				// More than one decision takes: the site stops counting one
				// past the most, so the number it gives is not the group's.
				// Refused here, as Select All refuses it, before any question.
				if ( Number( data.total ) > MATCHING_AT_ONCE ) {
					setNotice(
						sprintf(
							/* translators: %s: the most changes one decision accepts. */
							__( 'This group holds more than %1$s changes. You can accept up to %1$s at a time. Use the filters to select fewer. Nothing was accepted.', 'bettershield' ),
							formatCount( MATCHING_AT_ONCE )
						)
					);

					return;
				}

				setAsking( { list: 'changes', kind: 'expected_all', rows: [], all: { ...data, filter: asked, group: group.key, label } } );
			} )
			.catch( ( error ) => {
				if ( mounted.current ) {
					setNotice( error && error.message ? error.message : __( 'The changes in this group could not be counted. Nothing was accepted.', 'bettershield' ) );
				}
			} )
			.finally( () => release( key ) );
	};

	/** The list as the site answered it, where the filter it was asked with is still the one on screen. */
	const takeNarrowed = ( data, asked ) => {
		if ( asked === filterNow.current ) {
			setRawReport( data );
		} else {
			load();
		}
	};

	/*
	 * Every change in one group, a run at a time, each run its own decision
	 * the Accepted tab can take back. A run that fails stops there and
	 * leaves the rest of the group open, and the notice says how many
	 * (#3207).
	 */
	const markGroupExpected = ( all ) => {
		const params = {
			...filterParams( all.filter ),
			group: all.group,
			through: all.through,
		};
		const most = Math.ceil( all.total / GROUP_RUN ) + 1;
		let accepted = 0;
		let runs = 0;

		const finish = ( data, failure ) => {
			if ( ! mounted.current ) {
				return;
			}

			if ( data && data.integrity ) {
				takeNarrowed( data.integrity, all.filter );
			}

			setAsking( null );
			setEverything( null );
			setPicked( new Set() );
			setReceipt( null );

			const left = Math.max( 0, all.total - accepted );
			const said = sprintf(
				/* translators: %s: number of changes. */
				_n(
					'Accepted %s change. To undo, open the Accepted tab.',
					'Accepted %s changes. To undo, open the Accepted tab.',
					accepted,
					'bettershield'
				),
				formatCount( accepted )
			);

			if ( ! failure || ! left ) {
				setDone( said );

				return;
			}

			const notAccepted = sprintf(
				/* translators: %s: how many changes in the group were not accepted. */
				_n(
					'%s change was not accepted and is still open.',
					'%s changes were not accepted and are still open.',
					left,
					'bettershield'
				),
				formatCount( left )
			);

			/*
			 * After some runs went through, the refusal's own words ("Nothing
			 * was changed") are about the run it refused and read as undoing
			 * the ones above, so the notice says what to do instead.
			 */
			setNotice(
				[
					accepted ? said : '',
					notAccepted,
					accepted
						? __( 'Press Accept All again to try the rest.', 'bettershield' )
						: failure.message || '',
				]
					.filter( Boolean )
					.join( ' ' )
			);
		};

		const next = ( last ) => {
			markMatchingExpected(
				{
					...params,
					seen: Math.max( 1, all.total - accepted ),
					upto: GROUP_RUN,
				},
				( data ) => {
					if ( ! data || ! mounted.current ) {
						return;
					}

					const count =
						Number( data.expected && data.expected.count ) || 0;

					accepted += count;
					runs += 1;

					// The next run waits for this one to be let go: the store
					// sends one action at a time, and drops one sent before.
					if ( count > 0 && accepted < all.total && runs < most ) {
						setTimeout( () => next( data ), 0 );

						return;
					}

					finish( data, null );
				},
				( error ) => {
					// Nothing left to take: someone else dealt with the rest.
					if (
						error &&
						'bettershield_batch_empty' === error.code &&
						accepted
					) {
						finish( last, null );

						return true;
					}

					// A password prompt put away before the first run leaves
					// the question as it was asked.
					if ( ! error && ! accepted ) {
						return true;
					}

					finish( last, error || { message: '' } );

					return true;
				}
			);
		};

		next( null );
	};

	// Every match marked expected as one decision, with one Undo.
	const markEverythingExpected = ( all ) => {
		aimAtSummary();
		fromQuarantine.current = false;

		if ( all.group ) {
			markGroupExpected( all );

			return;
		}

		markMatchingExpected(
			{ ...filterParams( all.filter ), ...( all.group ? { group: all.group } : {} ), seen: all.total, through: all.through },
			( data ) => {
				if ( ! data || ! mounted.current ) {
					return;
				}

				if ( data.integrity ) {
					takeNarrowed( data.integrity, all.filter );
				}

				setAsking( null );
				setEverything( null );
				setPicked( new Set() );
				setReceipt( { list: 'changes', kind: 'expected', count: data.expected.count, skipped: data.expected.skipped, undo: data.expected.undo } );
			},
			( error ) => {
				// A password prompt put away leaves the question as it was asked.
				if ( error && mounted.current ) {
					setAsking( null );
					setReceipt( { list: 'changes', kind: 'refused', text: error.message || __( 'That did not complete. Nothing was changed; try again.', 'bettershield' ) } );
				}

				return true;
			}
		);
	};

	/*
	 * The official copies of every match that has one, as many as one
	 * question puts back, a request at a time from where the last stopped.
	 * A file left as it was is passed over and not counted, so a run of
	 * files that cannot be put back does not use up the question. Each file
	 * keeps its own undo, and one Undo puts every displaced file back, as a
	 * selection's does.
	 */
	const restoreEverything = async ( all, most ) => {
		if ( ! claim( 'restore-chosen' ) ) {
			return;
		}

		aimAtSummary();

		const restored = [];
		const skipped = {};
		const named = {};
		let after = 0;
		let last = null;
		let failure = '';
		let more = 0;

		try {
			while ( restored.length < most ) {
				// eslint-disable-next-line no-await-in-loop
				const data = await apiFetch( {
					path: '/bettershield/v1/integrity/changes/matching/restore',
					method: 'POST',
					data: { ...filterParams( all.filter ), through: all.through, after, limit: Math.min( RESTORE_CHUNK, most - restored.length ) },
				} );

				last = data.integrity || last;
				restored.push( ...( data.restored || [] ) );
				Object.assign( skipped, data.skipped || {} );
				Object.assign( named, data.named || {} );
				more = Number( data.remaining ) || 0;

				if ( ! more ) {
					break;
				}

				// Nothing reached at all would ask the same again for ever.
				if ( Number( data.after ) === after ) {
					failure = __( 'The rest could not be restored right now. Select them and try again.', 'bettershield' );
					break;
				}

				after = Number( data.after );
			}
		} catch ( error ) {
			failure = error && error.message ? error.message : __( 'That did not complete. Nothing more on your site was changed.', 'bettershield' );
		} finally {
			release( 'restore-chosen' );
		}

		if ( ! mounted.current ) {
			return;
		}

		if ( last ) {
			takeNarrowed( last, all.filter );
		}

		if ( restored.length ) {
			loadQuarantine();
		}

		setAsking( null );
		setEverything( null );
		setPicked( new Set() );
		setReceipt( {
			list: 'changes',
			kind: 'restored',
			count: restored.length,
			left: leftLines( skipped, ( id ) => named[ id ] || String( id ) ),
			failure,
			more: failure ? 0 : more,
			tokens: restored.map( ( entry ) => entry.undo ),
		} );
	};

	const pickKept = ( tokens, on ) => {
		setAsking( null );
		setPickedKept( ( was ) => toggled( was, tokens, on ) );
	};

	/** The path a kept copy came from. */
	const keptPath = ( token ) => ( shown.current.find( ( entry ) => entry.token === token ) || { path: token } ).path;

	/** What was left as it was, with why, as lines. */
	const leftLines = ( skipped, pathOf ) =>
		Object.entries( skipped || {} ).map( ( [ key, why ] ) => ( {
			key,
			text: sprintf(
				/* translators: 1: a file's path, 2: why it was left as it was. */
				__( '%1$s: %2$s', 'bettershield' ),
				pathOf( key ),
				why
			),
		} ) );

	/** Kept entries as they now stand, laid over the list without dropping its pages. */
	const patchKept = ( items ) => {
		const now = new Map( ( items || [] ).map( ( entry ) => [ entry.token, entry ] ) );

		showQuarantined( shown.current.map( ( entry ) => ( now.has( entry.token ) ? { ...entry, ...now.get( entry.token ) } : entry ) ) );
	};

	/**
	 * Kept copies put back or removed, a request at a time through the shared
	 * layer, which can ask for the password and does so once. Resolves with
	 * what the requests did together, or null when the password was not given
	 * and nothing was sent.
	 *
	 * @param {string}   action put_back or remove.
	 * @param {string[]} tokens The copies, in order.
	 * @return {Promise<?Object>} { done, skipped, reported, items, integrity, failure }.
	 */
	const keptInTurn = async ( action, tokens ) => {
		const outcome = { done: [], skipped: {}, reported: 0, items: [], integrity: null, failure: '' };
		const parts = chunk( tokens, KEPT_AT_ONCE );

		setTurning( true );

		try {
			for ( let index = 0; index < parts.length; index++ ) {
				// eslint-disable-next-line no-await-in-loop
				const data = await new Promise( ( resolve ) =>
					quarantineBatch( action, parts[ index ], resolve, ( error ) => {
						resolve( error ? { error } : null );

						return true;
					} )
				);

				if ( null === data ) {
					return outcome.done.length ? outcome : null;
				}

				if ( data.error ) {
					outcome.failure = data.error.message || __( 'That did not complete. Nothing more was changed.', 'bettershield' );

					return outcome;
				}

				outcome.done.push( ...( data.done || [] ) );
				Object.assign( outcome.skipped, data.skipped || {} );
				outcome.reported += data.reported || 0;
				outcome.items.push( ...( data.items || [] ) );
				outcome.integrity = data.integrity || outcome.integrity;

				// The shared layer lets go of one action after its callbacks run.
				// eslint-disable-next-line no-await-in-loop
				await new Promise( ( resolve ) => setTimeout( resolve, 0 ) );
			}

			return outcome;
		} finally {
			if ( mounted.current ) {
				setTurning( false );
			}
		}
	};

	const markChosenExpected = ( rows ) => {
		const ids = rows.map( ( row ) => row.id );

		aimAtSummary();
		fromQuarantine.current = false;

		markChangesExpected(
			ids,
			( data ) => {
				if ( ! data || ! mounted.current ) {
					return;
				}

				if ( data.integrity ) {
					setReport( data.integrity );
				}

				setAsking( null );
				setPicked( ( was ) => toggled( was, ids, false ) );
				setReceipt( { list: 'changes', kind: 'expected', count: data.expected.count, skipped: data.expected.skipped, undo: data.expected.undo } );
			},
			( error ) => {
				// A password prompt put away leaves the question as it was asked.
				if ( error && mounted.current ) {
					setAsking( null );
					setReceipt( { list: 'changes', kind: 'refused', text: error.message || __( 'That did not complete. Nothing was changed; try again.', 'bettershield' ) } );
				}

				return true;
			}
		);
	};

	const undoExpected = ( outcome ) =>
		unmarkChangesExpected( outcome.undo, ( data ) => {
			if ( ! data || ! mounted.current ) {
				return;
			}

			if ( data.integrity ) {
				setReport( data.integrity );
			}

			setReceipt( { list: 'changes', kind: 'returned', count: data.returned || 0 } );
		} );

	/*
	 * The official copies of the picked files that have one, a request at a
	 * time: each is a request to WordPress.org, so the site puts back as many
	 * as it can in one request and hands the rest back. One question covered
	 * all of them.
	 */
	const restoreChosen = async ( rows ) => {
		if ( ! claim( 'restore-chosen' ) ) {
			return;
		}

		aimAtSummary();

		const pathOf = ( id ) => ( rows.find( ( row ) => String( row.id ) === String( id ) ) || { path: String( id ) } ).path;
		const restored = [];
		const skipped = {};
		let queue = rows.map( ( row ) => row.id );
		let last = null;
		let failure = '';

		try {
			while ( queue.length ) {
				const ask = queue.slice( 0, RESTORE_CHUNK );
				// eslint-disable-next-line no-await-in-loop
				const data = await apiFetch( { path: '/bettershield/v1/integrity/changes/restore', method: 'POST', data: { ids: ask } } );
				const behind = ( data.left || [] ).map( Number );

				last = data.integrity || last;
				restored.push( ...( data.restored || [] ) );
				Object.assign( skipped, data.skipped || {} );

				// Nothing reached at all would ask the same again for ever.
				if ( behind.length === ask.length ) {
					failure = __( 'The rest could not be restored right now. They are still selected, so you can try again.', 'bettershield' );
					break;
				}

				queue = [ ...behind, ...queue.slice( ask.length ) ];
			}
		} catch ( error ) {
			failure = error && error.message ? error.message : __( 'That did not complete. Nothing more on your site was changed.', 'bettershield' );
		} finally {
			release( 'restore-chosen' );
		}

		if ( ! mounted.current ) {
			return;
		}

		if ( last ) {
			setReport( last );
		}

		if ( restored.length ) {
			loadQuarantine();
		}

		setAsking( null );
		setPicked( ( was ) => toggled( was, restored.map( ( entry ) => entry.change_id ), false ) );
		setReceipt( { list: 'changes', kind: 'restored', count: restored.length, left: leftLines( skipped, pathOf ), failure, tokens: restored.map( ( entry ) => entry.undo ) } );
	};

	// The files that were there, back: each restore's own undo, through the
	// quarantine list's own route.
	const undoRestored = async ( outcome ) => {
		const back = await keptInTurn( 'put_back', outcome.tokens );

		if ( ! mounted.current || null === back ) {
			return;
		}

		patchKept( back.items );

		if ( back.integrity ) {
			setReport( back.integrity );
		}

		setReceipt( { list: 'changes', kind: 'restore_undone', count: back.done.length, left: leftLines( back.skipped, keptPath ), failure: back.failure } );
	};

	const keptAction = async ( kind, entries ) => {
		aimAtSummary();
		setQuarantineNote( null );
		fromQuarantine.current = false;

		const outcome = await keptInTurn( kind, entries.map( ( entry ) => entry.token ) );

		if ( ! mounted.current || null === outcome ) {
			return;
		}

		patchKept( outcome.items );

		if ( outcome.integrity ) {
			setReport( outcome.integrity );
		}

		setAsking( null );
		setPickedKept( ( was ) => toggled( was, outcome.done, false ) );
		setReceipt( { list: 'kept', kind, count: outcome.done.length, reported: outcome.reported, left: leftLines( outcome.skipped, keptPath ), failure: outcome.failure } );
	};

	const dismissReceipt = () => {
		setReceipt( null );
		window.requestAnimationFrame( () => focusIfLost( summaryHeading.current ) );
	};

	/*
	 * Adopting quiets a difference rather than putting anything back, so it
	 * goes through the shared layer for the same reason the others do: the
	 * site may ask for the password first, and a refusal resolves null with
	 * the field already on its way.
	 */
	const adoptThisCopy = ( item ) => {
		aimAtSummary();
		fromQuarantine.current = false;

		adoptPackage( item.slug, item.version, afterMutation( ( data ) => {
			if ( ! data || ! mounted.current ) {
				return;
			}

			if ( data.integrity ) {
				setReport( data.integrity );
			}

			const said = __( 'Trusted. You won’t be alerted about this version unless one of its files changes.', 'bettershield' );

			// With the sentence it is offered beside: see the banner.
			if ( data.adopted ) {
				setAdopted( { slug: data.adopted.slug, token: data.adopted.undo, said } );
			}

			setDone( said );
		} ) );
	};

	const withdrawAdoption = ( item ) => {
		aimAtSummary();
		fromQuarantine.current = false;

		undoPackageAdoption( item.slug, item.token, afterMutation( ( data ) => {
			if ( ! data || ! mounted.current ) {
				return;
			}

			if ( data.integrity ) {
				setReport( data.integrity );
			}

			setAdopted( null );
			setDone( __( 'Undone. This plugin is listed again.', 'bettershield' ) );
		} ) );
	};

	/**
	 * The row that should hold focus once this one is gone: the one after it,
	 * or the one before it when it is last. Decided now, while the list still
	 * says where this row stands.
	 *
	 * @param {number} id The row about to be resolved.
	 */
	const aimAfter = ( id ) => {
		const order = screenOrder( report?.changes || [] );
		const at = order.indexOf( id );

		wantedRow.current = order[ at + 1 ] || order[ at - 1 ] || null;
	};

	/**
	 * The group a row stands in now, read before it is resolved away.
	 *
	 * @param {number} id A row.
	 * @return {?string} The group's key.
	 */
	const groupOf = ( id ) => {
		const group = groupChanges( report?.changes || [] ).find( ( candidate ) => candidate.changes.some( ( change ) => change.id === id ) );

		return group ? group.key : null;
	};

	/**
	 * Say a row's outcome in its group while the group is still on screen,
	 * and in the slot at the top when it went with the row — which is where
	 * focus goes then.
	 *
	 * @param {?string} group   The row's group.
	 * @param {Object}  after   The report as it stands now.
	 * @param {string}  text    What happened.
	 * @param {string}  tone    status or alert.
	 */
	const sayForRow = ( group, after, text, tone = 'status' ) => {
		const stays = group && groupChanges( ( after && after.changes ) || [] ).some( ( candidate ) => candidate.key === group );

		if ( stays ) {
			setDone( null );
			setNotice( null );
			setRowNote( { group, tone, text } );

			return;
		}

		setRowNote( null );

		if ( 'alert' === tone ) {
			setNotice( text );
		} else {
			setDone( text );
		}
	};

	const suppressChange = ( item ) => {
		fromQuarantine.current = false;
		aimAfter( item.id );

		const group = groupOf( item.id );

		markChangeExpected( item.id, afterMutation( ( data ) => {
			if ( data.integrity ) {
				setReport( data.integrity );
			}
			sayForRow(
				group,
				data.integrity,
				group && groupChanges( ( data.integrity && data.integrity.changes ) || [] ).some( ( candidate ) => candidate.key === group )
					? sprintf(
							/* translators: %s: the file's path. */
							__( 'Accepted: %s. You’ll see it again only if the file changes again.', 'bettershield' ),
							item.path
					  )
					: __( 'Accepted. You’ll see it again only if the file changes again.', 'bettershield' )
			);
		} ) );
	};

	/*
	 * A file that can run as code is asked about first, as the same file in a
	 * selection is: one press on its row silenced a critical arrival with no
	 * word about what it was (#2247).
	 */
	const acceptChange = ( item ) => {
		if ( item.can_run ) {
			setAsking( { list: 'changes', kind: 'expected', rows: [ item ], single: true } );
			return;
		}

		suppressChange( item );
	};

	/*
	 * Marking a change expected hides it from the list above, so taking that
	 * back has to happen somewhere else: here, beside the list of what was
	 * marked. It goes back to being reported as it was before.
	 */
	const stopExpecting = ( item ) => {
		stopExpectingChange( item.id, afterMutation( ( data ) => {
			if ( data.integrity ) {
				setReport( data.integrity );
			}
			setDone( __( 'It’s back in the list of changes to review.', 'bettershield' ) );
		} ) );
	};

	/** One group's identity: a plugin or theme at one recorded version. */
	const packageKey = ( pkg ) => `${ pkg.context }:${ pkg.slug }:${ pkg.version }`;

	/*
	 * Asked before anything is marked, and the count and the digest of the
	 * rows it shows go back with the marking: a group that has grown, shrunk
	 * or swapped a row since is refused, so the one confirmation covers
	 * exactly what it was shown.
	 */
	const previewPackage = ( pkg ) => {
		const key = `preview-${ packageKey( pkg ) }`;

		if ( packagePreview?.key === packageKey( pkg ) ) {
			setPackagePreview( null );
			return;
		}

		if ( ! claim( key ) ) {
			return;
		}

		setNotice( null );

		apiFetch( {
			path: `/bettershield/v1/integrity/packages/${ pkg.slug }/preview`,
			method: 'POST',
			data: { context: pkg.context, version: pkg.version },
		} )
			.then( ( data ) => {
				if ( mounted.current ) {
					setPackagePreview( { key: packageKey( pkg ), data, pkg } );
				}
			} )
			.catch( ( error ) => {
				if ( mounted.current ) {
					setNotice( error && error.message ? error.message : __( 'The preview could not be loaded. Nothing was changed.', 'bettershield' ) );
				}
			} )
			.finally( () => release( key ) );
	};

	const expectPackage = ( pkg ) => {
		const preview = packagePreview?.data;

		if ( ! preview ) {
			return;
		}

		aimAtSummary();
		fromQuarantine.current = false;

		markPackageExpected( pkg.slug, pkg.context, pkg.version, preview.total, preview.digest, afterMutation( ( data ) => {
			if ( ! data || ! mounted.current ) {
				return;
			}

			if ( data.integrity ) {
				setReport( data.integrity );
			}

			setPackagePreview( null );
			setDone(
				sprintf(
					/* translators: %s: number of changes. */
					_n(
						'Accepted %s change. To undo, open the Accepted tab.',
						'Accepted %s changes. To undo, open the Accepted tab.',
						data.expected?.count || preview.total,
						'bettershield'
					),
					formatCount( data.expected?.count || preview.total )
				)
			);
		} ) );
	};

	/*
	 * Compared a request at a time until every open row of the plugin has
	 * been looked at: a large plugin does not fit in one, and each answer
	 * carries where the next begins.
	 */
	const recheckPackage = ( pkg ) => {
		const key = `recheck-${ packageKey( pkg ) }`;

		if ( ! claim( key ) ) {
			return Promise.resolve();
		}

		aimAtSummary();
		setNotice( null );

		let checked = 0;
		let closed = 0;

		const step = ( after ) =>
			apiFetch( {
				path: `/bettershield/v1/integrity/packages/${ pkg.slug }/recheck`,
				method: 'POST',
				data: { after },
			} ).then( ( data ) => {
				checked += data.rechecked.checked;
				closed += data.rechecked.closed;

				if ( mounted.current && data.integrity ) {
					setReport( data.integrity );
				}

				return data.rechecked.left > 0 && data.rechecked.after > 0 && mounted.current ? step( data.rechecked.after ) : data;
			} );

		return step( 0 )
			.then( afterMutation( ( data ) => {
				if ( ! mounted.current ) {
					return;
				}

				setDone(
					sprintf(
						/* translators: 1: what was compared, e.g. "Compared 3 changed files in Akismet with the official version 5.3."; 2: how many matched, e.g. "2 now match and were removed from the list." */
						__( '%1$s %2$s', 'bettershield' ),
						sprintf(
							/* translators: 1: open changes compared, 2: a plugin name, 3: the version compared against. */
							_n(
								'Compared %1$s changed file in %2$s with the official version %3$s.',
								'Compared %1$s changed files in %2$s with the official version %3$s.',
								checked,
								'bettershield'
							),
							formatCount( checked ),
							pkg.name,
							data.rechecked.version
						),
						// "0 matched and are closed" read as if something was closed, so
						// none matching is its own sentence: what was compared stays open.
						0 === closed
							? sprintf(
								/* translators: %s: how many changes were compared, none of which matched the published version. */
								_n( '%s still doesn’t match, so it stays in the list.', 'None of the %s match yet, so they stay in the list.', checked, 'bettershield' ),
								formatCount( checked )
							  )
							: sprintf(
								/* translators: %s: how many of the compared changes matched the published version. */
								_n( '%s now matches and was removed from the list.', '%s now match and were removed from the list.', closed, 'bettershield' ),
								formatCount( closed )
							  )
					)
				);
			} ) )
			.catch( ( error ) => {
				if ( mounted.current ) {
					setNotice( error && error.message ? error.message : __( 'That did not complete. Nothing on your site was changed.', 'bettershield' ) );
				}
			} )
			.finally( () => release( key ) );
	};

	const unmarkBatch = ( batch ) => {
		aimAtSummary();
		fromQuarantine.current = false;

		const after = afterMutation( ( data ) => {
			if ( ! data || ! mounted.current ) {
				return;
			}

			if ( data.integrity ) {
				setReport( data.integrity );
			}

			setDone(
				sprintf(
					/* translators: %s: number of changes. */
					_n( '%s change is back in the list.', '%s changes are back in the list.', data.returned || 0, 'bettershield' ),
					formatCount( data.returned || 0 )
				)
			);
		} );

		// A selection names no plugin, so it is taken back by its own route.
		if ( 'selection' === batch.context ) {
			unmarkChangesExpected( batch.undo, after );

			return;
		}

		unmarkPackageExpected( batch.slug, batch.undo, after );
	};

	const act = ( path, key, outcome, then, row = null ) => {
		// Through the same guard the other handlers use. Reading the
		// render-scope set instead saw a stale copy between two clicks landing
		// in one tick, which is the race the mirror above exists for.
		if ( ! claim( key ) ) {
			return;
		}

		setNotice( null );

		/*
		 * The check is a scan and its button sweeps like one, so the button
		 * is held for one full pass — see ui/hold.js — and nothing else is.
		 * Held with the request, the check's result reached the screen three
		 * seconds after the server gave it (#1781), as the store's own act()
		 * once did. The answer is shown when it arrives; only the button's
		 * working state waits for the sweep to finish.
		 */
		const floor = atLeast( Promise.resolve(), 'scan' === key ? SCAN_HOLD : 0 );
		let succeeded = false;

		apiFetch( { path, method: 'POST' } )
			.then( afterMutation( ( data ) => {
				succeeded = true;

				if ( ! mounted.current ) {
					return;
				}

				if ( data.integrity ) {
					setReport( data.integrity );
				} else {
					setReport( data );
				}

				if ( outcome && row ) {
					sayForRow( row.group, data.integrity || data, row.said );
				} else if ( outcome ) {
					setDone( outcome );
				}
				if ( then ) {
					then();
				}
			} ) )
			.catch( ( error ) => {
				if ( mounted.current && row ) {
					// Refused, the row is still there, and so is its group.
					sayForRow( row.group, report, error && error.message ? error.message : __( 'That did not complete. Nothing on your site was changed.', 'bettershield' ), 'alert' );
				} else if ( mounted.current ) {
					setNotice(
						error && error.message
							? error.message
							: __( 'That did not complete. Nothing on your site was changed.', 'bettershield' )
					);
				}
			} )
			.finally( () => {
				// Outside the mounted guard: release() handles an unmounted
				// screen itself, and leaving the key claimed would keep the
				// control disabled for the life of the page. A refusal is not
				// held: it arrives when it arrives.
				( succeeded ? floor : Promise.resolve() ).then( () => release( key ) );
			} );
	};

	const moreChanges = () => {
		if ( ! report?.next_cursor || ! claim( 'more-changes' ) ) {
			return;
		}
		const snapshot = report;
		setNotice( null );
		apiFetch( { path: '/bettershield/v1/integrity' + filterQuery( filterNow.current, { cursor: report.next_cursor } ) } )
			.then( afterMutation( ( next ) => {
				if ( ! mounted.current ) {
					return;
				}
				// A scan's end or a decision replaces the rows. Discard a late
				// page then, instead of reintroducing rows just resolved. A
				// progress answer leaves the rows as they were, and the page
				// is still the next one.
				setReport( ( current ) =>
					current.changes !== snapshot.changes
						? current
						: { ...next, changes: [ ...current.changes, ...next.changes ].filter( ( row, index, all ) => all.findIndex( ( other ) => other.id === row.id ) === index ) }
				);
			} ) )
			.catch( ( error ) => {
				if ( mounted.current ) {
					setNotice( error.message );
				}
			} )
			.finally( () => release( 'more-changes' ) );
	};

	/*
	 * The list marked expected, a page at a time, the same way: the count is
	 * of all of them, and each press brings the next page in behind the ones
	 * already shown.
	 */
	const moreExpected = () => {
		if ( ! report?.suppressed_next || ! claim( 'more-expected' ) ) {
			return;
		}
		const snapshot = report;
		setNotice( null );
		// Through afterMutation, as the changes' own pages are: the button goes
		// with the last page, and focus would go with it (#2028).
		apiFetch( { path: `/bettershield/v1/integrity/expected?cursor=${ encodeURIComponent( report.suppressed_next ) }` } )
			.then( afterMutation( ( next ) => {
				if ( ! mounted.current ) {
					return;
				}
				// The same: only the list this extends being replaced makes
				// the page stale.
				setReport( ( current ) =>
					current.suppressed !== snapshot.suppressed
						? current
						: {
								...current,
								suppressed: [ ...( current.suppressed || [] ), ...next.changes ].filter( ( row, index, all ) => all.findIndex( ( other ) => other.id === row.id ) === index ),
								suppressed_next: next.next_cursor,
								suppressed_total: next.total,
						  }
				);
			} ) )
			.catch( ( error ) => {
				if ( mounted.current ) {
					setNotice( error.message );
				}
			} )
			.finally( () => release( 'more-expected' ) );
	};

	// The markings made a group at a time, a page at a time the same way.
	const moreBatches = () => {
		if ( ! report?.batches_next || ! claim( 'more-batches' ) ) {
			return;
		}
		const snapshot = report;
		setNotice( null );
		apiFetch( { path: `/bettershield/v1/integrity/batches?cursor=${ encodeURIComponent( report.batches_next ) }` } )
			.then( afterMutation( ( next ) => {
				if ( ! mounted.current ) {
					return;
				}
				// The same: a running check's progress answer leaves the
				// groups as they were, and the page is still the next one.
				setReport( ( current ) =>
					current.batches !== snapshot.batches
						? current
						: {
								...current,
								batches: [ ...( current.batches || [] ), ...next.batches ].filter( ( row, index, all ) => all.findIndex( ( other ) => other.undo === row.undo ) === index ),
								batches_next: next.next_cursor,
								batches_total: next.total,
						  }
				);
			} ) )
			.catch( ( error ) => {
				if ( mounted.current ) {
					setNotice( error.message );
				}
			} )
			.finally( () => release( 'more-batches' ) );
	};

	if ( status === 'loading' ) {
		return <FilesBone />;
	}

	if ( status === 'error' || ! report ) {
		return <ErrorState onRetry={ load } />;
	}

	// All of them, not the page loaded so far; a report from before the total
	// was sent counts what it carries.
	const expectedTotal = Math.max( Number( report.suppressed_total ) || 0, ( report.suppressed || [] ).length );
	const batchesTotal = Math.max( Number( report.batches_total ) || 0, ( report.batches || [] ).length );

	const changes = report.changes || [];
	const packages = report.packages || [];
	// WordPress core's own changed files, said first: under one plugin's
	// many rows a changed core file was row 256 with no summary (#2118).
	const core = report.core || null;
	const batches = report.batches || [];
	const suppressed = report.suppressed || [];
	const batchWorking = turning || isBusy( 'changes-batch' ) || isBusy( 'restore-chosen' ) || isBusy( 'quarantine-batch' ) || Boolean( receipt && receipt.undo && isBusy( `batch-${ receipt.undo }` ) );
	const chosen = choosing ? changes.filter( ( change ) => selectableChange( change ) && picked.has( change.id ) ) : [];
	const filtered = isFiltered( filter );
	// How many match, on every page: the filter's count, or every open
	// change but the packages' own differences, which cannot be picked.
	const matchingTotal = filtered ? Number( report.matching ) || 0 : Math.max( 0, ( Number( report.open_changes?.total ) || 0 ) - ( Number( report.open_changes?.packages ) || 0 ) );
	const keptChosen = choosing ? quarantined.filter( ( entry ) => entry.present && pickedKept.has( entry.token ) ) : [];

	/** The checkbox that picks every loaded row of a group, or null. */
	const groupPick = ( group ) => {
		const ids = choosing ? group.changes.filter( selectableChange ).map( ( change ) => change.id ) : [];

		if ( ! ids.length ) {
			return null;
		}

		const on = everything ? ids.length : ids.filter( ( id ) => picked.has( id ) ).length;
		// More of the group than is loaded: every loaded one picked is still
		// not the whole group, and the box said it was (#2058).
		const total = countOf( group );
		const partial = ! everything && Number.isInteger( total ) && total > ids.length;

		return {
			label: partial
				? sprintf(
						/* translators: 1: how many changes of the group are loaded, 2: the group's name. */
						_n( 'Select the %1$d loaded change in %2$s', 'Select the %1$d loaded changes in %2$s', ids.length, 'bettershield' ),
						ids.length,
						group.label
				  )
				: sprintf(
						/* translators: 1: how many changes the group holds on screen, 2: the group's name. */
						_n( 'Select the %1$d change in %2$s', 'Select all %1$d changes in %2$s', ids.length, 'bettershield' ),
						ids.length,
						group.label
				  ),
			state: on === ids.length ? ! partial || 'mixed' : on > 0 && 'mixed',
			onChange: () => pickChanges( ids, on !== ids.length ),
		};
	};

	/*
	 * A group's own Accept All, on every band of file changes but a whole
	 * plugin's difference (Review and Accept), and only for whoever may
	 * select files (#3207).
	 */
	const groupAccept = ( group, label ) => {
		if ( 'package' === group.key || ! mayChangeSharedCode() || ! group.changes.some( selectableChange ) ) {
			return null;
		}

		const total = countOf( group );
		const known = Number.isInteger( total );

		return (
			<Button
				type="linksub"
				size="sm"
				className="bs-ds-btn--inline"
				isBusy={ isBusy( `group-${ group.key }` ) }
				disabled={ isBusy( `group-${ group.key }` ) || batchWorking }
				onClick={ () => acceptGroup( group, label ) }
				aria-label={
					known
						? sprintf(
								/* translators: 1: how many changes the group holds, 2: the group's name. */
								_n( 'Accept %1$s change in %2$s', 'Accept all %1$s changes in %2$s', total, 'bettershield' ),
								formatCount( total ),
								label
						  )
						: sprintf(
								/* translators: %s: the group's name. */
								__( 'Accept all changes in %s', 'bettershield' ),
								label
						  )
				}
			>
				{ known
					? sprintf(
							/* translators: %s: how many changes the group holds. */
							__( 'Accept All %s', 'bettershield' ),
							formatCount( total )
					  )
					: __( 'Accept All', 'bettershield' ) }
			</Button>
		);
	};

	const questionFor = ( ask ) => {
		const n = ask.rows.length;

		if ( 'expected_all' === ask.kind ) {
			const all = ask.all;

			return {
				title: all.group
					? sprintf(
							/* translators: 1: how many file changes the group holds, 2: the group's name. */
							_n( 'Accept %1$s file change in %2$s?', 'Accept all %1$s file changes in %2$s?', all.total, 'bettershield' ),
							formatCount( all.total ),
							all.label
					  )
					: /* translators: %s: how many file changes match. */
					  sprintf( _n( 'Accept %s matching file change?', 'Accept all %s matching file changes?', all.total, 'bettershield' ), formatCount( all.total ) ),
				desc: sprintf(
					/* translators: %s: the changes by kind, e.g. "8 altered, 3 not published, 1 missing". */
					_n(
						'This matching change is hidden until the file changes again. You can undo it.',
						'%s, on every page. Each is hidden until its file changes again. You can undo them from the Accepted tab.',
						all.total,
						'bettershield'
					),
					selectionPhrase( all )
				),
				namesLead: sprintf(
					/* translators: %s: number of added files that can run as code. */
					_n( '%s added file is a script that could run on your site. Look at it before you accept:', '%s added files are scripts that could run on your site. Look at them before you accept:', all.added_code_total, 'bettershield' ),
					formatCount( all.added_code_total )
				),
				names: ( all.added_code || [] ).slice( 0, NAMED_CODE ),
				more:
					all.added_code_total > Math.min( NAMED_CODE, ( all.added_code || [] ).length )
						? sprintf(
								/* translators: %s: number of added code files not listed. */
								_n( 'And %s more.', 'And %s more.', all.added_code_total - Math.min( NAMED_CODE, ( all.added_code || [] ).length ), 'bettershield' ),
								formatCount( all.added_code_total - Math.min( NAMED_CODE, ( all.added_code || [] ).length ) )
						  )
						: '',
				/* translators: %s: how many file changes. */
				confirm: sprintf( _n( 'Accept %s', 'Accept %s', all.total, 'bettershield' ), formatCount( all.total ) ),
				onConfirm: () => markEverythingExpected( all ),
			};
		}

		if ( 'restore_all' === ask.kind ) {
			const left = ask.all.total - ask.all.restorable;

			return {
				/* translators: %s: how many files. */
				title: sprintf( _n( 'Put back the official copy of %s file?', 'Put back the official copies of %s files?', ask.most, 'bettershield' ), formatCount( ask.most ) ),
				desc: [
					__( 'Each is downloaded from WordPress.org and verified. The current file is quarantined first and can be put back.', 'bettershield' ),
					left
						? sprintf(
								/* translators: %s: how many selected files have no official copy. */
								_n( '%s selected file has no official copy and is left alone.', '%s selected files have no official copy and are left alone.', left, 'bettershield' ),
								formatCount( left )
						  )
						: '',
				]
					.filter( Boolean )
					.join( ' ' ),
				/* translators: %s: how many files. */
				confirm: sprintf( _n( 'Put Back %s', 'Put Back %s', ask.most, 'bettershield' ), formatCount( ask.most ) ),
				onConfirm: () => restoreEverything( ask.all, ask.most ),
			};
		}

		if ( 'expected' === ask.kind ) {
			const counts = selectionCounts( ask.rows );

			return {
				/* translators: %s: how many file changes. */
				title: sprintf( _n( 'Accept %s file change?', 'Accept %s file changes?', n, 'bettershield' ), formatCount( n ) ),
				desc: sprintf(
					/* translators: %s: the changes by kind, e.g. "8 altered, 3 not published, 1 missing". */
					_n(
						'This change is hidden until the file changes again. You can undo it.',
						'%s. Each is hidden until its file changes again. You can undo them from the Accepted tab.',
						n,
						'bettershield'
					),
					selectionPhrase( counts )
				),
				namesLead: sprintf(
					/* translators: %s: number of added files that can run as code. */
					_n( '%s added file is a script that could run on your site. Look at it before you accept:', '%s added files are scripts that could run on your site. Look at them before you accept:', counts.code.length, 'bettershield' ),
					formatCount( counts.code.length )
				),
				names: counts.code.slice( 0, NAMED_CODE ),
				more:
					counts.code.length > NAMED_CODE
						? sprintf(
								/* translators: %s: number of added code files not listed. */
								_n( 'And %s more.', 'And %s more.', counts.code.length - NAMED_CODE, 'bettershield' ),
								formatCount( counts.code.length - NAMED_CODE )
						  )
						: '',
				/* translators: %s: how many file changes. */
				confirm: sprintf( _n( 'Accept %s', 'Accept %s', n, 'bettershield' ), formatCount( n ) ),
				// One row's own Accept goes the way it always went, once asked (#2247).
				onConfirm: ask.single
					? () => {
							setAsking( null );
							suppressChange( ask.rows[ 0 ] );
					  }
					: () => markChosenExpected( ask.rows ),
			};
		}

		if ( 'restore' === ask.kind ) {
			return {
				/* translators: %s: how many files. */
				title: sprintf( _n( 'Put back the official copy of %s file?', 'Put back the official copies of %s files?', n, 'bettershield' ), formatCount( n ) ),
				desc: [
					__( 'Each is downloaded from WordPress.org and verified. The current file is quarantined first and can be put back.', 'bettershield' ),
					ask.skipped
						? sprintf(
								/* translators: %s: how many selected files have no official copy. */
								_n( '%s selected file has no official copy and is left alone.', '%s selected files have no official copy and are left alone.', ask.skipped, 'bettershield' ),
								formatCount( ask.skipped )
						  )
						: '',
				]
					.filter( Boolean )
					.join( ' ' ),
				/* translators: %s: how many files. */
				confirm: sprintf( _n( 'Put Back %s', 'Put Back %s', n, 'bettershield' ), formatCount( n ) ),
				onConfirm: () => restoreChosen( ask.rows ),
			};
		}

		if ( 'put_back' === ask.kind ) {
			const code = ask.rows.filter( ( row ) => row.code ).length;

			return {
				/* translators: %s: how many files. */
				title: sprintf( _n( 'Put %s file back?', 'Put %s files back?', n, 'bettershield' ), formatCount( n ) ),
				desc: [
					_n(
						'It goes back as it was, and a copy stays here. If it was changed or deleted since, it is skipped.',
						'Each file goes back as it was, and a copy stays here. Files that were changed or deleted since are skipped.',
						n,
						'bettershield'
					),
					// Said as the single row says it (#2244).
					code
						? sprintf(
								/* translators: 1: how many of the files hold changed code, 2: this plugin's name, or the label the site owner gave it. */
								_n( '%1$s of them contains changed code that %2$s removed. Putting it back lets that code run again.', '%1$s of them contain changed code that %2$s removed. Putting them back lets that code run again.', code, 'bettershield' ),
								formatCount( code ),
								brand()
						  )
						: '',
				]
					.filter( Boolean )
					.join( ' ' ),
				/* translators: %s: how many files. */
				confirm: sprintf( _n( 'Put %s Back', 'Put %s Back', n, 'bettershield' ), formatCount( n ) ),
				onConfirm: () => keptAction( 'put_back', ask.rows ),
			};
		}

		return {
			/* translators: %s: how many kept copies. */
			title: sprintf( _n( 'Remove %s copy for good?', 'Remove %s copies for good?', n, 'bettershield' ), formatCount( n ) ),
			desc: _n(
				'It is deleted and cannot be brought back. The activity log keeps a record of it.',
				'They are deleted and cannot be brought back. The activity log keeps a record of each.',
				n,
				'bettershield'
			),
			/* translators: %s: how many kept copies. */
			confirm: sprintf( _n( 'Remove %s for Good', 'Remove %s for Good', n, 'bettershield' ), formatCount( n ) ),
			onConfirm: () => keptAction( 'remove', ask.rows ),
		};
	};

	const answerFor = ( outcome ) => {
		const tail = ( lines ) => lines.filter( Boolean ).join( ' ' );
		const warn = ( outcome.left && outcome.left.length ) || outcome.failure ? 'warning' : 'success';

		switch ( outcome.kind ) {
			case 'expected':
				return {
					/* translators: %s: how many file changes. */
					title: sprintf( _n( '%s file change accepted.', '%s file changes accepted.', outcome.count, 'bettershield' ), formatCount( outcome.count ) ),
					desc: tail( [
						__( 'They’re hidden until their files change. Undo brings them all back.', 'bettershield' ),
						outcome.skipped
							? sprintf(
									/* translators: %s: how many selected changes had been dealt with already. */
									_n( '%s selected change was already restored or accepted, so it was skipped.', '%s selected changes were already restored or accepted, so they were skipped.', outcome.skipped, 'bettershield' ),
									formatCount( outcome.skipped )
							  )
							: '',
					] ),
					undoLabel: __( 'Undo', 'bettershield' ),
					onUndo: () => undoExpected( outcome ),
				};
			case 'returned':
				/* translators: %s: number of changes. */
				return { title: sprintf( _n( '%s change is back in the list.', '%s changes are back in the list.', outcome.count, 'bettershield' ), formatCount( outcome.count ) ) };
			case 'restored':
				return {
					tone: warn,
					title: outcome.count
						? sprintf(
								/* translators: %s: how many files. */
								_n( 'Put back the official copy of %s file.', 'Put back the official copies of %s files.', outcome.count, 'bettershield' ),
								formatCount( outcome.count )
						  )
						: __( 'No file was put back.', 'bettershield' ),
					desc: tail( [
						outcome.count ? __( 'The files that were there are kept in the In quarantine tab.', 'bettershield' ) : '',
						outcome.more
							? sprintf(
									/* translators: %s: how many more matching files have an official copy. */
									_n( '%s more matching file has an official copy. Select all again to put it back.', '%s more matching files have official copies. Select all again to put them back.', outcome.more, 'bettershield' ),
									formatCount( outcome.more )
							  )
							: '',
						outcome.left.length ? __( 'Left as they were:', 'bettershield' ) : '',
						outcome.failure,
					] ),
					left: outcome.left,
					undoLabel: outcome.tokens.length ? __( 'Undo Restore', 'bettershield' ) : '',
					onUndo: () => undoRestored( outcome ),
				};
			case 'restore_undone':
				return {
					tone: warn,
					title: sprintf(
						/* translators: %s: how many files. */
						_n( 'Undone. Your previous %s file is back.', 'Undone. Your previous %s files are back.', outcome.count, 'bettershield' ),
						formatCount( outcome.count )
					),
					desc: tail( [ outcome.count ? __( 'They are listed again under changed files.', 'bettershield' ) : '', outcome.left.length ? __( 'Left as they were:', 'bettershield' ) : '', outcome.failure ] ),
					left: outcome.left,
				};
			case 'put_back':
				return {
					tone: warn,
					title: outcome.count
						? sprintf(
								/* translators: %s: how many files. */
								_n( '%s file is put back as it was.', '%s files are put back as they were.', outcome.count, 'bettershield' ),
								formatCount( outcome.count )
						  )
						: __( 'No file was put back.', 'bettershield' ),
					desc: tail( [
						outcome.reported
							? sprintf(
									/* translators: %s: how many files are listed again. */
									_n( '%s is listed again under changed files.', '%s are listed again under changed files.', outcome.reported, 'bettershield' ),
									formatCount( outcome.reported )
							  )
							: '',
						outcome.count ? __( 'Each copy is still kept here.', 'bettershield' ) : '',
						outcome.left.length ? __( 'Left as they were:', 'bettershield' ) : '',
						outcome.failure,
					] ),
					left: outcome.left,
				};
			case 'remove':
				return {
					tone: warn,
					title: outcome.count
						? sprintf(
								/* translators: %s: how many kept copies. */
								_n( '%s copy removed for good.', '%s copies removed for good.', outcome.count, 'bettershield' ),
								formatCount( outcome.count )
						  )
						: __( 'No copy was removed.', 'bettershield' ),
					desc: tail( [
						outcome.count ? _n( 'The record that it existed stays in the activity log.', 'The record that each existed stays in the activity log.', outcome.count, 'bettershield' ) : '',
						outcome.left.length ? __( 'Left as they were:', 'bettershield' ) : '',
						outcome.failure,
					] ),
					left: outcome.left,
				};
			default:
				return { tone: 'error', title: outcome.text };
		}
	};

	const changeBar = ( rows ) => {
		const restorable = rows.filter( ( change ) => change.restorable );

		return {
			/* translators: %s: how many changes are selected. */
			said: sprintf( _n( '%s change selected', '%s changes selected', rows.length, 'bettershield' ), formatCount( rows.length ) ),
			detail: selectionPhrase( selectionCounts( rows ) ),
			actions: [
				{
					key: 'expected',
					/* translators: %s: how many changes are selected. */
					label: sprintf( _n( 'Accept %s', 'Accept %s', rows.length, 'bettershield' ), formatCount( rows.length ) ),
					disabled: rows.length > MARK_AT_ONCE,
					/* translators: %s: the most changes marked at once. */
					why: sprintf( __( 'You can accept up to %s at a time.', 'bettershield' ), formatCount( MARK_AT_ONCE ) ),
					onClick: () => setAsking( { list: 'changes', kind: 'expected', rows } ),
				},
				/*
				 * Past the most one question puts back, the first of them go,
				 * and the rest stay selected for the next press: disabled, the
				 * obvious path (select the group, put back) went nowhere
				 * (#2058).
				 */
				restorable.length > RESTORE_AT_ONCE
					? {
							key: 'restore',
							label: sprintf(
								/* translators: 1: the most files put back at once, 2: how many selected files have an official copy. */
								__( 'Restore the First %1$s of %2$s Files', 'bettershield' ),
								formatCount( RESTORE_AT_ONCE ),
								formatCount( restorable.length )
							),
							onClick: () => setAsking( { list: 'changes', kind: 'restore', rows: restorable.slice( 0, RESTORE_AT_ONCE ), skipped: rows.length - restorable.length } ),
					  }
					: null,
				restorable.length && restorable.length <= RESTORE_AT_ONCE
					? {
							key: 'restore',
							/* translators: %s: how many selected files have an official copy. */
							label: sprintf( _n( 'Put Back %s Official Copy', 'Put Back %s Official Copies', restorable.length, 'bettershield' ), formatCount( restorable.length ) ),
							onClick: () => setAsking( { list: 'changes', kind: 'restore', rows: restorable, skipped: rows.length - restorable.length } ),
					  }
					: null,
				// More match than are loaded: every one of them, on every page.
				report.next_cursor
					? {
							key: 'everything',
							label: sprintf(
								/* translators: %s: how many open changes match. */
								__( 'Select All %s Matching Changes', 'bettershield' ),
								formatCount( matchingTotal )
							),
							disabled: isBusy( 'matching' ),
							onClick: selectEverything,
					  }
					: null,
			].filter( Boolean ),
			onClear: () => {
				setAsking( null );
				setPicked( new Set() );
			},
		};
	};

	// Every change the filter matches, counted by the site rather than read
	// off the rows loaded.
	const everythingBar = ( all ) => {
		const most = Math.min( all.restorable, RESTORE_AT_ONCE );

		return {
			/* translators: %s: how many changes are selected. */
			said: sprintf( _n( 'All %s matching change selected', 'All %s matching changes selected', all.total, 'bettershield' ), formatCount( all.total ) ),
			detail: selectionPhrase( all ),
			actions: [
				{
					key: 'expected',
					/* translators: %s: how many changes are selected. */
					label: sprintf( _n( 'Accept %s', 'Accept %s', all.total, 'bettershield' ), formatCount( all.total ) ),
					disabled: all.total > MATCHING_AT_ONCE,
					/* translators: %s: the most changes marked at once. */
					why: sprintf( __( 'You can accept up to %s at a time. Use the filters to select fewer.', 'bettershield' ), formatCount( MATCHING_AT_ONCE ) ),
					onClick: () => setAsking( { list: 'changes', kind: 'expected_all', rows: [], all } ),
				},
				all.restorable
					? {
							key: 'restore',
							label:
								all.restorable > RESTORE_AT_ONCE
									? sprintf(
											/* translators: 1: the most files put back at once, 2: how many selected files have an official copy. */
											__( 'Restore the First %1$s of %2$s Files', 'bettershield' ),
											formatCount( RESTORE_AT_ONCE ),
											formatCount( all.restorable )
									  )
									: sprintf(
											/* translators: %s: how many selected files have an official copy. */
											_n( 'Put Back %s Official Copy', 'Put Back %s Official Copies', all.restorable, 'bettershield' ),
											formatCount( all.restorable )
									  ),
							onClick: () => setAsking( { list: 'changes', kind: 'restore_all', rows: [], all, most } ),
					  }
					: null,
			].filter( Boolean ),
			onClear: () => {
				setAsking( null );
				setEverything( null );
				setPicked( new Set() );
			},
		};
	};

	const keptBar = ( entries ) => {
		const back = entries.filter( ( entry ) => ! entry.restored );

		return {
			/* translators: %s: how many kept copies are selected. */
			said: sprintf( _n( '%s copy selected', '%s copies selected', entries.length, 'bettershield' ), formatCount( entries.length ) ),
			actions: [
				back.length
					? {
							key: 'put_back',
							/* translators: %s: how many files. */
							label: sprintf( _n( 'Put %s File Back', 'Put %s Files Back', back.length, 'bettershield' ), formatCount( back.length ) ),
							onClick: () => setAsking( { list: 'kept', kind: 'put_back', rows: back } ),
					  }
					: null,
				{
					key: 'remove',
					/* translators: %s: how many kept copies. */
					label: sprintf( _n( 'Remove %s for Good', 'Remove %s for Good', entries.length, 'bettershield' ), formatCount( entries.length ) ),
					disabled: entries.length > REMOVE_AT_ONCE,
					/* translators: %s: the most kept copies removed at once. */
					why: sprintf( __( 'Remove at most %s at a time.', 'bettershield' ), formatCount( REMOVE_AT_ONCE ) ),
					onClick: () => setAsking( { list: 'kept', kind: 'remove', rows: entries } ),
				},
			].filter( Boolean ),
			onClear: () => {
				setAsking( null );
				setPickedKept( new Set() );
			},
		};
	};

	// No: the question goes, and the keyboard goes back to the bar that asked it.
	const cancelAsking = () => {
		// Asked from a row rather than the bar: back to that row (#2247).
		const from = asking && asking.single ? document.getElementById( `bs-ds-filerow-${ asking.rows[ 0 ].id }` ) : null;

		setAsking( null );
		window.requestAnimationFrame( () => focusIfLost( from || ( barRef.current && barRef.current.querySelector( 'button' ) ) ) );
	};

	const dockFor = ( list, bar, label ) => {
		const ask = asking && list === asking.list ? asking : null;
		const said = receipt && list === receipt.list ? receipt : null;

		if ( ! ask && ! said && ! bar ) {
			return null;
		}

		return (
			<SelectionDock label={ label }>
				{ said ? <SelectionReceipt { ...answerFor( said ) } working={ batchWorking } onDismiss={ dismissReceipt } alertRef={ receiptRef } /> : null }
				{ ask ? <SelectionQuestion { ...questionFor( ask ) } working={ batchWorking } dialogRef={ askRef } onCancel={ cancelAsking } /> : null }
				{ ! ask && bar ? <SelectionBar { ...bar } working={ batchWorking } barRef={ barRef } /> : null }
			</SelectionDock>
		);
	};
	// Busy between slices too: the check is still going while it waits.
	const scanning = isBusy( 'scan' ) || ( driving && !! report.running );
	// Part-finished, and nothing on this screen is carrying it on.
	const parked = !! report.running && ! scanning;
	// A change marked expected is not open, and the file may still differ
	// from its published copy, so with any marked this does not say
	// everything matches.
	let empty = null;

	if ( ! changes.length && ! report.changes_error ) {
		if ( filtered ) {
			empty = [ __( 'No open change matches.', 'bettershield' ), __( 'Change the filters or clear them to see every open change.', 'bettershield' ) ];
		} else if ( ! report.ever_run ) {
			empty = [
				__( 'Nothing has been compared yet.', 'bettershield' ),
				__( 'Run a check to compare this site with WordPress’s published copies. It only reads.', 'bettershield' ),
			];
		} else if ( expectedTotal > 0 ) {
			empty = [
				__( 'No changed files to review.', 'bettershield' ),
				sprintf(
					/* translators: %s: how many file changes are marked expected. */
					_n(
						'%s accepted change is in the Accepted tab.',
						'%s accepted changes are in the Accepted tab.',
						expectedTotal,
						'bettershield'
					),
					formatCount( expectedTotal )
				),
			];
		} else {
			empty = [
				__( 'Everything matches the published copies.', 'bettershield' ),
				__( 'Every file with an official copy matches it. Files with no official copy are listed above; they could not be checked.', 'bettershield' ),
			];
		}
	}

	const compared = report.ever_run && report.stats;
	// Selection mode: opened from a row's ⋯, and kept while anything is picked.
	const column = choosing && ( selecting || picked.size > 0 || Boolean( everything ) || pickedKept.size > 0 );
	const doneSelecting = () => {
		setSelecting( false );
		setAsking( null );
		setEverything( null );
		setPicked( new Set() );
		setPickedKept( new Set() );
	};

	// The plugin, theme or WordPress a change belongs to, by name.
	const nameOf = ( change ) => {
		if ( 'core' === change.context ) {
			return __( 'WordPress', 'bettershield' );
		}

		const owner = packages.find( ( pkg ) => pkg.slug === change.slug && pkg.context === change.context ) || packages.find( ( pkg ) => pkg.slug === change.slug );

		return owner ? owner.name : change.slug || '';
	};

	// Every plugin's files compared again, one plugin after another.
	const recheckAll = () => {
		if ( ! claim( 'recheck-all' ) ) {
			return;
		}

		const plugins = packages.filter( ( pkg ) => 'theme' !== pkg.context );

		plugins
			.reduce( ( chain, pkg ) => chain.then( () => recheckPackage( pkg ) ), Promise.resolve() )
			.finally( () => release( 'recheck-all' ) );
	};

	const dismissNote = ( key ) =>
		setDismissed( ( current ) => {
			const next = new Set( current );

			next.add( key );

			return next;
		} );

	// The note under a group's band, where the design has one.
	const groupNote = ( group, look ) => {
		if ( dismissed.has( group.key ) ) {
			return null;
		}

		if ( 'added' === look.kind ) {
			return (
				<Alert
					tone="info"
					title={ mayChangeSharedCode() ? __( 'Not yours? Move it to quarantine.', 'bettershield' ) : __( 'These files aren’t in the official release.', 'bettershield' ) }
					desc={ mayChangeSharedCode() ? __( 'Nothing is deleted, and you can put it back.', 'bettershield' ) : group.note }
					onDismiss={ () => dismissNote( group.key ) }
				/>
			);
		}

		if ( 'removed' === look.kind ) {
			return (
				<Alert
					tone="info"
					title={ sprintf(
						/* translators: %s: the plugin’s name, or the label the site owner gave it. */
						__( '%s can’t recreate missing files.', 'bettershield' ),
						brand()
					) }
					desc={ __( 'Reinstall the plugin, theme or WordPress version it came from, then check again.', 'bettershield' ) }
					onDismiss={ () => dismissNote( group.key ) }
				/>
			);
		}

		if ( 'older' === look.kind ) {
			const first = group.changes[ 0 ];
			const owner = packages.find( ( pkg ) => pkg.slug === first.slug && pkg.context === first.context && pkg.version === first.version );
			const title =
				owner && owner.installed
					? sprintf(
							/* translators: 1: a plugin's name, 2: the version installed now, 3: the version the files were compared with. */
							__( '%1$s %2$s is installed now, not %3$s.', 'bettershield' ),
							owner.name,
							owner.installed,
							first.version
					  )
					: sprintf(
							/* translators: %s: the version the files were compared with. */
							__( 'A different version is installed now, not %s.', 'bettershield' ),
							first.version
					  );

			return (
				<Alert
					tone="warning"
					title={ title }
					desc={ __( 'Check again so these files are compared with the right version.', 'bettershield' ) }
					actions={
						owner && mayChangeSharedCode() && 'theme' !== owner.context ? (
							<Button
								type="secondary"
								size="sm"
								icon="refresh-cw"
								iconTone="1"
								className="bs-ds-files__alertbtn"
								isBusy={ isBusy( `recheck-${ packageKey( owner ) }` ) }
								disabled={ isBusy( `recheck-${ packageKey( owner ) }` ) }
								onClick={ () => recheckPackage( owner ) }
							>
								{ __( 'Check Again', 'bettershield' ) }
							</Button>
						) : null
					}
				/>
			);
		}

		if ( 'restorable' === look.kind || ! group.note ) {
			return null;
		}

		return <Alert tone="info" desc={ group.note } onDismiss={ () => dismissNote( group.key ) } />;
	};

	const severityOptions = filterOptions().severity.map( ( option ) => ( '' === option.value ? { ...option, label: __( 'Any', 'bettershield' ) } : option ) );
	const filters =
		'review' === tab && report.ever_run && ( filtered || report.open_changes?.total > 0 ) ? (
			<span className="bs-ds-files__filters" role="search" aria-label={ __( 'Filter file changes', 'bettershield' ) }>
				<FilterChip label={ __( 'Type', 'bettershield' ) } value={ filter.change_type } options={ filterOptions().change_type } onChange={ ( type ) => narrow( { change_type: type } ) } />
				<FilterChip label={ __( 'Location', 'bettershield' ) } value={ filter.place } options={ filterOptions().place } onChange={ ( place ) => narrow( { place } ) } />
				<FilterChip label={ __( 'Severity', 'bettershield' ) } value={ filter.severity } options={ severityOptions } onChange={ ( severity ) => narrow( { severity } ) } />
				<label className="bs-ds-files__search">
					<Icon name="search" size={ 16 } tone="2" />
					<input
						ref={ searchField }
						type="search"
						value={ typed }
						maxLength={ 200 }
						placeholder={ __( 'Search by path', 'bettershield' ) }
						aria-label={ __( 'Search file changes by path', 'bettershield' ) }
						onChange={ ( event ) => setTyped( event.target.value ) }
					/>
				</label>
				{ filtered || typed ? (
					<Button type="ghost" size="sm" icon="x" iconTone="2" onClick={ clearFilters }>
						{ __( 'Clear Filters', 'bettershield' ) }
					</Button>
				) : null }
				{ /* Where selecting starts, now a row's chevron only opens it. */ }
				{ choosing && ! column && changes.some( selectableChange ) ? (
					<Button type="ghost" size="sm" icon="list-checks" iconTone="2" onClick={ () => setSelecting( true ) }>
						{ __( 'Select Files', 'bettershield' ) }
					</Button>
				) : null }
			</span>
		) : null;

	const head = ( pickAll = null ) => (
		<div className={ `bs-ds-fcrow__summary bs-ds-fcrow__summary--head${ column ? ' bs-ds-fcrow__summary--pick' : '' }` } role="row">
			{ column ? (
				<span className="bs-ds-fcrow__pick" role="columnheader">
					{ pickAll }
				</span>
			) : null }
			<span className="bs-ds-fcrow__slot" aria-hidden="true" />
			<span role="columnheader">{ __( 'File', 'bettershield' ) }</span>
			<span role="columnheader">{ __( 'Severity', 'bettershield' ) }</span>
			<span role="columnheader" className="bs-ds-fcrow__end">
				{ __( 'Actions', 'bettershield' ) }
			</span>
		</div>
	);

	const watchedNote = watched.length
		? sprintf(
				/* translators: 1: how many plugins have no published copy, 2: the plugin's name, or the label the site owner gave it. */
				_n(
					'%1$s plugin isn’t on WordPress.org, so its files are compared with how they were when %2$s first checked them.',
					'%1$s plugins aren’t on WordPress.org, so their files are compared with how they were when %2$s first checked them.',
					watched.length,
					'bettershield'
				),
				formatCount( watched.length ),
				brand()
		  )
		: '';
	const missedNote = notCompared.length
		? sprintf(
				/* translators: %s: how many plugins or WordPress versions could not be compared. */
				_n( '%s plugin, theme or WordPress version could not be checked.', '%s plugins, themes or WordPress versions could not be checked.', notCompared.length, 'bettershield' ),
				formatCount( notCompared.length )
		  )
		: '';
	const checkNote = [ watchedNote, missedNote ].filter( Boolean ).join( ' ' );

	const checkCard = (
		<Card className="bs-ds-files" aria-labelledby="bs-ds-files-title">
			<CardHead icon="scan-search" title={ __( 'File check', 'bettershield' ) } id="bs-ds-files-title" line>
				{ mayManage() && ! ( report && report.elsewhere ) ? (
					// A scan, so it says so the way the audit does.
					<Button
						type="secondary"
						size="sm"
						icon="refresh-cw"
						iconTone="1"
						isBusy={ scanning }
						disabled={ scanning }
						onClick={ () => act( '/bettershield/v1/integrity/scan', 'scan', undefined, () => setDriving( true ) ) }
					>
						{ scanning && __( 'Checking…', 'bettershield' ) }
						{ ! scanning && ( parked ? __( 'Continue Check', 'bettershield' ) : __( 'Check Now', 'bettershield' ) ) }
					</Button>
				) : null }
			</CardHead>
			<div className="bs-ds-files__body">
				<p className="bs-ds-files__intro">
					{ __( 'Compares your WordPress and plugin files with the official copies, so you can spot changes you didn’t make.', 'bettershield' ) }
				</p>
				{ report && report.elsewhere ? (
					<p className="bs-ds-files__intro">
						{ __( 'On this network, the main site checks the files every site shares. This is its latest check.', 'bettershield' ) }
					</p>
				) : null }
				{ /* On a network the files are every site's: a site administrator
				     reads the changes, and a network administrator acts (#2615). */ }
				{ mayManage() && ! mayChangeSharedCode() ? (
					<p className="bs-ds-files__intro">
						{ __( 'These files are shared by every site on the network, so only a network administrator can restore or accept a change. You can review them here.', 'bettershield' ) }
					</p>
				) : null }

				{ report.changes_error ? (
					<div role="alert">
						<Alert tone="error" desc={ report.changes_error } />
					</div>
				) : null }

				{ core ? (
					<div role="note">
						<Alert
							tone="warning"
							desc={ sprintf(
								/* translators: 1: a WordPress version, 2: the changes by kind, e.g. "1 altered". */
								__( 'WordPress core %1$s: %2$s. Core files are listed first in Changed files.', 'bettershield' ),
								core.version || __( 'an unknown version', 'bettershield' ),
								packageCounts( core )
							) }
						/>
					</div>
				) : null }

				<CheckProgress report={ report } parked={ parked } headingRef={ summaryHeading } />

				{ whyOpen && unverifiable.length ? (
					<ul className="bs-ds-files__unverifiable" id="bs-ds-files-why">
						{ unverifiable.map( ( item ) => (
							<li key={ `${ item.context }:${ item.slug }:${ item.version }:${ item.reason }` }>
								{ item.slug
									? sprintf(
											/* translators: 1: a plugin name, 2: its version. */
											__( '%1$s %2$s', 'bettershield' ),
											item.name || item.slug,
											item.version
									  )
									: sprintf(
											/* translators: %s: a WordPress version. */
											__( 'WordPress %s', 'bettershield' ),
											item.version
									  ) }
								{ ' — ' }
								{ item.message }
							</li>
						) ) }
					</ul>
				) : null }
			</div>
		</Card>
	);

	const reviewPanel = (
		<>
			{ /* Narrowed, the count is said as it arrives (announce()), so the
			     line is not a second live region saying it again. */ }
			{ filtered || ( column && report.next_cursor ) ? (
				<div className="bs-ds-fcline">
					<p role={ filtered ? undefined : 'status' }>
						{ filtered
							? sprintf(
									/* translators: 1: loaded rows, 2: open file changes the filter matches. */
									_n( 'Showing %1$s of %2$s matching file change.', 'Showing %1$s of %2$s matching file changes.', Number( report.matching ) || 0, 'bettershield' ),
									formatCount( changes.length ),
									formatCount( Number( report.matching ) || 0 )
							  )
							: sprintf(
									/* translators: 1: loaded rows, 2: total unresolved file changes at the last read. */
									__( 'Showing %1$s of %2$s changed files. Files that can be restored come first, then the newest.', 'bettershield' ),
									formatCount( changes.length ),
									formatCount( report.open_changes?.total || changes.length )
							  ) }
					</p>
					{ column && report.next_cursor && ! everything && matchingTotal > 0 ? (
						<Button type="linksub" size="sm" className="bs-ds-btn--inline" isBusy={ isBusy( 'matching' ) } disabled={ isBusy( 'matching' ) } onClick={ selectEverything }>
							{ sprintf(
								/* translators: %s: how many open changes match. */
								__( 'Select All %s Matching Changes', 'bettershield' ),
								formatCount( matchingTotal )
							) }
						</Button>
					) : null }
				</div>
			) : null }

			{ column && ! chosen.length && ! everything ? (
				<div className="bs-ds-fcline">
					<p>{ __( 'Select files to restore, accept or quarantine them together.', 'bettershield' ) }</p>
					<Button type="ghost" size="sm" icon="x" iconTone="2" onClick={ doneSelecting }>
						{ __( 'Done Selecting', 'bettershield' ) }
					</Button>
				</div>
			) : null }

			<div className="bs-ds-fclist" role="table" aria-label={ __( 'File changes', 'bettershield' ) }>
				{ head() }
				{ groupChanges( changes ).map( ( group ) => {
					const look = groupLook( group );
					const pick = column ? groupPick( group ) : null;
					const note = groupNote( group, look );

					return (
						<div key={ group.key } role="rowgroup" aria-label={ look.label } className="bs-ds-files__rows">
							<GroupBand
								icon={ look.icon }
								label={ look.label }
								count={ countOf( group ) }
								pick={ pick ? <Checkbox label={ pick.label } state={ pick.state } onChange={ pick.onChange } /> : null }
								action={ groupAccept( group, look.label ) }
							/>
							{ rowNote && rowNote.group === group.key ? (
								<div className="bs-ds-fcnote" role="row">
									<span key={ rowNote.text } className="bs-ds-files__rownote" role={ 'alert' === rowNote.tone ? 'alert' : 'status' }>
										<Alert tone={ 'alert' === rowNote.tone ? 'error' : 'success' } desc={ rowNote.text } onDismiss={ () => setRowNote( null ) } />
									</span>
								</div>
							) : null }
							{ note ? (
								<div className="bs-ds-fcnote" role="row">
									<span role="cell">{ note }</span>
								</div>
							) : null }
							{ ( openGroups.has( group.key ) ? group.changes : group.changes.slice( 0, GROUP_SHOWN ) ).map( ( change ) =>
								'package_mismatch' === change.change_type ? (
									<PackageRow key={ change.id } change={ change } busy={ isBusy( `package-${ change.slug }` ) } onAdopt={ adoptThisCopy } column={ column } />
								) : (
									<FileRow
										key={ change.id }
										change={ change }
										name={ nameOf( change ) }
										older={ 'older' === look.kind }
										checked={ report.last_run_at }
										busy={ isBusy( `change-${ change.id }` ) }
										column={ column }
										canPick={ choosing }
										picked={ Boolean( everything ) || picked.has( change.id ) }
										onPick={ () => pickChanges( [ change.id ], ! everything && ! picked.has( change.id ) ) }
										onPickMode={ () => setSelecting( true ) }
										onRestore={ ( item ) => {
											// Restoring resolves the row too, so focus has
											// the same place to go as marking one expected.
											aimAfter( item.id );

											return act(
												`/bettershield/v1/integrity/changes/${ item.id }/restore`,
												`change-${ item.id }`,
												__( 'The official file is restored. Your old version is in the In quarantine tab, where you can put it back.', 'bettershield' ),
												loadQuarantine,
												{
													group: groupOf( item.id ),
													said: sprintf(
														/* translators: %s: the file's path. */
														__( 'Restored: %s. Your old version is in the In quarantine tab, where you can put it back.', 'bettershield' ),
														item.path
													),
												}
											);
										} }
										onSuppress={ acceptChange }
										onQuarantine={ ( item ) => {
											aimAfter( item.id );

											return act(
												`/bettershield/v1/integrity/changes/${ item.id }/quarantine`,
												`change-${ item.id }`,
												__( 'File moved to quarantine. To undo, use Put This File Back in the In quarantine tab.', 'bettershield' ),
												loadQuarantine,
												{
													group: groupOf( item.id ),
													said: sprintf(
														/* translators: %s: the file's path. */
														__( 'Moved to quarantine: %s. You can put it back from the In quarantine tab.', 'bettershield' ),
														item.path
													),
												}
											);
										} }
									/>
								)
							) }
							{ /* The rest of a long group waits behind one control, so
							     the next group is a scroll away rather than a
							     hundred rows away. */ }
							{ group.changes.length > GROUP_SHOWN ? (
								<div className="bs-ds-fcmore" role="row">
									<span role="cell">
										<Button
											type="ghost"
											size="sm"
											trailing={ openGroups.has( group.key ) ? 'chevron-up' : 'chevron-down' }
											trailingTone="2"
											aria-expanded={ openGroups.has( group.key ) }
											onClick={ () => toggleGroup( group.key ) }
										>
											{ /* The group's own count can be more than is loaded;
											     the rest come with Load Older Changes, so the
											     button says how many it opens of how many. */ }
											{ openGroups.has( group.key )
												? __( 'Show Fewer', 'bettershield' )
												: Number.isInteger( countOf( group ) ) && countOf( group ) > group.changes.length
												? sprintf(
														/* translators: 1: number of files of the group loaded on screen, 2: number of files in the whole group. */
														__( 'Show %1$s of %2$s', 'bettershield' ),
														formatCount( group.changes.length ),
														formatCount( countOf( group ) )
												  )
												: sprintf(
														/* translators: %s: number of files in the group. */
														__( 'Show All %s', 'bettershield' ),
														formatCount( group.changes.length )
												  ) }
										</Button>
									</span>
								</div>
							) : null }
						</div>
					);
				} ) }

				{ empty ? (
					<div className="bs-ds-fcempty" role="row">
						<span role="cell">
							<span className="bs-ds-fcempty__title">{ empty[ 0 ] }</span> { empty[ 1 ] }
						</span>
					</div>
				) : null }
			</div>

			{ dockFor( 'changes', everything && choosing ? everythingBar( everything ) : chosen.length ? changeBar( chosen ) : null, __( 'Selected file changes', 'bettershield' ) ) }
		</>
	);

	const acceptedPanel = (
		<div className="bs-ds-fclist" role="table" aria-label={ __( 'Accepted changes', 'bettershield' ) }>
			{ head() }
			{ batches.length ? (
				<div role="rowgroup" aria-label={ __( 'Accepted in bulk', 'bettershield' ) } className="bs-ds-files__rows">
					<GroupBand icon="package" label={ __( 'Accepted in bulk', 'bettershield' ) } count={ batchesTotal } />
					{ batches.map( ( batch ) => (
						<div key={ batch.undo } className="bs-ds-fcrow bs-ds-files__batch" role="rowgroup">
							<div className={ `bs-ds-fcrow__summary${ column ? ' bs-ds-fcrow__summary--pick' : '' }` } role="row">
								<SelectCell column={ column } />
								<span className="bs-ds-fcrow__slot" aria-hidden="true" />
								<span className="bs-ds-fcrow__file" role="cell">
									<span className="bs-ds-fcrow__name">
										{ /* A selection names no version: its name says what it is. */ }
										{ batch.version
											? sprintf(
													/* translators: 1: a plugin name, 2: its version. */
													__( '%1$s %2$s', 'bettershield' ),
													batch.name,
													batch.version
											  )
											: batch.name }
									</span>
									<span className="bs-ds-fcrow__meta">
										{ sprintf(
											/* translators: 1: number of changes, 2: when, e.g. "today, 2:14 PM". */
											_n( '%1$s change, accepted %2$s', '%1$s changes, accepted %2$s', batch.count, 'bettershield' ),
											formatCount( batch.count ),
											whenPhrase( batch.at )
										) }
									</span>
								</span>
								<span role="cell" />
								<span className="bs-ds-fcrow__actions" role="cell">
									{ mayChangeSharedCode() ? (
										<Button type="ghost" size="sm" icon="undo-2" iconTone="1" isBusy={ isBusy( `batch-${ batch.undo }` ) } disabled={ isBusy( `batch-${ batch.undo }` ) } onClick={ () => unmarkBatch( batch ) }>
											{ __( 'Show in List Again', 'bettershield' ) }
										</Button>
									) : null }
								</span>
							</div>
						</div>
					) ) }
					{ report.batches_next ? (
						<div className="bs-ds-fcmore" role="row">
							<span role="cell">
								<Button type="ghost" size="sm" trailing="chevron-down" trailingTone="2" isBusy={ isBusy( 'more-batches' ) } disabled={ isBusy( 'more-batches' ) } onClick={ moreBatches }>
									{ sprintf(
										/* translators: 1: groups listed so far, 2: groups marked expected in all. */
										__( 'Show More Groups (%1$s of %2$s)', 'bettershield' ),
										formatCount( batches.length ),
										formatCount( batchesTotal )
									) }
								</Button>
							</span>
						</div>
					) : null }
				</div>
			) : null }

			{ suppressed.length ? (
				<div role="rowgroup" aria-label={ __( 'Accepted changes', 'bettershield' ) } className="bs-ds-files__rows">
					<GroupBand icon="check" label={ __( 'Accepted one at a time', 'bettershield' ) } count={ expectedTotal } />
					{ suppressed.map( ( change ) => (
						<div key={ change.id } className="bs-ds-fcrow" role="rowgroup">
							<div className={ `bs-ds-fcrow__summary bs-ds-filerow${ column ? ' bs-ds-fcrow__summary--pick' : '' }` } role="row">
								<SelectCell column={ column } />
								<span className="bs-ds-fcrow__slot" aria-hidden="true" />
								<span className="bs-ds-fcrow__file" role="cell">
									<span className="bs-ds-fcrow__name" title={ change.path }>
										{ fileName( change.path ) }
									</span>
									<span className="bs-ds-fcrow__meta">
										<span className="screen-reader-text">{ change.path } </span>
										{ [ changeLabel( change.change_type ), nameOf( change ), folderOf( change ) ].filter( Boolean ).join( ' · ' ) }
									</span>
								</span>
								<span role="cell">
									<SeverityMeter severity={ changeSeverity( change.change_type, change.severity ) } />
								</span>
								<span className="bs-ds-fcrow__actions" role="cell">
									{ mayChangeSharedCode() ? (
										<Button
											type="ghost"
											size="sm"
											icon="undo-2"
											iconTone="1"
											isBusy={ isBusy( `change-${ change.id }` ) }
											disabled={ isBusy( `change-${ change.id }` ) }
											aria-label={ sprintf(
												/* translators: %s: a file path. */
												__( 'Show %s in the list again', 'bettershield' ),
												change.path
											) }
											onClick={ () => stopExpecting( change ) }
										>
											{ __( 'Show in List Again', 'bettershield' ) }
										</Button>
									) : null }
								</span>
							</div>
						</div>
					) ) }
					{ report.suppressed_next ? (
						<div className="bs-ds-fcmore" role="row">
							<span role="cell">
								<Button type="ghost" size="sm" trailing="chevron-down" trailingTone="2" isBusy={ isBusy( 'more-expected' ) } disabled={ isBusy( 'more-expected' ) } onClick={ moreExpected }>
									{ sprintf(
										/* translators: 1: files listed so far, 2: files marked expected in all. */
										__( 'Show More Files (%1$s of %2$s)', 'bettershield' ),
										formatCount( suppressed.length ),
										formatCount( expectedTotal )
									) }
								</Button>
							</span>
						</div>
					) : null }
				</div>
			) : null }

			{ ! batches.length && ! suppressed.length ? (
				<div className="bs-ds-fcempty" role="row">
					<span role="cell">
						<span className="bs-ds-fcempty__title">{ __( 'No accepted changes.', 'bettershield' ) }</span>{ ' ' }
						{ __( 'Changes you accept are listed here, and come back only if the file changes again.', 'bettershield' ) }
					</span>
				</div>
			) : null }
		</div>
	);

	const quarantinePanel = (
		<>
			<QuarantineRows
				items={ quarantined }
				note={ quarantineNote }
				hasMore={ quarantineMore }
				onMore={ loadMoreQuarantine }
				loadingMore={ loadingMore }
				isBusy={ isBusy }
				onDownload={ downloadQuarantined }
				onPutBack={ putBackQuarantined }
				onDelete={ deleteQuarantined }
				column={ column }
				canPick={ choosing }
				onPickMode={ () => setSelecting( true ) }
				picked={ pickedKept }
				onPick={ pickKept }
			/>
			{ dockFor( 'kept', keptChosen.length ? keptBar( keptChosen ) : null, __( 'Selected copies', 'bettershield' ) ) }
		</>
	);

	const footNotes = {
		review: compared
			? sprintf(
					/* translators: %s: number of files compared. */
					_n( '%s file compared.', '%s files compared.', report.stats.checked, 'bettershield' ),
					formatCount( report.stats.checked )
			  ) + ( mayChangeSharedCode() ? ' ' + __( 'When you restore a file, your version is kept in quarantine, so nothing is lost.', 'bettershield' ) : '' )
			: __( 'When you restore a file, your version is kept in quarantine, so nothing is lost.', 'bettershield' ),
		accepted: __( 'An accepted change comes back only if its file changes again.', 'bettershield' ),
		quarantine: __( 'Visitors can’t open files kept here. You can put each one back.', 'bettershield' ),
	};

	return (
		<>
			{ finished ? (
				<div role="status">
					<Alert
						tone="success"
						title={ __( 'Check finished', 'bettershield' ) }
						desc={
							finished.matched
								? sprintf(
										/* translators: 1: files that match their official copy again, 2: files that still differ. */
										_n( '%1$s file now matches, so it’s off the list. %2$s still don’t match.', '%1$s files now match, so they’re off the list. %2$s still don’t match.', finished.matched, 'bettershield' ),
										formatCount( finished.matched ),
										formatCount( finished.still )
								  )
								: sprintf(
										/* translators: %s: files that still differ from their official copies. */
										_n( '%s file doesn’t match its official copy.', '%s files don’t match their official copies.', finished.still, 'bettershield' ),
										formatCount( finished.still )
								  )
						}
						onDismiss={ () => setFinished( null ) }
					/>
				</div>
			) : null }

			{ notice ? (
				<div role="alert">
					<Alert tone="error" desc={ notice } onDismiss={ () => setNotice( null ) } />
				</div>
			) : null }

			{ done ? (
				<div className="bs-ds-files__done" role="status">
					<Alert
						tone="success"
						desc={ done }
						onDismiss={ () => setDone( null ) }
						actions={
							// The adoption's undo, beside the adoption's own sentence only.
							adopted && adopted.said === done ? (
								<Button type="secondary" size="sm" isBusy={ isBusy( `package-${ adopted.slug }` ) } disabled={ isBusy( `package-${ adopted.slug }` ) } onClick={ () => withdrawAdoption( adopted ) }>
									{ __( 'Undo', 'bettershield' ) }
								</Button>
							) : null
						}
					/>
				</div>
			) : null }

			<FilesGlance report={ report } changes={ changes } quarantined={ quarantined } quarantineMore={ quarantineMore } quarantineRead={ quarantineRead } parked={ parked } />

			{ checkNote ? (
				<Tray
					icon="info"
					wrap
					note={ checkNote }
					action={
						<Button type="linksub" size="sm" className="bs-ds-t12" aria-expanded={ whyOpen } aria-controls={ whyOpen ? 'bs-ds-files-why' : undefined } onClick={ () => setWhyOpen( ( was ) => ! was ) }>
							{ whyOpen ? __( 'Hide Why', 'bettershield' ) : __( 'Why?', 'bettershield' ) }
						</Button>
					}
				>
					{ checkCard }
				</Tray>
			) : (
				checkCard
			) }

			{ packages.length || ( core && core.total ) ? (
				<Tray
					icon="info"
					wrap
					note={ mayChangeSharedCode() ? __( 'Just updated a plugin? Check its files again so they’re compared with the version installed now.', 'bettershield' ) : __( 'Each plugin’s files are compared with the official copy of its version.', 'bettershield' ) }
					action={
						mayChangeSharedCode() && packages.some( ( pkg ) => 'theme' !== pkg.context ) ? (
							<Button type="subtle" size="sm" icon="refresh-cw" iconTone="1" isBusy={ isBusy( 'recheck-all' ) } disabled={ isBusy( 'recheck-all' ) } onClick={ recheckAll }>
								{ __( 'Check All Plugins Again', 'bettershield' ) }
							</Button>
						) : null
					}
				>
					<Card className="bs-ds-files__packages" aria-labelledby="bs-ds-files-packages">
						<CardHead icon="package" title={ __( 'Changes by plugin', 'bettershield' ) } id="bs-ds-files-packages" line>
							<Badge>{ formatCount( packages.length + ( core && core.total ? 1 : 0 ) ) }</Badge>
						</CardHead>
						<PluginTable packages={ packages } core={ core } canAct={ mayChangeSharedCode() } busy={ isBusy } keyOf={ packageKey } onRecheck={ recheckPackage } onReview={ previewPackage } />
					</Card>
				</Tray>
			) : null }

			{ packagePreview ? (
				<AcceptDialog
					pkg={ packagePreview.pkg || packages.find( ( pkg ) => packageKey( pkg ) === packagePreview.key ) || {} }
					preview={ packagePreview.data }
					busy={ isBusy( `package-${ packagePreview.data.slug }` ) }
					onConfirm={ () => expectPackage( packagePreview.pkg || packages.find( ( pkg ) => packageKey( pkg ) === packagePreview.key ) ) }
					onCancel={ () => setPackagePreview( null ) }
				/>
			) : null }

			<Tray
				icon="info"
				wrap
				note={ footNotes[ tab ] }
				action={
					'review' === tab && report.next_cursor ? (
						<Button type="secondary" size="sm" isBusy={ isBusy( 'more-changes' ) } disabled={ isBusy( 'more-changes' ) } onClick={ moreChanges }>
							{ __( 'Load Older Changes', 'bettershield' ) }
						</Button>
					) : null
				}
			>
				<Card className="bs-ds-files__changes" aria-labelledby="bs-ds-files-changes">
					<CardHead icon="file" title={ __( 'Changed files', 'bettershield' ) } id="bs-ds-files-changes" line />
					<Tabs
						id="bs-ds-files-tabs"
						label={ __( 'Changed files', 'bettershield' ) }
						selected={ tab }
						onSelect={ setTab }
						tabs={ [
							{ key: 'review', label: __( 'To review', 'bettershield' ), count: Number( report.open_changes?.total ) || changes.length },
							{ key: 'accepted', label: __( 'Accepted', 'bettershield' ), count: expectedTotal + batchesTotal },
							{ key: 'quarantine', label: __( 'In quarantine', 'bettershield' ), count: 'error' === quarantineRead ? '—' : quarantineMore ? `${ quarantined.length }+` : quarantined.length },
						] }
						actions={ filters }
					/>
					<div { ...panelProps( 'bs-ds-files-tabs', tab ) } className="bs-ds-files__panel">
						{ 'review' === tab ? reviewPanel : null }
						{ 'accepted' === tab ? acceptedPanel : null }
						{ 'quarantine' === tab ? quarantinePanel : null }
					</div>
				</Card>
			</Tray>
		</>
	);
}
