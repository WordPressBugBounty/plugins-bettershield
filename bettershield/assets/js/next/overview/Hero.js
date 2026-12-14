/**
 * The Overview's hero (design frame 27:54728, option "Grade-led"): the score
 * gauge, the grade with how it was read behind an ⓘ, what fixing the
 * high-severity findings would make the score, and a footer saying how many
 * checks ran and how many could not.
 */

import './Hero.css';

import { createInterpolateElement } from '@wordpress/element';
import { __, _n, sprintf } from '@wordpress/i18n';
import ScoreGauge, { gaugeState } from '../ui/ScoreGauge';
import Badge from '../ui/Badge';
import Button from '../ui/Button';
import Icon from '../ui/Icon';
import HeroCard from '../ui/HeroCard';
import InfoTip from '../ui/InfoTip';
import { coverage, goal, scoreSplit } from '../data/overview';
import { findingsUrl } from '../../nav';
import { scanProgress } from '../../ui/scan';

/**
 * What fixing the serious findings reaches, naming only the severities that
 * are open: "3 critical and high" over three high ones and no critical read
 * as a critical the owner could not find (#3192).
 *
 * @param {Object} reach goal()'s answer.
 * @return {string} The sentence, with its markup.
 */
function goalWords( reach ) {
	if ( ! reach.critical ) {
		return sprintf(
			/* translators: 1: how many high findings are open, 2: the score fixing them would reach. */
			_n(
				'Fixing the <strong>%1$d high finding</strong> takes you to <em>%2$d</em>',
				'Fixing the <strong>%1$d high findings</strong> takes you to <em>%2$d</em>',
				reach.count,
				'bettershield'
			),
			reach.count,
			reach.target
		);
	}

	if ( ! reach.high ) {
		return sprintf(
			/* translators: 1: how many critical findings are open, 2: the score fixing them would reach. */
			_n(
				'Fixing the <strong>%1$d critical finding</strong> takes you to <em>%2$d</em>',
				'Fixing the <strong>%1$d critical findings</strong> takes you to <em>%2$d</em>',
				reach.count,
				'bettershield'
			),
			reach.count,
			reach.target
		);
	}

	return sprintf(
		/* translators: 1: how many critical and high findings are open, at least one of each, 2: the score fixing them would reach. */
		_n(
			'Fixing the <strong>%1$d critical and high finding</strong> takes you to <em>%2$d</em>',
			'Fixing the <strong>%1$d critical and high findings</strong> takes you to <em>%2$d</em>',
			reach.count,
			'bettershield'
		),
		reach.count,
		reach.target
	);
}

function GoalLine( { reach } ) {
	return (
		<div className="bs-ds-hero__goalrow">
			<p className="bs-ds-hero__goal">
				{ createInterpolateElement( goalWords( reach ), { strong: <strong />, em: <em /> } ) }
			</p>
			<Badge tone="brand">
				{ sprintf(
					/* translators: %d: points the score would gain. */
					_n( '+%d point', '+%d points', reach.gain, 'bettershield' ),
					reach.gain
				) }
			</Badge>
		</div>
	);
}

/**
 * @param {Object}   props
 * @param {Object}   props.overview  The audit, as the store holds it; null before one ran.
 * @param {boolean}  props.running   Whether an audit is running.
 * @param {Function} props.onUnknown Shows the checks that could not run.
 * @param {Object}   props.heroRef   Takes the score card's element, for focus.
 * @param {?Object}  props.progress  How far the first file check has got.
 * @param {Function} props.actsInPlace Whether a finding has a fix that changes the site in place.
 */
export default function Hero( { overview, running, onUnknown, heroRef, progress = null, actsInPlace = () => false } ) {
	const audited = Boolean( overview && overview.generated_at );
	// What the owner set aside, by what they said (#3259): "I manage this
	// myself" and Not applicable are two different claims, and each is
	// counted as itself. Both are listed on the Not applicable tab.
	const managed = Number( overview && overview.managed_findings ) || 0;
	const notApplicable = Number( overview && overview.not_applicable_findings ) || 0;
	const findings = audited ? overview.findings || [] : [];
	const score = audited ? Number( overview.score ) || 0 : 0;
	const grade = audited ? overview.grade : '';
	// The first file check can move this score, so it waits for the check.
	const waiting = audited && Boolean( overview.first_scan && overview.first_scan.running );
	const paused = waiting && ! running && Boolean( progress && progress.paused );
	// One state at a time: the line beside it says the scan paused (#3219).
	const state = paused ? 'paused' : gaugeState( { grade, audited, running: running || waiting } );
	// The grade keeps the last run's color while the next one reads: the
	// gauge's "scanning" state has no grade, and a failing F drew in the
	// green kept for good grades (#2572).
	const tone = gaugeState( { grade, audited, running: false } );
	const reach = goal( findings, score, audited ? overview.serious_fixed_score : undefined );
	const split = audited ? scoreSplit( overview ) : '';
	const { ran, missed } = audited ? coverage( overview ) : { ran: 0, missed: 0 };
	// A check that has never answered has no last result to show: on a new
	// site that is every one of them.
	const never = audited ? Math.min( missed, ( overview.checks_unknown || [] ).filter( ( check ) => ! check.last_answered_at ).length ) : 0;
	const kept = missed - never;

	return (
		<div className="bs-ds-hero">
			<HeroCard label={ __( 'Score', 'bettershield' ) } heroRef={ heroRef }>
				<div className="bs-ds-hero__row">
					<ScoreGauge state={ state } score={ score } grade={ grade } />
					<span className="screen-reader-text">
						{ waiting && ! ( progress && progress.paused ) ? __( 'Your first scan is running. Your score appears when it finishes.', 'bettershield' ) : null }
						{ audited && ! waiting
							? sprintf(
									/* translators: 1: the score, 2: the letter grade. */
									__( 'Your site scores %1$d out of 100, grade %2$s.', 'bettershield' ),
									score,
									grade
							  )
							: null }
						{ audited ? null : __( 'This site has not been audited yet.', 'bettershield' ) }
					</span>
					{ /* One state at a time: a paused scan says so in the
					     heading rather than under one saying it runs (#3050). */ }
					{ waiting && progress && progress.paused ? (
						<div className="bs-ds-hero__next">
							<p className="bs-ds-hero__goal">{ __( 'Your first scan paused.', 'bettershield' ) }</p>
							<p className="bs-ds-hero__para">{ __( 'It will finish in the background, and your score appears here when it does. What it has found so far is listed below.', 'bettershield' ) }</p>
						</div>
					) : null }
					{ waiting && ! ( progress && progress.paused ) ? (
						<div className="bs-ds-hero__next">
							<p className="bs-ds-hero__goal">{ __( 'Your first scan is running.', 'bettershield' ) }</p>
							<p className="bs-ds-hero__para">{ __( 'Your score appears here when it finishes. What it has found so far is listed below.', 'bettershield' ) }</p>
							<p className="bs-ds-t12 bs-ds-r bs-ds-c2">{ scanProgress( progress ) }</p>
						</div>
					) : null }
					{ audited && ! waiting ? (
						<div className="bs-ds-hero__next">
							{ /*
							   How the score was read sits behind an ⓘ beside the
							   grade (#1326): that the audit only reads, and what a
							   check that could not run shows. How many could not
							   run stays in sight under the card.
							*/ }
							<div className="bs-ds-hero__gradeline">
								<p className={ `bs-ds-hero__grade bs-ds-hero__grade--${ tone }` }>
									{ createInterpolateElement(
										sprintf(
											/* translators: %s: the letter grade, e.g. "B". */
											__( 'Grade <b>%s</b>', 'bettershield' ),
											grade
										),
										{ b: <b /> }
									) }
								</p>
								<InfoTip label={ __( 'About this score', 'bettershield' ) }>
									{ __( 'The audit only reads, so nothing was changed to get this score.', 'bettershield' ) }
									{ kept > 0
										? ' ' +
										  sprintf(
												/* translators: %d: how many checks could not run this time. */
												_n(
													'%d check couldn’t run this time, so it shows its last result.',
													'%d checks couldn’t run this time, so they show their last results.',
													kept,
													'bettershield'
												),
												kept
										  )
										: null }
									{ never > 0
										? ' ' +
										  sprintf(
												/* translators: %d: how many checks could not run and never have. */
												_n( '%d check couldn’t run and has no result yet.', '%d checks couldn’t run and have no result yet.', never, 'bettershield' ),
												never
										  )
										: null }
								</InfoTip>
							</div>
							{ /* How the score was reached: its two parts, and the cap. */ }
							{ split ? <p className="bs-ds-t12 bs-ds-r bs-ds-c2">{ split }</p> : null }
							<div className="bs-ds-hero__stack">
								{ reach.count > 0 ? <GoalLine reach={ reach } /> : null }
								{ /* Only where none of them has a fix that acts in place:
								     a finding with a Fix panel that changes the site was
								     called one that needs a manual fix (#3219). */ }
								{ reach.count > 0 && 0 === reach.oneClick && ! reach.serious.some( actsInPlace ) ? (
									<p className="bs-ds-hero__para">
										{ _n(
											'It needs a manual fix. It explains what could break before you change anything.',
											'These need a manual fix. Each one explains what could break before you change anything.',
											reach.count,
											'bettershield'
										) }
									</p>
								) : null }
							</div>
						</div>
					) : null }
				</div>
			</HeroCard>
			{ /* What ran, once there is a run: before the first audit the strip
			     stood empty under the card (#1326). */ }
			{ audited ? (
				<div className="bs-ds-hero__foot">
					<span className="bs-ds-hero__note">
						<Icon name="list-checks" size={ 14 } tone="3" />
						<span className="bs-ds-t12 bs-ds-r bs-ds-c2 bs-ds-nowrap">
							{ sprintf(
								/* translators: %d: how many checks ran. */
								_n( '%d check run.', '%d checks run.', ran, 'bettershield' ),
								ran
							) }
							{ missed > 0
								? ' ' +
								  sprintf(
										/* translators: %d: how many checks could not run. */
										_n( '%d couldn’t run this time.', '%d couldn’t run this time.', missed, 'bettershield' ),
										missed
								  )
								: null }
						</span>
						{ missed > 0 ? (
							<Button type="linksub" size="sm" onClick={ onUnknown }>
								{ _n( 'See Which One', 'See Which Ones', missed, 'bettershield' ) }
							</Button>
						) : null }
					</span>
					{ managed > 0 ? (
						<span className="bs-ds-hero__note">
							<Button type="linksub" size="sm" href={ findingsUrl( 'suppressed' ) }>
								{ sprintf(
									/* translators: %d: how many findings the owner said another plugin or the host takes care of. */
									_n( 'Includes %d item you manage yourself', 'Includes %d items you manage yourself', managed, 'bettershield' ),
									managed
								) }
							</Button>
						</span>
					) : null }
					{ notApplicable > 0 ? (
						<span className="bs-ds-hero__note">
							<Button type="linksub" size="sm" href={ findingsUrl( 'suppressed' ) }>
								{ sprintf(
									/* translators: %d: how many findings the owner marked not applicable, which the score leaves out. */
									_n( '%d item marked not applicable', '%d items marked not applicable', notApplicable, 'bettershield' ),
									notApplicable
								) }
							</Button>
						</span>
					) : null }
				</div>
			) : null }
		</div>
	);
}
