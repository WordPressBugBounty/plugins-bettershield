/**
 * A held row of links to a long screen's sections, sticky under the admin
 * bar (at the top on a phone, where the admin bar scrolls away).
 *
 * Buttons, not hash links, because the app treats links as navigation
 * between screens. A press scrolls to the section and moves focus to its
 * heading. The current section is the last one whose heading has passed a
 * line under the row, or the last one at the foot of the page.
 */

import './SectionNav.css';

import { useEffect, useRef, useState } from '@wordpress/element';

/**
 * Where the row's foot is once it is held: its sticky offset plus its own
 * height. Read from where it is now, a row still at rest lower on the page
 * would stop a press short (and the wrong link would be marked).
 */
function heldBottom( node ) {
	if ( ! node ) {
		return 0;
	}

	const offset = parseFloat( window.getComputedStyle( node ).top ) || 0;

	return offset + node.offsetHeight;
}

function reducedMotion() {
	return !! window.matchMedia && window.matchMedia( '(prefers-reduced-motion: reduce)' ).matches;
}

/**
 * @param {Object} props
 * @param {Array}  props.sections [{ id, label }]: the id of each section's heading, and its name here.
 * @param {string} props.label    What the row is, for a screen reader.
 */
export default function SectionNav( { sections, label } ) {
	const row = useRef( null );
	const [ current, setCurrent ] = useState( sections[ 0 ]?.id || '' );
	// The section a press is scrolling to, kept until the scroll settles.
	const pressed = useRef( null );
	const ids = sections.map( ( section ) => section.id ).join( ' ' );

	useEffect( () => {
		const read = () => {
			if ( pressed.current ) {
				setCurrent( pressed.current );
				return;
			}

			// Past where a press leaves a heading (16px under the row).
			const line = heldBottom( row.current ) + 24;
			const atFoot = window.innerHeight + window.scrollY >= document.documentElement.scrollHeight - 2;
			let found = sections[ 0 ]?.id || '';

			sections.forEach( ( section ) => {
				const heading = document.getElementById( section.id );

				if ( heading && heading.getBoundingClientRect().top <= line ) {
					found = section.id;
				}
			} );

			setCurrent( atFoot && sections.length ? sections[ sections.length - 1 ].id : found );
		};

		read();
		window.addEventListener( 'scroll', read, { passive: true } );
		window.addEventListener( 'resize', read );

		return () => {
			window.removeEventListener( 'scroll', read );
			window.removeEventListener( 'resize', read );
		};
		// The sections are read by their ids: a new array with the same ids is the same row.
		// eslint-disable-next-line react-hooks/exhaustive-deps
	}, [ ids ] );

	const go = ( id ) => {
		const heading = document.getElementById( id );

		if ( ! heading ) {
			return;
		}

		const top = heading.getBoundingClientRect().top + window.scrollY - heldBottom( row.current ) - 16;

		pressed.current = id;
		const settle = () => {
			pressed.current = null;
			window.removeEventListener( 'scrollend', settle );
		};
		window.addEventListener( 'scrollend', settle );
		// Browsers without scrollend, and a press that needs no scroll.
		window.setTimeout( settle, 1000 );

		window.scrollTo( { top: Math.max( 0, top ), behavior: reducedMotion() ? 'auto' : 'smooth' } );

		if ( ! heading.hasAttribute( 'tabindex' ) ) {
			heading.setAttribute( 'tabindex', '-1' );
		}

		heading.focus( { preventScroll: true } );
		setCurrent( id );
	};

	if ( sections.length < 2 ) {
		return null;
	}

	return (
		<nav className="bs-ds-sectionnav" aria-label={ label } ref={ row }>
			{ sections.map( ( section ) => (
				<button
					key={ section.id }
					type="button"
					className={ `bs-ds-sectionnav__link${ current === section.id ? ' is-current' : '' }` }
					aria-current={ current === section.id ? 'true' : undefined }
					onClick={ () => go( section.id ) }
				>
					{ section.label }
				</button>
			) ) }
		</nav>
	);
}
