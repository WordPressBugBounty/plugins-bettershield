/**
 * Proving a passkey to this site: the base64url WebAuthn speaks, and the
 * confirmation an account gives with one of its own passkeys in place of a
 * password. Shared by the Passkeys card and both password dialogs.
 */

import apiFetch from '@wordpress/api-fetch';

/** Base64url is what WebAuthn speaks; ArrayBuffers are what it hands back. */
export function fromBase64Url( value ) {
	const raw = window.atob( value.replace( /-/g, '+' ).replace( /_/g, '/' ) );
	const bytes = new Uint8Array( raw.length );

	for ( let i = 0; i < raw.length; i++ ) {
		bytes[ i ] = raw.charCodeAt( i );
	}

	return bytes;
}

/** The reverse, for what the browser hands back. */
export function toBase64Url( buffer ) {
	const bytes = new Uint8Array( buffer );
	let binary = '';

	for ( let i = 0; i < bytes.length; i++ ) {
		binary += String.fromCharCode( bytes[ i ] );
	}

	return window.btoa( binary ).replace( /\+/g, '-' ).replace( /\//g, '_' ).replace( /=+$/, '' );
}

/**
 * Prove, with one of this account's own passkeys, that the person at this
 * session holds it: what an account gives before its passkeys change when it
 * has no password the site accepts and no second factor.
 */
export function confirmWithPasskey() {
	return apiFetch( { path: '/bettershield/v1/passkeys/confirm-options', method: 'POST' } ).then( ( options ) =>
		navigator.credentials
			.get( {
				publicKey: {
					challenge: fromBase64Url( options.challenge ),
					rpId: options.rpId,
					// This account's own and no other: the proof is that its
					// holder is here, not that somebody with a passkey is.
					allowCredentials: ( options.allow || [] ).map( ( id ) => ( { type: 'public-key', id: fromBase64Url( id ) } ) ),
					// It stands in for a password, so the person is asked for
					// and not only a touch.
					userVerification: 'required',
					timeout: 120000,
				},
			} )
			.then( ( credential ) =>
				apiFetch( {
					path: '/bettershield/v1/passkeys/confirm',
					method: 'POST',
					data: {
						handle: options.handle,
						id: credential.id,
						clientDataJSON: toBase64Url( credential.response.clientDataJSON ),
						authenticatorData: toBase64Url( credential.response.authenticatorData ),
						signature: toBase64Url( credential.response.signature ),
					},
				} )
			)
	);
}
