<?php
/**
 * Fix for "Sign-in lockouts are not running" (#2205).
 *
 * Which of the four cases this site is in, read from what a real request
 * saw, and the settings that case asks about: the trusted proxies the owner
 * names, or Cloudflare where a connection from Cloudflare's own ranges was
 * seen. Nothing is inferred from a header or a private address, nothing is
 * filled in from one, and the save is login protection's own, with its
 * validation, record and password. Fixed is said only once a request made
 * under the new settings resolved a visitor.
 *
 * @package BetterShield
 */

declare( strict_types=1 );

namespace BetterShield\Fixes;

use BetterShield\Login\Protection;
use BetterShield\Support\Observed;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class ProxySetup {

	/**
	 * Which case an unresolved request was: a named proxy whose header names
	 * no usable visitor, headers no named proxy vouches for, a named proxy
	 * that sends none, or a private address nothing names. The first is
	 * asked before the second because its header is ignored too.
	 *
	 * @param array<string, bool> $observed What Observed::client_resolution() said.
	 */
	public static function reason( array $observed ): string {
		if ( ! empty( $observed['named_proxy_no_visitor'] ) ) {
			return 'proxy_names_no_visitor';
		}

		if ( ! empty( $observed['ignored_headers'] ) ) {
			return 'unnamed_proxy';
		}

		if ( ! empty( $observed['named_proxy'] ) ) {
			return 'proxy_sends_no_header';
		}

		return 'private_address';
	}

	/**
	 * Whether the record describes a site whose lockouts cannot tell its
	 * visitors apart: a request nothing could attribute, or one that came
	 * with forwarding headers nothing vouches for. The second resolves to the
	 * connecting address, so the lockout runs, but behind a public proxy
	 * nobody named that address is the proxy's, and one visitor's failures
	 * lock out everyone who shares it. The headers are only reported here,
	 * never acted on.
	 *
	 * @param array<string, bool> $observed What Observed::client_resolution() said.
	 */
	public static function open( array $observed ): bool {
		return empty( $observed['resolved'] ) || ! empty( $observed['ignored_headers'] );
	}

	/**
	 * What the panel shows. Never an address a header named.
	 *
	 * Beside the recorded state, how the request asking resolves right now:
	 * the owner's own visit is a live test, so a proxy just listed can be
	 * seen working at once rather than after the next recorded request
	 * (#3037). Where this visit came through a public proxy nobody listed,
	 * its connecting address is offered to be listed: the one address a
	 * proxy can't make up, shown only to the person whose visit it is, and
	 * never stored or filled in without them.
	 *
	 * @return array{observed: bool, current: bool, resolved: bool, reason: string, cloudflare_seen: bool, cloudflare: bool, trusted_proxies: string[], clearing: bool, live: array{resolved: bool, seen_as: string}, suggest: string}
	 */
	public static function state(): array {
		$observed = Observed::client_resolution();
		$settings = Protection::instance()->settings();
		$live     = Protection::instance()->resolution_report();
		$shared   = $live['confident'] && $live['ignored_headers'] && '' !== $live['connecting'] && \BetterShield\Support\ClientIp::METHOD_DIRECT === $live['method'];
		// Fixed means this visit came through a proxy the owner listed, or
		// Cloudflare: a direct visit is told apart from everyone without any
		// setting, so it proves nothing about the proxy.
		$through = $live['confident'] && ! $live['ignored_headers'] && \BetterShield\Support\ClientIp::METHOD_DIRECT !== $live['method'];

		return array(
			'observed'        => null !== $observed,
			// Made under the settings in force now, so its answer is about them.
			'current'         => null !== $observed && $observed['current'],
			'resolved'        => null !== $observed && ! self::open( $observed ),
			'reason'          => null === $observed || ! self::open( $observed ) ? '' : self::reason( $observed ),
			'cloudflare_seen' => null !== $observed && $observed['cloudflare_seen'],
			'cloudflare'      => (bool) $settings['cloudflare'],
			'trusted_proxies' => array_values( (array) $settings['trusted_proxies'] ),
			// This visit is told apart while the finding is still held open by
			// earlier ones: fixed where no setting here changed, it closes
			// once the dashboard's pages have gone on saying so (#3187).
			'clearing'        => null !== $observed && $observed['current'] && self::open( $observed ) && $live['confident'] && ! $live['ignored_headers'],
			// This visit: whether it was told apart from everyone else, and as
			// what, with the last part of the address hidden.
			'live'            => array(
				'resolved' => $through,
				'seen_as'  => $through && '' !== $live['seen_as'] ? (string) \BetterShield\Support\Ip::address_label( \BetterShield\Support\Ip::truncated_binary( $live['seen_as'] ) ) : '',
			),
			'suggest'         => $shared && $live['offerable'] && ! in_array( $live['connecting'], (array) $settings['trusted_proxies'], true ) ? $live['connecting'] : '',
		);
	}
}
