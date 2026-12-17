=== BetterShield – Security Audit, Hardening, 2FA, Passkeys & Activity Log ===
Contributors: wpdevteam
Tags: 2fa, passkeys, hardening, activity log, two factor authentication
Requires at least: 6.7
Tested up to: 7.2
Requires PHP: 8.0
Stable tag: 1.2.4
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Free WordPress security audit with 31 hardening fixes you can undo, 2FA, passkeys, login protection, an activity log and file integrity checks.

== Description ==

BetterShield is a WordPress security and hardening plugin that checks your site, explains what it found in plain language, and fixes what it can in one click once you say yes. Change your mind months later and you can still undo it.

It is made by WPDeveloper, whose WordPress products are used on more than 6 million sites. BetterShield has no firewall and no malware scanner, and it works alongside a plugin that does.

= What you get =

* **A security audit and hardening you can undo.** A *77-check audit* scores your site, and thirty-one one-click hardening fixes close the gaps.
* **Two-factor authentication and passkeys.** Any authenticator app plus ten backup codes, or a passkey (fingerprint, face or device PIN). Require either by role.
* **Login protection.** Limit login attempts, a hidden bot check on the sign-in, registration and comment forms, and a custom login URL.
* **An activity log and a file check.** Who did what and when, with a CSV export, and core and plugin files compared with WordPress.org's copies.
* **Ask your AI assistant what needs fixing.** Claude, ChatGPT, Cursor and others can read your site's security through the built-in MCP server, once you switch it on.
* **Outside connections.** Out of the box, the only outside services contacted are WordPress.org's own and, when checking our Pro plugins or Ultra, WPDeveloper's checksum servers. Usage sharing, vulnerability checks, the leaked-password check, your AI provider and BetterShield Hub stay off until you turn them on.
* **Skipped checks.** A file it never compared, or a check that couldn't run, is never reported as clean.
* **Performance.** The Overview shows the queries and milliseconds BetterShield added to real page views.
* **What's free.** The full audit, all 31 fixes with undo, 2FA, passkeys, the activity log, the file integrity check and alerts.

= Quick Setup =

A short Quick Setup Wizard opens once after activation. It offers **5 hardening fixes** that cannot lock anyone out, gives you a way back in (an emailed **single-use recovery link** plus printable recovery codes), and lets you choose which plugin handles which job if you run another security plugin.

Every step can be skipped, and run again from Settings > General.

= WordPress Security Audit: 77 checks, explained in plain language =

Seventy-seven read-only checks, including:

* Idle “Admin” accounts nobody has used in over six months
* User enumeration, XML-RPC, the file editor and the WordPress version on every page
* Missing security headers, an outdated PHP version and weak security keys
* Plugins closed on WordPress.org, or with no update for years
* Installer or database tools left in the web root after a migration
* A domain without SPF, DMARC or CAA records
* Core and plugin files that no longer match the official copies
* Plugins, themes and core with published vulnerabilities, once you turn on vulnerability checks

Each finding explains what it is, why it matters and what acting on it could break. Snooze a finding for 7 or 30 days.

= One-click hardening: 31 fixes, each with a permanent undo =

Each hardening fix shows what it changes and stays off until applied, except the cloud-metadata block. A fix that can't work here stays off and says why.

The thirty-one one-click fixes:

* **Sign-in:** custom sign-in address, app password block, leaked password check, short reset links and email change confirmation for admins and editors, sign-in page cache protection, sign everyone out on demand.
* **What your site reveals:** usernames, author addresses, the WordPress version, error messages, folder listings, the dashboard.
* **Files and uploads:** file editor lock, uploads code block, private file protection, admin-only script, file, SVG and code uploads, and admin-only plugin actions.
* **Roles and settings:** dashboard lock for customers and subscribers, subscriber role for new sign-ups, admin-only key settings.
* **HTTPS and headers:** HTTPS site address with a 5-minute way back, HTTPS redirect, strict HTTPS (HSTS), content security policy in test mode, cross-site data protection, browser security headers.
* **Requests and updates:** XML-RPC off or just pingbacks, refusing requests to cloud-metadata addresses, BetterShield's own auto-updates.

= Two-factor authentication (2FA) and passkeys =

Login security for yourself, the roles you choose or your WooCommerce customers:

* **Two-factor with any authenticator app** and ten single-use backup codes, never enforced until the app is proven to work.
* **Require two-factor by role**, with a 14-day grace period by default.
* **Passkeys:** sign in with a fingerprint, face or device PIN. Only the public half of the key is stored on your site.
* **Passkey-only, passwordless sign-in by role,** once a working recovery option is in place.

= Login security and brute force protection =

* **Limit login attempts:** by default, 5 failed sign-ins in 15 minutes lock that connection out for 15 minutes, doubling with each repeat within a day.
* **Change login URL:** move the login page off wp-login.php, hide login and /wp-admin/ from signed-out visitors.
* **A hidden bot check** on the login, registration, WooCommerce account and comment forms.
* **Limits on public forms:** comment bursts wait in moderation, and repeated password resets or sign-ups are paused.
* **Strong password rules**, an optional leaked-password check, an IP and username blocklist, and an allowlist that is never locked out.

= Lockout recovery =

You can get back in without FTP or a call to your host. The single-use recovery link pauses sign-in protections for one hour, and printed recovery codes are a second way in.

= Security activity log =

An audit log of sign-ins, account and role changes, password resets, and plugin, theme and core changes, with who and when. **Filter, search and export to CSV, with 30 days of history.** Each finished day is sealed, so an edit or deletion opens a high-severity finding.

= Incident response =

Related access and file changes are joined into one incident, flagging signs of account takeover. You review the response plan before anything changes, and BetterShield checks again afterward.

= Security alerts =

Get **a weekly summary, even on quiet weeks,** a security report on demand, and an email when something high or critical happens. Off until you turn them on. Alerts never carry an upgrade prompt.

= File integrity check against WordPress.org =

WordPress core and directory plugins are compared with WordPress.org's official copies, showing exactly which lines changed. One click restores the official file and keeps the replaced one. Your theme, drop-ins, wp-config.php, .htaccess and other unpublished code are watched for changes.

= AI explanations and AI assistants (MCP) =

* With an AI provider connected under Settings > Connectors (WordPress 7.0 or newer), get any finding explained in plain language, up to 20 an hour for each account, or ask Explain My Audit for a summary.
* The MCP server lets assistants read your site's security through twenty-eight bounded, read-only abilities. It is off until you turn it on under **Agents > Connect.**
* A second switch, off by default, lets an assistant apply and undo fixes and put a changed file back. Undoing, restoring and anything with no undo wait for your approval, and every change is logged.
* **Never possible through a connection:** creating accounts or credentials, changing recovery, two-factor or alert settings, lifting lockouts, or deleting log rows.

= Switching from another security plugin =

BetterShield can bring over your old plugin's settings, with a preview first and an undo.

= For agencies: BetterShield Hub, WP-CLI and multisite =

An optional dashboard for people who look after more than one site. Connect sites from BetterShield Hub to see every score and finding, apply or undo hardening across sites, with sign-in changes and undos waiting for your agreement, get downtime and grade-drop alerts, and invite your team.

* WP-CLI commands for audits, findings, hardening, activity, recovery, file checks, settings, alerts, lockouts, blocklist, reports and accounts
* Settings export and import, with preview and undo
* Multisite: every site's score in one table, and two-factor and passkey rules set once for the network

= BetterShield Ultra =

BetterShield Ultra gives you full control of your site’s security. It needs this plugin active and adds:

* Two-factor setup at sign-in for the roles you choose, plus trusted devices
* Passkey reminders by role and a date for passkey-only sign-in
* A sign-in report by role, and your branding on the two-factor screens
* Alerts in Slack, Microsoft Teams, Google Chat, Discord, a JSON webhook or syslog; on WordPress 7.0 or newer, incidents in PagerDuty or Opsgenie and events in Splunk, Datadog or Elastic
* Scheduled client reports
* Temporary access that ends on its own
* Hourly check of key site files
* Cloudflare controls (WordPress 7.0 or newer, with a Cloudflare token)
* No hourly limit on explanations
* 90 days of activity history, up from 30

Plans and prices: https://bettershield.ai/ultra/

== Installation ==

1. In your dashboard, go to Plugins > Add Plugin, search for "BetterShield", then install and activate it. Or upload the folder to `/wp-content/plugins/bettershield`.
2. On activation, a read-only security audit runs and your recovery link is emailed to the site's admin address. If you pressed Activate on the Plugins screen, the Quick Setup opens.
3. Open **BetterShield** in the admin menu to see your score and findings.

Apart from refusing requests to cloud-metadata addresses, no hardening fix, required two-factor or passkey-only sign-in is switched on **until you choose it.** A few protections start at activation, and each can be switched off:

* Refusing other plugins’ requests to cloud-metadata addresses
* Login attempt limits
* A hidden bot check on the login, registration, WooCommerce account and comment forms
* Limits on the comment, password reset and sign-up forms
* Minimum password lengths

== Who makes BetterShield ==

BetterShield is made by [WPDeveloper](https://wpdeveloper.com/). For help, use the support forum here on WordPress.org or https://bettershield.ai/support/. If it has been useful, a review here helps other site owners find it. Translations are welcome at https://translate.wordpress.org/projects/wp-plugins/bettershield/.

== Screenshots ==

1. The Overview after the first audit: your score, the three fixes worth doing first, and what changed since your last visit.
2. Findings: every check with its severity, why it matters, what fixing it could break, and a fix or a reason to mark it not applicable.
3. One-click hardening: each fix previews what it will change, and every applied fix has an undo that never expires.
4. Login protection: attempt limits and lockouts, how the site sees a connection, and the addresses always allowed or never allowed.
5. The activity log: who did what and when, with filters, search and a CSV export.
6. File integrity: files compared with the copies WordPress.org publishes, the difference shown, and one click to put the official file back.
7. Quick Setup: five hardening fixes that cannot lock anyone out, and your recovery link.
8. Two-factor setup: any authenticator app, ten backup codes, and nothing enforced until the app is proven to work.
9. Passkey sign-in: a fingerprint, face or device PIN instead of a password.

== Frequently Asked Questions ==

= Is BetterShield free? =

Yes. The audit, every plain-language explanation, all 31 fixes and their undo, two-factor authentication, passkeys, login protection, the recovery link, the activity log, incident response, the file check and the MCP server are free. BetterShield Ultra, for agencies, adds extras such as two-factor setup at sign-in for the roles you choose, a scheduled client report and longer history: https://bettershield.ai/ultra/

= Does BetterShield include a firewall or malware scanner? =

No. BetterShield does not include a firewall and does not scan for or remove malware. It audits your configuration, hardens it with fixes you can undo, secures logins, logs activity, groups suspicious changes into incidents, compares WordPress core and directory plugins with the official WordPress.org copies, and watches your theme and the files nobody publishes for changes. On a WooCommerce store it also looks for scripts that do what card-stealing code does, such as hiding where they send data, and names where each one is. It never says a site is clean.

= Will the fixes break my site? =

Every fix can show you what it will change before you apply it, and each can be undone at any time. Where an undo cannot reach everything, the fix says so first: people signed out by a key change stay signed out, and browsers that already saw the HSTS header keep insisting on HTTPS until it expires.

= What happens if I lock myself out? =

Open your latest recovery link and press its one button. BetterShield's sign-in protections pause for one hour and your settings stay as they are.

You can generate a fresh link from Protection > Recovery at any time, which stops the old one working. Using a link issues the next one straight away, on the page and by email.

A link you never use stops working after 90 days, and BetterShield warns you in the last two weeks. Printed recovery codes are a second way back in.

= Can two-factor authentication lock my users out? =

Not by setting it up. Nothing is enforced until the app is proven to work and the backup codes are saved. Required two-factor comes with a grace period (14 days by default), with an email to the account three days before it ends.

If someone loses their phone, a backup code signs them in, and an administrator can turn two-factor off for them. If you are the only administrator and have lost both, use your recovery link: while safe mode is on, your password turns two-factor off under Protection > Two-factor, and the account is emailed about it.

= Which authenticator apps work? =

Any authenticator app that generates time-based one-time codes: Google Authenticator, Microsoft Authenticator, Authy, 1Password and the like. Setup also gives you ten single-use backup codes, and nothing is enforced until the app is proven to work.

= What is a passkey? =

A passkey is a sign-in credential kept on your phone, laptop or password manager and unlocked with a fingerprint, your face or the device PIN, using the WebAuthn standard. There is no password to phish. BetterShield stores only the public half of the key.

Anyone in the roles you choose, and your WooCommerce customers, can add one, and you can require passkey-only sign-in for a role once a working recovery option is in place.

= Will it slow down my site? =

The Overview measures it and shows the number for your own site, once it has seen enough page views.

For visitors, BetterShield runs the fixes you turned on, its login protection on sign-in, the limits on the comment, reset and sign-up forms, the opt-in missing-page limit, and a hidden bot check on the sign-in, registration and comment forms.

Audits, file checks and emails never run inside a visitor's page view. On the WooCommerce cart and checkout, BetterShield adds no bot check, skips its sampling, checks and housekeeping, and only records security events.

= Does it send my data anywhere? =

Out of the box, BetterShield contacts WordPress.org to check your files and plugins, and WPDeveloper's checksum servers (checksums.wpdeveloper.com and bettershield.ai) if you run our Pro plugins or Ultra. Those requests carry version numbers and plugin slugs, never your site address, email or username. Everything else stays off until you turn it on: usage sharing (the first Quick Setup step), vulnerability checks, the leaked-password check, your own AI provider and BetterShield Hub. External services below lists exactly what each one sends.

= What does BetterShield keep about people? =

Everything is stored on your own server, unless you connect BetterShield Hub (see External services). The main records:

* **Activity log:** what happened and who did it, with IP addresses truncated to a network before storage. Rows are removed after thirty days.
* **Sign-in attempts:** the username tried, the outcome, the truncated network and a keyed digest of the IP address, used for lockout decisions and pruned aggressively.
* **Passkeys:** the device name you gave, when it was added and when it was last used. Only the public half of the key is stored.
* **Account records:** two-factor setup, backup codes, password-policy status, two-factor deadlines and last sign-in.

Tools > Export Personal Data and Tools > Erase Personal Data both support BetterShield. A few security records are kept on purpose, and the erasure result says so: the date the account last signed in, lockout records, incident evidence and assistant activity.

Tools > Site Health > Info lists every record, how long it is kept, and what erasure does to it.

= Can I use BetterShield alongside another security plugin? =

Yes, with care. If another security plugin is active, Quick Setup asks which plugin should keep each shared job, such as login limits, so they don't both do it. On the Hardening screen, a fix the other plugin already covers says so.

It does not catch every overlap, so check the other plugin's settings too, and avoid turning on login or two-factor features in both.

= How do I switch from another security plugin? =

Install BetterShield and let the first audit run; the audit itself changes nothing. Settings > General can then bring over your old plugin's protections, and its sign-in attempt limits once it stops limiting sign-ins (several popular security plugins are supported).

You see a preview first, it lists what it could not carry and why, the other plugin is only read, and you can undo the import. Apply any other fixes you want one at a time and switch the old plugin's features off as you go.

= Can my server’s firewall block the networks BetterShield locks out? =

Yes, on a server that runs Fail2Ban. Turn on “Send lockouts to the server’s firewall” under Protection > Login & Access, or a host can turn it on for every site with the `bettershield_host_ban_line` filter.

Each lockout then writes one line to the server’s auth log naming the network (IPv4 /24, IPv6 /64), never an address or a username. A sample filter and jail ship in the plugin’s `fail2ban` folder. A network that holds an address on your allowed list writes no line.

= Does BetterShield detect vulnerable plugins? =

Yes, when you turn on vulnerability checks in Settings. BetterShield compares what you have installed with published advisories from BetterShield Hub. Where the Hub's data comes from Patchstack, the result says so. The Hub answers from its own copy of that data, so nothing is sent to Patchstack.

You don't need a Hub account or an Ultra license. The result shows its age, and if a refresh fails you keep the previous result with a warning.

BetterShield also flags plugins the WordPress.org directory has closed or that have had no update for years, and its file check shows any core or directory plugin file that no longer matches the official copy.

= Is the activity log tamper-proof? =

No, and it does not claim to be. It is tamper-evident: each finished day is sealed and chained to the day before. If a sealed day is later edited or deleted, the next daily check opens a high-severity finding.

= Does it work with WooCommerce? =

Yes. Customers can set up two-factor, add passkeys and see where they are signed in from a Sign-in security tab on My Account. BetterShield adds nothing to the cart or checkout pages.

= Does it work on multisite? =

Yes. Each site keeps its own findings, settings and fixes, and locks out an address on its own sign-in page, so one site can't lock a shared connection out of the whole network. Where BetterShield also runs on the main site, repeated wrong passwords for one account are slowed on every site that limits them, so moving to another site doesn't start the count again. The network admin gets every site's score and open findings in one table, 200 sites at a time, two-factor and passkey rules set once as a floor under every site, and a recovery link for the network.

= Do I need BetterShield Hub? =

No. It is optional, and everything in the plugin works without it. The hub is for people who look after several sites and want their scores, findings and fixes in one place.

You connect each site from its own BetterShield Hub screen and approve it on that site. To end the connection, press Disconnect on the site: removing a site inside the hub does not end it.

= What can BetterShield Hub see and change? =

What you allow when you connect. Read-only lets it see the score, findings and a few security views, such as administrators by display name and role. Read-and-fix also lets it apply fixes that can be undone, and those take effect at once.

Changes to how people sign in, fixes that cannot be fully undone, and undoing a fix, which takes a protection off, show the site's own plan first and wait for a person to agree each time.

Connecting switches on the plugin's reading, changing and assistant connection settings if they are off. On the consent page, "Allow it to change this site" starts unticked; tick it only if you want the hub to apply fixes. Every change the hub makes is recorded in the site's activity log.

The hub reads the site every few hours; if you also turn on the Hub link under BetterShield Hub, or tick it on the consent page, the site sends its security events and a heartbeat to the hub as they happen, so its alerts arrive in seconds. Turning the link off deletes the key it signs with.

= Can an AI assistant change my site? =

Only if you let it. The MCP connection is off until you turn it on under Agents > Connect, and reading and changing are separate switches. With only reading on, an assistant can look and change nothing. With changing on, it can apply fixes.

Undoing a fix, putting a changed file back, updating a plugin, moving files into quarantine and changing an account wait for you to agree to the plan it shows you. Every change is recorded in the activity log, and every one that can be undone has an undo.

A connection can be issued read-only whatever the switches say. Creating accounts or credentials, changing your recovery options, two-factor or alert settings, lifting lockouts and deleting log rows are never possible through a connection. Agents > Agent surface shows which abilities on your site, from any plugin, can make changes.

= What happens if I delete the plugin? =

Its records stay by default, including the activity log, findings and undo history, so reinstalling picks up where you left off. Fixes it applied, including .htaccess rules, stay applied too, so undo anything you do not want to keep before you delete.

Under Settings > General, "When BetterShield is deleted" can instead remove this plugin's records, which also takes its server rules back off.

Copies of files it replaced are kept in `wp-content/uploads/bettershield-quarantine/`, because the version that was there may be exactly what somebody put on your site, and BetterShield leaves that decision to you. Remove them one at a time from Activity > File Changes before you delete the plugin, or delete the folder yourself afterward.

A third setting does both for you: it packages the copies into one zip file inside `wp-content/uploads/bettershield-quarantine/` (in its `handback` folder), takes the copies away only once that archive has been written, and then removes this plugin's records as above.

The zip gets a random name and nothing links to it, so collect it over SFTP or from your host's file manager, and move it out if your server ignores .htaccess rules.

= How do I get support? =

Post on the support forum here on WordPress.org, or go to https://bettershield.ai/support/, which also has a section for anyone locked out. If you think you have found a security problem in BetterShield itself, send it through that page rather than the public forum.

= Can other plugins add confirmed actions for an assistant? =

Compatible plugins can register confirmed actions through the native WordPress Abilities API. The same permission checks, write opt-in, rate limits, target-bound plans and single-use confirmations apply when those abilities are carried over MCP.

== External services ==

BetterShield contacts nine outside addresses. It contacts four addresses operated by WordPress.org to verify and restore official files, and two run by WPDeveloper to check its own paid plugins. It contacts your own AI provider only if you have connected one; Pwned Passwords and usage reporting each require opt-in.

**api.wordpress.org**: the published checksums for your WordPress version, when the file check runs on its schedule or when you start one; the request carries your WordPress version and language.

Once a day it also asks whether the directory still lists a few of the plugins you installed from it; that request carries the plugin's slug only. Installs and updates started from BetterShield go through WordPress's installer, from here and downloads.wordpress.org.

**downloads.wordpress.org**: checksums for a directory plugin at your version, during that check and whenever a plugin is installed or updated, including automatic updates, and once per version your directory theme's package.

**checksums.wpdeveloper.com** and **bettershield.ai**: WPDeveloper's checksum servers, asked only about its own Pro plugins and Ultra, during the file check and when one is installed or updated; bettershield.ai only for Ultra, if the first has no record. Each request carries a slug and version; the server sees the IP address. It can be turned off. Terms: https://wpdeveloper.com/terms-and-conditions, privacy: https://wpdeveloper.com/privacy-policy; for bettershield.ai, terms: https://bettershield.ai/terms, privacy: https://bettershield.ai/privacy

**core.svn.wordpress.org** and **plugins.svn.wordpress.org**: the official copy of one file, fetched when you press Restore on a changed file or open its difference. The request carries the version and the file's path, and the copy is checked against the published checksum before anything is written.

**api.pwnedpasswords.com**: the Pwned Passwords service by Have I Been Pwned, only if you switch on “Leaked password check”, and only when someone signed in to your site sets or changes a password.

The password is hashed on your server and only the first five characters of the hash are sent; the comparison happens on your server. No password, account name, email, site address or identifier is sent. Documentation: https://haveibeenpwned.com/API/v3#PwnedPasswords, terms of use: https://haveibeenpwned.com/TermsOfUse, privacy policy: https://haveibeenpwned.com/Privacy

**send.wpinsight.com**: WPDeveloper's usage service, only if you choose to share usage data (Allow & Continue on the first Quick Setup step; Skip sends nothing).

At most once a day, and once when you deactivate BetterShield, it sends your site address and title, administrator email, WordPress, PHP and web server versions, language settings, whether the site is multisite, the installed and active plugins, your theme and its version, BetterShield's version and folder name, and the report reference.

If you choose to answer the question its Deactivate link asks, the report sent on deactivation also carries your reason and the few words you typed. It sends nothing else about your visitors, users, sign-ins or findings.

Turn it off under Settings > General. Terms and conditions: https://wpdeveloper.com/terms-and-conditions, privacy policy: https://wpdeveloper.com/privacy-policy

**BetterShield Hub** (hub.bettershield.ai, or the address a developer sets in wp-config.php), only if you connect the site and approve it on this site's own consent page. Pressing Connect sends your browser to the hub with this site's address, a return address, the access you chose and a single-use ticket.

Once connected, it reads the score, findings, tools and the activity log, which names the account behind each change and its truncated networks, and checks the front page every few minutes.

With the Hub link on, this site sends it security events every five minutes, accounts as digests and networks truncated, and a heartbeat of versions, digests and, when it changes, the list of installed plugins and themes, signed with a key kept here.

Turning the link off stops it; Disconnect ends both. Terms of service: https://bettershield.ai/terms, privacy policy: https://bettershield.ai/privacy

**Your own AI provider**, only if you have connected one to WordPress and only when you ask for an explanation: of one finding, of your open findings with Explain My Audit, or of an incident.

WordPress sends the request through your connector under Settings > Connectors; BetterShield never asks for, stores or sends the key, though Agents > Agent surface shows administrators its last four characters.

For one finding it sends that finding's title, severity, description and recorded evidence. Explain my audit sends the titles, severities and recorded evidence of up to twelve open findings in one request. An incident's explanation sends what was recorded about it, with accounts and files named only as placeholders such as "account-1".

Web and email addresses are stripped, and file contents, usernames, keys and your site's address are never sent.

None of the WordPress.org requests carries anything about your site: no site address, email, username, keys, file contents or identifier. The exception is WordPress's own installer, which names your site address in its user agent, as every WordPress update does.

These requests happen on a schedule, when you press a button, or when a plugin is installed or updated, never while a visitor loads a page. If a service cannot be reached, the check says it could not run.

The four WordPress.org addresses are provided by the WordPress Foundation. Privacy policy: https://wordpress.org/about/privacy/, cookie policy: https://wordpress.org/about/privacy/cookies/

**Published vulnerability advisories** (hub.bettershield.ai), only with vulnerability checks on under Settings: the slugs and versions of WordPress, plugins (must-use ones included) and themes, when enabled, daily, on request and after updates or removals. Nothing else; the server sees the connection's IP address. [Terms](https://bettershield.ai/terms/) · [Privacy](https://bettershield.ai/privacy/).

== What it keeps about people ==

Everything BetterShield keeps about a person is stored on your own server, with IP addresses truncated to a network first. If you connect BetterShield Hub, some of it leaves as described above. The FAQ describes each record, and Tools > Site Health > Info lists every record, why it is kept and for how long.

== Source code ==

Everything that runs is readable in the plugin folder. The PHP in `src/` is not generated, compiled or minified. The admin interface is compiled into `assets/build/` from the sources in `assets/js/` and `assets/css/`, which ship next to it. To rebuild, run `npm install` and then `npm run build`, which uses @wordpress/scripts from the included `package.json`.

== Changelog ==

= 1.2.4 - 17/12/2026 =

- Added: Hardening | Author address privacy keeps login names out of author page addresses, off until you turn it on
- Improved: File Integrity | Accept all handles long lists with counts, other firewalls' files count as known, and sitemaps are skipped only when fully checked
- Improved: Email Alerts | One email per new vulnerability, no repeat for a critical finding emailed in the last two weeks, and add-ons can join the weekly summary
- Improved: White Label | Your label now appears on every line of the plugin's screens, including File Changes notes and alert areas
- Fixed: Recovery | A recovery link or code used during a running pause joins it, and its emails say how much time is left
- Fixed: Login Protection | Sign-in limits brought over from another security plugin never loosen the ones this site already uses
- Fixed: Audit | A scheduled or WP-CLI audit that can't reach the site no longer reports an old web server reading
- Fixed: Activity | A deleted account leaves the suspensions list, and a deleted quarantine copy says the live file stays

= 1.2.3 - 14/12/2026 =

- Added: AI Agents | Assistants can apply the remaining one-press fixes, restore or quarantine files in bulk, and tighten sign-in and alert settings, with your confirmation
- Improved: Email Alerts | Instant alerts, the weekly summary and account emails say what happened and what to do next, and names stay on one line
- Improved: Findings | Not applicable marks cover only what they marked, across every file, account and site, and a finding that gets worse says so
- Improved: File Integrity | Rewritten sitemaps stop repeating while a sitemap carrying other markup is still reported, and same-hour core updates check correctly
- Improved: Hardening | Admin-only plugin actions can cover abilities added later in place, and folder listing protection guards new folders
- Improved: Settings migration | A reconfigured setting lists what differs, on the Settings screen and in WP-CLI
- Improved: Quarantine | Where your server can't block the quarantine folder, moving unused plugins there warns you first

= 1.2.2 - 10/12/2026 =

- Added: File Integrity | Turn off checksum lookups for WPDeveloper's paid plugins, and trusting a version also covers files it adds or lacks
- Improved: White Label | Your label now appears on Settings and the Hub card, and finding titles no longer name the plugin
- Improved: AI Agents | Each file change carries its grade, and an ability with an optional field no longer fills the log with warnings
- Improved: Dashboard | Every button shows a turning ring while its action runs
- Fixed: Two-Factor | When an add-on's rule keeps two-factor on, no turn-off is offered and the message says where the rule is
- Fixed: Multisite | Removing someone from one site no longer deletes their passkeys and password hold on every site
- Fixed: Hardening | Settings copies keep Admin-only plugin actions while it covers every open ability

= 1.2.1 - 08/12/2026 =

- Added: Passkeys | Adding a passkey goes straight to your device's fingerprint, face or screen lock, with a security key one click away
- Added: Sign-in Address | A network can set one sign-in address that every site without its own follows
- Added: File Integrity | Accept every change in a group from its heading, and each finding shows plain file evidence
- Improved: Recovery | Safe mode keeps key protections on and states its real length, and printed recovery codes are clearer to use
- Fixed: Login & Access | Unlock links work in sign-in forms on other pages, and a cart or checkout lockout points to the sign-in page
- Fixed: Two-Factor | People the site requires two-factor of are no longer offered a turn-off that is then refused
- Fixed: Settings migration | The notice says when taking over would loosen sign-in limits, and the stricter numbers are kept
- Fixed: Hardening | Items your host handles are credited to it, and a refused change is explained in its own row
- Fixed: Overview | Protection counts and a paused file scan show the same state on every screen
- Fixed: AI Agents | Refused connections are named in plain words, and every refused switch is logged
- Fixed: Uninstall | Removing the plugin puts back each protection it changed

= 1.2.0 - 06/12/2026 =

- Improved: Recovery | Email a new recovery link from the Recovery tab, and a network's link is made without a dashboard visit
- Improved: Settings migration | Each plugin's notice names what doesn't come over, and people are told what happened to their two-factor or passkey
- Improved: Login & Access | Section links at the top, and the sign-in attempts lists fold away with a link to Site Activity
- Fixed: Sign-in Address | A custom sign-in address that stops opening is flagged as High right away, and it keeps working in Safe Mode
- Fixed: Security Audit | The proxy and PHP version answers catch up after a fix at your host, with no dashboard visit needed
- Fixed: File Integrity | Differences only in translation, text or image files are graded Low, and rows say which download they were checked against
- Fixed: BetterShield Hub | A view-only connection keeps assistant fixes off, and vulnerability checks show when this site last checked

= 1.1.17 - 02/12/2026 =

- Added: Activity | Site activity has a new layout with a severity column, filter chips and who made each entry, and shows whose access a role change moved
- Added: Login Protection | On a network, repeated wrong passwords for one account are slowed on every site, and a shared proxy can be listed in one step
- Improved: Hardening | Username privacy keeps the sign-in form private when another plugin is credited, and a host's XML-RPC block keeps its credit after an undo
- Improved: File Integrity | Each file change records what it came with, so reports can tell routine updates from unexplained changes
- Fixed: Recovery | Safe mode relaxes two-factor only for the browser that recovered, and sign-in limits stay in place while it runs
- Fixed: Sign-in Address | The hidden sign-in page is never cached, and the address can't be turned on where your host won't open it
- Fixed: Dashboard | Screens load on hosts where /wp-json/ doesn't reach WordPress, and security.txt says when visitors can't reach it
- Fixed: Two-Factor | The setup QR code shows wherever the plugin's scripts are served from
- Fixed: Settings migration | Other security plugins are named by their short name, and one that runs your backups is no longer suggested for removal

= 1.1.16 - 30/11/2026 =

- Added: Recovery | A network gets its own recovery link on activation, the “was used” email says where from, and an expired link says so
- Added: Login Protection | A Cloudflare switch on Login & Access, and the two-limits finding stays open while another plugin also limits sign-ins
- Improved: Security Audit | Leftover database tools and installers are found under any file name, without ever being opened in a browser
- Fixed: File Integrity | A backup plugin's own guard files and themes rewritten by a pre-release core update no longer raise Critical rows
- Fixed: Agents | Connecting works on hosts that strip the address's query, and an AI route that couldn't be checked no longer counts as open
- Fixed: Settings migration | The Overview no longer offers to move a job you just chose to keep in your other security plugin
- Fixed: Screens | Ready for WordPress 7.2: checkboxes and fields keep their look, and its own sign-in address is named as WordPress's

= 1.1.15 - 29/11/2026 =

- Added: Backups | The backup check reads when your backup plugin last finished a backup, and says when the last one failed
- Improved: Hardening | A shorter screen: optional boxes fold away, help links sit beside each title, and section links stay in reach
- Improved: Activity | Repeated rows from one file check, or failed sign-ins from one network, are grouped into one entry you can open
- Improved: Page not found | Closed author sitemaps, the hidden sign-in page and the decoy page now use your theme's own Page not found page
- Fixed: Safe mode | A site's safe mode no longer lifts network administrators' sign-in protections, and removing a protection still asks for the password
- Fixed: Settings migration | Moving from another security plugin keeps the stricter sign-in limits, warns what gets looser, and says "migrated" only when true
- Fixed: Two-Factor | Backup codes used after moving from another plugin stay used, and only accounts that plugin asked for a code are moved
- Fixed: Alerts | A plugin that removes and restores a role's permission on every page no longer sends High alerts or reruns the audit
- Fixed: Sessions | Saving an account whose roles end up unchanged, as on forum sites, no longer signs that account out

= 1.1.14 - 26/11/2026 =

- Added: Two-Factor | Require two-factor for specific people, or leave people out, not only whole roles
- Added: Passkeys | Hold specific people to passkey-only sign-in, or leave them out, alongside whole roles
- Added: Settings migration | Move sign-in jobs over from another security plugin at any time, with a warning before accounts are left on password only
- Improved: Dashboard privacy | Signed-out visitors to the dashboard now see your site's own "Page not found" page
- Improved: Login & Access | The overview names its sign-in protections and shows how many accounts use two-factor

[See changelog for all versions](https://bettershield.ai/changelog/).

== Upgrade Notice ==

= 1.2.4 =

A new Author address privacy setting keeps login names out of author page addresses. Alerts send fewer repeat emails, and recovery during a pause is more reliable. Using BetterShield Ultra? Update it to 1.1.6 too. Recommended for all sites.

= 1.2.3 =

Assistants you connect can now restore files in bulk and tighten sign-in and alert settings, with your confirmation. Alert emails are clearer, and findings say when they get worse. Using BetterShield Ultra? Update it to 1.1.5 too. Recommended for all sites.

= 1.2.2 =

You can now turn off checksum lookups for WPDeveloper's paid plugins, and trusting a plugin's version covers every file it changed. Using BetterShield Ultra? Update it to 1.1.4 too. Recommended for all sites.

= 1.2.1 =

Adding a passkey now goes straight to your device's own prompt, and a network can set one sign-in address for every site. Using BetterShield Ultra? Update it to 1.1.3 too. Recommended for all sites.

= 1.2.0 =

Recovery links can now be emailed from the Recovery tab, and a sign-in address that stops opening is flagged right away. Using BetterShield Ultra? Update it to 1.1.3 too. Recommended for all sites.

= 1.1.17 =

Site activity has a new layout, and on a network repeated wrong passwords for one account are slowed on every site. Using BetterShield Ultra? Update it to 1.1.2 too. Recommended for all sites.

= 1.1.16 =

Networks now get a recovery link of their own, and leftover database tools are found under any file name. Using BetterShield Ultra? Update it to 1.1.1 too. Recommended for all sites.

= 1.1.15 =

Safe mode now stays within the site it was raised for, and moving from another security plugin keeps the stricter sign-in limits. Using BetterShield Ultra? Update it to 1.1.1 too. Recommended for all sites.

= 1.1.14 =

Two-factor and passkey requirements can now name specific people. Moving sign-in jobs from another security plugin now warns before accounts are left on password only. Using BetterShield Ultra? Update it to 1.1.0 too. Recommended for all sites.

= 1.1.13 =

Cloudflare sites whose host passes on visitor addresses no longer see a false warning, and two-factor rules from another plugin apply once it is deactivated. Recommended for all sites.

= 1.1.12 =

Recovery links now work only once, cache plugins' own files are no longer flagged critical, and two-factor in use shows on its screen and the Users screen. Recommended for all sites.

= 1.1.11 =

Two-factor sign-in now works smoothly beside other sign-in plugins, and the weekly summary names the updates waiting on your site. Using BetterShield Ultra? Update it to 1.0.12 too. Recommended for all sites.

= 1.1.10 =

Two-factor and passkey sign-in now work beside other sign-in plugins, and the audit says when PHP is missing a security fix. Using BetterShield Ultra? Update it to 1.0.11 too. Recommended for all sites.

= 1.1.9 =

Sessions that open without the sign-in form are now recorded, Apply Fix shows only when an update can install, and Login & Access checks each number as you type. Using BetterShield Ultra? Update it to 1.0.10 too. Recommended for all sites.

= 1.1.8 =

Scripts on a store that may be reading card details are now named, and planned maintenance can be booked ahead. Using BetterShield Ultra? Update it to 1.0.9 too. Recommended for all sites.

= 1.1.7 =

Mark a job you manage yourself, a sign-in security page for members, and more choices for the custom sign-in address. Using BetterShield Ultra? Update it to 1.0.8 too. Recommended for all sites.

= 1.1.6 =

The Quick Setup and the Overview now show the same score, authenticator apps can come over from another two-factor plugin, and fewer false file alerts. Using BetterShield Ultra? Update it to 1.0.7 too. Recommended for all sites.

= 1.1.5 =

Email alerts now start off on new installs while your site keeps its own settings. Also a score after Quick Setup that matches its preview, more accurate vulnerability findings and fewer false file alerts for paid plugins. Using BetterShield Ultra? Update it to 1.0.6 first. Recommended for all sites.

= 1.1.4 =

Per-recipient email alerts in each reader's language, a recent sign-in attempts card, more one-press fixes and a score that updates on its own. Using BetterShield Ultra? Update it to 1.0.5 first. Recommended for all sites.

= 1.1.3 =

A new security score in two parts, a shorter Quick Setup with a BetterShield Hub step, one-click fixes on many more findings and plainer wording throughout. Your score changes on upgrade. Using BetterShield Ultra? Update it to 1.0.4 first. Recommended for all sites.

= 1.1.2 =

Optional vulnerability intelligence from BetterShield Hub, a Quick Setup that finishes on its own steps, bulk actions for file changes, plainer wording and fixes to sign-in protection, hardening undo and file integrity. Using BetterShield Ultra? Update it to 1.0.3 first. Recommended for all sites.

= 1.1.1 =

A redesigned dashboard, a pingbacks-only XML-RPC option, WP-CLI lockout commands and fixes to application passwords, two-factor, passkeys and lockdown. Using BetterShield Ultra? Update it to 1.0.2 first. Recommended for all sites.

= 1.1.0 =

This update adds a built-in MCP server for AI assistants, the optional BetterShield Hub, protection for the comment, password reset and sign-up forms, more audit checks, snoozable findings and a sixteenth one-click fix. Recommended for all sites.
