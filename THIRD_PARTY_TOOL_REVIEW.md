# Review of the five proposed OSINT tools

## Integration decision

All five projects can technically be called from Python code running on Railway, but none should be exposed as an unrestricted public Telegram lookup command. The requested commands are now integrated as an opt-in, private test mode. They are disabled by default and require a configured admin ID, a private chat, and an exact operator-supplied self-test allowlist. Each tool runs in a separate virtual environment; raw tool output is captured and filtered before anything is returned. These restrictions reduce exposure but are not proof that an identifier belongs to the operator.

The operator must add only usernames and email addresses they control to `OSINT_TEST_USERNAMES` and `OSINT_TEST_EMAILS`; an allowlist is configuration, not independent ownership verification. The safer public-launch state is to keep `ENABLE_EXPERIMENTAL_OSINT_TESTS` unset or set to `0`, and to remove the optional environments if they are not needed. `/peak` and its underlying module are unchanged. The existing `/username` remains a limited public-URL-presence check, and `/email` remains limited to public mail-DNS and Gravatar metadata; neither was expanded into account enumeration or breach lookup.

## Current test-only wrappers

The private commands are `/sherlock`, `/maigret`, `/holehe`, `/ghunt`, and `/h8mail`. They are absent from the public keyboard and global command suggestions. Every call requires test mode, an admin ID, a private chat, and an exact username/email on the matching self-test allowlist. The allowlist is operator-supplied and does not independently verify ownership.

Sherlock runs its standard site catalog and returns only positive HTTPS profile URLs. Maigret scans its top 500 ranked sites with concurrency capped at three, an eight-second per-site timeout, no recursive discovery, and no automatic database update; only claimed profile URLs are returned. Holehe uses its positive-only, no-password-recovery mode and returns service names, while its raw output is discarded. GHunt requires the operator's own `creds.m` file at `GHUNT_CREDS_FILE`; it reports only limited profile/service-presence indicators and deletes its JSON report. h8mail requires a protected config at `H8MAIL_CONFIG_PATH`; its adapter returns only allowlisted provider labels and counts, never passwords or result bodies. All five environments are installed separately so their dependency conflicts do not alter the bot's existing runtime.

## Tool-by-tool review

### Sherlock

Sherlock accepts a username and checks profile-related URLs across a large catalog of sites. Its site definitions can specify request methods, probe URLs, and response rules. The submitted handle is sent in requests to those third parties; catalog entries include sensitive-interest services, and results can be false positives or misses. A Telegram user cannot demonstrate that a searched username—or a returned match—belongs to them merely by submitting it. This makes a general-purpose `/sherlock` command unsuitable for the public bot. Keep use local and limited to a person's own accounts. [1] [2] [3] [4]

### Maigret

Maigret checks usernames across websites and can extract public profile fields. Its richer profile parsing and recursive discovery can expand one username search into additional identifiers and profile data. The project has no ownership check; its `--self-check` option concerns the site's database behavior, not proof that the requester owns a username. Cloud-hosted scans also depend on third-party sites that may block datacenter IPs. Do not add a public `/maigret` command. Any future self-check would need to disable recursion and profile expansion, use a small reviewed site allowlist, and enforce low concurrency and short deadlines. [5] [6] [7] [8] [9]

### Holehe

Holehe takes an email address and checks whether it is associated with accounts on other services using registration, login, or recovery flows. Its output may include account-existence signals and partially masked recovery details, and the checks are not necessarily visible to the account owner. The queried address is sent to external sites. This is account enumeration, not a suitable arbitrary-target bot command. Keep it out of the public bot; a self-check would require mailbox verification before any lookup and suppression of recovery-contact data. [10] [11] [12]

### GHunt

GHunt is an async Python framework for Google-related OSINT, not a Telegram bot. Depending on the module and identifier, it can return Google account/service details, Drive metadata, Calendar information, or BSSID-based location-related results. Its reusable session material includes cookies and tokens; upstream warns that a master token can grant Google-service access and should be treated like a password. Putting such credentials on a multi-user hosted bot would create unnecessary exposure. The private test wrapper accepts only an operator-provisioned `creds.m` path on a Railway Volume, never credentials through chat; this remains a test-only cloud-storage risk and must not be enabled on a public bot. [13] [14] [15] [16]

### h8mail

h8mail searches email-related information through supported breach/reconnaissance services and can also search local breach files. Depending on the provider and mode, results may include highly sensitive data such as cleartext passwords. It also supports URL parsing and related-identifier workflows that can widen the search. Do not expose it as a public bot command and do not upload breach corpora to Railway. A narrowly scoped self-check would still need verified mailbox ownership, a carefully reviewed provider, no cleartext-secret output, strict limits, and immediate deletion of results. [17] [18] [19]

## Railway and operational considerations

The install script pins every package and places it in a separate virtual environment; it is not invoked by the default Railway build. The Telegram layer keeps the commands disabled unless explicitly enabled, limits them to configured admins in private chats, and checks exact identifier allowlists. The runner serializes scans, applies per-tool deadlines, disables Maigret recursion, captures raw stdout/stderr, deletes tool output files, and sends only an allowlisted summary. It does not accept arbitrary URLs, batches, proxy settings, manifests, cookies, credential files, or local paths from chat. The bot does not relaunch failed scans; retry behavior inside each upstream package remains tool-specific. These controls still do not independently prove that an allowlisted username or email belongs to the operator, so the commands must remain disabled on any public bot. [20] [21] [22]

## References

[1]: https://github.com/sherlock-project/sherlock "Sherlock upstream repository"
[2]: https://sherlockproject.xyz/sites "Sherlock site catalog"
[3]: https://sherlockproject.xyz/usage "Sherlock usage documentation"
[4]: https://raw.githubusercontent.com/sherlock-project/sherlock/master/sherlock_project/sherlock.py "Sherlock request implementation"
[5]: https://github.com/soxoj/maigret "Maigret upstream repository"
[6]: https://maigret.readthedocs.io/en/latest/features.html "Maigret features"
[7]: https://maigret.readthedocs.io/en/latest/command-line-options.html "Maigret command-line options"
[8]: https://maigret.readthedocs.io/en/latest/settings.html "Maigret settings and stored session data"
[9]: https://maigret.readthedocs.io/en/latest/library-usage.html "Maigret library usage"
[10]: https://github.com/megadose/holehe "Holehe upstream repository"
[11]: https://raw.githubusercontent.com/megadose/holehe/master/holehe/core.py "Holehe core implementation"
[12]: https://raw.githubusercontent.com/megadose/holehe/master/holehe/modules/social_media/snapchat.py "Holehe service-module example"
[13]: https://github.com/mxrch/GHunt "GHunt upstream repository"
[14]: https://raw.githubusercontent.com/mxrch/GHunt/master/ghunt/objects/base.py "GHunt credential serialization"
[15]: https://raw.githubusercontent.com/mxrch/GHunt/master/ghunt/modules/login.py "GHunt login implementation"
[16]: https://raw.githubusercontent.com/mxrch/GHunt/master/ghunt/modules/geolocate.py "GHunt geolocation module"
[17]: https://github.com/khast3x/h8mail/blob/master/README.md "h8mail upstream README"
[18]: https://github.com/khast3x/h8mail/wiki/Using-APIs "h8mail API integration documentation"
[19]: https://github.com/khast3x/h8mail/wiki/Local-Search "h8mail local-search documentation"
[20]: https://docs.railway.com/services "Railway services"
[21]: https://docs.railway.com/variables "Railway variables"
[22]: https://docs.railway.com/volumes "Railway volumes"
