# Railway setup guide: five private OSINT test commands

This guide configures the current private-test integration for Sherlock, Maigret, Holehe, GHunt, and h8mail. Use a **separate Railway service and a separate Telegram bot token** for testing. Do not enable these commands on the public bot.

## 1. Create a private test bot and deploy the project

Create a test bot with BotFather and keep its token private. Deploy this project to a separate Railway service using the same repository. Keep the existing Railpack start command, `python railway_start.py`; the project’s `railpack.json` selects Python 3.12 and that startup file.

In Railway → your test service → Variables, set:

```text
BOT_TOKEN=<token for the private test bot>
ADMIN_IDS=<your numeric Telegram user ID>
ENABLE_EXPERIMENTAL_OSINT_TESTS=1
OSINT_TEST_USERNAMES=<one or more usernames you control>
OSINT_TEST_EMAILS=<one or more email addresses you control>
```

Example syntax only:

```text
ADMIN_IDS=123456789
ENABLE_EXPERIMENTAL_OSINT_TESTS=1
OSINT_TEST_USERNAMES=my_own_handle,another_handle
OSINT_TEST_EMAILS=me@example.com,me2@example.net
```

Use numeric Telegram IDs in `ADMIN_IDS`, not usernames or `@handles`. Commas separate multiple entries. The username allowlist is case-insensitive and accepts entries with or without a leading `@`; the email allowlist is also case-insensitive. The identifier submitted to a command must match one allowlist entry exactly after that normalization. Only add usernames and email addresses you control. An allowlist is a configuration check, not proof of ownership.

An administrator added later in `/admin` also passes the admin check, but still needs the feature flag, private chat, exact allowlisted target, and installed command. The safest option is to keep only your own numeric ID in `ADMIN_IDS` on this test service.

## 2. Install the five pinned tools

Set Railway’s install-command variable to:

```text
RAILPACK_INSTALL_CMD=bash install_experimental_tools.sh
```

Redeploy the service so the build runs the script. It installs the existing bot requirements and then installs these pinned tools into five separate virtual environments:

- Sherlock: `sherlock-project==0.16.2`
- Maigret: `maigret==0.6.7`
- Holehe: `holehe==1.61`
- GHunt: `ghunt==2.3.4`
- h8mail: `h8mail==2.5.6`

The separate environments are intentional: they reduce dependency conflicts with the bot. The optional install increases build time and image size. The default `requirements.txt`, `railpack.json`, and bot start command do not need to be changed. Check Railway’s deploy/build logs for “All five optional tools are installed…” before testing.

The tool environments live under `.experimental-tools` in the app directory by default. `EXPERIMENTAL_OSINT_DIR` is optional; leave it unset unless you deliberately install them elsewhere.

Create and attach a Railway Volume to the test service, mounted at `/data`. Add `DATABASE_PATH=/data/recon_syx.db` if you want the admin database and test-service user stats to persist too. Railway mounts the volume when the service starts, not during the build, so the install script does not place credential files there. [1]

To upload the two secret files, install and log in to the Railway CLI on your own computer, link it to the correct Railway project/environment, then use the volume browser or `railway volume files`. For example, if your volume is named `recon-secrets`:

```bash
railway volume files --volume recon-secrets upload ~/.malfrats/ghunt/creds.m /creds.m
railway volume files --volume recon-secrets upload ./h8mail_config.ini /h8mail_config.ini
```

The remote paths above are relative to the **volume root**. With the mount point `/data`, the bot sees them as `/data/creds.m` and `/data/h8mail_config.ini`. Railway also provides an interactive file browser with `railway volume browse /`. [1] [2]

## 3. Configure GHunt credentials and h8mail providers

Sherlock, Maigret, and Holehe do not need credential files in this integration. GHunt and h8mail do.

### GHunt

GHunt requires your own GHunt session file, `creds.m`. In a trusted local environment, install the GHunt version used by the bot and run `ghunt login` for your own account. The upstream login flow offers GHunt Companion or cookie-entry methods; GHunt saves the session by default as `~/.malfrats/ghunt/creds.m`. The file contains cookies and tokens that can grant access to Google services, so treat it like a password and do not paste cookies, tokens, or file contents into Telegram, Railway source files, or GitHub. [4] [5]

Upload the local `~/.malfrats/ghunt/creds.m` file to the volume root as `/creds.m` using the Railway CLI example above. For a volume mounted at `/data`, the bot’s path is:

```text
GHUNT_CREDS_FILE=/data/creds.m
```

After upload, use Railway SSH from your computer to set owner-only permissions and verify them:

```bash
railway ssh -s <your-test-service> -- chmod 600 /data/creds.m
railway ssh -s <your-test-service> -- stat -c '%a %n' /data/creds.m
```

Railway SSH requires a registered SSH key and runs a command inside the selected deployed service. [3] The wrapper checks that the file exists and has no group/other permission bits. It temporarily points GHunt’s home directory at an isolated working directory and links your configured file there; it does not request credentials in Telegram.

### h8mail

h8mail needs a provider configuration file containing only providers and credentials you are entitled to use. On a trusted computer with h8mail installed, generate the template with `h8mail -g`; it creates an `h8mail_config.ini` file with an `[h8mail]` section. Add only provider API keys you are authorized to use, following the upstream provider names and format. Do not copy an untrusted config or add a breach corpus to Railway. [6]

Upload the completed local config file to the volume root as `/h8mail_config.ini`. With the volume mounted at `/data`, set:

```text
H8MAIL_CONFIG_PATH=/data/h8mail_config.ini
```

Set the file permissions and verify them:

```bash
railway ssh -s <your-test-service> -- chmod 600 /data/h8mail_config.ini
railway ssh -s <your-test-service> -- stat -c '%a %n' /data/h8mail_config.ini
```

The wrapper passes the file to h8mail with `--skip-defaults`; if no supported provider is configured, h8mail may complete without useful provider findings. It does not send raw output or passwords to Telegram. [6]

For both files, ensure the Railway Volume is mounted and the paths are readable by the running service. Never commit either file to GitHub. The integration refuses to run GHunt or h8mail if the path is missing or has group/other permissions.

## 4. Run the commands in a private Telegram chat

Open the private chat with the **test bot**. Send only a username or email address that you added to the corresponding Railway allowlist:

```text
/sherlock my_own_handle
/maigret my_own_handle
/holehe me@example.com
/ghunt me@example.com
/h8mail me@example.com
```

You can send a command without its argument and then reply to the bot’s prompt. Do not test in groups. Each run is serialized, and each command has a time limit. The tested username or email is sent to the upstream websites/providers that the selected scanner contacts; use only accounts you control and understand that those third parties can receive the query.

## 5. What the bot currently returns

These handlers do **not** return each tool’s full native output, even to an admin. They deliberately filter their reports:

- **Sherlock:** positive HTTPS profile URLs only. URL query strings and fragments are removed.
- **Maigret:** positive HTTPS profile URLs only. It is limited to the top 500 sites, concurrency of three, no recursion, no automatic data update, no retries, and an eight-second per-site timeout.
- **Holehe:** positive service/domain indicators only. Password-recovery checks are disabled; recovery-contact details and raw output are not sent.
- **GHunt:** a few presence/absence indicators for the profile container, Play Games, Calendar, and Maps statistics. Individual profile, event, and other sensitive details are withheld.
- **h8mail:** allowlisted provider names and record counts only. Passwords, breach records, and raw output are discarded.

The wrapper also restricts exact test targets, runs tools in separate environments, applies per-tool overall time limits, and removes temporary reports. This means a command can execute successfully and still return a short summary rather than the CLI’s normal report.

## 6. Troubleshooting

- **“Experimental OSINT tests are disabled”:** confirm `ENABLE_EXPERIMENTAL_OSINT_TESTS=1` on the test service and redeploy.
- **“Restricted to configured bot admins”:** check that your numeric Telegram ID is in `ADMIN_IDS`, or that an existing admin added you in `/admin`. Do not enter your Telegram username here.
- **“Available only in a private chat”:** send the command directly to the private test bot, not to a group or channel.
- **“Identifier is not in the allowlist”:** add the exact username to `OSINT_TEST_USERNAMES` or exact email to `OSINT_TEST_EMAILS`; save Variables and redeploy. Comma-separate multiple values.
- **“Isolated tool environment is not installed”:** check that `RAILPACK_INSTALL_CMD` is set and inspect the latest Railway build logs. Redeploy after correcting the install command.
- **GHunt says `GHUNT_CREDS_FILE` is missing or private-file permissions are wrong:** verify the volume mount, exact path, and `chmod 600` permissions. Never send the file through Telegram.
- **h8mail says `H8MAIL_CONFIG_PATH` is missing or private-file permissions are wrong:** verify the volume mount, exact path, owner-only permissions, and provider configuration syntax.
- **A scan times out or returns no indicators:** the upstream service may be unavailable, rate-limiting the Railway host, or may not return a positive result. These are best-effort checks, not guaranteed discoveries.

## 7. Disable testing before public launch

On the test service, set `ENABLE_EXPERIMENTAL_OSINT_TESTS=0` or remove it to disable the commands. If you no longer need the tools, remove the custom install command and securely delete GHunt/h8mail credential files from their volume. Keep a separate test bot token and never move these private-test settings or credentials to the public bot.

## 8. About a future “full native” version

A future version that exposes more native fields would require changes to the report adapters and a separate decision about exactly which output fields are appropriate to send through Telegram. The current integration intentionally omits recovery details, Google profile/event details, passwords, and raw breach output. More complete results should be limited to verified self-checks, with credentials kept off-chat and sensitive values still protected. “Fully native” is not something that can be enabled by changing a Railway variable; it would be a later code/design change.

Upstream projects: [Sherlock](https://github.com/sherlock-project/sherlock), [Maigret](https://github.com/soxoj/maigret), [Holehe](https://github.com/megadose/holehe), [GHunt](https://github.com/mxrch/GHunt), and [h8mail](https://github.com/khast3x/h8mail).

## References

[1]: https://docs.railway.com/volumes "Railway Volumes"
[2]: https://docs.railway.com/cli/volume "Railway Volume CLI"
[3]: https://docs.railway.com/cli/ssh "Railway SSH CLI"
[4]: https://github.com/mxrch/GHunt "GHunt login and usage documentation"
[5]: https://raw.githubusercontent.com/mxrch/GHunt/master/ghunt/objects/base.py "GHunt credential-file implementation"
[6]: https://github.com/khast3x/h8mail/wiki/Using-APIs "h8mail API and configuration documentation"
