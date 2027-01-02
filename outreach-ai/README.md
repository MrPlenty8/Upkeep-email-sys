# Outreach AI — local MVP
Business lead personalization and approved email delivery. No university-specific functionality. No third-party Python dependencies. Python 3.10+ required.

## Start on Mac / Linux
```sh
cd outreach-ai
cp .env.example .env
chmod 600 .env
open -e .env # Mac; alternatively use your editor
python3 app.py
```
Open http://127.0.0.1:8765 in your browser. On Windows use `copy .env.example .env`, edit with Notepad, then `py app.py`.

## DeepSeek
Create an API key at https://platform.deepseek.com/ and ensure your account has API credit. Paste the key after `DEEPSEEK_API_KEY=` in `.env`. Default model is `deepseek-flash`; the API endpoint is fixed to https://api.deepseek.com/chat/completions. Restart after changes. Never share the key in chat or commit it. Only company, role, notes, sender company and campaign objective go to the API; avoid including confidential or personal information in notes. If no AI variable is used, generation works without a key.

## Sending
Configure an authorized SMTP account supporting implicit TLS, port 465 (or its documented equivalent). For Gmail, use a supported app password, not your ordinary password; account policy may prohibit app passwords. Set SMTP_USER, SMTP_PASSWORD, SMTP_FROM (a permitted sender). Verify the provider's sending rules before live use. The application requires individual approval and an explicit send action for each message. SMTP acceptance is not guaranteed inbox delivery. DAILY_LIMIT defaults to 50, not a recommended volume or permission to send. Test with your own address first. Use only permissioned leads and honor applicable privacy and marketing laws. Record opt-outs promptly in Settings. Do not mark unknown recipients as opted in.

## Workflow
1. Export your existing leads to UTF-8 CSV; headers are `email,first_name,company,role,notes,permission`. Permission values: `opt_in` or `existing_relationship` (the latter is not automatically lawful for marketing; verify independently). Excel can export CSV. Sample data uses a reserved example.com address; do not send to it.
2. Import leads. Invalid, duplicate and unqualified permission records are skipped. A database uniqueness constraint prevents duplicate emails.
3. Create a campaign with sender identity, objective, subject and template. Supported variables are listed in the UI. Only `{{personalized_reason}}` is sent to the AI for generation; the rest is rendered from fixed template and contact data.
4. Generate drafts in bounded batches. Stop after current request if needed. Existing campaign/contact messages are skipped. Review factual accuracy and approve individual drafts. Send explicitly from Review & send.
5. Monitor your actual mailbox for replies and bounces. Add unsubscribe requests to Settings manually. Uncertain SMTP attempts must be reconciled in your provider before any further contact; there is intentionally no automatic retry. The application blocks repeat delivery to the same contact across campaigns.

## Scope and limitations
Local, single-user prototype, binds to loopback only. Do not expose to the internet or deploy as a multi-tenant service. SQLite persists campaigns, contacts, message statuses and suppression records. Back up the database while the server is stopped and protect it with OS permissions/full disk encryption. The local request token is a CSRF mitigation, not a multi-user authentication system. UI displays the first 500 contacts and 200 matching messages; generation uses the entire loaded contact list. No native XLSX, OAuth, inbox sync, reply classification, scheduled/background delivery, bulk send, provider webhooks, email-domain checks, or automatic unsubscribe endpoint. SMTP and DeepSeek live integrations require your credentials and have not been tested against live accounts. Review applicable consent, retention, sender identity and opt-out requirements before business use. This is not a production-ready service.

## Tests
`python3 -m unittest -v` runs isolated local tests with a mocked SMTP provider and no external sends.

## Shared deployment on Oracle Cloud

Use the hosted entry point for shared access. Run the local app only on loopback.
The hosted service uses a separate empty database. Everyone admitted can read all
contacts, messages and suppression records. Editors can also change data and send.

1. Create an Always Free eligible Ubuntu VM with persistent boot storage. Check
   the estimated cost before creation. Restrict SSH to your administrative IP.
   Keep inbound HTTP, HTTPS and 8765 closed. Install Docker Engine and Compose.
2. In Cloudflare Zero Trust, enable One-time PIN. Create a self-hosted Access
   application covering the entire hostname on your Cloudflare-managed domain.
   Allow only specific email addresses. Copy the team slug (the part before
   .cloudflareaccess.com) and the application's AUD tag.
3. Create a remotely managed Cloudflare Tunnel. Route that same hostname to
   http://app:8765 on the Compose network. Keep the tunnel token private.
4. Copy the outreach-ai deployment files to the VM. Create hosted.env and
   tunnel.env there with mode 600. These files are excluded from Git.
   Use the following format for hosted.env, replacing the sample values.

       ACCESS_TEAM=your-team
       ACCESS_AUD=your-application-audience
       EDITORS=owner@example.com
       VIEWERS=

   Use comma-separated addresses. Add SMTP and DeepSeek settings here if needed.
   Put only TUNNEL_TOKEN=your-tunnel-token in tunnel.env.
5. From outreach-ai run docker compose config --quiet and docker compose up -d --build.
   Check docker compose ps and docker compose logs app. Keep one app worker.
   Verify an incognito visit requires Cloudflare login before the dashboard loads.
   Check an allowed account and a denied account before importing contacts.
6. Change access in both Cloudflare and hosted.env. Recreate the app with
   docker compose up -d --force-recreate app and revoke removed users' Access sessions.
   Back up the database volume regularly off the VM. Stop the app during file copies.
   Never use docker compose down -v unless intentionally deleting the database.

Run python3 -m unittest test_app check_hosted after installing requirements.txt.
The hosted tests use temporary data and simulated Cloudflare signing keys.

## VPS owner access

The VPS uses vps.yaml, one Gunicorn worker and an HTTPS Traefik route.
OWNER_ONLY=1 starts a new database in owner-only mode. Team access changes persist in SQLite.
Use a private VPS terminal as root and run the following for initial pairing.

    cd /opt/upkeep-outreach
    cat owner.key setup.key

Use the first line as the access key and the second in First sign-in.
Submit once without a code. Scan the QR in an authenticator, then submit
a fresh code in the same form. Save recovery codes from Security & users
offline. Access key plus a recovery code works once per code. For passkeys
use the current HTTPS hostname and a recent browser. Enroll again after a
hostname change using the key and authenticator. Never share these secrets.

People are added by name under Security → Team access, as described in Access.
Everyone can see and control everything, including accounts and connections.
Separate accounts from earlier versions keep working. Email invitations that were
still open stop working on upgrade. The EDITORS account cannot be suspended or
removed, so access can always be recovered from the VPS. If a device is lost or
stolen, remove that person and create a new link for them.
Editors in the legacy deployment are not transferred. The secure deployment
requires one EDITORS address for the owner. Keep vps.env and all keys private.
To confirm a fresh sign-in before sensitive changes, use Verify again.

The daily 03:17 server-time job creates database backups in backups/ and
checks decryption and SQLite integrity. Keep separate secure off-server copies
of backup.key, vps.env (including FACTOR_KEY), owner.key and encrypted backups.
A VPS compromise could expose local keys. To restore, stop the service, preserve
its existing database, decrypt the chosen backup using GnuPG with backup.key
and restore the SQLite file to the database volume owned by UID 10001.
A restore can revive revoked accounts, recovery codes and sent-message records.
Reconcile before resuming access or delivery.

The old verify_vps.py script only applies to the legacy access-key deployment.
Test the secure login using python -m unittest check_secure in an isolated
environment. Do not run test enrollments against production accounts.

## Automatic campaigns (VPS deployment)

This section applies to the hosted workspace and replaces the one-by-one
sending workflow described for the local app.

1. Contacts: import a CSV, optionally into a named list. If the file has no
   permission column, choose how the contacts gave permission.
2. Overview: describe the campaign. AI writes it, picks the list and timing,
   saves it and prepares previews. List names and sizes go to the AI provider,
   and personalizing sends each contact's company, role and notes.
3. Send this campaign: choose a list, sender and start time, enter your postal
   address, preview three real emails and launch.

autopilot.py then writes and sends in the background, also after sign-out or a
restart. With automatic sending off, drafts wait for approval in Review & send.
Pause a campaign before editing it. Preparation stays at most 300 emails ahead.

Each sender has its own daily limit (DAILY_LIMIT, default 50) which any owner
can change under Connections. Sends are spaced out. A campaign can share the
work across all senders. Contacts emailed within the chosen number of days are
skipped. A campaign pauses itself on login failures, repeated refusals or AI
errors, and shows the reason. Unclear deliveries are never retried.

Every email has a signed unsubscribe link and one-click unsubscribe headers.
Changing FACTOR_KEY breaks links in emails already sent. Replies, including
"unsubscribe" replies, and later bounces are not read by the app. Check the
mailbox and add those addresses to Opt-outs.

Run exactly one app process per database, otherwise campaigns run twice.

Sessions last 12 hours, or 4 hours without activity. Each person can register
several devices. Another link with the same name adds a device.

## AI chat and finding businesses

In AI chat, ask for example "Find all the gold businesses around Sandton, South
Africa and introduce us". The AI plans the search, the app reads each business's
own website, and the AI sorts what it found into categories. Every address is
taken from a page the business published and its source is kept. The AI then
offers three templates. Choosing one opens previews, and Launch starts sending.

The web is searched with DeepSeek's Search API, using the same DeepSeek key and
balance as the AI. With OpenCode Go as the AI provider, set `DEEPSEEK_API_KEY` as
well. Without a DeepSeek key only OpenStreetMap is searched, which lists few websites. Each search reads up
to 60 websites and uses one AI call for each site that shows an address.
Sites that refuse visits in robots.txt are skipped.

Found businesses are marked public_business. The app allows them exactly one
email, from an introduction campaign, with a link to say yes. Those who agree
move to the "Said yes" list and can receive normal campaigns. Laws differ and
may require consent before any marketing. Take legal advice for your market.

## GitHub alerts

Under Connections, select Connect GitHub, create the GitHub App it proposes and
install it on one private repository. Every sign-in, failed sign-in, new client
request, team or campaign change, finished search, opt-out and other recorded
action is then posted there as a comment on a monthly issue, with the time in
UTC. The comment mentions the person who created the app, so GitHub Mobile can
show it as a push message when push for direct mentions is on. GitHub does not
notify people of their own comments, which is why Outreach has its own app.

Campaign emails are reported as a count at most every five minutes. Client
names, phone numbers and full email addresses are left out. The app may only
write issues. Its key is stored encrypted. Notices wait in the database for up to
seven days when GitHub is unavailable, and never delay the app. After Disconnect
the empty app can be deleted in GitHub under Developer settings.

## Access

Everyone shares the owner's account, and each person can have their own named passkey. Under Team access, type a name and send that person
the link. It works once and for 24 hours. They then sign in with a fingerprint,
face or PIN. Removing a person signs them out at once and leaves the others alone.
Only the owner can use the access key, recovery codes and authenticator.

Named people have full control. An owner can choose less for someone under Team
access: Operations can only view and update enquiries, and Read-only can only view
them. Changing this signs that person out.

The simplest way in is one team email and password. It has full control and appears
as Team in the activity list. While it is on, the sign-in page asks for nothing
else. The access key and authenticator code stay available for recovery at
`/login#recover`. Change the password or turn it off under Security. The limit
below cannot count the people who know it.

Three people can have access, including the owner. Open links count.
Change `MAX_PEOPLE` in `secure.py` to alter the limit. Anyone who already had
access keeps it, so remove extra accounts on the Security page.

## Client requests from Upkip

Upkip sends each request made on its website to POST /intake/requests. The
team sees them on the Requests page. Upkip keeps the original request, its
files, and the quote, order and invoice that follow. This app holds a copy.

Select Connect Upkip under Connections to create a key. It is stored encrypted
and shown once, as the two lines to add to Upkip's .env file. Setting
INTAKE_SECRET (at least 32 characters) in vps.env overrides it. Without either
the endpoint answers 503. Each message is signed with the secret, and messages
more than five minutes old are refused. Never commit or share the secret.

The public website form posts to /website/requests and needs no key, because
anything in a web page can be read by visitors. Each request is saved before
the visitor gets a reference, repeats are stored once, and the owner gets an
email from the first connected mailbox that works. The email is best effort.
The Requests page is the full record. Limits are 40 requests an hour from one
address and 1,000 a day in total, counted since the last restart. Suspected
robots are filed under Closed, not dropped.

Requests are kept apart from marketing contacts. Asking for a quote is not
permission for marketing. The app sends no automatic reply and passes no
request data to the AI provider. The New, Contacted and Closed status stays
here and is not sent back to Upkip.

When Upkip erases a client, the copy here is erased too and only the request
id is kept. Encrypted backups contain client requests, so an erased person
stays in older backups until those are removed (30 days by default).

## Carbon UI

The app serves the shared styles, icons and fonts locally from carbon/.
The G10 theme and component styles come from IBM Carbon. The custom
workspace layout is in carbon/ui.css. The bundled IBM Plex Sans fonts
and Carbon assets retain their license files in that directory.

To rebuild system.css from carbon.scss, run these commands in outreach-ai.

    npm install --prefix /tmp/outreach-carbon --ignore-scripts @carbon/styles@1.122.0 @carbon/icons@11.94.0 @ibm/plex-sans@2.0.0 sass@1.109.0
    /tmp/outreach-carbon/node_modules/.bin/sass -I /tmp/outreach-carbon/node_modules --no-source-map --style compressed carbon.scss carbon/system.css

Icons come from @carbon/icons/svg/32 and fonts from
@ibm/plex-sans/fonts/complete/woff2. No external font or script service
is needed at runtime.
