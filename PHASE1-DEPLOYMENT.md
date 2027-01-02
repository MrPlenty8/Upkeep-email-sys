# Phase 1: staff permissions and UPKIP enquiry delivery

This change connects the existing CodeIgniter website to the existing signed Flask intake. It does not enable Zoho Books, Yoco, marketing subscription, invoice creation or payments.

## Staff access changes

**Changed since on 2 January 2027, at the owner's request:** the team email and password sign-in is back on, and named staff have full control by default. Existing named staff were moved to full control once. The limited roles below can still be chosen for a person. Where the points below differ, this note applies.

- The configured main owner retains owner access through their personal passkey or access-key/authenticator recovery flow.
- Existing named staff passkeys become read-only on first upgrade. Legacy separate users are demoted from historic automatically assigned roles. Named staff are distinguished by their passkey identity and person label even though the existing schema stores them under the main account email.
- New invitations default to read-only. An owner can select operations access or change a named staff member's role from Security. Adding a second device preserves the person's existing role. Role changes revoke that person's sessions.
- Read-only staff can view enquiries and manage their own sign-in/session. Operations staff can additionally set enquiry handling to new/contacted/closed. Neither role can access marketing data, campaign actions, SMTP, AI settings, integration keys, other people's sessions or team administration.
- Shared-password sign-in is disabled; it can no longer grant owner access. Existing sessions are cleared at startup, as in the previous application.
- The main owner's unnamed passkeys are privileged. Review/revoke any owner passkeys that were shared with other people before inviting staff individually. These initial roles are not suitable for external drivers or partners who need record-level assignment restrictions.

**Before merging/deploying:** verify the main owner's personal passkey or access key + authenticator/recovery method, and ensure a server administrator can use the existing console recovery procedure if needed. A shared password alone is no longer a valid sign-in method. Do not publish recovery keys or credentials in issues, logs or chat.

## Backend deployment

1. Review the PR and require passing Docker CI. Main-branch publication can trigger automatic VPS pickup through `release/vps`; merging is therefore potentially a deployment action.
2. Back up the VPS database and verify the owner access prerequisite above.
3. Deploy the backend first. Verify `/version`, owner login, a named read-only login and an operations login. Confirm restricted actions return 403, and changing a staff role signs that staff member out.
4. Owner: generate an intake key through Connections / the existing intake-key function. Transfer it directly into the website's private configuration, never browser JavaScript. If VPS `INTAKE_SECRET` is set, it takes precedence over a generated database key; use that value or deliberately remove the override through the server administrator.
5. The existing `POST /intake/requests` now returns acknowledged `id` and `ref`; conflicting ID reuse returns 409 and attempts to recreate a tombstone return 410. Phone-only enquiries are accepted, phone limit is 40 characters, and quantities accept the website's 32-character limit.

No new VPS environment values or host/Compose changes are required for these backend changes. New permission tables are additive. The existing three-column `links` table remains compatible with the old release.

## CodeIgniter deployment

`integrations/upkip-codeigniter/phase1.patch` contains the application delta and regression tests against the UPKIP application reviewed for this change. Apply in a clean checkout with `git apply --check` first. It excludes `.env`, vendor dependencies and customer data. A separate cPanel overlay package is prepared in the UPKIP workspace.

1. Back up the website application and database. Preserve all existing enquiries.
2. Upload the new migration first and run `php spark migrate` privately to create `enquiry_outbox` before uploading the changed request-creation code. Alternatively, use a short coordinated maintenance window. Never expose a web migration installer.
3. Upload the remaining application delta. Keep `upkip.integrationMode = disabled`.
4. In `/home/upki01/upkip_app/.env`, set the following using the actual intake key (placeholder below is not a key):

```dotenv
upkip.integrationMode = disabled
outreach.enabled = true
outreach.endpoint = 'https://outreach.2-25-240-90.sslip.io/intake/requests'
outreach.secret = 'SET_THE_PRIVATE_INTAKE_KEY_HERE'
outreach.maxAttempts = 12
```

These are independent settings: enabling Outreach does not enable the payment/accounting providers. Keep `.env` private, mode 0600, outside public_html. With Outreach disabled or incompletely configured, enquiries are still queued and no outbound delivery occurs.

5. Add a cPanel cron every minute, using the hosting's PHP 8.3 CLI path:

```cron
* * * * * /opt/cpanel/ea-php83/root/usr/bin/php /home/upki01/upkip_app/spark upkip:enquiries >> /home/upki01/upkip_app/writable/logs/enquiry-worker.log 2>&1
```

Confirm that PHP CLI path exists on this host. The command processes up to three deliveries per invocation; worker leases make overlap safe. Set log rotation for the worker log. No customer details, response bodies or secrets are deliberately written by this worker.

6. For earlier enquiries, run `php spark upkip:enquiries-backfill` privately. It queues at most 100 per run; repeat until it reports zero. This sends historical customer data when delivery is enabled, so coordinate timing and review existing backend records before backfilling. Existing records received under different IDs will need reconciliation; reference matching is not used to merge unrelated records automatically.
7. Staff can inspect `/staff/deliveries`. Failed permanent responses or exhausted retries are blocked for review. After fixing the cause, use Queue another attempt. This preserves the original event body/identity and creates an audit entry.

## Delivery guarantees and failure handling

- The enquiry, its audit entry and outbox event commit in one database transaction. If queue persistence fails, the form does not falsely acknowledge success.
- Submission retries use the existing request key and do not create another event. Event bodies remain immutable after queueing.
- The worker signs the exact stored body with a fresh timestamp on each attempt, verifies TLS, and does not follow redirects. Only an acknowledgement with matching ID/reference and `accepted: true` counts as delivered.
- Transient failures, rate limits and uncertain outcomes retry with exponential backoff and jitter, capped at six hours between attempts. Default automatic budget: 12 attempts. Stale worker leases can be recovered after 90 seconds.
- Other 4xx responses (including 401/409/410/422) stop automatically for staff review. Fix the cause; do not change the immutable queued body to make a conflict disappear. Corrections require an explicit future amendment workflow or deliberate reconciliation.
- Backend intake serializes concurrent create attempts. Same ID/same normalized content is acknowledged as duplicate; changed content is rejected. Delete tombstones prevent late retries from resurrecting records.

This provides at-least-once transport with idempotent processing, not a promise of exactly-once network delivery. Monitoring and staff recovery remain necessary.

## Acceptance after deployment

Submit one clearly labelled non-marketing test enquiry through the real website, including a phone-only case. Confirm one local enquiry, one delivered outbox event and exactly one backend enquiry with matching UPKIP reference and item/contact information. Replay the same event and confirm a duplicate acknowledgement; changed-ID contents must return 409. Temporarily pause the worker to verify queued enquiries remain saved, then resume it. Confirm Zoho/Yoco remain disabled and no invoice or charge is created.

The local validation also exercises a real loopback HTTPS PHP-to-Flask request: the backend commits, the first acknowledgement is deliberately lost, and a retry succeeds without creating another backend record. The local test uses dedicated test databases and an ephemeral CA; it does not contact production services.

## Rollback

Pause Outreach delivery before rolling back the backend, because the old receiver does not return the new acknowledgement fields and rejects phone-only signed enquiries. Preserve the new outbox/permission tables and all customer data. Restore the previous application image only after assessing the earlier permissive access behavior; do not assume it is safe for staff. Do not run destructive down migrations to roll back code.

## Remaining scope

This phase does not add shipment jobs, warehouse operations, GPS, financial integrations or record-level driver permissions. The legacy owner workspace still shows the latest 500 enquiries; server-side pagination/search remains a follow-up. The current UPKIP multi-item description is forwarded intact as stored; per-item quantity/dimension fields need a separate schema/UI upgrade.
