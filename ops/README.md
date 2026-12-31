# Outreach release pipeline

The private GitHub repository is the source of application changes. Review the
diff before merging to main. Changes on main that pass the Docker tests
advance the fast-forward-only release/vps branch. A manual Actions run on
main can repeat publication. A green release means published. Compare its SHA
with https://outreach.2-25-240-90.sslip.io/version to confirm it is live.

## One-time setup

On the existing Ubuntu host, install ops/install-vps and ops/pull-release in
the same directory and run install-vps as root. This creates a local key if
needed. Register only its public line as a read-only deploy key at
https://github.com/MrPlenty8/Upkeep-email-sys/settings/keys. Keep write access
unchecked. No server key, API key, database, or production env file goes to
Actions. The timer retries every two minutes. Check with
`journalctl -u upkeep-release.service -n 40`.

Grant main and release/vps write access only to trusted maintainers and the
release job. Protect main with required reviews and test checks where
available. Restrict direct writes to release/vps. The host checks main ancestry
and fast-forward history. It trusts the release reference and does not
independently verify a workflow signature. Repository writers can influence
the deployed application and its access to production data.

## Operation

The host builds the published application from a temporary checkout, keeps
the existing Compose project, volume, credentials and router, and runs the
existing encrypted backup before switching. A deployment signs users out.
The server-side source files in /opt/upkeep-outreach are the legacy bootstrap
copy. Do not rebuild from that directory or run old AI setup commands.
Use the owner settings panel. Host tools, routing and Compose changes require
separate review and installation.

For a failed health check the previous image is restarted. Data is not
rewound. Use backwards-compatible database migrations. Fix or revert the
change on main and publish a new commit. After fixing a transient health
issue, a VPS administrator can remove /var/lib/upkeep-release/failed to
retry that revision. Create /var/lib/upkeep-release/paused to pause pickup.
