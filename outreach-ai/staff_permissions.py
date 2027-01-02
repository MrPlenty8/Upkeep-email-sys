"""Access for named staff. Everyone gets full control unless an owner picks a limited role."""
ROLES = ('owner', 'operations', 'readonly')


def migrate(c, owner):
    c.execute("""CREATE TABLE IF NOT EXISTS staff_access(
        email TEXT NOT NULL, person TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'readonly',
        PRIMARY KEY(email,person))""")
    c.execute('CREATE TABLE IF NOT EXISTS security_migrations(name TEXT PRIMARY KEY)')
    if not c.execute("SELECT 1 FROM security_migrations WHERE name='staff-permissions-v1'").fetchone():
        # Historic owner roles were automatically assigned, not deliberately granted.
        c.execute("UPDATE users SET role='readonly' WHERE email<>?", (owner,))
        c.execute("INSERT INTO security_migrations VALUES('staff-permissions-v1')")
    c.execute("UPDATE users SET role='owner' WHERE email=?", (owner,))
    c.execute("UPDATE users SET role='readonly' WHERE email<>? AND role NOT IN ('owner','readonly','operations')", (owner,))
    c.execute('UPDATE shared_password SET hash=NULL')  # Old table. The team sign-in is in team_login.
    c.execute("""INSERT OR IGNORE INTO staff_access(email,person)
        SELECT DISTINCT email,person FROM passkeys WHERE person<>''""")
    # Keep links' three-column schema compatible with the previous release.
    c.execute("CREATE TABLE IF NOT EXISTS staff_link_roles(token_hash TEXT PRIMARY KEY,role TEXT NOT NULL)")
    c.execute('DELETE FROM staff_link_roles WHERE token_hash NOT IN (SELECT token_hash FROM links)')
    if not c.execute("SELECT 1 FROM security_migrations WHERE name='staff-full-control-v1'").fetchone():
        # The team are all owners. Runs once, so a limited role chosen later is kept.
        for table in ('users', 'staff_access', 'staff_link_roles'):
            c.execute(f"UPDATE {table} SET role='owner'")
        c.execute("INSERT INTO security_migrations VALUES('staff-full-control-v1')")


def effective(c, owner, email, person, stored_role):
    if email == owner and not person:
        return stored_role if stored_role in ROLES else 'readonly'
    if person:
        row = c.execute('SELECT role FROM staff_access WHERE email=? AND person=?', (email, person)).fetchone()
        return row['role'] if row and row['role'] in ROLES else 'readonly'
    return stored_role if stored_role in ROLES else 'readonly'
