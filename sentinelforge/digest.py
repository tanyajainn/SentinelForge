"""Opt-in periodic metadata summaries; immediate alerts remain unchanged."""
import time
from .channels import next_steps, send_text_email


def tick(db, config, credentials, *, now=None, sender=send_text_email):
    hours = config.get('digest_hours')
    if type(hours) is not int or hours not in (1, 24):
        raise ValueError('digest_hours must be 1 or 24')
    now = time.time() if now is None else now
    with db:
        db.execute('CREATE TABLE IF NOT EXISTS digest_state (id INTEGER PRIMARY KEY CHECK(id=1), cursor INTEGER NOT NULL, due REAL NOT NULL)')
        db.execute('INSERT OR IGNORE INTO digest_state SELECT 1, COALESCE(MAX(id),0), ? FROM alerts', (now + hours*3600,))
    cursor, due = db.execute('SELECT cursor,due FROM digest_state WHERE id=1').fetchone()
    if now < due:
        return False
    end = db.execute('SELECT COALESCE(MAX(id),?) FROM alerts', (cursor,)).fetchone()[0]
    rows = db.execute('SELECT severity,rule,COUNT(*) FROM alerts WHERE id>? AND id<=? GROUP BY severity,rule ORDER BY COUNT(*) DESC,rule', (cursor,end)).fetchall()
    if rows:
        lines = [f'{sum(r[2] for r in rows)} alerts recorded since the previous summary.', 'Alerts are observations, not proof of compromise.', '']
        for severity, rule, count in rows[:50]:
            lines.extend([f'{severity}: {rule} ({count})', 'Review: '+next_steps(rule)[0], ''])
        if len(rows)>50:
            lines.append('Additional rule groups are available in the local evidence database.')
        # Persist a retry delay before attempting SMTP; cursor advances only on success.
        with db:
            claimed = db.execute('UPDATE digest_state SET due=? WHERE id=1 AND cursor=? AND due=?', (now+900,cursor,due)).rowcount
        if not claimed:
            return False
        sender('[SentinelForge] Security digest', '\n'.join(lines), config, credentials)
    with db:
        db.execute('UPDATE digest_state SET cursor=?,due=? WHERE id=1 AND cursor=?', (end,now+hours*3600,cursor))
    return bool(rows)
