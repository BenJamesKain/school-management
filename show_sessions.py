import sqlite3
c = sqlite3.connect('school.db')
print("--- user_sessions ---")
for r in c.execute("select substr(session_hash,1,8), user_id, role, created_at, last_activity, revoked_at, revoke_reason from user_sessions order by created_at"):
    print(r)
print("--- audit_logs (latest 15) ---")
for r in c.execute("select timestamp, user_id, action, status from audit_logs order by id desc limit 15"):
    print(r)