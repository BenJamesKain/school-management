from flask import Flask, render_template, request, redirect, url_for, session, flash, jsonify, send_file, make_response
from flask_wtf.csrf import CSRFProtect
import sqlite3
import hashlib
from functools import wraps
# import pandas as pd  # Removed due to Python 3.13 compatibility issues
import io
import csv
from datetime import datetime, timedelta, timezone
import secrets
import json
from fpdf import FPDF  # Using fpdf2 instead of pdfkit
from collections import defaultdict
import os
import pyotp
import qrcode
import base64
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag

GRADE_ENCRYPTION_AAD = b"school-management:student-grade:v1"

def _grade_cipher():
    conn = sqlite3.connect('school.db')
    try:
        # See if the encryption key is already stored in the db
        row = conn.execute(
            'SELECT encryption_key FROM grade_encryption_keys WHERE id = 1'
        ).fetchone()
    except sqlite3.Error as error:
        raise RuntimeError(
            "Grade encryption key is not initialized; run init_db() first."
        ) from error
    finally:
        conn.close()

    if row is None:
        raise RuntimeError(
            "Grade encryption key is missing; run init_db() first."
        )

    key = row[0]
    if not isinstance(key, bytes) or len(key) != 32:
        raise RuntimeError("Stored grade encryption key must be exactly 32 bytes.")
    return AESGCM(key)

def _initialize_grade_encryption_key(cursor):
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS grade_encryption_keys (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            encryption_key BLOB NOT NULL CHECK (length(encryption_key) = 32)
        )
    ''')
    cursor.execute(
        'SELECT encryption_key FROM grade_encryption_keys WHERE id = 1'
    )
    row = cursor.fetchone()
    if row is not None:
        key = row[0]
        if not isinstance(key, bytes) or len(key) != 32:
            raise RuntimeError("Stored grade encryption key must be exactly 32 bytes.")
        return

    key = AESGCM.generate_key(bit_length=256)

    cursor.execute(
        'INSERT INTO grade_encryption_keys (id, encryption_key) VALUES (1, ?)',
        (key,)
    )


def encrypt_grade(grade, cipher=None):
    if cipher is None:
        cipher = _grade_cipher()
    nonce = os.urandom(12)
    encrypted_grade = cipher.encrypt(
        nonce, str(float(grade)).encode('ascii'), GRADE_ENCRYPTION_AAD
    )
    return nonce + encrypted_grade


def decrypt_grade(encrypted_grade, cipher=None):
    if not isinstance(encrypted_grade, (bytes, bytearray, memoryview)):
        raise ValueError("Grade is not stored as encrypted data.")

    encrypted_grade = bytes(encrypted_grade)
    if len(encrypted_grade) < 28:
        raise ValueError("Grade ciphertext is incomplete.")

    nonce = encrypted_grade[:12]
    ciphertext = encrypted_grade[12:]

    if cipher is None:
        cipher = _grade_cipher()
    try:
        plaintext = cipher.decrypt(nonce, ciphertext, GRADE_ENCRYPTION_AAD)
    except InvalidTag as error:
        raise ValueError("Grade ciphertext authentication failed.") from error

    try:
        return float(plaintext.decode('ascii'))
    except (UnicodeDecodeError, ValueError) as error:
        raise ValueError("Decrypted grade is not a valid number.") from error


# If there are any plaintext grades in the database, encrypt them
def _migrate_plaintext_grades(cursor):
    cipher = _grade_cipher()
    cursor.execute(
        "SELECT id, grade FROM grades WHERE typeof(grade) IN ('integer', 'real', 'text')"
    )
    for grade_id, stored_grade in cursor.fetchall():
        cursor.execute(
            "UPDATE grades SET grade = ? WHERE id = ?",
            (encrypt_grade(stored_grade, cipher), grade_id)
        )


def _decrypt_grade_rows(rows, grade_index):
    decrypted_rows = []
    cipher = None
    for row in rows:
        if row[grade_index] is None:
            decrypted_rows.append(row)
            continue
        if cipher is None:
            cipher = _grade_cipher()
        decrypted_rows.append(
            row[:grade_index] + (decrypt_grade(row[grade_index], cipher),) +
            row[grade_index + 1:]
        )
    return decrypted_rows


def _average_grade_values(grades):
    return sum(grades) / len(grades) if grades else None


def _performance_evolution(grade_rows):
    periods = {}
    for year, semester, grade in grade_rows:
        period = (year, semester)
        values = periods.setdefault(period, [])
        values.append(grade)

    result = []
    for (year, semester), grades in sorted(
            periods.items(),
            key=lambda item: (
                item[0][0] is not None, item[0][0] or '',
                item[0][1] is not None, item[0][1] or ''
            )):
        result.append({
            'period': f"{year} S{semester}",
            'avg_grade': round(_average_grade_values(grades), 2),
            'success_rate': round(
                sum(grade >= 10 for grade in grades) / len(grades) * 100, 1
            )
        })
    return result

def generate_otp_key():
    # Generate a random base32 key for TOTP
    return pyotp.random_base32()


app = Flask(__name__)
app.config['SECRET_KEY'] = os.environ.get('FLASK_SECRET_KEY')
if not app.config['SECRET_KEY']:
    raise RuntimeError('Set the FLASK_SECRET_KEY environment variable before starting the application.')
csrf = CSRFProtect(app)

# Idle timout

SESSION_INACTIVITY_MINUTES = float(os.environ.get('SESSION_INACTIVITY_MINUTES', '15'))
SESSION_ABSOLUTE_HOURS = float(os.environ.get('SESSION_ABSOLUTE_HOURS', '8'))

app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE='Lax',
    SESSION_COOKIE_SECURE=os.environ.get('SESSION_COOKIE_SECURE', '0') == '1',
    PERMANENT_SESSION_LIFETIME=timedelta(minutes=SESSION_INACTIVITY_MINUTES),
)

def _utcnow():
    return datetime.now(timezone.utc)

def _hash_sid(sid):
    return hashlib.sha256(sid.encode()).hexdigest()

def create_user_session(user_id, role):
    sid = secrets.token_urlsafe(32)
    now = _utcnow().isoformat()
    conn = sqlite3.connect('school.db')
    try:
        conn.execute(
            'INSERT INTO user_sessions (session_hash, user_id, role, created_at, last_activity) '
            'VALUES (?, ?, ?, ?, ?)',
            (_hash_sid(sid), str(user_id), role, now, now)
        )
        conn.commit()
    finally:
        conn.close()
    return sid

def revoke_user_session(sid, reason):
    if not sid:
        return
    conn = sqlite3.connect('school.db')
    try:
        conn.execute(
            'UPDATE user_sessions SET revoked_at = ?, revoke_reason = ? '
            'WHERE session_hash = ? AND revoked_at IS NULL',
            (_utcnow().isoformat(), reason, _hash_sid(sid))
        )
        conn.commit()
    finally:
        conn.close()

# Database initialization
def init_db():
    print("Initializing database...")
    
    # Only create database if it doesn't exist
    database_exists = os.path.exists('school.db')
    
    conn = sqlite3.connect('school.db')
    cursor = conn.cursor()
    
    # Create users table
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            email TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL,
            role TEXT NOT NULL,
            address TEXT NOT NULL DEFAULT '',
            phone TEXT NOT NULL DEFAULT ''
        )
    ''')

    # Check existing columns in users table
    cursor.execute("PRAGMA table_info(users)")
    columns = [column[1] for column in cursor.fetchall()]

    # Add address column if it doesn't exist
    if 'address' not in columns:
        cursor.execute("""
            ALTER TABLE users
            ADD COLUMN address TEXT NOT NULL DEFAULT ''
        """)

    # Add phone column if it doesn't exist
    if 'phone' not in columns:
        cursor.execute("""
            ALTER TABLE users
            ADD COLUMN phone TEXT NOT NULL DEFAULT ''
        """)

    if 'totp_secret' not in columns:
        cursor.execute("ALTER TABLE users ADD COLUMN totp_secret TEXT")

    if 'totp_enabled' not in columns:
        cursor.execute("ALTER TABLE users ADD COLUMN totp_enabled INTEGER NOT NULL DEFAULT 0")

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS admin_totp (
            username TEXT PRIMARY KEY,
            secret TEXT NOT NULL,
            enabled INTEGER NOT NULL DEFAULT 0
        )
    """)
    cursor.execute("PRAGMA table_info(admin_totp)")
    admin_totp_columns = [column[1] for column in cursor.fetchall()]
    if 'enabled' not in admin_totp_columns:
        cursor.execute("ALTER TABLE admin_totp ADD COLUMN enabled INTEGER NOT NULL DEFAULT 0")

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS user_sessions (
            session_hash TEXT PRIMARY KEY,
            user_id TEXT NOT NULL,
            role TEXT NOT NULL,
            created_at TEXT NOT NULL,
            last_activity TEXT NOT NULL,
            revoked_at TEXT,
            revoke_reason TEXT
        )
    """)

    conn.commit()

    print("Database initialized successfully")

    # Security audit trail. TEXT user IDs also support the hardcoded admin account.
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS audit_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            user_id TEXT,
            target_user_id TEXT,
            action TEXT NOT NULL,
            status TEXT NOT NULL CHECK (status IN ('success', 'failure'))
        )
    """)
    print("Created audit_logs table")
    
    # Create grades table
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS grades (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            student_id INTEGER NOT NULL,
            module_name TEXT NOT NULL,
            grade REAL NOT NULL,
            teacher_name TEXT,
            academic_year TEXT DEFAULT '2024-2025',
            semester TEXT DEFAULT '1',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (student_id) REFERENCES users (id)
        )
    ''')
    print("Created grades table")
    _initialize_grade_encryption_key(cursor)
    conn.commit()
    _grade_cipher()
    _migrate_plaintext_grades(cursor)
    
    # Create absences table
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS absences (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            student_id INTEGER NOT NULL,
            module_name TEXT DEFAULT NULL,
            count INTEGER DEFAULT 0,
            total_hours INTEGER DEFAULT 0,
            academic_year TEXT DEFAULT '2024-2025',
            semester TEXT DEFAULT '1',
            FOREIGN KEY (student_id) REFERENCES users (id)
        )
    ''')
    print("Created absences table")
    
    # Create classes table
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS classes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            academic_year TEXT DEFAULT '2024-2025',
            teacher_name TEXT
        )
    ''')
    print("Created classes table")
    
    # Create student_class table
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS student_class (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            student_id INTEGER NOT NULL,
            class_id INTEGER NOT NULL,
            FOREIGN KEY (student_id) REFERENCES users (id),
            FOREIGN KEY (class_id) REFERENCES classes (id)
        )
    ''')
    print("Created student_class table")
    
    # Create risk_thresholds table
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS risk_thresholds (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            min_grade REAL DEFAULT 10.0,
            max_absences INTEGER DEFAULT 10,
            risk_level TEXT DEFAULT 'medium'
        )
    ''')
    print("Created risk_thresholds table")
    
    # Insert default risk threshold
    cursor.execute('SELECT COUNT(*) FROM risk_thresholds')
    if cursor.fetchone()[0] == 0:
        cursor.execute('INSERT INTO risk_thresholds (min_grade, max_absences, risk_level) VALUES (10.0, 10, "medium")')
        print("Inserted default risk threshold")
    
    print("Database initialization completed successfully")
    conn.commit()
    conn.close()
    
    if not database_exists:
        print("New database created. You can now add students and data.")
    else:
        print("Existing database loaded. Your data is preserved.")

# Store security events without recording passwords, tokens, or credentials.
def write_audit_log(action, status, user_id=None, target_user_id=None):
    conn = sqlite3.connect('school.db')
    try:
        conn.execute(
            "INSERT INTO audit_logs (user_id, target_user_id, action, status) VALUES (?, ?, ?, ?)",
            (str(user_id) if user_id is not None else None,
             str(target_user_id) if target_user_id is not None else None,
             action, status)
        )
        conn.commit()
    finally:
        conn.close()

def check_suspicious_activity(user_id):
    conn = sqlite3.connect('school.db')
    cursor = conn.cursor()

    cursor.execute("""
        SELECT COUNT(*) FROM audit_logs
        WHERE user_id = ?
        AND action = 'login'
        AND status = 'failure'
        AND timestamp >= datetime('now', '-10 minutes')
    """, (user_id,))

    failed_attempts = cursor.fetchone()[0]
    conn.close()

    if failed_attempts == 3:
        write_audit_log('suspicious_activity', 'failure', user_id)
        print("Security Alert: Multiple failed login attempts")

def _end_invalid_session(action, reason):
    """Log, clear the cookie session, and send the user back to login."""
    user_id = session.get('user_id')
    revoke_user_session(session.get('sid'), reason)
    write_audit_log(action, 'failure', user_id=user_id)
    session.clear()
    if request.path.startswith('/api/'):
        return jsonify({'error': 'Session is no longer valid'}), 401
    flash('Your session has ended. Please log in again.')
    return redirect(url_for('login'))

@app.before_request
def enforce_session_validity():
    if request.endpoint == 'static' or 'user_id' not in session:
        return None

    sid = session.get('sid')
    if not sid:
        return _end_invalid_session('invalid_session', 'missing_session_id')

    conn = sqlite3.connect('school.db')
    try:
        row = conn.execute(
            'SELECT user_id, role, created_at, last_activity, revoked_at '
            'FROM user_sessions WHERE session_hash = ?',
            (_hash_sid(sid),)
        ).fetchone()
    finally:
        conn.close()

    _, role, created_at, last_activity, revoked_at = row
    if revoked_at:
        # Someone is replaying a session that was already logged out/expired
        return _end_invalid_session('revoked_session_reuse', 'revoked_session_reuse')

    now = _utcnow()
    if now - datetime.fromisoformat(last_activity) > timedelta(minutes=SESSION_INACTIVITY_MINUTES):
        return _end_invalid_session('session_expired', 'inactivity_timeout')
    if now - datetime.fromisoformat(created_at) > timedelta(hours=SESSION_ABSOLUTE_HOURS):
        return _end_invalid_session('session_expired', 'absolute_timeout')

    conn = sqlite3.connect('school.db')
    try:
        conn.execute(
            'UPDATE user_sessions SET last_activity = ? WHERE session_hash = ?',
            (now.isoformat(), _hash_sid(sid))
        )
        conn.commit()
    finally:
        conn.close()
    session['role'] = role
    session.permanent = True
    return None

@app.after_request
def add_session_security_headers(response):
    if 'user_id' in session:
        response.headers['Cache-Control'] = 'no-store, max-age=0'
        response.headers['Pragma'] = 'no-cache'
    return response

# Login required decorator
def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'user_id' not in session or session.get('2fa_verified') is not True:
            write_audit_log(f"unauthorized_access:{request.path}", 'failure')
            if 'pending_2fa_id' in session:
                return redirect(url_for('verify_2fa'))
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated_function

def check_unauthorized_activity(user_id):
    conn = sqlite3.connect('school.db')
    cursor = conn.cursor()

    cursor.execute("""
        SELECT COUNT(*) FROM audit_logs
        WHERE user_id = ?
        AND action LIKE 'unauthorized_access:%'
        AND status = 'failure'
        AND timestamp >= datetime('now', '-10 minutes')
    """, (user_id,))

    attempts = cursor.fetchone()[0]
    conn.close()

    if attempts == 3:
        write_audit_log('suspicious_unauthorized_access', 'failure', user_id)
        print("Security Alert: Repeated unauthorized access attempts")
# Admin required decorator
def admin_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'user_id' not in session or session.get('2fa_verified') is not True:
            write_audit_log(f"unauthorized_access:{request.path}", 'failure')
            if 'pending_2fa_id' in session:
                return redirect(url_for('verify_2fa'))
            return redirect(url_for('login'))
        if session.get('role') != 'admin':
            write_audit_log(f"unauthorized_access:{request.path}", 'failure', user_id=session.get('user_id'))
            check_unauthorized_activity(session.get('user_id'))
            flash('Access denied. Admin privileges required.')
            return redirect(url_for('student_dashboard'))
        return f(*args, **kwargs)
    return decorated_function       

# Hash password
def hash_password(password):
    return hashlib.sha256(password.encode()).hexdigest()

def clear_pending_2fa():
    for key in ('pending_2fa_id', 'pending_2fa_name', 'pending_2fa_role',
                'pending_2fa_secret', 'pending_2fa_setup', 'pending_2fa_type',
                'pending_2fa_username'):
        session.pop(key, None)

def begin_pending_2fa(account_type, account_id, name, role, secret, setup=False,
                      username=None):
    revoke_user_session(session.get('sid'), 'superseded_by_new_login')
    session.pop('sid', None)
    clear_pending_2fa()
    session.pop('2fa_attempts', None)
    session['pending_2fa_type'] = account_type
    session['pending_2fa_id'] = account_id
    session['pending_2fa_name'] = name
    session['pending_2fa_role'] = role
    session['pending_2fa_secret'] = secret
    session['pending_2fa_setup'] = setup
    if username is not None:
        session['pending_2fa_username'] = username
    session['2fa_verified'] = False
    session.pop('user_id', None)
    session.pop('role', None)
    session.pop('name', None)



# Get risk level for a student
def get_student_risk_level(student_id):
    conn = sqlite3.connect('school.db')
    cursor = conn.cursor()
    
    # Get student's average grade
    cursor.execute('SELECT grade FROM grades WHERE student_id = ?', (student_id,))
    grades = [decrypt_grade(row[0]) for row in cursor.fetchall()]
    avg_grade = _average_grade_values(grades) or 0
    
    # Get student's total absences across all modules
    cursor.execute('SELECT SUM(count) FROM absences WHERE student_id = ?', (student_id,))
    total_absences_result = cursor.fetchone()
    total_absences = total_absences_result[0] if total_absences_result and total_absences_result[0] else 0
    
    # Get risk thresholds
    cursor.execute('SELECT min_grade, max_absences FROM risk_thresholds LIMIT 1')
    threshold = cursor.fetchone()
    min_grade, max_absences = threshold if threshold else (10.0, 10)
    
    conn.close()
    
    # Calculate risk level
    if avg_grade < min_grade and total_absences > max_absences:
        return 'high'
    elif avg_grade < min_grade or total_absences > max_absences:
        return 'medium'
    else:
        return 'low'

# Get student ranking
def get_student_ranking(student_id):
    conn = sqlite3.connect('school.db')
    cursor = conn.cursor()
    
    # Get all students with their average grades
    cursor.execute("SELECT id, name FROM users WHERE role = 'student'")
    students = cursor.fetchall()
    cursor.execute('SELECT student_id, grade FROM grades')
    grade_rows = _decrypt_grade_rows(cursor.fetchall(), 1)
    conn.close()

    grades_by_student = {}
    for sid, grade in grade_rows:
        grades_by_student.setdefault(sid, []).append(grade)
    students = [
        (sid, name, _average_grade_values(grades_by_student.get(sid, [])))
        for sid, name in students
    ]
    students.sort(
        key=lambda student: (student[2] is not None, student[2] or 0),
        reverse=True
    )

    # Find student's position
    for i, (sid, name, avg_grade) in enumerate(students, 1):
        if sid == student_id:
            return i, len(students), avg_grade or 0
    
    return None, len(students), 0

# Get student performance evolution over semesters
def get_student_evolution(student_id):
    conn = sqlite3.connect('school.db')
    cursor = conn.cursor()
    
    # Get student's grades across semesters
    cursor.execute(
        'SELECT academic_year, semester, grade FROM grades WHERE student_id = ?',
        (student_id,)
    )
    evolution_data = _performance_evolution(_decrypt_grade_rows(cursor.fetchall(), 2))
    conn.close()
    return evolution_data

# Routes
@app.route('/')
def index():
    return redirect(url_for('login'))

MAX_ATTEMPTS = 5
LOCKOUT_MINUTES = 0.1

@app.route('/login', methods=['GET', 'POST'])
def login():
    # 1. Check if the user is currently locked out
    lockout_until = session.get('lockout_until')
    if lockout_until:
        lockout_time = datetime.fromisoformat(lockout_until)
        if datetime.now() < lockout_time:
            remaining = int((lockout_time - datetime.now()).total_seconds() // 60) + 1
            flash(f'Too many failed attempts. Try again in {remaining} minute(s).')
            return render_template('login.html')
        else:
            session.pop('lockout_until', None)
            session['login_attempts'] = 0

    if request.method == 'POST':
        email = request.form['email']
        password = request.form['password']
        
        # Check for admin login
        if email in ('Teacher1', 'Teacher2', 'Teacher3', 'Teacher4') and password == 'Admin!2024':
            conn = sqlite3.connect('school.db')
            cursor = conn.cursor()
            cursor.execute('SELECT secret, enabled FROM admin_totp WHERE username = ?', (email,))
            row = cursor.fetchone()
            if row:
                secret = row[0]
                setup = not bool(row[1])
            else:
                secret = generate_otp_key()
                cursor.execute(
                    'INSERT INTO admin_totp (username, secret, enabled) VALUES (?, ?, 0)',
                    (email, secret)
                )
                conn.commit()
                setup = True
            conn.close()

            session.pop('login_attempts', None)
            begin_pending_2fa(
                'admin', 'admin', 'Administrator', 'admin', secret, setup,
                username=email
            )
            return redirect(url_for('verify_2fa'))
        
        # Check for student login
        conn = sqlite3.connect('school.db')
        cursor = conn.cursor()
        cursor.execute('SELECT id, name, password, role, totp_secret, totp_enabled FROM users WHERE email = ?', (email,))
        user = cursor.fetchone()
        
        if user and user[2] == hash_password(password):
            session.pop('login_attempts', None)
            secret = user[4]
            setup = not bool(user[5]) or not secret
            if not secret:
                secret = generate_otp_key()
                cursor.execute('UPDATE users SET totp_secret = ? WHERE id = ?', (secret, user[0]))
                conn.commit()
            conn.close()
            begin_pending_2fa('student', user[0], user[1], user[3], secret, setup)
            return redirect(url_for('verify_2fa'))
        else:
            conn.close()
            attempts = session.get('login_attempts', 0) + 1
            session['login_attempts'] = attempts

            write_audit_log('login', 'failure', user_id=user[0] if user else None)

            if user:
                check_suspicious_activity(user[0])

            if attempts >= MAX_ATTEMPTS:
                lockout_end = datetime.now() + timedelta(minutes=LOCKOUT_MINUTES)
                session['lockout_until'] = lockout_end.isoformat()
                write_audit_log('account_lockout', 'failure', user_id=user[0] if user else None)
                flash(f'Account locked for {LOCKOUT_MINUTES} minutes due to too many failed attempts.')
            else:
                remaining_tries = MAX_ATTEMPTS - attempts
                flash(f'Invalid email or password. {remaining_tries} attempt(s) remaining.')
    return render_template('login.html')

@app.route('/2fa/verify', methods=['GET', 'POST'])
def verify_2fa():
    if 'pending_2fa_id' not in session:
        return redirect(url_for('login'))

    secret = session['pending_2fa_secret']
    setup = session.get('pending_2fa_setup', False)
    account_name = session['pending_2fa_name']
    if setup:
        account_label = f"{account_name} ({session['pending_2fa_id']})"
    else:
        account_label = account_name

    totp = pyotp.TOTP(secret)
    provisioning_uri = totp.provisioning_uri(
        name=account_label,
        issuer_name='School Management System'
    )
    qr_image = qrcode.make(provisioning_uri)
    qr_buffer = io.BytesIO()
    qr_image.save(qr_buffer, format='PNG')
    qr_data_uri = 'data:image/png;base64,' + base64.b64encode(qr_buffer.getvalue()).decode('ascii')

    if request.method == 'POST':
        code = request.form.get('code', '').strip().replace(' ', '')
        account_id = session['pending_2fa_id']
        if totp.verify(code, valid_window=1):
            account_type = session['pending_2fa_type']
            account_id = session['pending_2fa_id']
            role = session['pending_2fa_role']
            name = session['pending_2fa_name']
            username = session.get('pending_2fa_username')

            if account_type == 'student' and setup:
                conn = sqlite3.connect('school.db')
                conn.execute(
                    'UPDATE users SET totp_secret = ?, totp_enabled = 1 WHERE id = ?',
                    (secret, account_id)
                )
                conn.commit()
                conn.close()
            elif account_type == 'admin' and setup:
                conn = sqlite3.connect('school.db')
                conn.execute(
                    'UPDATE admin_totp SET enabled = 1 WHERE username = ?',
                    (username,)
                )
                conn.commit()
                conn.close()

            session.clear()
            session['sid'] = create_user_session(account_id, role)
            session.permanent = True
            session['user_id'] = account_id
            session['role'] = role
            session['name'] = name
            session['2fa_verified'] = True
            session.pop('login_attempts', None)
            write_audit_log('login', 'success', user_id=account_id)

            if role == 'admin':
                return redirect(url_for('admin_dashboard'))
            return redirect(url_for('student_dashboard'))

        session['2fa_attempts'] = session.get('2fa_attempts', 0) + 1
        if session['2fa_attempts'] >= MAX_ATTEMPTS:
            failed_account_id = session['pending_2fa_id']
            clear_pending_2fa()
            session.pop('2fa_attempts', None)
            write_audit_log('login', 'failure', user_id=failed_account_id)
            flash('Too many invalid 2FA codes. Please login again.')
            return redirect(url_for('login'))
        remaining = MAX_ATTEMPTS - session['2fa_attempts']
        write_audit_log('2fa_verification', 'failure', user_id=account_id)
        flash(f'Invalid authentication code. {remaining} attempt(s) remaining.')

    return render_template(
        '2fa_verify.html',
        setup=setup,
        qr_data_uri=qr_data_uri
    )

@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        name = request.form['name']
        email = request.form['email']
        password = request.form['password']
        
        conn = sqlite3.connect('school.db')
        cursor = conn.cursor()
        
        # Check if email already exists
        cursor.execute('SELECT id FROM users WHERE email = ?', (email,))
        if cursor.fetchone():
            flash('Email already registered')
            conn.close()
            return render_template('register.html')
        
        # Insert new user
        hashed_password = hash_password(password)
        cursor.execute('INSERT INTO users (name, email, password, role) VALUES (?, ?, ?, ?)', 
                      (name, email, hashed_password, 'student'))
        
        # Create default absence record for new student
        student_id = cursor.lastrowid
        
        conn.commit()
        conn.close()
        
        flash('Registration successful! Please login.')
        return redirect(url_for('login'))
    
    return render_template('register.html')

@app.route('/admin_dashboard', methods=['GET', 'POST'])
@admin_required
def admin_dashboard():
    if request.method == 'POST':
        student_id = request.form['student_id']
        module_name = request.form['module_name']
        grade = request.form['grade']
        try:
            grade_value = float(grade)
            if not 0 <= grade_value <= 20:
                write_audit_log("Invalid grade submission", "failure")
                return "Error: Grade must be between 0 and 20.", 400
        except (ValueError, TypeError):
            write_audit_log("Invalid grade submission", "failure")
            return "Error: Grade must be a valid number.", 400
        absences = request.form['absences']
        teacher_name = request.form.get('teacher_name', '')
        academic_year = request.form.get('academic_year', '2024-2025')
        semester = request.form.get('semester', '1')
        
        try:
            conn = sqlite3.connect('school.db')
            cursor = conn.cursor()
        
            # Update or insert grade
            # Previous vulnerability: module_name from the Add/Update Student
            # Data form was inserted directly into this SQL query.
            # Example input before the fix: ' OR '1'='1' --
            # This caused "Student data update failed" instead of success.
            # Fix: bind module_name as a parameter so SQL-looking input remains
            # literal data and cannot change the query logic.
            cursor.execute(
                'SELECT id FROM grades WHERE student_id = ? AND module_name = ? AND academic_year = ? AND semester = ?',
                (student_id, module_name, academic_year, semester)
            )
            existing_grade = cursor.fetchone()
        
            if existing_grade:
                cursor.execute('''
                    UPDATE grades 
                    SET grade = ?, teacher_name = ? 
                    WHERE student_id = ? AND module_name = ? AND academic_year = ? AND semester = ?
                ''', (encrypt_grade(grade_value), teacher_name, student_id, module_name, academic_year, semester))
            else:
                cursor.execute('''
                    INSERT INTO grades 
                    (student_id, module_name, grade, teacher_name, academic_year, semester) 
                    VALUES (?, ?, ?, ?, ?, ?)
                ''', (student_id, module_name, encrypt_grade(grade_value), teacher_name, academic_year, semester))
        
            # Update or insert module-specific absences
            cursor.execute('''
                SELECT id FROM absences 
                WHERE student_id = ? AND module_name = ? AND academic_year = ? AND semester = ?
            ''', (student_id, module_name, academic_year, semester))
        
            existing_absence = cursor.fetchone()
        
            if existing_absence:
                cursor.execute('''
                    UPDATE absences 
                    SET count = ? 
                    WHERE student_id = ? AND module_name = ? AND academic_year = ? AND semester = ?
                ''', (absences, student_id, module_name, academic_year, semester))
            else:
                cursor.execute('''
                    INSERT INTO absences 
                    (student_id, module_name, count, academic_year, semester) 
                    VALUES (?, ?, ?, ?, ?)
                ''', (student_id, module_name, absences, academic_year, semester))
        
            conn.commit()
            conn.close()

            write_audit_log(
                action='student_information_update',
                status='success',
                user_id=session.get('user_id'),
                target_user_id=student_id
            )
        
            flash('Student data updated successfully!')
            return redirect(url_for('admin_dashboard'))
        except Exception:
            # Record failed attempts without logging submitted values or credentials.
            try:
                conn.close()
            except (NameError, sqlite3.Error):
                pass
            write_audit_log(
                action='student_information_update',
                status='failure',
                user_id=session.get('user_id'),
                target_user_id=student_id
            )
            flash('Student data update failed. Please check the submitted information and try again.')
            return redirect(url_for('admin_dashboard'))
    
    # Get filter parameters
    academic_year = request.args.get('academic_year', '2024-2025')
    module_filter = request.args.get('module', '')
    teacher_filter = request.args.get('teacher', '')
    risk_filter = request.args.get('risk', '')
    semester_filter = request.args.get('semester', '')
    
    # Get all students with their grades and absences
    conn = sqlite3.connect('school.db')
    cursor = conn.cursor()
    
    # Build query with filters
    query = '''
        SELECT u.id, u.name, u.email, 
               g.module_name,
               g.grade,
               COALESCE(a.count, 0) as absences,
               g.teacher_name,
               g.academic_year,
               g.semester
        FROM users u
        LEFT JOIN grades g ON u.id = g.student_id
        LEFT JOIN absences a ON (u.id = a.student_id AND g.module_name = a.module_name 
                                AND g.academic_year = a.academic_year AND g.semester = a.semester)
        WHERE u.role = 'student'
    '''
    
    params = []
    if academic_year:
        query += ' AND (g.academic_year = ? OR g.academic_year IS NULL)'
        params.append(academic_year)
    if module_filter:
        query += ' AND g.module_name LIKE ?'
        params.append(f'%{module_filter}%')
    if teacher_filter:
        query += ' AND g.teacher_name LIKE ?'
        params.append(f'%{teacher_filter}%')
    if semester_filter:
        query += ' AND g.semester = ?'
        params.append(semester_filter)
    
    query += ' ORDER BY u.name'
    
    try:
        cursor.execute(query, params)
        students_data = _decrypt_grade_rows(cursor.fetchall(), 4)
        
        # Get unique values for filters
        cursor.execute('SELECT DISTINCT academic_year FROM grades WHERE academic_year IS NOT NULL')
        academic_years = [row[0] for row in cursor.fetchall()]
        
        cursor.execute('SELECT DISTINCT module_name FROM grades WHERE module_name IS NOT NULL')
        modules = [row[0] for row in cursor.fetchall()]
        
        cursor.execute('SELECT DISTINCT teacher_name FROM grades WHERE teacher_name IS NOT NULL')
        teachers = [row[0] for row in cursor.fetchall()]
        
        cursor.execute('SELECT DISTINCT semester FROM grades WHERE semester IS NOT NULL')
        semesters = [row[0] for row in cursor.fetchall()]
        
        # Process data to group by student
        students = {}
        for row in students_data:
            if len(row) < 9:  # Skip incomplete rows
                continue
                
            student_id, name, email, module_name, grade, absences, teacher_name, year, semester = row
            
            if student_id not in students:
                students[student_id] = {
                    'id': student_id,
                    'name': name,
                    'email': email,
                    'absences': absences,
                    'modules': [],
                    'risk_level': get_student_risk_level(student_id),
                    'avg_grade': 0,
                    'total_modules': 0
                }
            
            if module_name:  # Only add if module name exists
                students[student_id]['modules'].append({
                    'name': module_name,
                    'grade': grade,
                    'status': 'Admis' if grade >= 10 else 'Non Admis',
                    'teacher': teacher_name,
                    'year': year,
                    'semester': semester,
                    'absences': absences
                })
                students[student_id]['total_modules'] += 1
                students[student_id]['avg_grade'] += grade
        
        # Calculate average grades
        for student in students.values():
            if student['total_modules'] > 0:
                student['avg_grade'] = student['avg_grade'] / student['total_modules']
        
        # Apply risk filter
        if risk_filter:
            students = {k: v for k, v in students.items() if v['risk_level'] == risk_filter}
    except Exception as e:
        flash(f'Error: {str(e)}')
        students = {}
        academic_years = []
        modules = []
        teachers = []
        semesters = []
    
    conn.close()
    
    return render_template('admin_dashboard.html', 
                         students=students.values(),
                         academic_years=academic_years,
                         modules=modules,
                         teachers=teachers,
                         semesters=semesters,
                         current_filters={
                             'academic_year': academic_year,
                             'module': module_filter,
                             'teacher': teacher_filter,
                             'risk': risk_filter,
                             'semester': semester_filter
                         })

@app.route('/student_dashboard', methods=['GET', 'POST'])
@login_required
def student_dashboard():
    if session.get('role') == 'admin':
        return redirect(url_for('admin_dashboard'))
    
    conn = sqlite3.connect('school.db')
    cursor = conn.cursor()
    
    # Get student's grades with absences for each module
    cursor.execute('''
        SELECT g.module_name, g.grade, g.teacher_name, g.academic_year, g.semester,
               COALESCE(a.count, 0) as absences
        FROM grades g
        LEFT JOIN absences a ON (g.student_id = a.student_id AND g.module_name = a.module_name 
                                AND g.academic_year = a.academic_year AND g.semester = a.semester)
        WHERE g.student_id = ? 
        ORDER BY g.academic_year, g.semester, g.module_name
    ''', (session['user_id'],))
    grades = _decrypt_grade_rows(cursor.fetchall(), 1)

    # Change address or phone number
    if request.method == 'POST':
        address = request.form['address']
        phone = request.form['phone']

        cursor.execute("""
            UPDATE users
            SET address = ?, phone = ?
            WHERE id = ?
            """, (address, phone, session['user_id']))

        conn.commit()

    cursor.execute(
            "SELECT address, phone FROM users WHERE id = ?",
            (session['user_id'],)
        )
    
    address, phone = cursor.fetchone()
    
    conn.close()
    
    # Process grades with status
    processed_grades = []
    total_absences = 0
    
    for module_name, grade, teacher_name, academic_year, semester, module_absences in grades:
        processed_grades.append({
            'module': module_name,
            'grade': grade,
            'status': 'Admis' if grade >= 10 else 'Non Admis',
            'teacher': teacher_name,
            'year': academic_year,
            'semester': semester,
            'absences': module_absences
        })
        total_absences += module_absences
    
    # Get risk level and ranking
    risk_level = get_student_risk_level(session['user_id'])
    ranking, total_students, avg_grade = get_student_ranking(session['user_id'])
    
    # Get performance evolution
    evolution_data = get_student_evolution(session['user_id'])
    
    return render_template('student_dashboard.html', 
                         grades=processed_grades, 
                         total_absences=total_absences,
                         name=session['name'],
                         risk_level=risk_level,
                         ranking=ranking,
                         total_students=total_students,
                         avg_grade=avg_grade,
                         evolution_data=evolution_data,
                         address=address,
                         phone=phone)

@app.route('/analytics')
@admin_required
def analytics():
    conn = sqlite3.connect('school.db')
    cursor = conn.cursor()
    
    cursor.execute('SELECT COUNT(*) FROM users WHERE role = "student"')
    total_students = cursor.fetchone()[0]

    cursor.execute('SELECT grade FROM grades')
    all_grades = [row[0] for row in _decrypt_grade_rows(cursor.fetchall(), 0)]
    overall_avg = _average_grade_values(all_grades) or 0
    failed_modules = sum(grade < 10 for grade in all_grades)
    total_modules = len(all_grades)

    cursor.execute('''
        SELECT u.id, u.name,
               (SELECT SUM(count) FROM absences WHERE student_id = u.id) as absences
        FROM users u
        WHERE u.role = 'student'
    ''')
    students = cursor.fetchall()
    cursor.execute('SELECT student_id, grade FROM grades')
    student_grade_rows = _decrypt_grade_rows(cursor.fetchall(), 1)
    grades_by_student = {}
    for student_id, grade in student_grade_rows:
        grades_by_student.setdefault(student_id, []).append(grade)

    at_risk_students = []
    for student_id, name, absences in students:
        student_average = _average_grade_values(grades_by_student.get(student_id, []))
        if ((student_average is not None and student_average < 10) or
                (absences is not None and absences > 10)):
            at_risk_students.append((name, student_average, absences))

    cursor.execute('SELECT module_name, grade FROM grades')
    module_grade_rows = _decrypt_grade_rows(cursor.fetchall(), 1)
    grades_by_module = {}
    for module_name, grade in module_grade_rows:
        grades_by_module.setdefault(module_name, []).append(grade)
    module_performance = [
        (module_name, _average_grade_values(grades), len(grades))
        for module_name, grades in grades_by_module.items()
    ]
    module_performance.sort(key=lambda item: item[1], reverse=True)

    cursor.execute('SELECT academic_year, semester, grade FROM grades')
    performance_evolution = _performance_evolution(
        _decrypt_grade_rows(cursor.fetchall(), 2)
    )
    
    conn.close()
    
    return render_template('analytics.html',
                         total_students=total_students,
                         overall_avg=overall_avg,
                         failed_modules=failed_modules,
                         total_modules=total_modules,
                         at_risk_students=at_risk_students,
                         module_performance=module_performance,
                         performance_evolution=performance_evolution)

@app.route('/export_data')
@admin_required
def export_data():
    format_type = request.args.get('format', 'csv')
    
    conn = sqlite3.connect('school.db')
    
    if format_type == 'excel':
        # Create Excel file with simplified pandas approach
        query = '''
            SELECT u.name, u.email, g.module_name, g.grade, g.teacher_name, 
                   g.academic_year, g.semester, 
                   COALESCE(a.count, 0) as absences
            FROM users u
            LEFT JOIN grades g ON u.id = g.student_id
            LEFT JOIN absences a ON (u.id = a.student_id AND g.module_name = a.module_name 
                                    AND g.academic_year = a.academic_year AND g.semester = a.semester)
            WHERE u.role = 'student'
            ORDER BY u.name, g.academic_year, g.semester, g.module_name
        '''
        
        try:
            # Get data using cursor instead of pandas
            cursor = conn.cursor()
            cursor.execute(query)
            data = _decrypt_grade_rows(cursor.fetchall(), 3)
            
            # Process data manually
            processed_data = []
            for row in data:
                grade = row[3]
                status = 'Admis' if grade and grade >= 10 else 'Non Admis' if grade is not None else 'N/A'
                processed_row = [
                    row[0],  # Student Name
                    row[1],  # Email
                    row[2] or 'N/A',  # Module
                    f"{grade:.2f}" if grade is not None else 'N/A',  # Grade
                    row[4] or 'N/A',  # Teacher
                    row[5] or 'N/A',  # Academic Year
                    row[6] or 'N/A',  # Semester
                    str(row[7]),  # Absences
                    status  # Status
                ]
                processed_data.append(processed_row)
            
            # Calculate summary data
            students = set([row[0] for row in data])
            total_students = len(students)
            grades = [row[3] for row in data if row[3] is not None]
            avg_grade = sum(grades) / len(grades) if grades else 0
            passed = len([g for g in grades if g >= 10])
            failed = len(grades) - passed
            success_rate = (passed / len(grades) * 100) if grades else 0
            
            # Create Excel file using openpyxl directly
            from openpyxl import Workbook
            wb = Workbook()
            
            # Student Data sheet
            ws1 = wb.active
            ws1.title = "Student Data"
            headers = ['Student Name', 'Email', 'Module', 'Grade', 'Teacher', 
                      'Academic Year', 'Semester', 'Absences', 'Status']
            ws1.append(headers)
            
            for row in processed_data:
                ws1.append(row)
            
            # Summary sheet
            ws2 = wb.create_sheet("Summary")
            summary_headers = ['Metric', 'Value']
            ws2.append(summary_headers)
            ws2.append(['Total Students', total_students])
            ws2.append(['Overall Average', f"{avg_grade:.2f}/20"])
            ws2.append(['Success Rate', f"{success_rate:.1f}%"])
            ws2.append(['Failed Modules', failed])
            
            # Save to memory
            output = io.BytesIO()
            wb.save(output)
            output.seek(0)
            conn.close()
            
            # Send as Excel file
            return send_file(
                output,
                mimetype='application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
                as_attachment=True,
                download_name=f'student_data_{datetime.now().strftime("%Y%m%d")}.xlsx'
            )
            
        except Exception as e:
            conn.close()
            return f"Error generating export file: {str(e)}", 500
    
    elif format_type == 'pdf':
        try:
            # Create PDF report using FPDF (no external dependencies)
            cursor = conn.cursor()
            
            # Get student data with proper join between grades and absences
            cursor.execute('''
                SELECT u.name, u.email, g.module_name, g.grade, g.teacher_name, 
                       g.academic_year, g.semester, 
                       COALESCE(a.count, 0) as absences
                FROM users u
                LEFT JOIN grades g ON u.id = g.student_id
                LEFT JOIN absences a ON (u.id = a.student_id AND g.module_name = a.module_name 
                                        AND g.academic_year = a.academic_year AND g.semester = a.semester)
                WHERE u.role = 'student'
                ORDER BY u.name, g.academic_year, g.semester, g.module_name
            ''')
            student_data = _decrypt_grade_rows(cursor.fetchall(), 3)
            
            # Get overall statistics
            cursor.execute('SELECT COUNT(*) FROM users WHERE role = "student"')
            total_students = cursor.fetchone()[0]
            
            cursor.execute('SELECT grade FROM grades')
            all_grades = [row[0] for row in _decrypt_grade_rows(cursor.fetchall(), 0)]
            overall_avg = _average_grade_values(all_grades) or 0
            failed_modules = sum(grade < 10 for grade in all_grades)
            total_modules = len(all_grades)
            
            success_rate = ((total_modules - failed_modules) / total_modules * 100) if total_modules > 0 else 0
            
            # Get at-risk students for the report
            cursor.execute('''
                SELECT u.id, u.name,
                       (SELECT SUM(count) FROM absences WHERE student_id = u.id)
                FROM users u
                WHERE u.role = 'student'
            ''')
            students = cursor.fetchall()
            cursor.execute('SELECT student_id, grade FROM grades')
            student_grade_rows = _decrypt_grade_rows(cursor.fetchall(), 1)
            grades_by_student = {}
            for student_id, grade in student_grade_rows:
                grades_by_student.setdefault(student_id, []).append(grade)
            at_risk_students = []
            for student_id, name, absences in students:
                student_average = _average_grade_values(
                    grades_by_student.get(student_id, [])
                )
                if ((student_average is not None and student_average < 10) or
                        (absences is not None and absences > 10)):
                    at_risk_students.append((name, student_average, absences))

            cursor.execute('SELECT module_name, grade FROM grades')
            module_grade_rows = _decrypt_grade_rows(cursor.fetchall(), 1)
            grades_by_module = {}
            for module_name, grade in module_grade_rows:
                grades_by_module.setdefault(module_name, []).append(grade)
            module_performance = [
                (module_name, _average_grade_values(grades), len(grades))
                for module_name, grades in grades_by_module.items()
            ]
            module_performance.sort(key=lambda item: item[1], reverse=True)
            
            conn.close()
            
            # Create PDF using FPDF
            class PDF(FPDF):
                def header(self):
                    # Logo - if you have one
                    # self.image('logo.png', 10, 8, 33)
                    self.set_font('Arial', 'B', 15)
                    self.cell(0, 10, 'School Management System - Performance Report', 0, 1, 'C')
                    self.set_font('Arial', 'I', 10)
                    self.cell(0, 10, f'Generated on {datetime.now().strftime("%d/%m/%Y")}', 0, 1, 'C')
                    self.ln(5)
                
                def footer(self):
                    self.set_y(-15)
                    self.set_font('Arial', 'I', 8)
                    self.cell(0, 10, f'Page {self.page_no()}', 0, 0, 'C')
                
                def section_title(self, title):
                    self.set_font('Arial', 'B', 12)
                    self.set_fill_color(100, 149, 237)  # Cornflower blue
                    self.cell(0, 10, title, 0, 1, 'L', True)
                    self.ln(5)
                
                def table_header(self, headers):
                    self.set_font('Arial', 'B', 10)
                    self.set_fill_color(200, 220, 255)
                    
                    # Calculate column widths based on content
                    col_widths = []
                    total_width = self.w - 20  # Page width minus margins
                    
                    # Simple algorithm - divide equally for now
                    col_width = total_width / len(headers)
                    
                    for header in headers:
                        self.cell(col_width, 7, header, 1, 0, 'C', True)
                    self.ln()
                
                def table_row(self, data, col_widths=None):
                    self.set_font('Arial', '', 9)
                    
                    if not col_widths:
                        # Use equal width for columns
                        col_width = (self.w - 20) / len(data)
                        col_widths = [col_width] * len(data)
                    
                    for i, item in enumerate(data):
                        # Convert any non-string data
                        if item is None:
                            item = 'N/A'
                        elif not isinstance(item, str):
                            item = str(item)
                        
                        # Make sure cell doesn't overflow to next page
                        if self.get_y() + 7 > self.page_break_trigger:
                            self.add_page()
                        
                        self.cell(col_widths[i], 7, item, 1, 0, 'L')
                    self.ln()
            
            # Initialize PDF
            pdf = PDF()
            pdf.set_auto_page_break(True, margin=15)
            pdf.add_page()
            
            # Summary section
            pdf.section_title('Performance Summary')
            pdf.set_font('Arial', '', 10)
            pdf.cell(40, 10, f'Total Students: {total_students}', 0, 0)
            pdf.cell(60, 10, f'Overall Average: {overall_avg:.2f}/20', 0, 0)
            pdf.cell(50, 10, f'Success Rate: {success_rate:.1f}%', 0, 0)
            pdf.cell(40, 10, f'Failed Modules: {failed_modules}/{total_modules}', 0, 1)
            pdf.ln(5)
            
            # Students at Risk section
            if at_risk_students:
                pdf.add_page()
                pdf.section_title('Students at Risk')
                
                # Table header
                headers = ['Student Name', 'Average Grade', 'Absences', 'Risk Level', 'Recommendations']
                pdf.table_header(headers)
                
                # Table data
                for name, avg_grade, absences in at_risk_students:
                    risk_level = 'High' if (avg_grade or 0) < 10 and absences > 10 else 'Medium'
                    recommendation = "Weekly tutoring + checks" if risk_level == "High" else "Study groups + practice"
                    pdf.table_row([name, f"{avg_grade:.2f}/20", str(absences), risk_level, recommendation])
                pdf.ln(10)
            
            # Module Performance section
            if module_performance:
                pdf.add_page()
                pdf.section_title('Module Performance')
                
                # Table header
                headers = ['Module', 'Average Grade', 'Students', 'Success Rate']
                pdf.table_header(headers)
                
                # Table data
                for module_name, avg_grade, student_count in module_performance:
                    module_success = (avg_grade / 20 * 100) if avg_grade else 0
                    pdf.table_row([
                        module_name, 
                        f"{avg_grade:.2f}/20", 
                        str(student_count), 
                        f"{module_success:.1f}%"
                    ])
                pdf.ln(10)
            
            # Student Performance Data section
            pdf.add_page()
            pdf.section_title('Student Performance Data')
            
            # Limit columns to fit on page - show most important ones
            headers = ['Name', 'Email', 'Module', 'Grade', 'Teacher', 'Absences']
            pdf.table_header(headers)
            
            # Table data (limited to key columns)
            for student in student_data:
                pdf.table_row([
                    student[0],    # name
                    student[1],    # email
                    student[2] or 'N/A',   # module
                    f"{student[3]:.2f}" if student[3] else 'N/A',  # grade
                    student[4] or 'N/A',   # teacher
                    str(student[7] or '0')  # absences
                ])
            
            # Get PDF as bytes
            pdf_bytes = pdf.output(dest='S').encode('latin1')
            
            # Return PDF file
            return send_file(
                io.BytesIO(pdf_bytes),
                mimetype='application/pdf',
                as_attachment=True,
                download_name=f'student_report_{datetime.now().strftime("%Y%m%d")}.pdf'
            )
            
        except Exception as e:
            return f"Error generating report: {str(e)}", 500
    
    else:  # CSV
        cursor = conn.cursor()
        cursor.execute('''
            SELECT u.name, u.email, g.module_name, g.grade, g.teacher_name, 
                   g.academic_year, g.semester, 
                   COALESCE(a.count, 0) as absences
            FROM users u
            LEFT JOIN grades g ON u.id = g.student_id
            LEFT JOIN absences a ON (u.id = a.student_id AND g.module_name = a.module_name 
                                    AND g.academic_year = a.academic_year AND g.semester = a.semester)
            WHERE u.role = 'student'
            ORDER BY u.name, g.academic_year, g.semester, g.module_name
        ''')
        
        data = cursor.fetchall()
        data = _decrypt_grade_rows(data, 3)
        conn.close()
        
        # Create CSV in memory with improved formatting
        output = io.StringIO()
        writer = csv.writer(output)
        writer.writerow(['Name', 'Email', 'Module', 'Grade', 'Teacher', 'Academic Year', 'Semester', 'Absences', 'Status'])
        
        # Add status column and format grades
        formatted_data = []
        for row in data:
            # Calculate status
            grade = row[3]
            status = 'Admis' if grade and grade >= 10 else 'Non Admis' if grade is not None else 'N/A'
            
            # Format grade to 2 decimal places if not None
            formatted_grade = f"{grade:.2f}" if grade is not None else 'N/A'
            
            # Create new row with formatted data
            new_row = [
                row[0],                    # Name
                row[1],                    # Email
                row[2] or 'N/A',           # Module
                formatted_grade,           # Grade
                row[4] or 'N/A',           # Teacher
                row[5] or 'N/A',           # Academic Year
                row[6] or 'N/A',           # Semester
                str(row[7]),               # Absences
                status                     # Status
            ]
            formatted_data.append(new_row)
        
        # Write the formatted data
        writer.writerows(formatted_data)
        
        # Add summary data
        writer.writerow([])
        writer.writerow(['SUMMARY'])
        
        # Calculate summary metrics
        students = set([row[0] for row in data])
        total_students = len(students)
        grades = [row[3] for row in data if row[3] is not None]
        avg_grade = sum(grades) / len(grades) if grades else 0
        passed = len([g for g in grades if g >= 10])
        failed = len(grades) - passed
        success_rate = (passed / len(grades) * 100) if grades else 0
        
        # Write summary rows
        writer.writerow(['Total Students', total_students])
        writer.writerow(['Overall Average', f"{avg_grade:.2f}/20"])
        writer.writerow(['Success Rate', f"{success_rate:.1f}%"])
        writer.writerow(['Failed Modules', failed])
        
        output.seek(0)
        
        return send_file(
            io.BytesIO(output.getvalue().encode('utf-8')),
            mimetype='text/csv',
            as_attachment=True,
            download_name=f'student_data_{datetime.now().strftime("%Y%m%d")}.csv'
        )

@app.route('/api/student_risk/<int:student_id>')
@admin_required
def api_student_risk(student_id):
    risk_level = get_student_risk_level(student_id)
    return jsonify({'risk_level': risk_level})

@app.route('/api/performance_evolution')
@admin_required
def api_performance_evolution():
    conn = sqlite3.connect('school.db')
    cursor = conn.cursor()
    
    cursor.execute('''
        SELECT academic_year, semester, grade
        FROM grades
    ''')
    performance_data = _performance_evolution(
        _decrypt_grade_rows(cursor.fetchall(), 2)
    )
    conn.close()
    return jsonify(performance_data)

@app.route('/logout', methods=['POST'])
def logout():
    if 'user_id' in session:
        write_audit_log('logout', 'success', user_id=session.get('user_id'))
        revoke_user_session(session.get('sid'), 'logout')
    session.clear()
    return redirect(url_for('login'))

if __name__ == '__main__':
    init_db()
    app.run(debug=True)