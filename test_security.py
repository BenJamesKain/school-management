import os
import re
import sqlite3
import tempfile
import unittest

os.environ.setdefault('FLASK_SECRET_KEY', 'security-tests-only-secret')

from app import app, init_db


class SecurityRegressionTests(unittest.TestCase):
    def setUp(self):
        self.original_cwd = os.getcwd()
        self.temp_dir = tempfile.TemporaryDirectory()
        os.chdir(self.temp_dir.name)

        app.config.update(
            TESTING=True,
            SECRET_KEY='security-tests-only-secret',
            WTF_CSRF_ENABLED=True,
            WTF_CSRF_TIME_LIMIT=None,
        )
        init_db()

        conn = sqlite3.connect('school.db')
        self.target_student_id = conn.execute(
            "INSERT INTO users (name, email, password, role) VALUES (?, ?, ?, ?)",
            ('Target Student', 'target@example.test', 'unused', 'student'),
        ).lastrowid
        other_student_id = conn.execute(
            "INSERT INTO users (name, email, password, role) VALUES (?, ?, ?, ?)",
            ('Other Student', 'other@example.test', 'unused', 'student'),
        ).lastrowid
        conn.execute(
            '''
            INSERT INTO grades
                (student_id, module_name, grade, teacher_name, academic_year, semester)
            VALUES (?, ?, ?, ?, ?, ?)
            ''',
            (other_student_id, 'History', 12, 'Teacher', '2024-2025', '1'),
        )
        conn.commit()
        conn.close()

        self.client = app.test_client()
        with self.client.session_transaction() as state:
            state.update(
                user_id='admin',
                role='admin',
                name='Administrator',
                **{'2fa_verified': True},
            )

    def tearDown(self):
        os.chdir(self.original_cwd)
        self.temp_dir.cleanup()

    def csrf_token_from(self, response):
        page = response.get_data(as_text=True)
        match = re.search(
            r'<input[^>]*name="csrf_token"[^>]*value="([^"]+)"',
            page,
        )
        self.assertIsNotNone(match, 'The form should contain a CSRF token.')
        return match.group(1)

    def test_registration_rejects_post_without_csrf_token(self):
        response = self.client.post(
            '/register',
            data={
                'name': 'CSRF Test',
                'email': 'csrf@example.test',
                'password': 'password1',
            },
        )
        self.assertEqual(response.status_code, 400)

        conn = sqlite3.connect('school.db')
        account = conn.execute(
            'SELECT id FROM users WHERE email = ?',
            ('csrf@example.test',),
        ).fetchone()
        conn.close()
        self.assertIsNone(account)

    def test_admin_grade_update_rejects_post_without_csrf_token(self):
        response = self.client.post(
            '/admin_dashboard',
            data={
                'student_id': self.target_student_id,
                'module_name': 'Biology',
                'grade': '15',
                'absences': '0',
                'teacher_name': 'Teacher',
                'academic_year': '2024-2025',
                'semester': '1',
            },
        )
        self.assertEqual(response.status_code, 400)

        conn = sqlite3.connect('school.db')
        grade_count = conn.execute(
            'SELECT COUNT(*) FROM grades WHERE student_id = ?',
            (self.target_student_id,),
        ).fetchone()[0]
        conn.close()
        self.assertEqual(grade_count, 0)

    def test_sql_shaped_module_name_is_stored_as_literal_with_valid_token(self):
        form = self.client.get('/admin_dashboard')
        token = self.csrf_token_from(form)
        module_name = "Biology' OR '1'='1' OR module_name='Biology"

        response = self.client.post(
            '/admin_dashboard',
            data={
                'csrf_token': token,
                'student_id': self.target_student_id,
                'module_name': module_name,
                'grade': '15',
                'absences': '0',
                'teacher_name': 'Teacher',
                'academic_year': '2024-2025',
                'semester': '1',
            },
        )
        self.assertEqual(response.status_code, 302)

        conn = sqlite3.connect('school.db')
        target_grade = conn.execute(
            'SELECT module_name, grade FROM grades WHERE student_id = ?',
            (self.target_student_id,),
        ).fetchone()
        other_grade = conn.execute(
            'SELECT module_name, grade FROM grades WHERE student_id != ?',
            (self.target_student_id,),
        ).fetchone()
        conn.close()
        self.assertEqual(target_grade, (module_name, 15.0))
        self.assertEqual(other_grade, ('History', 12.0))

    def test_logout_requires_post_and_valid_csrf_token(self):
        self.assertEqual(self.client.get('/logout').status_code, 405)

        form = self.client.get('/admin_dashboard')
        token = self.csrf_token_from(form)
        response = self.client.post('/logout', data={'csrf_token': token})
        self.assertEqual(response.status_code, 302)
        with self.client.session_transaction() as state:
            self.assertNotIn('user_id', state)


if __name__ == '__main__':
    unittest.main()
