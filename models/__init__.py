from flask_login import UserMixin
from db import get_connection


class User(UserMixin):
    def __init__(self, user_id, username, role, full_name, email,
                 department, is_active, risk_score, doctor_id=None):
        self.user_id    = user_id
        self.username   = username
        self.role       = role
        self.full_name  = full_name
        self.email      = email
        self.department = department
        self._is_active = is_active
        self.risk_score = risk_score
        self.doctor_id  = doctor_id

    def get_id(self):
        return str(self.user_id)

    @property
    def is_active(self):
        return bool(self._is_active)

    def to_dict(self):
        return {
            'user_id':    self.user_id,
            'username':   self.username,
            'role':       self.role,
            'full_name':  self.full_name,
            'department': self.department,
            'risk_score': self.risk_score,
            'doctor_id':  self.doctor_id,
        }

    @staticmethod
    def get_by_id(user_id):
        conn = get_connection()
        try:
            with conn.cursor() as cursor:
                cursor.execute("SELECT * FROM users WHERE user_id = %s", (user_id,))
                row = cursor.fetchone()
            if row:
                return User(
                    row['user_id'], row['username'], row['role'],
                    row['full_name'], row['email'], row['department'],
                    row['is_active'], row['risk_score'], row.get('doctor_id')
                )
        finally:
            conn.close()
        return None

    @staticmethod
    def get_by_username(username):
        conn = get_connection()
        try:
            with conn.cursor() as cursor:
                cursor.execute("SELECT * FROM users WHERE username = %s", (username,))
                return cursor.fetchone()
        finally:
            conn.close()
