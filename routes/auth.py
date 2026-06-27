from flask import Blueprint, render_template, redirect, url_for, request, flash
from flask_login import login_user, logout_user, login_required, current_user
from models import User
from db import get_connection

auth_bp = Blueprint('auth', __name__)


@auth_bp.route('/login', methods=['GET', 'POST'])
def login():
    if current_user.is_authenticated:
        return redirect(url_for('query.query_page'))

    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '').strip()

        from flask import current_app
        bcrypt = current_app.extensions['bcrypt']

        row = User.get_by_username(username)

        if row and bcrypt.check_password_hash(row['password_hash'], password):
            if not row['is_active']:
                flash('Your account has been suspended. Contact admin.', 'danger')
                _log_failed_attempt(username)
                return render_template('login.html')

            user = User(
                row['user_id'], row['username'], row['role'],
                row['full_name'], row['email'], row['department'],
                row['is_active'], row['risk_score'], row.get('doctor_id')
            )
            login_user(user)
            _reset_failed_attempts(row['user_id'])
            _update_last_login(row['user_id'], request.remote_addr)
            return redirect(url_for('query.query_page'))
        else:
            if row:
                _log_failed_attempt(username, row['user_id'])
            flash('Invalid username or password.', 'danger')

    return render_template('login.html')


@auth_bp.route('/logout')
@login_required
def logout():
    logout_user()
    return redirect(url_for('auth.login'))


def _update_last_login(user_id, ip):
    conn = get_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute(
                "UPDATE users SET last_login = NOW(), last_ip = %s WHERE user_id = %s",
                (ip, user_id)
            )
        conn.commit()
    finally:
        conn.close()


def _reset_failed_attempts(user_id):
    conn = get_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute(
                "UPDATE users SET failed_attempts = 0 WHERE user_id = %s", (user_id,)
            )
        conn.commit()
    finally:
        conn.close()


def _log_failed_attempt(username, user_id=None):
    if not user_id:
        return
    conn = get_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute(
                "UPDATE users SET failed_attempts = failed_attempts + 1 WHERE user_id = %s",
                (user_id,)
            )
            cursor.execute("SELECT failed_attempts FROM users WHERE user_id = %s", (user_id,))
            row = cursor.fetchone()
            if row and row['failed_attempts'] >= 5:
                cursor.execute(
                    "UPDATE users SET is_active = FALSE WHERE user_id = %s", (user_id,)
                )
        conn.commit()
    finally:
        conn.close()
