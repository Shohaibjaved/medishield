from flask import Blueprint, render_template, redirect, url_for, request, jsonify, flash
from flask_login import login_required, current_user
from functools import wraps
from db import get_connection

admin_bp = Blueprint('admin', __name__)


def admin_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if current_user.role not in ('admin', 'super_admin'):
            return redirect(url_for('query.query_page'))
        return f(*args, **kwargs)
    return decorated


@admin_bp.route('/dashboard')
@login_required
@admin_required
def dashboard():
    conn = get_connection()
    try:
        stats       = _get_today_stats(conn)
        alerts      = _get_recent_alerts(conn, limit=8)
        users       = _get_user_risk_table(conn)
        chart_data  = _get_chart_data(conn)
    finally:
        conn.close()
    return render_template('dashboard.html',
                           stats=stats,
                           alerts=alerts,
                           users=users,
                           chart_data=chart_data)


@admin_bp.route('/audit-logs')
@login_required
@admin_required
def audit_logs():
    conn = get_connection()
    try:
        filters = {
            'username':    request.args.get('username', ''),
            'action':      request.args.get('action', ''),
            'attack_type': request.args.get('attack_type', ''),
            'date':        request.args.get('date', ''),
        }
        logs = _get_audit_logs(conn, filters)
    finally:
        conn.close()
    return render_template('audit_logs.html', logs=logs, filters=filters)


@admin_bp.route('/alerts')
@login_required
@admin_required
def alerts_page():
    conn = get_connection()
    try:
        alerts = _get_all_alerts(conn)
    finally:
        conn.close()
    return render_template('alerts.html', alerts=alerts)


@admin_bp.route('/alerts/<int:alert_id>/resolve', methods=['POST'])
@login_required
@admin_required
def resolve_alert(alert_id):
    conn = get_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute("""
                UPDATE alerts SET is_resolved = TRUE,
                resolved_by = %s, resolved_at = NOW()
                WHERE alert_id = %s
            """, (current_user.username, alert_id))
        conn.commit()
    finally:
        conn.close()
    return redirect(url_for('admin.alerts_page'))


@admin_bp.route('/users')
@login_required
@admin_required
def users_page():
    conn = get_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute("""
                SELECT user_id, username, full_name, role, department,
                       is_active, risk_score, last_login, failed_attempts
                FROM users ORDER BY risk_score DESC
            """)
            users = cursor.fetchall()
    finally:
        conn.close()
    return render_template('users.html', users=users)


@admin_bp.route('/users/<int:user_id>/suspend', methods=['POST'])
@login_required
@admin_required
def suspend_user(user_id):
    conn = get_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute(
                "UPDATE users SET is_active = FALSE WHERE user_id = %s", (user_id,)
            )
        conn.commit()
    finally:
        conn.close()
    return redirect(url_for('admin.users_page'))


@admin_bp.route('/users/<int:user_id>/activate', methods=['POST'])
@login_required
@admin_required
def activate_user(user_id):
    conn = get_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute(
                "UPDATE users SET is_active = TRUE, risk_score = 0, failed_attempts = 0 WHERE user_id = %s",
                (user_id,)
            )
        conn.commit()
    finally:
        conn.close()
    return redirect(url_for('admin.users_page'))


@admin_bp.route('/policies')
@login_required
@admin_required
def policies_page():
    conn = get_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute("SELECT * FROM dlp_policies ORDER BY table_name, column_name")
            policies = cursor.fetchall()
    finally:
        conn.close()
    return render_template('policies.html', policies=policies)


@admin_bp.route('/policies/<int:policy_id>/update', methods=['POST'])
@login_required
@admin_required
def update_policy(policy_id):
    if current_user.role != 'super_admin':
        flash('Only super_admin can modify DLP policies.', 'warning')
        return redirect(url_for('admin.policies_page'))

    sensitivity = request.form.get('sensitivity_level', '').strip()
    allowed_roles = request.form.get('allowed_roles', '').strip()
    mask_for_roles = request.form.get('mask_for_roles', '').strip()
    mask_pattern = request.form.get('mask_pattern', '').strip() or 'none'

    if sensitivity not in ('PUBLIC', 'SENSITIVE', 'HIGHLY_SENSITIVE'):
        flash('Invalid sensitivity level.', 'danger')
        return redirect(url_for('admin.policies_page'))

    conn = get_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute("""
                UPDATE dlp_policies
                SET sensitivity_level = %s,
                    allowed_roles = %s,
                    mask_for_roles = %s,
                    mask_pattern = %s
                WHERE policy_id = %s
            """, (sensitivity, allowed_roles, mask_for_roles, mask_pattern, policy_id))
        conn.commit()
        flash('DLP policy updated.', 'success')
    finally:
        conn.close()

    return redirect(url_for('admin.policies_page'))


# ── Helper query functions ─────────────────────────────────────────────────

def _get_today_stats(conn):
    with conn.cursor() as cursor:
        cursor.execute("""
            SELECT
                COUNT(*) as total,
                COALESCE(SUM(action='ALLOWED'),0) as allowed,
                COALESCE(SUM(action='BLOCKED'),0) as blocked,
                COALESCE(SUM(action='MASKED'),0)  as masked
            FROM audit_logs
            WHERE DATE(timestamp) = CURDATE()
        """)
        stats = cursor.fetchone() or {}

        cursor.execute(
            "SELECT COUNT(*) as cnt FROM alerts WHERE is_resolved = FALSE"
        )
        stats['open_alerts'] = (cursor.fetchone() or {}).get('cnt', 0)

        cursor.execute(
            "SELECT COUNT(*) as cnt FROM users WHERE is_active = TRUE"
        )
        stats['active_users'] = (cursor.fetchone() or {}).get('cnt', 0)
    return stats


def _get_recent_alerts(conn, limit=8):
    with conn.cursor() as cursor:
        cursor.execute("""
            SELECT * FROM alerts
            ORDER BY timestamp DESC LIMIT %s
        """, (limit,))
        return cursor.fetchall()


def _get_user_risk_table(conn):
    with conn.cursor() as cursor:
        cursor.execute("""
            SELECT user_id, username, full_name, role, risk_score, is_active
            FROM users ORDER BY risk_score DESC LIMIT 10
        """)
        return cursor.fetchall()


def _get_audit_logs(conn, filters):
    query = "SELECT * FROM audit_logs WHERE 1=1"
    params = []
    if filters['username']:
        query += " AND username LIKE %s"
        params.append(f"%{filters['username']}%")
    if filters['action']:
        query += " AND action = %s"
        params.append(filters['action'])
    if filters['attack_type']:
        query += " AND attack_type = %s"
        params.append(filters['attack_type'])
    if filters['date']:
        query += " AND DATE(timestamp) = %s"
        params.append(filters['date'])
    query += " ORDER BY timestamp DESC LIMIT 200"
    with conn.cursor() as cursor:
        cursor.execute(query, params)
        return cursor.fetchall()


def _get_all_alerts(conn):
    with conn.cursor() as cursor:
        cursor.execute("SELECT * FROM alerts ORDER BY timestamp DESC")
        return cursor.fetchall()


def _get_chart_data(conn):
    with conn.cursor() as cursor:
        # Last 7 days query counts
        cursor.execute("""
            SELECT DATE(timestamp) as day,
                   COALESCE(SUM(action='ALLOWED'),0) as allowed,
                   COALESCE(SUM(action='BLOCKED'),0) as blocked,
                   COALESCE(SUM(action='MASKED'),0)  as masked
            FROM audit_logs
            WHERE timestamp >= DATE_SUB(NOW(), INTERVAL 7 DAY)
            GROUP BY DATE(timestamp)
            ORDER BY day
        """)
        daily = cursor.fetchall()

        # Attack type breakdown
        cursor.execute("""
            SELECT attack_type, COUNT(*) as cnt
            FROM audit_logs
            WHERE attack_type IS NOT NULL
            GROUP BY attack_type
        """)
        attack_types = cursor.fetchall()

    return {'daily': daily, 'attack_types': attack_types}
