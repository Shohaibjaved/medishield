from flask import Blueprint, render_template, request
from flask_login import login_required, current_user
from dlp import engine
from db import get_connection

query_bp = Blueprint('query', __name__)


@query_bp.route('/', methods=['GET'])
@query_bp.route('/query', methods=['GET', 'POST'])
@login_required
def query_page():
    result = None

    if request.method == 'POST':
        raw_query = request.form.get('query', '').strip()
        if raw_query:
            ip = request.remote_addr or '127.0.0.1'
            try:
                result = engine.process(raw_query, current_user.to_dict(), ip)
            except Exception as e:
                result = {
                    'action': 'BLOCKED', 'data': [], 'columns': [],
                    'reason': f'System error: {str(e)}', 'attack_type': None,
                    'masked_columns': [], 'row_count': 0,
                    'risk_status': None, 'risk_score': None,
                    'volume_warning': False, 'behavior_alerts': []
                }
            result['submitted_query'] = raw_query

    # Sample queries shown to the user based on role
    sample_queries = _get_sample_queries(current_user.role)

    return render_template('query.html',
                           result=result,
                           sample_queries=sample_queries)


@query_bp.route('/my-activity')
@login_required
def my_activity():
    conn = get_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute("""
                SELECT timestamp, raw_query, action, attack_type,
                       rows_returned, masked_columns, block_reason
                FROM audit_logs
                WHERE user_id = %s
                ORDER BY timestamp DESC
                LIMIT 50
            """, (current_user.user_id,))
            logs = cursor.fetchall()
    finally:
        conn.close()
    return render_template('my_activity.html', logs=logs)


def _get_sample_queries(role):
    samples = {
        'doctor': [
            "SELECT patient_id, full_name, blood_type FROM patients WHERE patient_id = 1",
            "SELECT * FROM medical_records WHERE doctor_id = 1",
            "SELECT full_name, phone FROM patients WHERE patient_id = 3",
        ],
        'nurse': [
            "SELECT patient_id, full_name, blood_type FROM patients",
            "SELECT record_id, visit_date, diagnosis FROM medical_records WHERE patient_id = 2",
        ],
        'receptionist': [
            "SELECT full_name, phone, insurance_id FROM patients",
            "SELECT appointment_id, patient_id, doctor_id, appointment_date, status FROM appointments WHERE status = 'Scheduled'",
        ],
        'analyst': [
            "SELECT patient_id, full_name FROM patients",
            "SELECT COUNT(*) as total FROM patients",
        ],
        'admin': [
            "SELECT user_id, username, role, risk_score FROM users",
            "SELECT * FROM alerts WHERE is_resolved = 0",
        ],
        'super_admin': [
            "SELECT * FROM users",
            "SELECT * FROM dlp_policies WHERE table_name = 'patients'",
        ],
    }
    return samples.get(role, [])
