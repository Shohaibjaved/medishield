import re
from db import get_connection
from dlp import sql_parser, injection_detector, access_control
from dlp import volume_monitor, data_masking, behavior_analyzer, audit_logger
from config import Config


def process(raw_query, user, ip_address='127.0.0.1'):
    """
    Main DLP pipeline. Runs all checks then executes query.
    Returns a result dict with action, data, reason, etc.
    """
    # Strip a single trailing semicolon (and trailing whitespace) so that
    # the volume monitor's "SELECT COUNT(*) FROM (query) AS x" wrapping
    # doesn't choke on a dangling ";". Mid-query semicolons (stacked
    # queries) are untouched and still caught by the injection detector.
    raw_query = re.sub(r';\s*$', '', raw_query.strip())

    conn = get_connection()
    try:
        # ── Step 1: Parse ──────────────────────────────────────────
        parsed = sql_parser.parse_query(raw_query)

        # ── Step 2: SQL Injection check ────────────────────────────
        inj = injection_detector.check(raw_query)
        if inj['is_injection']:
            log_id = audit_logger.log(
                conn, user, ip_address, raw_query,
                action='BLOCKED',
                block_reason='SQL Injection detected',
                attack_type=inj['attack_type'],
                tables=parsed['tables'],
                columns=parsed['columns']
            )
            audit_logger.create_alert(
                conn, user, 'SQL_INJECTION', 'CRITICAL',
                f"SQL injection attempt ({inj['attack_type']}): {inj['matched_pattern'][:100]}",
                log_id
            )
            return _blocked(f"SQL Injection detected ({inj['attack_type']})", 'SQL_INJECTION')

        # ── Step 3: Access control check ──────────────────────────
        ac = access_control.check(parsed, user, conn)
        if not ac['allowed']:
            log_id = audit_logger.log(
                conn, user, ip_address, raw_query,
                action='BLOCKED',
                block_reason=ac['reason'],
                attack_type='UNAUTHORIZED_ACCESS',
                tables=parsed['tables'],
                columns=parsed['columns']
            )
            audit_logger.create_alert(
                conn, user, 'UNAUTHORIZED_ACCESS', 'HIGH',
                ac['reason'], log_id
            )
            return _blocked(ac['reason'], 'UNAUTHORIZED_ACCESS')

        # ── Step 4: Volume check ───────────────────────────────────
        vol = volume_monitor.check(parsed, conn)
        if vol['action'] == 'BLOCK':
            log_id = audit_logger.log(
                conn, user, ip_address, raw_query,
                action='BLOCKED',
                block_reason=vol['reason'],
                attack_type='BULK_EXFILTRATION',
                tables=parsed['tables'],
                columns=parsed['columns']
            )
            audit_logger.create_alert(
                conn, user, 'BULK_EXFILTRATION', 'HIGH',
                vol['reason'], log_id
            )
            return _blocked(vol['reason'], 'BULK_EXFILTRATION')

        # ── Step 5: Behavior check ─────────────────────────────────
        beh = behavior_analyzer.check(user, ip_address, conn)
        risk_status = behavior_analyzer.get_risk_status(beh['new_risk_score'])

        if risk_status == 'SUSPENDED':
            behavior_analyzer.deactivate_user(user['user_id'], conn)
            log_id = audit_logger.log(
                conn, user, ip_address, raw_query,
                action='BLOCKED',
                block_reason='Account suspended due to high risk score',
                attack_type='CREDENTIAL_ABUSE',
                tables=parsed['tables'],
                columns=parsed['columns']
            )
            return _blocked('Your account has been suspended. Contact admin.', 'CREDENTIAL_ABUSE')

        if risk_status == 'RESTRICTED' and parsed.get('operation') != 'SELECT':
            log_id = audit_logger.log(
                conn, user, ip_address, raw_query,
                action='BLOCKED',
                block_reason='Restricted users are limited to read-only queries',
                attack_type='CREDENTIAL_ABUSE',
                tables=parsed['tables'],
                columns=parsed['columns']
            )
            audit_logger.create_alert(
                conn, user, 'CREDENTIAL_ABUSE', 'HIGH',
                'Restricted account attempted a write operation', log_id
            )
            return _blocked('Restricted accounts are limited to read-only queries.', 'CREDENTIAL_ABUSE')

        # Create alert for anomalous behavior even if allowed
        if beh['is_anomalous']:
            for alert_msg in beh['alerts']:
                audit_logger.create_alert(
                    conn, user, 'ANOMALOUS_BEHAVIOR',
                    'MEDIUM' if beh['new_risk_score'] < 61 else 'HIGH',
                    alert_msg
                )

        # ── Step 6: Execute query ──────────────────────────────────
        results, col_names = _execute(raw_query, conn)

        # ── Step 7: Data masking ───────────────────────────────────
        mask_rules = ac.get('mask_rules', [])
        if mask_rules:
            results, masked_cols = data_masking.apply(results, mask_rules)
            action = 'MASKED'
        else:
            masked_cols = []
            action = 'ALLOWED'

        # ── Step 8: Audit log ──────────────────────────────────────
        audit_logger.log(
            conn, user, ip_address, raw_query,
            action=action,
            tables=parsed['tables'],
            columns=col_names or parsed['columns'],
            rows_returned=len(results),
            masked_columns=masked_cols
        )

        return {
            'action':          action,
            'data':            results,
            'columns':         col_names,
            'reason':          '',
            'attack_type':     None,
            'masked_columns':  masked_cols,
            'row_count':       len(results),
            'risk_status':     risk_status,
            'risk_score':      beh['new_risk_score'],
            'volume_warning':  vol['action'] == 'WARN',
            'behavior_alerts': beh['alerts']
        }

    finally:
        conn.close()


def _execute(raw_query, conn):
    """Execute query and return (rows, column_names). Raises on SQL error."""
    with conn.cursor() as cursor:
        cursor.execute(raw_query)
        rows = cursor.fetchall() or []
        col_names = [d[0] for d in cursor.description] if cursor.description else []
    conn.commit()
    return rows, col_names


def _blocked(reason, attack_type):
    return {
        'action':          'BLOCKED',
        'data':            [],
        'columns':         [],
        'reason':          reason,
        'attack_type':     attack_type,
        'masked_columns':  [],
        'row_count':       0,
        'risk_status':     None,
        'risk_score':      None,
        'volume_warning':  False,
        'behavior_alerts': []
    }
