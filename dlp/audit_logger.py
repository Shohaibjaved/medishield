from datetime import datetime
import hashlib
import json


def log(conn, user, ip_address, raw_query, action,
        block_reason=None, attack_type=None,
        tables=None, columns=None,
        rows_returned=0, masked_columns=None):
    """Write one entry to audit_logs."""
    timestamp = datetime.now()
    has_hash_cols = _ensure_hash_columns(conn)
    prev_hash = _get_previous_hash(conn) if has_hash_cols else None
    log_hash = None

    if has_hash_cols:
        payload = {
            'timestamp': timestamp.isoformat(timespec='seconds'),
            'user_id': user.get('user_id'),
            'username': user.get('username'),
            'role': user.get('role'),
            'ip_address': ip_address,
            'raw_query': raw_query,
            'action': action,
            'block_reason': block_reason,
            'attack_type': attack_type,
            'tables': tables or [],
            'columns': columns or [],
            'rows_returned': rows_returned,
            'masked_columns': masked_columns or [],
            'prev_log_hash': prev_hash,
        }
        log_hash = hashlib.sha256(
            json.dumps(payload, sort_keys=True, default=str).encode('utf-8')
        ).hexdigest()

    with conn.cursor() as cursor:
        if has_hash_cols:
            cursor.execute("""
                INSERT INTO audit_logs
                (timestamp, user_id, username, role, ip_address,
                 raw_query, action, block_reason, attack_type,
                 tables_accessed, columns_accessed, rows_returned, masked_columns,
                 prev_log_hash, log_hash)
                VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
            """, (
                timestamp,
                user.get('user_id'),
                user.get('username'),
                user.get('role'),
                ip_address,
                raw_query,
                action,
                block_reason,
                attack_type,
                ','.join(tables)  if tables  else None,
                ','.join(columns) if columns else None,
                rows_returned,
                ','.join(masked_columns) if masked_columns else None,
                prev_hash,
                log_hash
            ))
        else:
            cursor.execute("""
                INSERT INTO audit_logs
                (timestamp, user_id, username, role, ip_address,
                 raw_query, action, block_reason, attack_type,
                 tables_accessed, columns_accessed, rows_returned, masked_columns)
                VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
            """, (
                timestamp,
                user.get('user_id'),
                user.get('username'),
                user.get('role'),
                ip_address,
                raw_query,
                action,
                block_reason,
                attack_type,
                ','.join(tables)  if tables  else None,
                ','.join(columns) if columns else None,
                rows_returned,
                ','.join(masked_columns) if masked_columns else None
            ))
        last_id = cursor.lastrowid
    conn.commit()
    return last_id


def _ensure_hash_columns(conn):
    try:
        with conn.cursor() as cursor:
            cursor.execute("SHOW COLUMNS FROM audit_logs LIKE 'prev_log_hash'")
            if cursor.fetchone() is None:
                cursor.execute("ALTER TABLE audit_logs ADD COLUMN prev_log_hash CHAR(64)")
            cursor.execute("SHOW COLUMNS FROM audit_logs LIKE 'log_hash'")
            if cursor.fetchone() is None:
                cursor.execute("ALTER TABLE audit_logs ADD COLUMN log_hash CHAR(64)")
        conn.commit()
        return True
    except Exception:
        conn.rollback()
        return False


def _get_previous_hash(conn):
    with conn.cursor() as cursor:
        cursor.execute("""
            SELECT log_hash FROM audit_logs
            WHERE log_hash IS NOT NULL
            ORDER BY log_id DESC LIMIT 1
        """)
        row = cursor.fetchone()
    return row['log_hash'] if row else None


def create_alert(conn, user, alert_type, severity, description, log_id=None):
    """Write an entry to the alerts table."""
    with conn.cursor() as cursor:
        cursor.execute("""
            INSERT INTO alerts
            (timestamp, user_id, username, alert_type, severity, description, query_ref)
            VALUES (NOW(), %s, %s, %s, %s, %s, %s)
        """, (
            user.get('user_id'),
            user.get('username'),
            alert_type,
            severity,
            description,
            log_id
        ))
    conn.commit()
