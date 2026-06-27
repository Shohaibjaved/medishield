from datetime import datetime, time, timedelta
from config import Config


def check(user, ip_address, conn):
    """
    Analyze user behavior against their baseline.
    Returns: is_anomalous, risk_increment, alerts, new_risk_score
    """
    user_id    = user['user_id']
    user_role  = user['role']
    department = user.get('department', '')
    current_risk = user.get('risk_score', 0)

    baseline = _get_baseline(user_id, conn)
    alerts   = []
    increment = 0

    # Check 1: Login time (after-hours)
    now = datetime.now().time()
    login_start = baseline.get('typical_login_start') or time(8, 0)
    login_end   = baseline.get('typical_login_end')   or time(18, 0)

    login_start = _to_time(login_start)
    login_end   = _to_time(login_end)

    if not (login_start <= now <= login_end):
        alerts.append('After-hours access detected')
        increment += 15

    # Check 2: Unknown IP
    usual_ip = baseline.get('usual_ip') or '127.0.0.1'
    if ip_address and ip_address != usual_ip:
        if not ip_address.startswith(usual_ip.rsplit('.', 1)[0]):
            alerts.append(f'Access from unusual IP: {ip_address}')
            increment += 20

    # Check 3: Query frequency (last 10 minutes)
    recent_count = _recent_query_count(user_id, conn)
    avg_per_day  = baseline.get('avg_queries_per_day') or 15
    if recent_count > (avg_per_day * 0.5):  # more than 50% of daily avg in 10 min
        alerts.append(f'High query frequency: {recent_count} queries in last 10 minutes')
        increment += 20

    # Apply daily decay: reduce score by 5 if no anomalies today
    if increment == 0 and current_risk > 0:
        new_risk = max(0, current_risk - 5)
    else:
        new_risk = min(100, current_risk + increment)

    if new_risk != current_risk:
        _update_risk_score(user_id, new_risk, conn)

    return {
        'is_anomalous':  len(alerts) > 0,
        'risk_increment': increment,
        'alerts':        alerts,
        'new_risk_score': new_risk
    }


def _get_baseline(user_id, conn):
    with conn.cursor() as cursor:
        cursor.execute(
            "SELECT * FROM user_behavior_baseline WHERE user_id = %s",
            (user_id,)
        )
        row = cursor.fetchone()
    return row if row else {}


def _recent_query_count(user_id, conn):
    with conn.cursor() as cursor:
        cursor.execute("""
            SELECT COUNT(*) as cnt FROM audit_logs
            WHERE user_id = %s
            AND timestamp >= DATE_SUB(NOW(), INTERVAL 10 MINUTE)
        """, (user_id,))
        row = cursor.fetchone()
    return row['cnt'] if row else 0


def _update_risk_score(user_id, new_score, conn):
    with conn.cursor() as cursor:
        cursor.execute(
            "UPDATE users SET risk_score = %s WHERE user_id = %s",
            (new_score, user_id)
        )
    conn.commit()


def deactivate_user(user_id, conn):
    with conn.cursor() as cursor:
        cursor.execute(
            "UPDATE users SET is_active = FALSE WHERE user_id = %s",
            (user_id,)
        )
    conn.commit()


def _to_time(val):
    """Convert timedelta, str, or time to datetime.time."""
    if isinstance(val, time):
        return val
    if isinstance(val, timedelta):
        total = int(val.total_seconds())
        return time(total // 3600, (total % 3600) // 60)
    if isinstance(val, str):
        try:
            parts = val.split(':')
            return time(int(parts[0]), int(parts[1]))
        except Exception:
            pass
    return time(8, 0)


def get_risk_status(risk_score):
    if risk_score >= Config.RISK_SUSPENDED:
        return 'SUSPENDED'
    if risk_score >= Config.RISK_RESTRICTED:
        return 'RESTRICTED'
    if risk_score >= Config.RISK_WATCHLIST:
        return 'WATCHLIST'
    return 'NORMAL'
