from config import Config


def check(parsed_query, conn):
    """
    Estimate row count for SELECT queries.
    Returns action: PASS, WARN, or BLOCK with row estimate.
    """
    if parsed_query.get('operation') != 'SELECT':
        return {'action': 'PASS', 'estimated_rows': 0}

    estimated = _count_rows(parsed_query['raw'], conn)

    if estimated is None:
        return {
            'action':         'BLOCK',
            'estimated_rows': 0,
            'threshold':      Config.VOLUME_BLOCK_THRESHOLD,
            'reason':         'Unable to estimate query volume safely'
        }

    if estimated >= Config.VOLUME_BLOCK_THRESHOLD:
        return {
            'action':         'BLOCK',
            'estimated_rows': estimated,
            'threshold':      Config.VOLUME_BLOCK_THRESHOLD,
            'reason':         f'Query would return ~{estimated} rows (limit: {Config.VOLUME_BLOCK_THRESHOLD})'
        }
    if estimated >= Config.VOLUME_WARN_THRESHOLD:
        return {
            'action':         'WARN',
            'estimated_rows': estimated,
            'threshold':      Config.VOLUME_WARN_THRESHOLD,
            'reason':         f'Large result set: ~{estimated} rows'
        }
    return {'action': 'PASS', 'estimated_rows': estimated}


def _count_rows(raw_query, conn):
    try:
        count_sql = f"SELECT COUNT(*) as cnt FROM ({raw_query}) AS dlp_vol_check"
        with conn.cursor() as cursor:
            cursor.execute(count_sql)
            row = cursor.fetchone()
            return row['cnt'] if row else 0
    except Exception:
        # If count fails (complex query), return 0 — let it through
        return None
