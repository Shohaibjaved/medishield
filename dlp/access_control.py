import re

PROTECTED_TABLES = {
    'patients',
    'doctors',
    'medical_records',
    'appointments',
    'users',
}


def check(parsed_query, user, conn):
    """
    Check if user role is allowed to access the queried columns.
    For SELECT *, expands to all columns defined in dlp_policies for those tables.
    Returns: allowed (bool), blocked_columns, mask_rules, reason
    """
    if isinstance(user, dict):
        user_role = user.get('role')
    else:
        user_role = user

    operation = parsed_query.get('operation', 'UNKNOWN')
    tables    = parsed_query.get('tables', [])
    columns   = parsed_query.get('columns', [])
    wildcard  = parsed_query.get('has_wildcard', False)
    raw_query  = parsed_query.get('raw', '')

    # DDL operations are blocked for all non-super_admin roles
    if operation in ('DROP', 'TRUNCATE', 'ALTER', 'CREATE'):
        if user_role != 'super_admin':
            return {
                'allowed':         False,
                'blocked_columns': [],
                'mask_rules':      [],
                'reason':          f'DDL operation ({operation}) is not permitted'
            }

    # DML write operations require super_admin or admin
    if operation in ('INSERT', 'UPDATE', 'DELETE'):
        if user_role not in ('super_admin', 'admin'):
            return {
                'allowed':         False,
                'blocked_columns': [],
                'mask_rules':      [],
                'reason':          f'Write operation ({operation}) not permitted for role: {user_role}'
            }

    if not tables:
        return {'allowed': True, 'blocked_columns': [], 'mask_rules': [], 'reason': ''}

    row_scope = _check_row_scope(parsed_query, user, conn)
    if not row_scope['allowed']:
        return row_scope

    # Fetch all policies for the accessed tables (across all UNION branches)
    policies = _get_policies(conn, tables)

    # Each branch is one SELECT...FROM clause (a query with no UNION has a
    # single branch). Columns in a UNION branch are validated against the
    # policies for *that branch's* tables only, not against the policy pool
    # of every table referenced anywhere in the query - otherwise a column
    # alias from one branch (e.g. "full_name") could shadow a blocked column
    # of the same name from another branch (e.g. users.password_hash).
    branches = parsed_query.get('branches') or [{
        'tables': tables, 'columns': columns, 'has_wildcard': wildcard
    }]

    blocked  = []
    unknown  = []
    mask_rules = []

    for branch in branches:
        b_tables   = branch.get('tables') or tables
        b_columns  = branch.get('columns', [])
        b_wildcard = branch.get('has_wildcard', False)
        b_policies = [p for p in policies if p['table_name'] in b_tables]

        # If SELECT *, expand to all columns in policies for those tables
        if b_wildcard or b_columns == ['*']:
            b_columns = [p['column_name'] for p in b_policies]

        for col in b_columns:
            policy = _find_policy(b_policies, col)
            if policy is None:
                if operation == 'SELECT' and any(t in PROTECTED_TABLES for t in b_tables):
                    if col not in unknown:
                        unknown.append(col)
                continue

            # password_hash must never be returned in full, even to super_admin.
            # super_admin gets it masked; every other role is blocked outright.
            if policy['table_name'] == 'users' and policy['column_name'].lower() == 'password_hash':
                if user_role == 'super_admin':
                    if not any(m['column'] == col for m in mask_rules):
                        mask_rules.append({'column': col, 'pattern': 'hidden'})
                elif col not in blocked:
                    blocked.append(col)
                continue

            allowed_roles = [r.strip() for r in policy['allowed_roles'].split(',') if r.strip()]
            mask_roles    = [r.strip() for r in (policy['mask_for_roles'] or '').split(',') if r.strip()]

            if user_role not in allowed_roles and user_role != 'super_admin':
                if col not in blocked:
                    blocked.append(col)
            elif user_role in mask_roles:
                if not any(m['column'] == col for m in mask_rules):
                    mask_rules.append({
                        'column':  col,
                        'pattern': policy['mask_pattern']
                    })

    if blocked:
        return {
            'allowed':         False,
            'blocked_columns': blocked,
            'mask_rules':      [],
                'reason':          f"Role '{user_role}' cannot access column(s): {', '.join(blocked)}"
        }

    if unknown:
        return {
            'allowed':         False,
            'blocked_columns': unknown,
            'mask_rules':      [],
            'reason':          f"Column(s) not covered by DLP policy: {', '.join(unknown)}"
        }

    return {
        'allowed':         True,
        'blocked_columns': [],
        'mask_rules':      mask_rules,
        'reason':          ''
    }


def _get_policies(conn, tables):
    if not tables:
        return []
    placeholders = ','.join(['%s'] * len(tables))
    with conn.cursor() as cursor:
        cursor.execute(
            f"SELECT * FROM dlp_policies WHERE table_name IN ({placeholders})",
            tables
        )
        return cursor.fetchall()


def _find_policy(policies, column_name):
    for p in policies:
        if p['column_name'].lower() == column_name.lower():
            return p
    return None


def _check_row_scope(parsed_query, user, conn):
    if not isinstance(user, dict):
        return {'allowed': True, 'blocked_columns': [], 'mask_rules': [], 'reason': ''}

    if user.get('role') != 'doctor':
        return {'allowed': True, 'blocked_columns': [], 'mask_rules': [], 'reason': ''}

    doctor_id = user.get('doctor_id')
    if not doctor_id:
        return {'allowed': False, 'blocked_columns': [], 'mask_rules': [],
                'reason': 'Doctor account is not linked to a doctor profile'}

    operation = parsed_query.get('operation')
    tables = parsed_query.get('tables', [])
    raw = parsed_query.get('raw', '').lower()

    scoped_tables = {'medical_records', 'appointments'}
    if operation == 'SELECT' and scoped_tables.intersection(tables):
        compact = ' '.join(raw.replace('`', '').split())

        # An OR in the WHERE clause can make a "doctor_id = X" condition
        # non-binding (e.g. "doctor_id = 1 OR record_id > 0"), letting a
        # doctor read other doctors' records. Block it outright.
        if re.search(r'\bor\b', compact, re.IGNORECASE):
            return {'allowed': False, 'blocked_columns': [], 'mask_rules': [],
                    'reason': 'Doctors cannot use OR conditions on medical_records/appointments (row-scope protection)'}

        expected = f"doctor_id = {int(doctor_id)}"
        if expected not in compact and f"doctor_id={int(doctor_id)}" not in compact:
            return {'allowed': False, 'blocked_columns': [], 'mask_rules': [],
                    'reason': 'Doctors may only access records assigned to their own doctor_id'}

    # The patients table has no doctor_id column, so a doctor querying it
    # directly bypasses the medical_records/appointments scoping above and
    # could otherwise read every patient's demographic data. Require a
    # single-patient lookup and verify that patient is actually assigned
    # to this doctor (via medical_records or appointments).
    if operation == 'SELECT' and 'patients' in tables:
        compact = ' '.join(raw.replace('`', '').split())

        if re.search(r'\bor\b', compact, re.IGNORECASE):
            return {'allowed': False, 'blocked_columns': [], 'mask_rules': [],
                    'reason': 'Doctors cannot use OR conditions on patients (row-scope protection)'}

        match = re.search(r'patient_id\s*=\s*(\d+)', compact)
        if not match:
            return {'allowed': False, 'blocked_columns': [], 'mask_rules': [],
                    'reason': 'Doctors may only look up patients via WHERE patient_id = <id>, limited to their own assigned patients'}

        patient_id = int(match.group(1))
        if not _is_patient_assigned(conn, doctor_id, patient_id):
            return {'allowed': False, 'blocked_columns': [], 'mask_rules': [],
                    'reason': f'Patient {patient_id} is not assigned to your doctor profile'}

    return {'allowed': True, 'blocked_columns': [], 'mask_rules': [], 'reason': ''}


def _is_patient_assigned(conn, doctor_id, patient_id):
    with conn.cursor() as cursor:
        cursor.execute("""
            SELECT 1 FROM medical_records WHERE doctor_id = %s AND patient_id = %s
            UNION
            SELECT 1 FROM appointments WHERE doctor_id = %s AND patient_id = %s
            LIMIT 1
        """, (doctor_id, patient_id, doctor_id, patient_id))
        return cursor.fetchone() is not None
