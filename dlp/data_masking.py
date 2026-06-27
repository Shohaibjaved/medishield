import re


def apply(results, mask_rules):
    """
    Apply masking to query results based on mask_rules.
    mask_rules: list of {'column': col_name, 'pattern': pattern_name}
    Results are modified in place (copy returned).
    """
    if not results or not mask_rules:
        return results, []

    rule_map = {r['column'].lower(): r['pattern'] for r in mask_rules}
    masked_cols = []

    masked_results = []
    for row in results:
        new_row = dict(row)
        for col, val in row.items():
            pattern = rule_map.get(col.lower())
            if pattern and val is not None:
                new_row[col] = _mask(str(val), pattern)
                if col not in masked_cols:
                    masked_cols.append(col)
        masked_results.append(new_row)

    return masked_results, masked_cols


def _mask(value, pattern):
    if pattern == 'none':
        return value
    if pattern == 'hidden':
        return '[HIDDEN]'
    if pattern == 'redacted':
        return '[REDACTED]'
    if pattern == 'last4_ssn':
        # 35201-1234567-1 -> ***-**-*567-1  (show last 4 digits of middle segment)
        parts = value.split('-')
        if len(parts) >= 2:
            mid = parts[1]
            masked_mid = '*' * (len(mid) - 4) + mid[-4:] if len(mid) > 4 else '****'
            parts[1] = masked_mid
            return '-'.join(parts)
        return '***-****-*'
    if pattern == 'last3_phone':
        # 0311-1000001 -> ****-***0001
        digits = re.sub(r'\D', '', value)
        return '*' * (len(digits) - 4) + digits[-4:] if len(digits) > 4 else '****'
    if pattern == 'domain_only':
        # ali.hassan@gmail.com -> ***@gmail.com
        if '@' in value:
            domain = value.split('@')[1]
            return f'***@{domain}'
        return '***'
    if pattern == 'partial_name':
        # Ali Hassan -> Patient_*****
        parts = value.split()
        if parts:
            return parts[0] + ' ' + '*' * len(parts[-1]) if len(parts) > 1 else parts[0]
        return '***'
    if pattern == 'partial_insurance':
        # INS-001-AH -> INS-***
        parts = value.split('-')
        return parts[0] + '-***' if parts else '***'
    return '[MASKED]'
