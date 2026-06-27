import re
import sqlparse
from sqlparse.tokens import DML, Keyword


UNION_SPLIT_RE = re.compile(r'\bUNION\b(?:\s+ALL)?\s+', re.IGNORECASE)


def parse_query(raw_query):
    query = raw_query.strip()
    parsed = sqlparse.parse(query)[0]
    operation = _get_operation(parsed, query)

    branches = []
    if operation == 'SELECT':
        for branch_query in _split_select_branches(query):
            branches.append({
                'tables':       _get_tables(branch_query),
                'columns':      _get_columns(branch_query),
                'has_wildcard': bool(re.search(r'SELECT\s+\*', branch_query, re.IGNORECASE)),
            })

    return {
        'operation':    operation,
        'tables':       _get_tables(query),
        'columns':      _get_columns(query),
        'has_wildcard': bool(re.search(r'SELECT\s+\*', query, re.IGNORECASE)),
        'branches':     branches,
        'raw':          raw_query
    }


def _split_select_branches(query):
    """Split a query on top-level UNION / UNION ALL into individual SELECT statements,
    so each branch's columns can be checked against its own table's policies."""
    parts = UNION_SPLIT_RE.split(query)
    return [p.strip() for p in parts if p.strip()]


def _get_operation(parsed, query):
    for token in parsed.flatten():
        if token.ttype is DML:
            return token.value.upper()
        if token.ttype is Keyword and token.value.upper() in ('DROP', 'TRUNCATE', 'ALTER', 'CREATE'):
            return token.value.upper()
    first = query.strip().split()[0].upper() if query.strip() else 'UNKNOWN'
    return first if first in ('DROP', 'TRUNCATE', 'ALTER', 'CREATE') else 'UNKNOWN'


def _get_tables(query):
    tables = []
    patterns = [
        r'\bFROM\s+([a-zA-Z_][a-zA-Z0-9_]*)',
        r'\bJOIN\s+([a-zA-Z_][a-zA-Z0-9_]*)',
        r'\bUPDATE\s+([a-zA-Z_][a-zA-Z0-9_]*)',
        r'\bINTO\s+([a-zA-Z_][a-zA-Z0-9_]*)',
        r'\bDROP\s+TABLE\s+(?:IF\s+EXISTS\s+)?([a-zA-Z_][a-zA-Z0-9_]*)',
        r'\bTRUNCATE\s+(?:TABLE\s+)?([a-zA-Z_][a-zA-Z0-9_]*)',
    ]
    for p in patterns:
        tables.extend(re.findall(p, query, re.IGNORECASE))
    return list(set(t.lower() for t in tables))


def _get_columns(query):
    if not re.match(r'^\s*SELECT', query, re.IGNORECASE):
        return []
    match = re.search(r'SELECT\s+(.*?)\s+FROM', query, re.IGNORECASE | re.DOTALL)
    if not match:
        return []
    cols_str = match.group(1).strip()
    if cols_str == '*':
        return ['*']
    columns = []
    for col in cols_str.split(','):
        col = col.strip()
        if '.' in col:
            col = col.split('.')[-1]
        if re.search(r'\bAS\b', col, re.IGNORECASE):
            col = re.split(r'\bAS\b', col, flags=re.IGNORECASE)[0].strip()
        func_match = re.search(r'\(\s*([a-zA-Z_][a-zA-Z0-9_]*)\s*\)', col)
        if func_match:
            col = func_match.group(1)
        col = col.strip().lower()
        if col and re.match(r'^[a-zA-Z_][a-zA-Z0-9_]*$', col):
            columns.append(col)
    return columns
