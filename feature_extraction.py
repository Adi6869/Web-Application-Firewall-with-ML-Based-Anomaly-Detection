import math
import urllib.parse

BADWORDS = [
    # SQL injection
    'sleep', 'select', 'union', 'order by', 'group by',
    'drop', 'insert', 'update', 'delete', 'waitfor', 'delay',
    " or ", " and ", "1=1", "'--", "--",
    # XSS
    'script', 'alert', 'onerror', 'onload', 'onmouseover', 'javascript',
    # Path traversal / LFI
    '/etc/passwd', 'win.ini', 'etc/shadow', '../../../',
    # Command injection
    'system', 'uid', 'whoami', '/bin/sh', 'exec',
]

FEATURE_COLS = [
    'single_q', 'double_q', 'dashes', 'braces', 'spaces',
    'percentages', 'semicolons', 'angle_brackets',
    'special_chars', 'path_length', 'body_length', 'badwords_count'
]


def extract_features(path: str, body: str) -> list:
    def _safe_str(val) -> str:
        if val is None:
            return ''
        if isinstance(val, float) and math.isnan(val):
            return ''
        return str(val)

    path = _safe_str(path)
    body = _safe_str(body)

    combined_raw = path + body
    raw_pct = combined_raw.count('%')
    raw_percentages_count = raw_pct if raw_pct > 3 else 0

    path_dec = urllib.parse.unquote_plus(path)
    body_dec = urllib.parse.unquote_plus(body)

    single_q       = path_dec.count("'")  + body_dec.count("'")
    double_q       = path_dec.count('"')   # body JSON always has quotes — only flag in URL
    dashes         = path_dec.count('--') + body_dec.count('--')
    braces         = path_dec.count('(')  + body_dec.count('(')
    spaces         = path_dec.count(' ')  + body_dec.count(' ')
    semicolons     = path_dec.count(';')  + body_dec.count(';')
    angle_brackets = (path_dec.count('<') + path_dec.count('>')
                    + body_dec.count('<') + body_dec.count('>'))
    special_chars  = 0  # removed — caused false positives on passwords/emails

    badwords_count = sum(
        path_dec.lower().count(w) + body_dec.lower().count(w)
        for w in BADWORDS
    )

    path_length = len(path_dec)
    body_length = len(body_dec)

    return [
        single_q, double_q, dashes, braces, spaces,
        raw_percentages_count, semicolons, angle_brackets,
        special_chars, path_length, body_length, badwords_count
    ]
