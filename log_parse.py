import os
import sys
import csv
import argparse
import base64
import xml.etree.ElementTree as ET
import urllib.parse

from feature_extraction import extract_features, BADWORDS, FEATURE_COLS


def parse_raw_http_request(raw_bytes):
    try:
        raw = raw_bytes.decode('utf-8')
    except Exception:
        raw = raw_bytes.decode('latin-1', errors='replace')

    headers = {}
    parts = raw.split('\r\n\r\n', 1)
    head = parts[0]
    body = parts[1] if len(parts) > 1 else ''

    lines = head.replace('\r\n', '\n').split('\n')
    request_line = lines[0].strip().split(' ')
    method       = request_line[0]
    path         = request_line[1] if len(request_line) > 1 else '/'
    http_version = request_line[2] if len(request_line) > 2 else 'HTTP/1.0'

    for line in lines[1:]:
        kv = line.split(': ', 1)
        if len(kv) == 2:
            headers[kv[0].strip()] = kv[1].strip()

    return headers, method, body, path, http_version


def extract_features_from_parsed(method, path_enc, body_enc, headers):
    feats = extract_features(path_enc, body_enc)

    header_badwords = sum(
        val.lower().count(word)
        for val in headers.values()
        for word in BADWORDS
    )
    feats[FEATURE_COLS.index('badwords_count')] += header_badwords

    return feats


def parse_burp_log(log_path):
    if not os.path.exists(log_path):
        print(f'[!] Error: {log_path} does not exist.')
        sys.exit(1)

    try:
        tree = ET.parse(log_path)
    except Exception as e:
        print('[!] XML parse error - check that the log contains no binary blobs.')
        sys.exit(1)

    root = tree.getroot()
    results = {}
    for item in root.findall('item'):
        req_elem  = item.find('request')
        resp_elem = item.find('response')
        if req_elem is None:
            continue
        raw_req  = req_elem.text or ''
        raw_resp = resp_elem.text if resp_elem is not None else ''
        results[raw_req] = raw_resp
    return results


def main():
    parser = argparse.ArgumentParser(description='Parse Burp XML logs to CSV')
    parser.add_argument('--log',    required=True,
                        help='Path to Burp XML log file')
    parser.add_argument('--output', default='parsed_requests.csv',
                        help='Output CSV file')
    parser.add_argument('--label',  default='bad',
                        help="Class label to assign (e.g. 'good' or 'bad')")
    args = parser.parse_args()

    csv_header = [
        'method', 'path', 'body',
        *FEATURE_COLS,
        'class',
    ]

    print(f'[*] Parsing {args.log}...')
    result = parse_burp_log(args.log)

    with open(args.output, 'w', newline='', encoding='utf-8') as f:
        writer = csv.writer(f)
        writer.writerow(csv_header)

        for raw_req_b64 in result:
            try:
                raw_bytes = base64.b64decode(raw_req_b64)
            except Exception:
                continue
            headers, method, body, path, _ = parse_raw_http_request(raw_bytes)
            feats = extract_features_from_parsed(method, path, body, headers)
            writer.writerow([method, path, body, *feats, args.label])

    print(f'[OK] Written to {args.output}')


if __name__ == '__main__':
    main()
