#!/usr/bin/env python3
"""headertool - HTTP header inspector and security checker."""
import urllib.request, argparse, ssl, sys, json

SECURITY_HEADERS = {
    'Strict-Transport-Security': {'required': True, 'desc': 'HSTS - enforce HTTPS'},
    'Content-Security-Policy': {'required': True, 'desc': 'CSP - prevent XSS'},
    'X-Content-Type-Options': {'required': True, 'desc': 'Prevent MIME sniffing', 'expected': 'nosniff'},
    'X-Frame-Options': {'required': True, 'desc': 'Prevent clickjacking'},
    'X-XSS-Protection': {'required': False, 'desc': 'XSS filter (legacy)'},
    'Referrer-Policy': {'required': True, 'desc': 'Control referrer info'},
    'Permissions-Policy': {'required': False, 'desc': 'Feature permissions'},
    'Cross-Origin-Opener-Policy': {'required': False, 'desc': 'COOP'},
    'Cross-Origin-Resource-Policy': {'required': False, 'desc': 'CORP'},
}

def fetch_headers(url, timeout=10):
    ctx = ssl.create_default_context()
    ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
    req = urllib.request.Request(url, method='HEAD', headers={'User-Agent': 'headertool/1.0'})
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as r:
            return dict(r.headers), r.status
    except urllib.request.HTTPError as e:
        return dict(e.headers), e.code

def main():
    p = argparse.ArgumentParser(description='HTTP header inspector')
    p.add_argument('url')
    p.add_argument('--security', action='store_true', help='Security audit')
    p.add_argument('--header', help='Get specific header')
    p.add_argument('-j', '--json', action='store_true')
    args = p.parse_args()

    headers, status = fetch_headers(args.url)

    if args.header:
        print(headers.get(args.header, '(not set)'))
        return

    if args.json:
        print(json.dumps({'status': status, 'headers': headers}, indent=2))
        return

    if args.security:
        print(f"Security audit: {args.url} (HTTP {status})\n")
        score = 0
        total = 0
        for name, info in SECURITY_HEADERS.items():
            total += 1
            val = headers.get(name)
            if val:
                score += 1
                icon = '✓'
                detail = val[:60]
            else:
                icon = '✗' if info['required'] else '○'
                detail = 'MISSING'
            print(f"  {icon} {name:<35} {detail}")
        
        grade = score / total * 100
        print(f"\n  Score: {score}/{total} ({grade:.0f}%)")
        if grade >= 80: print("  Grade: A")
        elif grade >= 60: print("  Grade: B")
        elif grade >= 40: print("  Grade: C")
        else: print("  Grade: F")
    else:
        print(f"HTTP {status} — {args.url}\n")
        for k, v in sorted(headers.items()):
            print(f"  {k}: {v}")

if __name__ == '__main__':
    main()
