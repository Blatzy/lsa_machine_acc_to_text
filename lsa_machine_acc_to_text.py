#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
lsa_machine_acc_to_text.py

Convert the `plain_password_hex` of an LSA secret ($MACHINE.ACC, DPAPI, ...)
dumped by secretsdump.py into:
  - the cleartext password (UTF-16-LE decoding)
  - the NT hash (RC4-HMAC / Kerberos arcfour key)
  - the Kerberos keys AES256 / AES128 / DES (with impacket, when a salt is known)

Note: a machine account password is randomly generated (~120 bytes), so it is
usually NOT printable. That is expected: the exploitable material is the
hashes / keys (overpass-the-hash, silver/golden ticket, etc.).

The secret can be passed in three ways through a single positional argument:
  1. The inline value from secretsdump, e.g.
       "$MACHINE.ACC:plain_password_hex:0a0b0c..."  (or just the hex)
  2. A path to a full secretsdump output file (the script finds the
     plain_password_hex line automatically).
  3. A path to a file that contains only the plain_hex_password.

Usage examples:
  python3 lsa_machine_acc_to_text.py --domain corp.local --computer SRV01 0a0b0c...
  python3 lsa_machine_acc_to_text.py -d corp.local -c DC01 '$MACHINE.ACC:plain_password_hex:0a0b...'
  python3 lsa_machine_acc_to_text.py -d corp.local -c DC01 secretsdump_output.txt
  python3 lsa_machine_acc_to_text.py hash_only.txt

For authorized penetration testing / red team use only.
"""

import argparse
import os
import re
import sys
from binascii import unhexlify, hexlify


# ---------------------------------------------------------------------------
# Tiny ANSI color helper.
# Colors are enabled only on a real TTY, honour the NO_COLOR convention, and
# can be forced off with --no-color (handled in main()).
# ---------------------------------------------------------------------------
class C:
    enabled = sys.stdout.isatty() and os.environ.get("NO_COLOR") is None

    RESET = "\033[0m"
    BOLD = "\033[1m"
    DIM = "\033[2m"
    RED = "\033[31m"
    GREEN = "\033[32m"
    YELLOW = "\033[33m"
    BLUE = "\033[34m"
    MAGENTA = "\033[35m"
    CYAN = "\033[36m"
    GREY = "\033[90m"

    @classmethod
    def paint(cls, text, *codes):
        if not cls.enabled or not codes:
            return text
        return "".join(codes) + text + cls.RESET


def hl(text, *codes):
    return C.paint(text, *codes)


def rule(char="─", color=None):
    line = char * 64
    print(C.paint(line, color) if color else line)


def banner():
    title = " LSA Machine Account → cleartext / NT hash / Kerberos keys "
    bar = "═" * len(title)
    print(C.paint("╔" + bar + "╗", C.CYAN, C.BOLD))
    print(C.paint("║" + title + "║", C.CYAN, C.BOLD))
    print(C.paint("╚" + bar + "╝", C.CYAN, C.BOLD))


def field(label, value, value_codes=(), label_width=20):
    """Print an aligned 'Label : value' line with an optional colored value."""
    lbl = C.paint(f"{label:<{label_width}}", C.BOLD)
    val = C.paint(value, *value_codes) if value_codes else value
    print(f"{lbl}{C.paint(':', C.GREY)} {val}")


def section(title, color=C.CYAN):
    print()
    print(C.paint(f"── {title} ", color, C.BOLD) + C.paint("─" * (61 - len(title)), color))


# ---------------------------------------------------------------------------
# MD4 (required for the NT hash). hashlib.new('md4') still works on most
# installs; otherwise we fall back to a pure-python implementation.
# ---------------------------------------------------------------------------
def md4(data: bytes) -> bytes:
    try:
        import hashlib
        h = hashlib.new("md4")
        h.update(data)
        return h.digest()
    except Exception:
        pass
    try:
        from Crypto.Hash import MD4  # pycryptodome
        return MD4.new(data).digest()
    except Exception:
        return _md4_pure(data)


def _md4_pure(msg: bytes) -> bytes:
    """Fallback MD4 implementation (RFC 1320), for OpenSSL 3 without md4."""
    import struct

    def lrot(x, n):
        x &= 0xFFFFFFFF
        return ((x << n) | (x >> (32 - n))) & 0xFFFFFFFF

    a, b, c, d = 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476
    orig_len = len(msg)
    msg += b"\x80"
    while len(msg) % 64 != 56:
        msg += b"\x00"
    msg += struct.pack("<Q", orig_len * 8)

    for off in range(0, len(msg), 64):
        X = list(struct.unpack("<16I", msg[off:off + 64]))
        aa, bb, cc, dd = a, b, c, d

        def F(x, y, z): return (x & y) | (~x & z)
        def G(x, y, z): return (x & y) | (x & z) | (y & z)
        def H(x, y, z): return x ^ y ^ z

        for i in (0, 4, 8, 12):
            a = lrot(a + F(b, c, d) + X[i], 3)
            d = lrot(d + F(a, b, c) + X[i + 1], 7)
            c = lrot(c + F(d, a, b) + X[i + 2], 11)
            b = lrot(b + F(c, d, a) + X[i + 3], 19)
        for i in (0, 1, 2, 3):
            a = lrot(a + G(b, c, d) + X[i] + 0x5A827999, 3)
            d = lrot(d + G(a, b, c) + X[i + 4] + 0x5A827999, 5)
            c = lrot(c + G(d, a, b) + X[i + 8] + 0x5A827999, 9)
            b = lrot(b + G(c, d, a) + X[i + 12] + 0x5A827999, 13)
        for i in (0, 2, 1, 3):
            a = lrot(a + H(b, c, d) + X[i] + 0x6ED9EBA1, 3)
            d = lrot(d + H(a, b, c) + X[i + 8] + 0x6ED9EBA1, 9)
            c = lrot(c + H(d, a, b) + X[i + 4] + 0x6ED9EBA1, 11)
            b = lrot(b + H(c, d, a) + X[i + 12] + 0x6ED9EBA1, 15)

        a = (a + aa) & 0xFFFFFFFF
        b = (b + bb) & 0xFFFFFFFF
        c = (c + cc) & 0xFFFFFFFF
        d = (d + dd) & 0xFFFFFFFF

    return struct.pack("<4I", a, b, c, d)


# ---------------------------------------------------------------------------
# Kerberos keys via impacket
# ---------------------------------------------------------------------------
def kerberos_keys(password_unicode: str, salt: str):
    """
    Derive the Kerberos keys the same way a DC does.
    AD derives the keys from the unicode password string encoded as UTF-8,
    using the account's principal salt.
    Returns a list of (name, etype_int, hex_key) tuples, or None if impacket
    is not available.
    """
    try:
        from impacket.krb5.crypto import string_to_key, Enctype
    except Exception:
        return None

    out = []
    for name, etype in (
        ("aes256-cts-hmac-sha1-96", Enctype.AES256),
        ("aes128-cts-hmac-sha1-96", Enctype.AES128),
        ("des-cbc-md5", Enctype.DES_MD5),
    ):
        try:
            key = string_to_key(etype, password_unicode, salt)
            out.append((name, etype, hexlify(key.contents).decode()))
        except Exception as e:
            out.append((name, etype, f"<error: {e}>"))
    return out


def build_salt(domain: str, computer: str) -> str:
    """
    Kerberos salt of a machine account (host principal):
        <REALM><'host'><lowercase-machine-fqdn>
    e.g. realm CORP.LOCAL, machine SRV01  ->  CORP.LOCALhostsrv01.corp.local
    """
    domain = domain.strip().rstrip(".")
    computer = computer.strip().rstrip("$").lower()
    realm = domain.upper()
    fqdn = f"{computer}.{domain.lower()}"
    return f"{realm}host{fqdn}"


# ---------------------------------------------------------------------------
# Input handling: inline value, secretsdump output file, or hex-only file
# ---------------------------------------------------------------------------
_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
# matches "...:plain_password_hex:<hex>" anywhere in a secretsdump line
_PLAIN_HEX_RE = re.compile(r"plain_password_hex\s*:\s*([0-9a-fA-F]+)", re.IGNORECASE)


def _clean_hex(s: str) -> str:
    return "".join(s.split())


def extract_secret(arg: str):
    """
    Resolve the positional argument into (hex_password, account_name|None).

    The argument may be:
      - a path to a file (full secretsdump output, or a hex-only file)
      - an inline secretsdump value ("$MACHINE.ACC:plain_password_hex:...")
      - a raw hex string
    """
    text = arg
    account = None

    # 1) If it points to a readable file, load its content.
    if os.path.isfile(arg):
        with open(arg, "r", encoding="utf-8", errors="replace") as fh:
            text = fh.read()

    # 2) Look for a "plain_password_hex:" marker (secretsdump output/line).
    m = _PLAIN_HEX_RE.search(text)
    if m:
        hexval = m.group(1)
        # Try to recover the account name at the start of that line.
        for line in text.splitlines():
            if "plain_password_hex" in line.lower():
                name = line.split(":plain_password_hex", 1)[0]
                name = name.split("plain_password_hex", 1)[0].rstrip(": ").strip()
                if name:
                    account = name
                break
        return hexval, account

    # 3) Otherwise treat the whole content as raw hex (ignore whitespace).
    candidate = _clean_hex(text)
    if candidate and _HEX_RE.match(candidate) and len(candidate) % 2 == 0:
        return candidate, None

    raise ValueError(
        "Could not extract a plain_password_hex value. Provide a hex string, "
        "a secretsdump line/file, or a file containing only the hex.")


# ---------------------------------------------------------------------------
def process(hex_pw: str, domain=None, computer=None, salt=None, account=None):
    raw = unhexlify(hex_pw.strip())

    banner()

    # --- Input summary ---
    section("Input")
    if account:
        field("Account", account, (C.MAGENTA, C.BOLD))
    field("Length (bytes)", str(len(raw)))
    field("plain_hex", hexlify(raw).decode(), (C.GREY,))

    # --- Cleartext (UTF-16-LE) ---
    # decodable : the blob is valid UTF-16-LE (no lone surrogate, etc.)
    # printable : in addition, every character is printable
    try:
        clear = raw.decode("utf-16-le")
        decodable = True
        printable = clear.isprintable()
    except UnicodeDecodeError:
        clear, decodable, printable = None, False, False

    section("Cleartext password")
    if printable:
        field("Cleartext", clear, (C.GREEN, C.BOLD))
    else:
        # Expected case for a machine account: random binary password.
        field("Cleartext", "[UNAVAILABLE]", (C.YELLOW, C.BOLD))
        print(hl("  (!) Non-printable characters detected in the secret.", C.YELLOW))
        print(hl("      → Cleartext password cannot be displayed.", C.YELLOW))
        print(hl("      → Kerberos AES keys cannot be derived reliably.", C.YELLOW))
        print(hl("      This is normal for a $MACHINE.ACC (random binary password):",
                 C.GREY))
        print(hl("      use the NT hash / RC4 key below (overpass-the-hash, etc.).",
                 C.GREY))

    # --- NT hash (RC4 Kerberos key = same value) ---
    nt = hexlify(md4(raw)).decode()
    section("NT hash / RC4 key")
    field("NT hash (RC4)", nt, (C.CYAN, C.BOLD))
    field("LM:NT", f"aad3b435b51404eeaad3b435b51404ee:{nt}", (C.CYAN,))
    if account:
        field("hashcat", f"{account}:::{nt}:::", (C.GREY,))

    # --- Kerberos keys ---
    section("Kerberos keys")
    if not printable:
        # Without a printable/valid cleartext, AES derivation would not match
        # the DC's keys, so we refuse instead of printing wrong keys.
        field("AES / DES keys", "[NOT DERIVABLE]", (C.YELLOW, C.BOLD))
        print(hl("  (!) Non-printable characters → AES256/AES128/DES derivation "
                 "impossible.", C.YELLOW))
        print(hl("      Only the NT hash and the RC4-HMAC key (above) are usable.",
                 C.GREY))
    elif not salt and not (domain and computer):
        field("AES / DES keys", "not computed", (C.GREY,))
        print(hl("      Provide --domain + --computer, or --salt to derive them.",
                 C.GREY))
    else:
        if not salt:
            salt = build_salt(domain, computer)
        field("Salt", salt, (C.MAGENTA,))
        # impacket encodes the unicode string as UTF-8 internally.
        keys = kerberos_keys(clear, salt)
        if keys is None:
            print(hl("  (!) impacket not found → Kerberos keys not computed "
                     "(pip install impacket).", C.YELLOW))
        else:
            for name, etype, val in keys:
                bad = val.startswith("<error")
                codes = (C.RED,) if bad else (C.CYAN, C.BOLD)
                label = C.paint(f"  {name:<26}", C.GREEN)
                print(f"{label}{C.paint(':', C.GREY)} {C.paint(val, *codes)}")
    print()


def main():
    p = argparse.ArgumentParser(
        description="Convert a plain_password_hex (LSA Secrets / secretsdump) "
                    "into cleartext + NT hash + Kerberos keys.")
    p.add_argument(
        "secret",
        nargs="?",
        help="The machine account secret: an inline secretsdump value "
             "('$MACHINE.ACC:plain_password_hex:...' or raw hex), a path to a "
             "secretsdump output file, or a path to a file with only the hex. "
             "If omitted, the value is read from stdin.")
    p.add_argument("-d", "--domain", help="Domain FQDN, e.g. corp.local")
    p.add_argument("-c", "--computer", help="Machine account name without $, e.g. SRV01")
    p.add_argument("-s", "--salt", help="Explicit Kerberos salt (override)")
    p.add_argument("-n", "--account", help="Account name for display (e.g. SRV01$)")
    p.add_argument("--no-color", action="store_true", help="Disable colored output")
    args = p.parse_args()

    if args.no_color:
        C.enabled = False

    raw_arg = args.secret
    if not raw_arg:
        if sys.stdin.isatty():
            p.error("provide the secret argument or pipe it on stdin")
        raw_arg = sys.stdin.read().strip()

    try:
        hex_pw, detected_account = extract_secret(raw_arg)
    except ValueError as e:
        p.error(str(e))

    try:
        unhexlify(hex_pw.strip())
    except Exception:
        p.error("the extracted value is not valid hex")

    process(hex_pw, domain=args.domain, computer=args.computer,
            salt=args.salt, account=args.account or detected_account)


if __name__ == "__main__":
    main()
