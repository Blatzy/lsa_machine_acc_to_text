# lsa-machine-acc

Convert an LSA secret `plain_password_hex` (as dumped by Impacket's
`secretsdump.py`) into its **cleartext password**, **NT hash / RC4 Kerberos key**,
and **Kerberos AES256 / AES128 / DES keys**.

Handy for `$MACHINE.ACC` (the AD machine account password): the cleartext is
usually random binary and not printable, but the resulting NT hash / Kerberos
keys are directly usable for overpass-the-hash, silver tickets, etc.
(See [Notes](#notes) for the case where the cleartext *is* printable.)

> For authorized penetration testing / red team / lab use only.

## Install (optional)

The cleartext and NT hash work with the Python standard library alone.
[impacket](https://github.com/fortra/impacket) is only needed for the
Kerberos key derivation (AES256 / AES128 / DES).

Recommended: install impacket inside a virtual environment.

```bash
git clone https://github.com/Blatzy/lsa-machine-acc.git
cd lsa-machine-acc

python3 -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate

pip install -r requirements.txt  # or: pip install impacket
```

Then run the script with the venv active (see Usage). When you are done,
leave the environment with `deactivate`.

> Without impacket the script still runs and prints the cleartext, NT hash and
> RC4 key — only the Kerberos AES/DES keys are skipped.

## Usage

Named options come first, then the secret as the final positional argument
(the "target"):

```text
lsa_machine_acc_to_text.py [options] <secret>
```

The secret can be any of:

1. The inline value from secretsdump (or just the raw hex):

   ```bash
   python3 lsa_machine_acc_to_text.py -d corp.local -c DC01 '$MACHINE.ACC:plain_password_hex:0a0b0c...'
   python3 lsa_machine_acc_to_text.py -d corp.local -c DC01 0a0b0c...
   ```

2. A full secretsdump output file (the line is found automatically):

   ```bash
   python3 lsa_machine_acc_to_text.py -d corp.local -c DC01 secretsdump_output.txt
   ```

3. A file containing only the `plain_hex_password`:

   ```bash
   python3 lsa_machine_acc_to_text.py -d corp.local -c DC01 hash_only.txt
   ```

You can also pipe the value on stdin:

```bash
echo '0a0b0c...' | python3 lsa_machine_acc_to_text.py -d corp.local -c DC01
```

### Options

| Flag | Description |
|------|-------------|
| `secret` | Inline value, secretsdump file, or hex-only file (or stdin) |
| `-d`, `--domain` | Domain FQDN, e.g. `corp.local` (needed for Kerberos keys) |
| `-c`, `--computer` | Machine account name without `$`, e.g. `DC01` |
| `-s`, `--salt` | Explicit Kerberos salt (overrides `-d`/`-c`) |
| `-n`, `--account` | Account label shown in the output |
| `--no-color` | Disable colored output |

The machine-account Kerberos salt is built as `<REALM>host<fqdn>`, e.g.
`CORP.LOCALhostdc01.corp.local`.

Output is colorized automatically when writing to a terminal. Colors are
disabled when the output is piped/redirected, when `--no-color` is passed, or
when the `NO_COLOR` environment variable is set.

## Notes

- **NT hash / RC4** is computed from the raw bytes, so it is always reliable.
- **Kerberos AES/DES keys** are only derived when the secret is a valid,
  printable UTF-16-LE string. If non-printable characters are detected, the tool
  reports that the cleartext cannot be shown and the AES keys cannot be derived,
  and only outputs the NT hash / RC4 key.
- **Printable machine passwords:** the default machine password (rotated by
  Netlogon) is random binary and therefore not printable. However, when the
  password is reset with the PowerShell cmdlet
  [`Reset-ComputerMachinePassword`](https://learn.microsoft.com/powershell/module/microsoft.powershell.management/reset-computermachinepassword),
  the generated password is made of printable characters — in that case this
  tool shows the cleartext and can derive the Kerberos AES/DES keys.

## License

MIT
