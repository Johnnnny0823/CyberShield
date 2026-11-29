# fixtures/security

`common_passwords.txt`: 91,185 unique entries (NFC, lowercased) taken from SecLists
`Passwords/Common-Credentials/` — `Pwdb_top-1000000.txt`, `xato-net-10-million-passwords-1000000.txt`,
`100k-most-used-passwords-NCSC.txt` (retrieved 2026-11-29): every entry of length >= 15, plus entries of
length 8-14 among the first 100,000 lines (most frequent) of each list. SecLists is MIT licensed
(Copyright (c) 2018 Daniel Miessler). Used only as a whole-password blocklist (ADR-033, NIST SP 800-63B-4).
