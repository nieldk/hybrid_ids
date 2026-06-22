rule suspicious_user_agent
{
    meta:
        description = "Matches a known bad / scanner-ish HTTP User-Agent string"
    strings:
        $ua = "sqlmap" nocase
    condition:
        $ua
}

rule plaintext_password_field
{
    meta:
        description = "Flags cleartext 'password=' in payload (e.g. unencrypted form post)"
    strings:
        $pw = "password=" nocase
    condition:
        $pw
}
