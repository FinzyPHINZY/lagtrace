# Security policy

Please report suspected vulnerabilities privately through [GitHub Security Advisories](https://github.com/FinzyPHINZY/lagtrace/security/advisories/new). Include the affected version, reproduction steps and impact. Do not post active exploit details in a public issue before maintainers have had a chance to investigate.

lagtrace sends traffic only to the requested target, its selected resolver and its proxy. It does not use telemetry. Reports redact common credential headers, URL userinfo and sensitive query parameters; use `--redact-param` for application-specific names. Report files are created with mode `0600` on Unix.

The tool is intended for endpoints you are authorized to diagnose. TLS verification is enabled by default; `--insecure` is explicit and marked in output. Release checksums and signatures verify artifact integrity after release publication.
