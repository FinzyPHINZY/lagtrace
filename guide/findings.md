# Finding rules v1

Findings are evidence summaries, not root-cause claims. Each has a stable `rule_id`, version, severity, confidence, observation IDs in `evidence`, limitations and next commands. Rules evaluate measurements from this run only.

| Rule ID | Trigger | Limitation and useful next step |
|---|---|---|
| `ttfb.dominant` | First-byte wait is at least 200 ms and at least 50% of hop total | Client timing cannot separate application, database or upstream proxy delay. Repeat samples and inspect server traces. |
| `ttfb.persists_warm` | Warm-sample median first-byte wait is within 20% of the cold wait | A warm connection does not prove the server is responsible. Compare more samples. |
| `setup.dominant` | DNS + TCP + TLS is at least 200 ms and at least 50% of hop total | Phases can overlap; compare warm samples before attributing cost. |
| `dns.slow` | Measured DNS phase is at least 200 ms | The observation covers the resolver path used for this request, not global DNS propagation. Test an explicit resolver. |
| `tls.slow_vs_rtt` | TLS is at least 100 ms and more than four times TCP connect | TCP connect is only a rough path comparison, not a measured RTT. Repeat and inspect the TLS endpoint. |
| `body.dominant` | Body download is at least 50% of hop total | Throughput is measured from one response; compare body size and repeated requests. |
| `body.truncated` | Response reached `--max-body` | Remaining body size and duration are unknown. Raise the cap if safe. |
| `ip.family_fallback` | A failed attempt in one family preceded a successful attempt in the other | Local address selection may vary. Compare `--ipv4` and `--ipv6` runs. |
| `ip.address_failed` | At least one address failed while another connected | Does not imply the whole service is down. Inspect the failed address and repeat. |
| `redirect.overhead` | Followed redirect hops account for at least 25% of run time | This is client-observed overhead. Inspect redirect targets and caching. |
| `tls.expiring` | Certificate expires in fewer than 14 days; error severity under 3 days | Only the peer certificate's validity period is assessed; revocation remains unknown. Renew and verify the deployed chain. |
| `tls.verify_failed` | Trust or hostname verification failed with verification enabled | Shows the local trust context. Check SANs and CA configuration. |
| `tls.insecure` | `--insecure` enabled on a TLS hop | Trust and hostname checks did not gate the request. Rerun with verification enabled. |
| `tls.client_cert_requested` | `lagtrace tls` only: the server asked for a client certificate; error severity if it then rejected or closed the connection | A server can also check the certificate later, when it receives a request. Rerun with `--cert` and `--key`. |
| `dns.name_not_found` | `lagtrace dns` only: the server answered NXDOMAIN | One server's answer. A new name can stay missing until cached answers expire. |
| `dns.server_failure` | `lagtrace dns` only: the server answered SERVFAIL, REFUSED or another error; a warning if another server answered | The name itself may be fine. Ask another server with `--resolver`. |
| `dns.no_response` | `lagtrace dns` only: no answer arrived, or the TCP retry of a truncated answer failed; a warning if another server answered | Says nothing about the name. Each server is asked once, so a lost packet looks the same. |
| `dns.no_records` | `lagtrace dns` only: the name exists but has none of the requested types | Try other types with `--type`. |
| `dns.cname_loop` | `lagtrace dns` only: the CNAME chain loops or is longer than 16 records | Check each alias with `--type CNAME`. |
| `dns.system_differs` | `lagtrace dns` only: the computer's normal lookup and the DNS server share no address, or only one of them found any | Check the hosts file, VPN and search domains. The finding doesn't show which one is the cause. |
| `dns.resolvers_disagree` | `lagtrace dns --compare-resolvers` only: a warning if one resolver has records and another doesn't, or their errors differ; information if only the records differ | Different addresses are normal for CDNs. TTLs are ignored, and a server that didn't answer is left out. |
| `conn.failed` | No TCP attempt connected | Distinguish refusal, timeout and unreachable evidence; inspect firewall and listener. |
| `dns.failed` | DNS returned no usable address or failed | Check resolver path and response category before changing records. |
| `http.status` | Final HTTP status is outside 2xx/3xx | A non-2xx status alone does not fail the run. Set `--expect-status` for an assertion. |
| `proxy.in_path` | Request used a proxy | Client timings include the configured proxy path. Compare with a direct route if authorized. |

`lagtrace compare` has its own `compare.*` rules, listed in [comparing two runs](compare.md#findings). `lagtrace doctor` reports checks, not findings; see [the JSON schema](json-schema.md#lagtrace-doctor).

For example, a 1.2 s first-byte wait in the [lab](../examples/lab/README.md) yields `ttfb.dominant` with evidence IDs for the `ttfb_wait` and `total` observations. It supports a delay after request write; it cannot identify a database query or a particular upstream service.
