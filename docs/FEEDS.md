# Default feeds

The tool ships with a small set of public feeds that do not require API keys.

| Source name | Type | Notes |
|---|---|---|
| `urlhaus_recent` | URLs and extracted domains | Recent malicious URLs from URLhaus |
| `feodo_tracker_ipblocklist` | IPs | Feodo Tracker botnet/C2 blocklist |
| `sslbl_cert_sha1` | SHA1 hashes | SSLBL malicious SSL certificate SHA1 fingerprints |
| `stevenblack_hosts` | Domains | Consolidated hosts blocklist |
| `emergingthreats_compromised_ips` | IPs | Emerging Threats compromised IPs list |

## Notes

Feed licensing and usage conditions belong to each feed provider. Review the source provider terms before commercial or public redistribution.

The confidence values are local defaults and should be adapted to your environment.
