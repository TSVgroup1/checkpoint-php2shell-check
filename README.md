# PHP2Shell compromise check for Check Point gateways

A free, read-only Bash script that checks a Check Point Gaia gateway for the **PHP2Shell** intrusion ([sk1000302](https://support.checkpoint.com/results/sk/sk1000302), CVE-2026-109618 / CVE-2026-109619) and collects the evidence an investigator needs.

Built by the [TSV Group](https://tsvgroup.co) incident response team from PHP2Shell cases, to help Check Point customers confirm whether a gateway was reached before or after patching. Background: [UNC3886 edge-device espionage actor profile](https://tsvgroup.co/blog/unc3886-edge-device-espionage-actor-profile).

| | |
|---|---|
| Script | `tsv_cp_php2shell_check.sh` |
| Version | 1.2 (2026-11-05) |
| SHA-256 | `1af99dde1d95ce2ee30b606ce519be91ea869a33fb18bed6b40067b230e59dea` |
| Runs on | Check Point Gaia, Expert mode |

## What it checks

- **Portal:** exploit traces, PHP session bursts, and portal worker crash bursts.
- **DynamicCLI:** root commands run through it.
- **Implant:** web shells, the implant and its pm service, and the network scanner.
- **Indicators:** known IPs, hashes and strings.
- **System state:** processes, connections, sessions, users, binaries and a file-system timeline.

Every result is graded HIGH (matches the intrusion), MED (review) or INFO (context).

## Safety

- Read-only. Nothing on the gateway is changed, restarted, rotated or deleted.
- Writes only to `/var/log/tsv_php2shell`, needs 2 GB free there, and runs at the lowest CPU and disk priority with a timeout on every command.
- Not collected: `/etc/shadow`, the Gaia configuration database, private keys and certificates. Password hashes, SNMP communities and shared secrets are removed from the configuration output.
- Nothing is sent anywhere. The run leaves normal audit entries (Expert and clish logging).

## How to run

Run it on every cluster member, and on the management or log server if you can.

1. Copy the file to the gateway as `/var/log/tsv_cp_php2shell_check.sh` (WinSCP or scp), and check the hash:
   ```bash
   sha256sum /var/log/tsv_cp_php2shell_check.sh
   ```
   Do not paste the script's text into the terminal. It must be saved as a file and run with bash.
2. In Expert mode:
   ```bash
   nohup bash /var/log/tsv_cp_php2shell_check.sh -y > /var/log/tsv_php2shell_run.txt 2>&1 &
   tail -f /var/log/tsv_php2shell_run.txt
   ```
   Ctrl+C stops only the `tail`. A run takes about 5 to 40 minutes.

When it finishes, `/var/log/tsv_php2shell/` holds:

| File | Contents |
|---|---|
| `..._FINDINGS.txt` | The verdict and graded results (HIGH / MED / INFO) |
| `..._HUNT.tgz` | Findings and evidence (small) |
| `..._LOGS.tgz` | The logs (can be large) |

## Reading the verdict

| Verdict | Meaning |
|---|---|
| **COMPROMISE INDICATORS FOUND** | Do not reboot, patch or clean the gateway yet. Memory and `/tmp` evidence are lost on reboot. Preserve it and get an investigator involved. |
| **EXPLOITATION ATTEMPT SEEN** | The exploitation IPs reached the gateway, but every web request got 404. Review. |
| **NO INDICATORS FOUND** | Nothing found. A clean result is not proof that the gateway was not compromised. |

## Options

| Option | Purpose |
|---|---|
| `--hunt-only` | Quick check only, a few minutes, no log archive |
| `-s 2026-10-15` | Start of the period to check (default 2026-10-01) |
| `-i FILE` | Extra indicators, one per line (IPv4 address or text) |
| `--fwlog-max-gb 20` | Size cap for traffic and audit logs (default 5 GB, newest first) |
| `--no-fwlogs` | Do not collect or export traffic and audit logs |
| `--no-memscan` | Skip the read-only memory scan of the portal, VPN and Web UI processes |
| `--encrypt` | Encrypt both archives (AES-256) with a passphrase typed at the start |
| `-o DIR` | Output parent folder (default `/var/log/tsv_php2shell`) |
| `--keep` | Keep the working folder next to the archives |
| `-y` | Do not ask for confirmation |

## Version history

**1.2 (2026-11-05)**, fewer false alarms:
- No longer raised as HIGH: Gaia admin users with uid 0, Check Point shared memory (`/dev/shm/.../CKP_shmem_*`), the stock binaries in `/etc/ppk.boot`, service accounts created by hotfixes, stock Maestro / Scalable Platform services, and Mobile Access helper processes.
- When the exploitation IPs reached the gateway but every request got 404, the result is EXPLOITATION ATTEMPT SEEN. Any other status from those IPs stays HIGH. Admin `fw sam` blocks are not counted as attacker activity.
- Passwords on process command lines (for example the Identity Awareness AD Query account) are now redacted. Output from v1.0 or v1.1 may contain that password: do not share it openly, and rotate that account's password if it was shared.

## Need help?

If the verdict is HIGH, or you are not sure how to read the results, the TSV Group incident response team can review the output with you: [tsvgroup.co](https://tsvgroup.co).

## License

MIT. Provided as is, without warranty. Not affiliated with or endorsed by Check Point Software Technologies. Use it at your own risk and with authorization for the systems you run it on.
