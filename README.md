# HTML5 Gateway toolkit for CyberArk PAM

`MasterGW.sh` installs, upgrades, updates, repairs and analyzes the CyberArk PSM HTML5 Gateway (`CARKpsmgw`) from the official RPM on RHEL and Rocky Linux. One interactive script with six modes: it runs a pre-flight before any change and finishes with a verification of everything a session needs to open.

| | |
|---|---|
| Gateway versions | CARKpsmgw 14.6.x and 15.0.x - 15.2.x |
| OS | RHEL 8/9, Rocky Linux 8/9 (tested on Rocky Linux 9.6) |
| Java | 8, 11, 17, 21 (25): OpenJDK packages, vendor RPMs, tarballs |
| Tomcat | 9.0, 10.1, 11.0 |
| Certificates | PFX, CRT + KEY, self-signed |

![MasterGW.sh in a terminal: the menu, the Tomcat and Java update, the analysis with its health checks, the certificates menu](docs/demo.webp)

*Recorded in a lab on Rocky Linux 9.6 with version 4.7.0, 2 min 7 s, uncut.*

## Modes

1. **Fresh install**: Tomcat deployment, TLS keystore, guacd configuration, firewalld forward 443 -> connector port, JVM trust store.
2. **Upgrade**: in-place RPM upgrade plus, on request, the Tomcat and Java migrations the new version requires, then a full health verification.
3. **Update Tomcat / Java**: components only, the gateway version stays.
4. **Repair**: same-version redeploy of any broken piece (RPM files, Tomcat tree, SSL connector, `tomcat.service`, `guacd.conf`, stale webapp). It can run the analysis first, so you choose what to fix after seeing what is broken.
5. **Certificates**: replace the gateway certificate, the root CA, the intermediate CA, the CA that signed PVWA or a PSM CA, or change the PVWA address (`EndPointAddress`) on its own.
6. **Analyze**: read-only. Runs the final verification plus the checks only a diagnosis needs and prints what does not work and how to fix it. Nothing on the server is changed.

## What it handles

- **Requirements read from the package, not hard-coded.** The Java minimum comes from the RPM dependencies; the Tomcat major from the servlet namespace of `guac.war` inside the RPM (javax -> Tomcat 9, jakarta -> Tomcat 10.1/11). This is how the move of 15.2 to `jakarta.servlet` is detected.
- **TLS end to end.** One pipeline for every certificate source: a PEM certificate and an unencrypted key for guacd, a PKCS12 keystore for Tomcat. The key is checked against the certificate, the new set is built next to the live files and swapped in only when complete, and the replaced files are kept as backups. Legacy Windows PFX files are retried for OpenSSL 3, and the keystore is retried in a format that old Java 8 builds can read.
- **File ownership that keeps both services working.** guacd runs as `psmgwuser`, Tomcat as its own user. When the guacd certificate and the Tomcat keystore share a directory, only the guacd files are handed to `psmgwuser`; the keystore stays with the Tomcat user, and every run checks, as that user, that it can still be read.
- **The right SSL connector for each Tomcat major.** Attributes on `<Connector>` for Tomcat 9, a nested `<SSLHostConfig>` for 10.1+. An existing connector is carried over and converted on upgrade; keystore passwords are XML-escaped.
- **A trust store that survives OS updates.** On RHEL, `update-ca-trust` rebuilds the JDK `cacerts` and drops keytool imports. The script keeps copies of the documented aliases (`webapp_guacd_cert`, `jwt_endpoint_cert` and the rest of the PVWA chain) and of every other certificate that was imported by hand (anything that is not part of the system trust), and restores them before Tomcat starts. Certificates an earlier rebuild already removed are offered back from the older copies of the store. Every import is verified by SHA-256 and a failed one is rolled back.
- **PVWA trust tested by content, before anything is changed.** The pre-flight reads the chain PVWA serves and tests it against the trust store, as the store is now and as the run will leave it, and checks that the certificate is issued for the name in `EndPointAddress`. If the CA is missing, it takes the CA file on the spot and refuses a file that does not complete the chain; if a replacement file comes from another CA and would break a store that works, it says so before anything is stopped; if the name does not match, it lets you enter the right address.
- **Air-gapped servers.** Local RPMs, a JDK from a folder or a tarball, a Tomcat archive from a folder or a download. Missing dependencies are resolved from the RPMs in the same folder. The repositories are probed once with a timeout, so a dead proxy does not hang a maintenance window.
- **Hardening from menus.** Six Tomcat hardening steps (RPM hardening, webapps cleanup, no directory listings, HTTP verb allow-list, version stripped from `catalina.jar`, dummy shutdown command) and 18 host CIS controls (sshd limits, root and password login, banners, sysctl, core dumps, `/dev/shm`, unused daemons, cron/at, account file permissions, Ctrl+Alt+Del, umask, SELinux, time sync, faillock, pwquality, auditd, usb-storage). Edited files are backed up, `sshd -t` validates before the reload, and the two items that can lock an administrator out refuse to run without another way in.
- **A pre-flight with a way out.** A missing or non-standard item can be pointed at, searched for, repaired or skipped before anything changes.
- **A final verification you can trust.** 12 checks: package version, services, the JVM Tomcat really uses, Tomcat version, webapp deployed, keystore readable by the Tomcat user, listening port, gateway health-check API, certificate served, PVWA reachability, trust chain (guacd, PVWA including the host name, PSM CA) and new log errors since this run started Tomcat.
- **Rollback material kept until you confirm.** The previous Tomcat tree and JDK are removed only after you confirm a real session through PVWA; otherwise the rollback steps are printed.

## Analyze

The analysis adds to the final verification: start at boot, the guacd port, the firewalld forward, the gateway certificate (expiry, host name, whether Tomcat serves the one in the keystore), the guacd certificate and key (readable by `psmgwuser`, key matches certificate, expiry), name resolution and reachability of PVWA and of the PSM servers you name (3389/tcp), hand-imported trust store certificates without a saved copy, clock synchronisation, SELinux denials and guacd errors in the journal.

The report separates causes from what follows from them: "nothing listens on 8443" next to "the Tomcat user cannot read the keystore" is one problem, and it is listed under its cause. Every finding comes with the command or the menu item that fixes it.

```bash
sudo bash MasterGW.sh                      # choose 6 on the first screen
sudo RUN_MODE=analyze PSM_HOSTS="psm1.example.local psm2.example.local" bash MasterGW.sh
```

With `RUN_MODE` set the menu is skipped, so the analysis can run from cron, Ansible or a monitoring check with no terminal. The exit code is 1 when a check fails and 0 otherwise.

## Usage

Put the gateway package files in one folder: `CARKpsmgw-*.rpm` and, optionally, `RPM-GPG-KEY-CyberArk`, `psmgwparms.sample`, `apache-tomcat-*.tar.gz` and the certificate files. The script looks in `/tmp` first and asks for the folder when it finds no RPM there (or takes it from `INSTALL_DIR`). Run it as root:

```bash
sudo bash MasterGW.sh
```

Choose the mode on the first screen. Files that are missing can be pointed at or searched for during the pre-flight.

Unattended presets come from environment variables, for example:

```bash
GW_FQDN=psmgw.example.local PVWA_ADDRESS=https://pvwa.example.local/PasswordVault bash MasterGW.sh
```

The log goes to `/var/log/cyberark_html5gw_install_<timestamp>.log`.

## Changes in 4.7.1

- Fixed: in "Update Java" from the repositories, log lines were shown in place of the build number, and an update was offered when the installed build was already the latest.

## Changes in 4.7.0

- New **Analyze** mode (read-only) and an "analyze first" step in Repair.
- New **Certificates** mode; the PVWA address can be changed without touching a certificate.
- Fixed: replacing the gateway certificate changed the owner of the Tomcat keystore when it sat in the same directory as the guacd certificate, and Tomcat came up without its TLS port.
- Fixed: with "Re-apply guacd.conf" selected, a certificate replacement pointed `guacd.conf` at the default certificate paths instead of the ones in use.
- Fixed: an `EndPointAddress` entered in the pre-flight was not written to `psmgw.conf` unless the guacd settings were re-applied in the same run.
- The pre-flight tests PVWA trust by content, against the store as it is and as the run leaves it, and checks the host name of the PVWA certificate. A CA file that would replace the working `jwt_endpoint_cert` with a certificate of another CA is caught there.
- Certificates imported into the trust store by hand are kept across OS rebuilds of the store.
- The exploded webapp is no longer cleared when neither `guac.war` nor a package reinstall would bring it back.
- Without a terminal the script stops with a message instead of looping on the menu; `RUN_MODE` selects the mode in that case.
- Tests of the form `command | grep -q` read the result of `grep` directly: under `pipefail` an early match could be reported as no match.

## Notes

- The steps follow the CyberArk PAM Self-Hosted documentation: *Install PSM HTML5 Gateway using an RPM package* and *Upgrade the HTML5 Gateway*.
- Test in a lab before production. Provided as-is, without warranty. License: MIT, see [LICENSE](LICENSE).
- Not affiliated with or endorsed by CyberArk.
