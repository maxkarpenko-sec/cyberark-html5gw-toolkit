# HTML5 Gateway toolkit for CyberArk PAM

`MasterGW.sh` installs, upgrades, updates and repairs the CyberArk PSM HTML5 Gateway (`CARKpsmgw`) from the official RPM on RHEL and Rocky Linux. One interactive script with four modes: it runs a pre-flight before any change and finishes with a verification of everything a session needs to open.

| | |
|---|---|
| Gateway versions | CARKpsmgw 14.6.x and 15.0.x - 15.2.x |
| OS | RHEL 8/9, Rocky Linux 8/9 (tested on Rocky Linux 9.6) |
| Java | 8, 11, 17, 21 (25): OpenJDK packages, vendor RPMs, tarballs |
| Tomcat | 9.0, 10.1, 11.0 |
| Certificates | PFX, CRT + KEY, self-signed |

## Modes

1. **Fresh install**: Tomcat deployment, TLS keystore, guacd configuration, firewalld forward 443 -> connector port, JVM trust store.
2. **Upgrade**: in-place RPM upgrade plus, on request, the Tomcat and Java migrations the new version requires, then a full health verification.
3. **Update Tomcat / Java**: components only, the gateway version stays.
4. **Repair**: same-version redeploy of any broken piece (RPM files, Tomcat tree, SSL connector, `tomcat.service`, `guacd.conf`, stale webapp) and replacement of each certificate (gateway, root CA, intermediate CA, PVWA CA, PSM CA).

## What it handles

- **Requirements read from the package, not hard-coded.** The Java minimum comes from the RPM dependencies; the Tomcat major from the servlet namespace of `guac.war` inside the RPM (javax -> Tomcat 9, jakarta -> Tomcat 10.1/11). This is how the move of 15.2 to `jakarta.servlet` is detected.
- **TLS end to end.** One pipeline for every certificate source: a PEM certificate and an unencrypted key for guacd, a PKCS12 keystore for Tomcat. The key is checked against the certificate, the new set is built next to the live files and swapped in only when complete, and the replaced files are kept as backups. Legacy Windows PFX files are retried for OpenSSL 3, and the keystore is retried in a format that old Java 8 builds can read.
- **The right SSL connector for each Tomcat major.** Attributes on `<Connector>` for Tomcat 9, a nested `<SSLHostConfig>` for 10.1+. An existing connector is carried over and converted on upgrade; keystore passwords are XML-escaped.
- **A trust store that survives OS updates.** On RHEL, `update-ca-trust` rebuilds the JDK `cacerts` and drops keytool imports. The script keeps copies of the documented aliases (`webapp_guacd_cert`, `jwt_endpoint_cert` and the rest of the PVWA chain) and restores them before Tomcat starts; every import is verified by SHA-256 and a failed one is rolled back.
- **Air-gapped servers.** Local RPMs, a JDK from a folder or a tarball, a Tomcat archive from a folder or a download. Missing dependencies are resolved from the RPMs in the same folder. The repositories are probed once with a timeout, so a dead proxy does not hang a maintenance window.
- **Hardening from menus.** Six Tomcat hardening steps (RPM hardening, webapps cleanup, no directory listings, HTTP verb allow-list, version stripped from `catalina.jar`, dummy shutdown command) and 18 host CIS controls (sshd limits, root and password login, banners, sysctl, core dumps, `/dev/shm`, unused daemons, cron/at, account file permissions, Ctrl+Alt+Del, umask, SELinux, time sync, faillock, pwquality, auditd, usb-storage). Edited files are backed up, `sshd -t` validates before the reload, and the two items that can lock an administrator out refuse to run without another way in.
- **A pre-flight with a way out.** A missing or non-standard item can be pointed at, searched for, repaired or skipped before anything changes.
- **A final verification you can trust.** 12 checks: package version, services, the JVM Tomcat really uses, Tomcat version, webapp deployed, keystore readable, listening port, gateway health-check API, certificate served, PVWA reachability, trust chain (guacd, PVWA, PSM CA) and new log errors since this run started Tomcat.
- **Rollback material kept until you confirm.** The previous Tomcat tree and JDK are removed only after you confirm a real session through PVWA; otherwise the rollback steps are printed.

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

## Notes

- The steps follow the CyberArk PAM Self-Hosted documentation: *Install PSM HTML5 Gateway using an RPM package* and *Upgrade the HTML5 Gateway*.
- Test in a lab before production. Provided as-is, without warranty. License: MIT, see [LICENSE](LICENSE).
- Not affiliated with or endorsed by CyberArk.
