# Security policy and operating boundaries

## Production status

Do not use real organization private keys until the release test script, independent OpenSSL checks, Docker scan, deployment review, offline setup rehearsal, backup restoration, and recipient-acceptance review all succeed in the intended environment.

## Private-key invariant

Root, Issuing CA, and signer private keys may exist in RAM only during the operation that uses or generates them. The application does not persist them in state, public files, logs, temporary files, downloads, environment variables, cookies, browser storage, telemetry, or container layers. Generated keys are returned once in an explicitly no-store response. Optional PKCS#12 output is constructed in RAM and becomes a browser Blob only after an explicit click.

The non-secret issuance record is durably committed before the one-time response is returned. A crash or lost connection after that commit can create an orphaned certificate whose private key cannot be recovered. Treat it as a failed issuance: reissue with a new key, explicitly revoke the orphan, and publish the updated CRL.

Python, OpenSSL, `cryptography`, browsers, and general-purpose operating systems may retain internal or immutable RAM copies. Best-effort buffer overwriting reduces exposure but cannot guarantee erasure. Operators should use dedicated encrypted systems, disable or encrypt swap and hibernation, disable core dumps, avoid VM snapshots during key operations, and close the private browser window afterward.

## Deployment boundary

- Default binding is loopback only.
- Do not expose the service directly to the public Internet.
- LAN access must use an organization-controlled HTTPS reverse proxy and application authentication.
- Configure the administrator username, Argon2 password hash, and session secret together. The service rejects incomplete or unsafe non-loopback configurations.
- Configure a separate `CORPSEC_MAINTENANCE_BUNDLE_SECRET` of at least 32 random characters before exporting or importing full maintenance bundles. Keep it outside the bundle and make it available to a replacement maintenance host through approved secret management.
- Keep the state path and public path separate. The application rejects overlapping roots.
- Run initial Root setup offline on loopback. Disable initial setup afterward.
- Keep the Root key offline. Ordinary issuance and revocation require only the Issuing CA key.

## Dependency and change review

Review every change affecting request parsing, logging, exception rendering, key serialization, PKCS#12 generation, subprocess calls, persistence, publication writes, container build context, authentication, sessions, CSRF, or security headers. Run `scripts/release-test.sh` before every release.

## Incident response

If a real private key may have been logged, written, cached, copied, or exposed:

1. stop the service and preserve non-secret evidence;
2. do not paste the suspect key into additional diagnostic tools;
3. for a signer key, use **Key compromise** under the authorized incident procedure; review all unrevoked serials sharing the key, including renewals, and revoke them with the Issuing CA;
4. distribute the updated CRL and independently verify its fingerprint, signature, dates and affected serials at each configured location; a local commit or successful rebuild is not proof of delivery;
5. replace the affected signer credentials with fresh keys; never reuse the compromised key via another serial;
6. if the Issuing CA key is affected, execute the separately approved offline CA replacement procedure;
7. review logs and state using fingerprints and serials only;
8. document scope, timestamps, recipients, and corrective controls.

## Vulnerability reports

Do not include private keys, passphrases, PKCS#12 files, sensitive request bodies, or real signed corporate documents in a report. Provide a minimal reproduction using the disposable test PKI and identify the affected commit.
