# Private-key non-persistence test design

Every test operation uses a unique random canary included in dummy key passphrases and in PEM comments surrounding supplied test keys. The test records the expected private-key PEM and PKCS#12 byte fingerprints in test-process memory only.

After setup, issuance, renewal, wrong-key handling, encrypted-key handling, revocation, CRL generation, and process restart, tests recursively scan:

- the project/build context;
- `state.json`, `audit.jsonl`, lock files, OpenSSL exports, and recovery artifacts;
- state and public roots;
- captured logs and exception output;
- generated HTML and JSON except the explicitly designated one-time secret response;
- server temporary directories scoped to the test;
- Docker image history and exported writable-layer content when Docker tests are enabled.

Scans fail on:

- PEM private-key headers or complete private-key encodings;
- exact canary strings;
- passphrase values;
- known private-key/PFX byte subsequences or hashes represented as text;
- unexpected `.key`, `.p12`, or `.pfx` files;
- secret form field names paired with non-redacted values in logs.

The one-time result response is asserted separately: it must be `no-store`, contain the private output exactly once, omit it from headers/cookies/URLs, and clear its displayed DOM values, `defaultValue`, and text-node content on `pagehide`. No subsequent GET may recover the secret.

The suite also asserts that sensitive routes never invoke a subprocess with key or passphrase arguments. Independent OpenSSL checks receive only public certificates/CRLs through files or standard input.

Docker scanning is opt-in in ordinary unit runs and mandatory in the release test script. The release script builds the image, runs the dummy demonstration, stops the container, and searches image history, container diffs, mounted state, public output, and logs.
