# certificate_importer
Utility to download the certificate chain of one or more https servers, save the certificates as `.pem`
files and import them into a truststore (e.g. Informatica `infa_truststore.jks`) for scanner integrations.

Version 2 uses **only the JDK** - there are no runtime dependencies to patch. Requires **Java 11 or later**.

# usage
```
java -jar certificate_importer-2.0.0.jar --url=https://<server_with_optional_port> --keystore=<truststore_file> [--storepass=<password>] [--yes]
```

| option | description |
|---|---|
| `--url` | server to read the chain from, repeatable. `https://host[:port][/path]` or just `host[:port]` |
| `--keystore` | truststore to import into (JKS or PKCS12, detected automatically). `$VAR` / `${VAR}` are expanded from the environment |
| `--storepass` | truststore password. If omitted you are prompted. Prefer the prompt: command line arguments are visible to other users on the machine. Use `--storepass=` for an empty password |
| `--yes`, `-y` | import without the confirmation question |
| `--certs-dir` | where the `.pem` files are written (default `./certs`) |
| `--timeout` | connect/handshake timeout in seconds (default 15) |

`--name value` and `--name=value` are both accepted.

# what it does
1. opens the truststore first (wrong password / bad file fails before any network access)
2. connects to each url and reads the certificate chain the server presents; if the root is missing it is added
   from the JVM's default trust store
3. writes each certificate to `./certs/<name>.pem` (names are sanitised)
4. shows alias, subject, issuer, expiry and **SHA-256 fingerprint** of every certificate that is not yet in the
   truststore, and asks for confirmation - **compare the fingerprints with a trusted source**, since a
   man-in-the-middle on this connection would otherwise get its CA trusted
5. adds them (aliases already present, or the same certificate under another alias, are skipped) and saves the
   truststore, keeping the previous version as `<truststore>.bak`

Exit code is 0 on success, 1 if any url failed / import was declined / the keystore could not be updated, 2 for bad arguments.

Notes: direct connections only (no HTTP proxy support); only https urls.

# example urls
- for google (bigquery & storage)

   `--url=https://console.cloud.google.com/`

- for snowflake: example account

    `--url=https://<snowflake account>.snowflakecomputing.com/`

e.g. `--url=https://informaticapartner.snowflakecomputing.com/`

you can add as many url's as you want in a single run

# sample output
```
java -jar certificate_importer-2.0.0.jar --url=https://console.cloud.google.com/ --keystore=$INFA_HOME/services/shared/security/infa_truststore.jks
web app certificate export & truststore import
Password for keystore:
loading keystore: /opt/informatica/1051/services/shared/security/infa_truststore.jks
extracting certificates from https://console.cloud.google.com/
        3 certificates in chain for console.cloud.google.com:443
        wrote certs/GTS_Root_R4.pem
        ...
3 new certificate(s) to import:
  alias:   GTS Root R4
  subject: CN=GTS Root R4,O=Google Trust Services LLC,C=US
  SHA-256: 76:B2:7B:80:...
Trust and import 3 certificate(s)? Check the fingerprints first. [y/N] y
updated keystore with 3 new entries (previous version saved as infa_truststore.jks.bak)
```

# build
`mvn package` (Java 11+, Maven 3.6.3+) produces `target/certificate_importer-2.0.0.jar` and a `.zip` release package.

# changes in 2.0
- removed the `certificate-ripper` dependency (1.0.0-SNAPSHOT was not available from Maven Central and the 2.x API is incompatible)
- Java 11, current build plugins and JUnit
- certificate names can no longer escape the certs folder; the password is no longer echoed; confirmation with fingerprints; truststore backup
