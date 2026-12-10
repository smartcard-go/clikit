# smartcard-go/clikit

Shared pure-Go CLI, terminal, PKI, revocation, formatting, APDU tracing, and Viper configuration helpers for `smartcard-go` tools (`piv`, `yubikey`, `piv-pki`, `piv-ssh-agent`, `age-plugin-piv`).

## Packages

- **`clierr`**: stable process exit codes (`0..6, 130`), `UsageError`, `Explained`, `Reason`, and extensible `ExitCode`.
- **`termio`**: non-echo controlling-terminal secret prompts (`[]byte`), double-entry `NewSecret`, confirmations, hex key parsing, and binary-safe CLI input/output.
- **`apdutrace`**: secret-redacting `iso7816.Transmitter` APDU tracer preserving redaction across `GET RESPONSE` (`0xC0`) chains.
- **`pki`**: RFC 4514 `ParseName`, PEM/DER cert & key I/O (classical + PQC via pluggable SPKI parser), self-signing, signature verification (RSA, ECDSA, Ed25519, ML-DSA), and SSRF-hardened CRL/OCSP revocation checks.
- **`sheet`**: aligned terminal tables (`Sheet`), hierarchical detail trees (`Node`/`WriteTree`), retry/expiry formatting, public key names, and PIV/X.509/PQC OID names.
- **`config`**: non-global `viper.New()` + Cobra config loader (`flags > env > config file > defaults`) with built-in secret-key rejection (`RejectKeys`).
- **`cobrax`**: Cobra execution with missing-argument help rendering (`Execute`, `ErrHelpShown`, `NormalizeError`), example attachment (`AttachExamples`), reader matching/selection (`SelectReader`, `MatchReader`), and shell completion helpers (`CompleteArgs`, `CompleteFiles`, `CompleteStatic`, `CompleteReaders`, `ApplyNoFileCompletions`).
