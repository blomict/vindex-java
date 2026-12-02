# Security policy

Glasshouse verifies the integrity of transparency logs and verifiable indexes. A defect that
causes it to accept something it should reject is therefore a security vulnerability, even where
it would be an ordinary bug in other software.

## Supported versions

Security fixes are made to the latest release. Older versions do not receive updates.

| Version | Supported |
|---|---|
| 0.1.x | Yes |

## What counts as a vulnerability

Reports are especially welcome for any of the following:

- **Verification bypass.** Glasshouse accepts a checkpoint, signature, cosignature, inclusion
  or consistency proof, index response or index state that is invalid or does not answer the
  question asked.
- **Parser differentials.** Glasshouse interprets an encoding differently from the
  specification or from the C2SP reference implementations, in a way that changes a verdict.
- **Resource exhaustion.** Input from a log, index or witness makes Glasshouse use memory or
  time well beyond the documented limits.
- **Index server integrity.** `glasshouse serve` publishes a state that is not a correct index of
  its input log, or continues a history it should refuse to continue.

Weaknesses in the C2SP specifications themselves should be reported to the
[C2SP project](https://github.com/C2SP/C2SP).

## Reporting a vulnerability

Please do not open a public issue. Report the vulnerability privately through GitHub instead:
open the repository's **Security** tab and choose **Report a vulnerability**.

Please include the affected version, a description of the problem, and, if possible, the input
that triggers it. You can expect an acknowledgement within seven days. Once a fix is available,
it will be released together with an advisory that credits the reporter, unless the reporter
prefers to remain anonymous.
