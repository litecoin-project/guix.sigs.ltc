# Builder public keys

Add your ASCII-armored OpenPGP **public** key as `<signer>.gpg`. The name must
match your attestation directory, for example `24.0/<signer>/`. Use letters,
digits, dots, underscores, or hyphens, beginning with a letter or digit.

Export one primary key, including its signing subkeys:

```sh
gpg --armor --export-options export-minimal --export YOUR_FULL_FINGERPRINT > <signer>.gpg
gpg --show-keys --with-fingerprint <signer>.gpg
```

Include your full primary key fingerprint in the pull request description and
provide an independent way for reviewers to authenticate it. Public keys may be
submitted before your first build. To renew an expiry or add signing subkeys,
update the existing file; it must continue to verify your previous attestations.

Keep private keys outside this repository. An attestation's OpenPGP signature is
separate from Windows and macOS code signatures, which are maintained in
[litecoin-detached-sigs](https://github.com/litecoin-project/litecoin-detached-sigs).
