# pki-tools

`dg-pki`, the tool that runs Dungeons Guide's update-signing PKI. Its CRLs and certificates are published at
[pki.dungeons.guide](https://pki.dungeons.guide) ([Dungeons-Guide/pki](https://github.com/Dungeons-Guide/pki)).

```
Root CA R1 ─┬─ Release CA 1 ── Release Signing N    jars
            ├─ Manifest CA 1 ── Manifest Signing N  branch manifests
            └─ CRL Signer 1                          indirect CRL for both CAs and their signing certificates
```

All keys are ML-DSA-87. Signing keys live in the Secure Enclave of the owner's Mac.

Needs macOS 26 with the Command Line Tools, OpenSSL 3.5 or later (ML-DSA), and a JDK. Run `./dg-pki` for the commands.
