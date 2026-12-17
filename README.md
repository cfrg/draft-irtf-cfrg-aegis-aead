# The AEGIS Family Of Authenticated Encryption Algorithms

This repository preserves the working area for the Internet-Draft that became [RFC 10032, "The AEGIS Authenticated Encryption Algorithms"](https://www.rfc-editor.org/rfc/rfc10032.html).

* [RFC 10032](https://www.rfc-editor.org/rfc/rfc10032.html)
* [Early adopters](ADOPTERS.md): projects, companies, and standards adopting AEGIS

## Known Implementations

| Name                                                                                                                                | Language          |
| ----------------------------------------------------------------------------------------------------------------------------------- | ----------------- |
| [This document's reference implementations](https://github.com/cfrg/draft-irtf-cfrg-aegis-aead/tree/main/reference-implementations) | Zig and Python    |
| [CAESAR reference AEGIS-128L implementations](https://github.com/jedisct1/supercop/tree/master/crypto_aead/aegis128l)               | C                 |
| [CAESAR reference AEGIS-256 implementations](https://github.com/jedisct1/supercop/tree/master/crypto_aead/aegis256)                 | C                 |
| [Linux kernel](https://cregit.linuxsources.org/code/5.0/arch/x86/crypto/aegis128l-aesni-glue.c.html)                                | C                 |
| [libsodium](https://libsodium.org)                                                                                                  | C                 |
| [angt/aegis256](https://github.com/angt/aegis256)                                                                                   | C                 |
| [TwoEightNine/aegis](https://github.com/TwoEightNine/aegis)                                                                         | C                 |
| [libaegis](https://github.com/aegis-aead/libaegis)                                                                                  | C                 |
| [aegis-bitsliced](https://github.com/aegis-aead/aegis-bitsliced)                                                                    | C                 |
| [google/aegis-cipher](https://github.com/google/aegis_cipher)                                                                       | C++               |
| [stdx/crypto](https://github.com/rust-stdx/stdx)                                                                                    | Rust              |
| [aegis](https://crates.io/crates/aegis)                                                                                             | Rust              |
| [philbin](https://codeberg.org/Valloric/philbin)                                                                                    | Rust              |
| [raycrypt](https://github.com/somehybrid/raycrypt/tree/main/src/aeads/aegis256)                                                     | Rust              |
| [crypto-rust](https://github.com/sayantn/crypto-rust/tree/master/src/)                                                              | Rust              |
| [aegis-cl](https://github.com/conradludgate/aegis-cl)                                                                               | Rust              |
| [Zig standard library](https://github.com/ziglang/zig/blob/master/lib/std/crypto/aegis.zig)                                         | Zig               |
| [aegis.zig](https://codeberg.org/ErikSchlyter/aegis.zig)                                                                            | Zig               |
| [x13a/py-aegis](https://github.com/x13a/py-aegis)                                                                                   | Python            |
| [pyaegis](https://github.com/jedisct1/pyaegis)                                                                                      | Python            |
| [ericlagergren/aegis](https://github.com/ericlagergren/aegis)                                                                       | Go                |
| [zxx/AEGIS](https://github.com/zxx/AEGIS)                                                                                           | Go                |
| [samuel-lucas6/AEGIS.NET](https://github.com/samuel-lucas6/AEGIS.NET)                                                               | C#                |
| [arc.crypto](https://github.com/archi-Doc/Arc.Crypto/tree/main/Arc.Crypto/Encryption/Aegis)                                         | C#                |
| [aegis-128L](https://github.com/Sayem98/aegis-128L)                                                                                 | JavaScript        |
| [aegis-js](https://github.com/psve/aegis-js)                                                                                        | JavaScript        |
| [aegis-kotlin](https://github.com/psve/aegis-kotlin)                                                                                | Kotlin            |
| [aegis-jasmin](https://github.com/aegis-aead/aegis-jasmin)                                                                          | Assembly (Jasmin) |
| [aegis-java](https://github.com/aegis-aead/aegis-java)                                                                              | Java              |
| [moonbit-aegis](https://github.com/jedisct1/moonbit-aegis)                                                                          | Moonbit           |
| [sodium-compat](https://github.com/paragonie/sodium_compat/tree/master/src/Core/AEGIS)                                              | PHP               |
| [aegis-ts](https://github.com/stknob/aegis-ts)                                                                                      | TypeScript        |
| [aegis-aead](https://github.com/jedisct1/js-aegis-aead)                                                                             | TypeScript        |
| [Odin standard library](https://pkg.odin-lang.org/core/crypto/aegis/)                                                               | Odin              |

### Hardware implementations

| Name                                                                                                    | Language      |
| ------------------------------------------------------------------------------------------------------- | ------------- |
| [Athena/AEGIS](https://cryptography.gmu.edu/athena/index.php?id=CAESAR_source_codes)                    | RTL VHDL      |
| [An Efficient Hardware Design for Combined AES and AEGIS](https://ieeexplore.ieee.org/document/8806225) | FPGA          |
| [AEGIS256 UVM Verification](https://github.com/aymanaadel/AEGIS256_UVM_Verification)                    | SystemVerilog |

## AEGIS support in TLS stacks

- [Experimental support for BoringSSL](https://github.com/aegis-aead/boringssl/tree/aegis)
- [Experimental support for OpenSSL](https://github.com/aegis-aead/openssl/tree/aegis)
- [Facebook's Fizz](https://github.com/facebookincubator/fizz)
- [PicoTLS](https://github.com/h2o/picotls)
- [Picoquic](https://github.com/private-octopus/picoquic)
- [Zig TLS client](https://ziglang.org/documentation/master/std/#A;std:crypto.tls.CipherSuite)

## Test vectors

For convenience, test vectors can be downloaded in JSON format from the [`test-vectors` directory](https://github.com/cfrg/draft-irtf-cfrg-aegis-aead/tree/main/test-vectors).

Project Wycheproof includes additional test vectors:

* [for AEGIS-128L](https://github.com/C2SP/wycheproof/blob/master/testvectors/aegis128L_test.json)
* [for AEGIS-256](https://github.com/C2SP/wycheproof/blob/master/testvectors/aegis256_test.json)

Project Rooterberg also includes an extensive set of [test vectors for AEGIS variants](https://github.com/bleichenbacher-daniel/Rooterberg/tree/main/test_vectors/aead).

## Approvals and Certifications

The AEGIS authenticated encryption algorithms have received recognition and approval from several authoritative organizations in the field of cryptography and information security.

### OWASP Application Security Verification Standard

**AEGIS-128L and AEGIS-256** are both approved authenticated encryption algorithms in the [OWASP Application Security Verification Standard](https://owasp.org/www-project-application-security-verification-standard/).

### Belgian National Data Protection Authority

**AEGIS-256** has received approval from the [Belgian National Data Protection Authority](https://www.autoriteprotectiondonnees.be/publications/avis-n-49-2023.pdf).

## Contributing

See the
[guidelines for contributions](https://github.com/cfrg/draft-irtf-cfrg-aegis-aead/blob/main/CONTRIBUTING.md).

Contributions can be made by creating pull requests.
The GitHub interface supports creating pull requests using the Edit (✏) button.

## Command Line Usage

Formatted text and HTML versions of the draft can be built using `make`.

```sh
$ make
```

Command line usage requires that you have the necessary software installed.  See
[the instructions](https://github.com/martinthomson/i-d-template/blob/main/doc/SETUP.md).
