# Hybrid PQ/T KEM Combining ML-KEM-1024 and P-521

This is the working area for the individual Internet-Draft, "Hybrid PQ/T Key
Encapsulation Mechanism Combining ML-KEM-1024 and P-521"
(draft-vos-cfrg-mlkem1024-p521).

It defines MLKEM1024-P521, a companion to the hybrid KEMs in
[draft-irtf-cfrg-concrete-hybrid-kems](https://datatracker.ietf.org/doc/draft-irtf-cfrg-concrete-hybrid-kems/),
built with the CG framework from
[draft-irtf-cfrg-hybrid-kems](https://datatracker.ietf.org/doc/draft-irtf-cfrg-hybrid-kems/).

* [Editor's Copy](https://jellevos.github.io/draft-vos-cfrg-mlkem1024-p521/#go.draft-vos-cfrg-mlkem1024-p521.html)
* [Datatracker Page](https://datatracker.ietf.org/doc/draft-vos-cfrg-mlkem1024-p521)
* [Individual Draft](https://datatracker.ietf.org/doc/html/draft-vos-cfrg-mlkem1024-p521)
* [Compare Editor's Copy to Individual Draft](https://jellevos.github.io/draft-vos-cfrg-mlkem1024-p521/#go.draft-vos-cfrg-mlkem1024-p521.diff)

## Contributing

See the [guidelines for contributions](CONTRIBUTING.md).

Contributions can be made by creating pull requests.
The GitHub interface supports creating pull requests using the Edit (✏) button.

## Command Line Usage

Formatted text and HTML versions of the draft can be built using `make`.

```sh
$ make
```

Command line usage requires that you have the necessary software installed.  See
[the instructions](https://github.com/martinthomson/i-d-template/blob/main/doc/SETUP.md).

## Reference Implementation and Test Vectors

The `reference-implementation` directory contains a Rust implementation of the
P-521 nominal group and of MLKEM1024-P521.  It reuses the CG framework, ML-KEM,
SHAKE256, and SHA3-256 code from the reference implementation of
draft-irtf-cfrg-concrete-hybrid-kems, pinned to a specific commit.

To regenerate and verify the test vectors:

```sh
$ ./update_test_vectors.sh
```

## Independent Check

`scripts/check_with_openssl.py` checks the test vectors without using the
reference implementation.  It needs only Python 3 and the OpenSSL command-line
tool (version 3.5 or later, for ML-KEM):

```sh
$ python3 scripts/check_with_openssl.py test-vectors.json
```
