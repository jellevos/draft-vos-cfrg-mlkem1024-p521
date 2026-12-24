---
title: "Hybrid PQ/T Key Encapsulation Mechanism Combining ML-KEM-1024 and P-521"
abbrev: MLKEM1024-P521
category: info

docname: draft-vos-cfrg-mlkem1024-p521-latest
submissiontype: IRTF
number:
date:
v: 3
area: "IRTF"
keyword:
 - post quantum
 - kem
 - PQ
 - hybrid
 - P-521

venue:
  group: "Crypto Forum"
  type: "Research Group"
  mail: "cfrg@ietf.org"
  arch: "https://mailarchive.ietf.org/arch/search/?email_list=cfrg"
  github: "jellevos/draft-vos-cfrg-mlkem1024-p521"
  latest: "https://jellevos.github.io/draft-vos-cfrg-mlkem1024-p521/draft-vos-cfrg-mlkem1024-p521.html"

author:
  -
    fullname: Jelle Vos
    organization: Apple, Inc.
    email: jelle_v_vos@apple.com

normative:
  FIPS202: DOI.10.6028/NIST.FIPS.202
  FIPS203: DOI.10.6028/NIST.FIPS.203
  SP800-186: DOI.10.6028/NIST.SP.800-186
  HYBRID-KEMS: I-D.irtf-cfrg-hybrid-kems
  CONCRETE: I-D.irtf-cfrg-concrete-hybrid-kems
  SEC1:
    title: "Elliptic Curve Cryptography, Standards for Efficient Cryptography Group, ver. 2"
    target: https://secg.org/sec1-v2.pdf
    date: 2009

informative:
  RFC9180:
  HPKE-PQ: I-D.ietf-hpke-pq
  ABH+21:
    title: "Analysing the HPKE Standard"
    target: https://eprint.iacr.org/2020/1499
    date: April, 2021
    author:
      -
        fullname: Joël Alwen
      -
        fullname: Bruno Blanchet
      -
        fullname: Eduard Hauck
      -
        fullname: Eike Kiltz
      -
        fullname: Benjamin Lipp
      -
        fullname: Doreen Riepel
  CFRG-DEGRADATION:
    title: "Preparing for classical public-key security degradation: CFRG next steps"
    target: https://mailarchive.ietf.org/arch/msg/cfrg/i5z1EfUaZzHU6EjZnZrqdhmQz6A
    date: 2026-12-18
    author:
      -
        org: CFRG Chairs


--- abstract

This document defines MLKEM1024-P521, a PQ/T hybrid Key Encapsulation
Mechanism (KEM) that combines ML-KEM-1024 with Diffie-Hellman over the NIST
P-521 elliptic curve, using the CG framework from the generic CFRG hybrid KEM
specification.  It complements the concrete hybrid KEMs already defined by CFRG
with an instance whose traditional component has larger parameters than
P-256, X25519, and P-384.


--- middle

# Introduction

PQ/T hybrid Key Encapsulation Mechanisms (KEMs) combine a post-quantum KEM with
a traditional algorithm, so that the hybrid remains secure as long as either
component is secure.  {{HYBRID-KEMS}} defines a general framework for
constructing such KEMs, and {{CONCRETE}} defines three concrete instances:
MLKEM768-P256, MLKEM768-X25519, and MLKEM1024-P384.

This document defines one additional instance, MLKEM1024-P521.  It uses the
same framework (CG), PRG (SHAKE256), KDF (SHA3-256), and ML-KEM-1024 component
as MLKEM1024-P384 in {{CONCRETE}}, and replaces P-384 with P-521.  The only new
component is a P-521 nominal group, which this document defines using the same
point and shared-secret encodings, and the same private-scalar bitmask, as
DHKEM(P-521, HKDF-SHA512) in {{RFC9180}}.

There are three reasons to define this instance:

* MLKEM1024-P521 is intended for applications that want a larger traditional
  component than the instances in {{CONCRETE}} provide. This provides
  longer-term hedging against cryptanalytic advances.

* ML-KEM-1024 is the largest ML-KEM configuration and P-521 is the largest of
  the prime-field curves in {{SP800-186}}. They are the most conservative
  choices.

* In December 2026, the CFRG chairs asked for companion documents that add larger
  classical parameters to existing CFRG specifications without reopening the base
  documents {{CFRG-DEGRADATION}}. This document is such a companion to {{CONCRETE}}.

A larger traditional component does not provide meaningful security against a
quantum attacker.  Against such an attacker, MLKEM1024-P521 should not be deemed
more secure than ML-KEM-1024.

MLKEM1024-P521 is not specific to any protocol.  It is intended to be usable
wherever the hybrid KEMs from {{CONCRETE}} are, for example in HPKE via {{HPKE-PQ}}.

# Conventions and Definitions

{::boilerplate bcp14-tagged}

This document uses the terminology and notation of {{HYBRID-KEMS}}.

The function OS2IP converts a byte string to a non-negative integer, as
described in {{!RFC8017}}, assuming big-endian byte order.

# P-521 Nominal Group {#group-p521}

This section defines a nominal group based on the NIST P-521 elliptic curve
{{SP800-186}}, implementing the Nominal Group interface from {{HYBRID-KEMS}}.
It follows the P-256 and P-384 nominal groups in {{CONCRETE}}, except for the
RandomScalar function and an explicit element validation requirement.

Group elements are elliptic curve points, represented as byte strings in the
uncompressed representation defined by the Elliptic-Curve-Point-to-Octet-String
function in {{SEC1}}.  Scalars are represented as `Nscalar`-byte integers in
big-endian byte order.  The generator `g` is the standard base point defined in
Section 3.2.1 of {{SP800-186}}.

`Exp(p, x) -> q`:
: Computes the scalar multiplication of the element `p` by the scalar `x`,
  according to the group law for the curve specified in {{SP800-186}}.
  Implementations MUST validate `p` as described in {{validation}}, and Exp
  MUST fail if `p` is not valid.

`RandomScalar(seed) -> k`:
: Masks and range-checks the seed, as described in {{random-scalar}}.

`ElementToSharedSecret(p) -> ss`:
: The shared secret is the X coordinate of the elliptic curve point `p`,
  encoded as an `Nss`-byte string using the Field-Element-to-Octet-String
  function in {{SEC1}}.

The group constants for the P-521 group are as follows:

`Nseed`:
: 66

`Nscalar`:
: 66

`Nelem`:
: 133

`Nss`:
: 66
{:compact}

## RandomScalar {#random-scalar}

The RandomScalar function is defined as follows:

~~~ pseudocode
def RandomScalar(seed):
  candidate = seed[0 : Nscalar]
  candidate[0] = candidate[0] & 0x01
  sk = OS2IP(candidate)

  if sk == 0 or sk >= order:
    raise Exception("RandomScalar failed")
  return sk
~~~

Since `Nscalar` is 66 bytes (528 bits) and the group order is slightly less than
2^521, the mask clears the top seven bits of the candidate, so that `sk` is less
than 2^521.  This is the same bitmask that {{Section 7.1.3 of RFC9180}} uses for
DHKEM(P-521, HKDF-SHA512).  Without the mask, almost all candidates would be
rejected.

The `order` variable is the order of the P-521 group (see Section 3.2.1 of
{{SP800-186}}), reproduced here for reference:

~~~ ascii-art
0x01ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
  fa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409
~~~

RandomScalar fails on a uniformly random seed with probability less than 2^-262.
When it succeeds, `sk` is uniformly distributed over the nonzero scalars.

Because `Nseed` equals `Nscalar`, there is only one candidate.  RandomScalar
never retries: it fails if that candidate is rejected.  The RandomScalar test
vectors in {{test-vectors}} include candidates that are rejected.

## Element Validation {#validation}

An element `p` is valid if and only if all these properties hold:

* `p` is exactly `Nelem` bytes long and its first byte is 0x04
* the two coordinates encoded in `p` are both less than the field prime
  2^521 - 1
* the point with these coordinates satisfies the curve equation

These checks correspond to the public key validation for P-521 required by
{{Section 7.1.4 of RFC9180}}.  The point at infinity has no uncompressed
encoding, so it is never valid.

{{Section 7.1.4 of RFC9180}} also requires checking that the Diffie-Hellman
result is not the point at infinity.  In this group, that cannot happen: the
group has prime order, so every valid element has order `order`, and
RandomScalar only outputs scalars from 1 to `order` - 1.  Exp of a valid
element by such a scalar is therefore never the point at infinity.

# MLKEM1024-P521 {#mlkem1024-p521}

This hybrid KEM combines ML-KEM-1024 with P-521 using the CG framework from
{{HYBRID-KEMS}}.  It has the following components:

* `Group_T`: P-521 ({{group-p521}})
* `KEM_PQ`: ML-KEM-1024 {{FIPS203}}, as instantiated in {{CONCRETE}}
* `PRG`: SHAKE256 {{FIPS202}}, as instantiated in {{CONCRETE}}
* `KDF`: SHA3-256 {{FIPS202}}, as instantiated in {{CONCRETE}}
* `Label`: `MLKEM1024-P521` (hex: 4d4c4b454d313032342d50353231)

The KEM constants for the resulting hybrid KEM are as follows:

`Nseed`:
: 32

`Nek`:
: 1701

`Ndk`:
: 32

`Nct`:
: 1701

`Nss`:
: 32
{:compact}

# Security Considerations

The security considerations of {{HYBRID-KEMS}} and {{CONCRETE}} apply.  In
particular, the CG framework requires that the strong Diffie-Hellman problem is
hard in the nominal group, that the PQ KEM is IND-CCA secure and C2PRI, and that
the KDF and PRG meet the requirements stated in {{HYBRID-KEMS}}.

* The strong Diffie-Hellman problem is believed to be hard in P-521, as
  discussed in {{ABH+21}} and {{HYBRID-KEMS}}.
* ML-KEM-1024, SHAKE256, and SHA3-256 are used exactly as in MLKEM1024-P384, and
  the analysis in {{CONCRETE}} applies to them unchanged.

Implementations MUST validate the P-521 part of every encapsulation key and
ciphertext as described in {{validation}}.  Skipping these checks exposes
implementations to invalid-curve attacks, which can leak the private scalar.

RandomScalar fails with negligible probability for a uniformly random seed.  An
implementation MUST NOT use any value derived from a failed RandomScalar invocation.

# IANA Considerations

This document requests that the following value be added to the "Hybrid KEM
Labels" registry established by {{HYBRID-KEMS}}:

| Label            | Fw | PQ Component | T Component | KDF      | PRG       | Nseed | Nss | Reference |
|==================|====|==============|=============|==========|===========|=======|=====|===========|
| "MLKEM1024-P521" | CG | ML-KEM-1024  | P-521       | SHA3-256 | SHAKE-256 | 32    | 32  | [RFCXXXX] |
{: #iana-table title="Hybrid KEM Labels" }

\[ RFC EDITOR: Please replace "XXXX" above with the number assigned to this RFC \]

--- back

# Deterministic Encapsulation {#deterministic-encapsulation}

{{Appendix A of HYBRID-KEMS}} defines deterministic encapsulation for a hybrid
KEM when its components support it.  As in {{CONCRETE}}, ML-KEM-1024 supports it
with `Nrandom = 32`, and the P-521 nominal group supports it with
`Nrandom = Nseed = 66`.  MLKEM1024-P521 therefore supports deterministic
encapsulation with `Nrandom = 98`.

Deterministic encapsulation is intended for testing only.

# Test Vectors

This section provides test vectors for MLKEM1024-P521, for the P-521
RandomScalar function, and for P-521 element validation.

Each MLKEM1024-P521 test vector represents a single key generation followed by
an encapsulation.  The fields are as follows:

* `seed` - the seed used for deterministic key generation
* `randomness` - the randomness used for deterministic encapsulation
  ({{deterministic-encapsulation}})
* `encapsulation_key` - the derived encapsulation key
* `decapsulation_key` - the derived decapsulation key
* `decapsulation_key_pq` - the 64-byte ML-KEM-1024 seed (d || z) derived from
  `seed`
* `decapsulation_key_t` - the P-521 private scalar derived from `seed`, as a
  66-byte big-endian integer, which is the same format as the `privateKey`
  value in {{?RFC5915}}
* `ciphertext` - the ciphertext produced by the encapsulation
* `shared_secret` - the shared secret produced by the encapsulation

The `encapsulation_key` and `ciphertext` fields are the concatenations, in
(PQ, T) order, called for in {{HYBRID-KEMS}}.  The `seed` and `randomness`
values are pseudorandom rather than repeated bytes, so that errors such as an
incorrect split between the PQ and traditional randomness are detected.  In
each test vector, the first byte of at least one of the two P-521 seeds has
some of its top seven bits set, so that an implementation that omits the
RandomScalar bitmask fails.

Each RandomScalar test vector gives a 66-byte `seed` and either the resulting
`scalar` or an indication that RandomScalar must fail.

Each invalid element test vector gives an `element` that is not valid as
described in {{validation}}, so Exp MUST fail on it for any scalar.  Some of
these are accepted by general-purpose point decoders: the single byte 0x00 is
the {{SEC1}} encoding of the point at infinity, the compressed form is also
defined in {{SEC1}}, and some decoders also accept a third, "hybrid", form.
The vectors use a pseudorandom point rather than the generator.

{::include test-vectors.md}

# Open Issues
{:numbered="false"}

\[ RFC EDITOR: Please remove this section before publication. \]

* {{HYBRID-KEMS}} and {{CONCRETE}} are being revised after their RG Last Call.
  This document will follow the resolution of the open items that affect
  it, in particular the error model for invalid inputs, the requirements on
  ElementToSharedSecret (here, as for P-256 and P-384, the X coordinate), and
  the format of negative test vectors.
* The guidance on deterministic encapsulation, including whether
  implementations must not expose it to applications, will be aligned with
  {{HYBRID-KEMS}} and {{CONCRETE}}.
* The format of the invalid element test vectors will be aligned with the
  negative test vectors in {{CONCRETE}} once those are settled.
* The reference implementation that generated the test vectors reuses the
  reference implementation of {{CONCRETE}}, pinned to a specific revision.

# Acknowledgments
{:numbered="false"}

This document reuses the structure, much of the text, and the reference
implementation of {{CONCRETE}}.  Thanks to its authors, Deirdre Connolly and
Richard Barnes.
