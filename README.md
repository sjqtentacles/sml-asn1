# sml-asn1

[![CI](https://github.com/sjqtentacles/sml-asn1/actions/workflows/ci.yml/badge.svg)](https://github.com/sjqtentacles/sml-asn1/actions/workflows/ci.yml)

ASN.1 **DER** (Distinguished Encoding Rules) encoder/decoder for Standard ML:
pure, deterministic, and byte-identical under [MLton](http://mlton.org/) and
[Poly/ML](https://www.polyml.org/).

DER is the canonical, length-prefixed binary form underneath X.509
certificates, PKCS, and most cryptographic on-the-wire formats. `sml-asn1`
covers the types those formats use — `BOOLEAN`, `INTEGER`, `ENUMERATED`,
`OCTET STRING`, `BIT STRING`, `NULL`, `OBJECT IDENTIFIER`, `RELATIVE-OID`,
`UTCTime`, `GeneralizedTime`, eight string types, `SEQUENCE`, `SET`, and
explicit context tags — and its wide decoder keeps every other element
(context-specific, APPLICATION and PRIVATE tags, tag numbers above 30, `REAL`)
as a lossless `Raw` node, so any well-formed DER decodes and re-encodes to the
same bytes.
Arbitrary-precision `INTEGER` values are carried by the vendored
[`sml-bigint`](https://github.com/sjqtentacles/sml-bigint), so serial numbers
and moduli far beyond a host `int` round-trip exactly.

Beside the value tree there is an offset-aware TLV reader (`readTlv`,
`children`, `raw`) for callers that need the exact bytes of an element, and
`decodeResult` reports a failure with its byte offset and kind.

Everything is pure Standard ML over the Basis library: no FFI, threads, clock,
or RNG, so a given value always produces the same bytes. Encoded values are
plain `string`s of bytes (one byte per `char`, codepoints 0..255).

## Why DER is nice to encode

Every value has exactly **one** valid encoding, so the round-trip is a
genuine identity:

```
encode    : der -> string   (* raises Asn1 on unrepresentable values *)
decode    : string -> der   (* the original subset; rejects anything else *)
decodeAny : string -> der   (* all of DER; rejects anything non-canonical *)
```

The decoders are deliberately picky — they reject indefinite lengths,
non-minimal lengths, non-minimal `INTEGER`/`OID`/tag-number encodings,
primitive types carrying the constructed bit, nonzero `BIT STRING` padding,
`SET` elements out of order, characters outside a string type's alphabet,
malformed UTF-8, times not in the one DER form, and trailing bytes — so
`encode (decode b) = b` and `encode (decodeAny b) = b` always hold, and
`decodeAny (encode x) = x` holds whenever `x` is a value `decodeAny` returns:
every `Set` in DER order, `Raw` only where no other constructor applies, and
no `Context` (see below).
Build sets with `setOf` (`SET OF`, sorted by encoding) or `setByTag` (`SET`,
sorted by tag) to get that order.

## Two decoders: strict and wide

| | Strict | Wide |
| --- | --- | --- |
| Functions | `decode`, `decodeOpt` | `decodeAny`, `decodeAnyOpt`, `decodeResult`, `decodeWith`, `decodePrefix`, `decodeMany`, `decodeTlv` (and `asUniversal`, `elements`, which decode contents) |
| Accepts | the subset this library started with: `BOOLEAN`, `INTEGER`, `BIT STRING`, `OCTET STRING`, `NULL`, `OBJECT IDENTIFIER`, `UTF8String`, `PrintableString`, `SEQUENCE`, `SET`, and a constructed context tag 0..30 around exactly one element | all of DER |
| Everything else | raises `Asn1` | the further types with a constructor (`UtcTime` ... `RelativeOid`), otherwise `Raw` |
| Returns | only the first twelve constructors, `Bool` to `Context` | any constructor except `Context` |
| Context tag | `Context (n, d)` | `Raw {class = ContextSpecific, ...}`, whatever it holds |
| Nesting | no limit | `defaultMaxDepth` (128) levels, or the `maxDepth` given to `decodeWith` |
| Errors | `Asn1` with the message of the first release | `Asn1`; `decodeResult` adds a byte offset and a kind |

**`decode` and `decodeOpt` are frozen.** For every input they return the value,
or raise `Asn1` with the message, that the first release of the library did.
Code written against that release matches on the result with open patterns
(`Seq (Seq (Oid oid :: _) :: BitString bits :: _)`) and relies on everything
outside the subset being refused, so the strict decoder never returns a
constructor that release did not have. The test suite carries the first
release's decoder (`test/old_reference.sml`) and compares the two on about
100,000 generated, mutated and hostile inputs on every run.

New code that reads certificates, keys or anything with IMPLICIT tags wants
the wide decoder. Its context tags have **one** representation regardless of
how many elements they hold:

```sml
Asn1.decodeAny "\160\000"                       (* Raw {class = ContextSpecific, constructed = true, tag = 0, content = ""} *)
Asn1.decodeAny "\160\002\005\000"               (* ... content = "\005\000" *)
Asn1.decodeAny "\160\004\005\000\005\000"       (* ... content = "\005\000\005\000" *)
Asn1.elements (Asn1.decodeAny "\160\002\005\000")   (* [Null] *)
Asn1.decode    "\160\002\005\000"               (* Context (0, Null): the strict decoder's form *)
```

`Context (n, d)` and `explicit (ContextSpecific, n) d` encode to the same
bytes; `explicit` builds the `Raw` form the wide decoder returns. `elements`
and `asUniversal` accept both forms.

### Which DER rules are checked

| X.690 clause | Rule | Checked |
| --- | --- | --- |
| 8.1.2.4 | high-tag-number form only for tags >= 31, in the fewest octets | yes |
| 10.1 | definite length in the fewest octets | yes |
| 8.1.2, X.680 table 1 | universal tags 0 and 15 are reserved | yes (tags 37 and above are not assigned; the wide decoder keeps them as `Raw` in either form) |
| 10.2 | string and time types in primitive form | yes, all of them: also `ObjectDescriptor`, `VideotexString`, `GraphicString`, `GeneralString`, `TIME`, `DATE`, `TIME-OF-DAY`, `DATE-TIME`, `DURATION` |
| 8.5, 8.19, 8.20 | `REAL`, OID, `RELATIVE-OID`, OID-IRI types are primitive | yes |
| 8.18, 8.21, 8.25 | `EXTERNAL`, `EMBEDDED PDV`, `CHARACTER STRING` are constructed | yes (their contents are checked as a series of elements, not against their `SEQUENCE` definitions) |
| 8.5, 11.3 | `REAL` contents: empty; one of `40`..`43`; base 2 with scaling factor 0, minimal exponent and odd mantissa; or ISO 6093 NR3 in the one form 11.3.2 allows | yes (the value stays a `Raw` node) |
| 10.3, 11.6 | `SET` in tag order, `SET OF` in encoding order | yes: one of the two orders must hold throughout (the two look alike without a schema); not checked for a `SET` under an IMPLICIT tag, which arrives as `Raw` |
| 11.1 | `BOOLEAN` true is `FF` | yes |
| 11.2 | unused `BIT STRING` bits are zero | yes; trailing zero bits of a named-bit list (11.2.2) are schema-level and not checked |
| 11.5 | `DEFAULT` values omitted | no: schema-level |
| 11.7, 11.8 | times in UTC with `Z`, seconds present, no trailing zero or bare point in a fraction | yes |
| 8.3, 8.19 | minimal `INTEGER`, `ENUMERATED` and OID subidentifiers | yes |
| 8.23 | string alphabets | `PrintableString`, `NumericString`, `IA5String`, `VisibleString`, UTF-8 well-formedness; `BMPString`: two octets per character and no surrogate code units (`D800`..`DFFF`, so no UTF-16 pairs); `UniversalString`: four octets per character, at most U+10FFFF, no surrogates; `TeletexString` and the `Raw` string types not at all |

The rows from 8.1.2 to 11.3 and the types beyond the original subset apply
to the wide decoder; the strict decoder refuses those elements outright.

Limits: `OBJECT IDENTIFIER` subidentifiers and tag numbers are limited to
2^31-1 on every compiler, and larger ones raise `Asn1`; `size` raises `Asn1`
above 2^31-1 octets. Seconds run 0..59 (no leap second), and `UtcTime` covers
1950..2049 with the RFC 5280 pivot.

Nesting: the wide decoder refuses input nested more than `defaultMaxDepth`
(128) levels, the outermost value being level 0, with kind `TooDeep`;
`decodeWith {maxDepth = n}` sets another limit. The strict decoder has none,
as in the first release.

Time: every decoder is linear in the size of the input however deeply it is
nested — contents are copied out at most once per octet, and a `Raw` node
inside a `Raw` node copies nothing. The two exceptions are a factor log n:
the order check of `SET`s nested in `SET`s, and the conversion of a very long
`INTEGER`. `encode`, `size` and `toString` are linear in their result, and
`setOf` / `setByTag` sort with n log n comparisons. (200,000 nested elements,
about 1 MB, decode in 10 to 80 ms on either compiler.)

## API

```sml
structure Asn1 : sig
  datatype class = Universal | Application | ContextSpecific | Private
  type time = {year : int, month : int, day : int,
               hour : int, minute : int, second : int, fraction : string}

  datatype der =
      Bool of bool
    | Int of BigInt.int          (* arbitrary precision *)
    | Bytes of string            (* OCTET STRING *)
    | BitString of string        (* whole-octet bit string, 0 unused bits *)
    | BitStringPartial of {unused : int, bytes : string}
                                 (* 1..7 unused (zero) bits in the last octet *)
    | Null
    | Oid of int list            (* >= 2 arcs *)
    | Utf8 of string             (* UTF8String *)
    | PrintableString of string
    | Seq of der list            (* SEQUENCE *)
    | Set of der list            (* SET, encoded in the given order *)
    | Context of int * der       (* explicit context-specific tag, 0..30;
                                    returned by the strict decoder only *)
    | UtcTime of time            (* YYMMDDHHMMSSZ, 1950..2049 *)
    | GeneralizedTime of time    (* YYYYMMDDHHMMSS[.f]Z *)
    | Ia5 of string              (* IA5String, bytes 0..127 *)
    | Numeric of string          (* NumericString, digits and space *)
    | Visible of string          (* VisibleString, bytes 32..126 *)
    | T61 of string              (* TeletexString, opaque *)
    | Bmp of string              (* BMPString, 2 octets per character, no surrogates *)
    | UniversalStr of string     (* UniversalString, 4 octets per character *)
    | Enumerated of BigInt.int
    | RelativeOid of int list    (* >= 1 arc *)
    | Raw of {class : class, constructed : bool, tag : int, content : string}
                                 (* anything else, byte for byte *)

  exception Asn1 of string

  val encode    : der -> string
  val setOf     : der list -> der        (* Set in SET OF order (by encoding) *)
  val setByTag  : der list -> der        (* Set in SET order (by tag) *)
  (* strict: the original subset, frozen *)
  val decode    : string -> der          (* raises Asn1 on malformed input *)
  val decodeOpt : string -> der option   (* NONE instead of raising *)

  (* wide: all of DER; the functions below, down to decodeTlv, are wide *)
  val decodeAny    : string -> der
  val decodeAnyOpt : string -> der option
  val defaultMaxDepth : int              (* 128 *)

  (* structured errors, prefixes, depth limit *)
  datatype kind = Truncated | NonMinimal | Indefinite | BadValue
                | Unsupported | TrailingBytes | TooDeep | OutOfRange
  type error = {offset : int, kind : kind, message : string}
  datatype 'a result = Ok of 'a | Err of error
  val decodeResult  : string -> der result
  val kindToString  : kind -> string
  val errorToString : error -> string             (* "byte 7: non-minimal INTEGER" *)
  val decodePrefix  : string * int -> der * int   (* one value, and where it ends *)
  val decodeMany    : string -> der list          (* a series of values *)
  val decodeWith    : {maxDepth : int} -> string -> der

  (* offsets into the input, without copying *)
  type tlv = {class : class, constructed : bool, tag : int,
              start : int, contentStart : int, stop : int}
  val readTlv     : string * int -> tlv
  val children    : string * tlv -> tlv list
  val content     : string * tlv -> string        (* contents octets *)
  val raw         : string * tlv -> string        (* the whole element *)
  val decodeTlv   : string * tlv -> der
  val frameLength : string -> int option          (* element size, from its header *)

  (* tagging *)
  val explicit    : class * int -> der -> der
  val implicit    : class * int -> der -> der
  val asUniversal : int -> der -> der             (* read contents as universal tag n *)
  val elements    : der -> der list               (* inside any constructed value *)

  (* comparison and display *)
  val equal    : der * der -> bool                (* structural *)
  val compare  : der * der -> order               (* by encoded octets *)
  val size     : der -> int                       (* encoded length *)
  val toString : der -> string
  val bitAt    : der * int -> bool                (* named bits of a BIT STRING *)

  val compareTime  : time * time -> order
  val timeToString : time -> string               (* "2004-04-30T14:25:34Z" *)

  val oidToString   : int list -> string          (* "1.2.840.113549.1.1.11" *)
  val oidFromString : string -> int list option
  val oidCompare    : int list * int list -> order
  val oidIsPrefix   : int list * int list -> bool
end
```

## How it works

| Field | Encoding |
| --- | --- |
| Identifier octet | class (2 bits) + constructed bit (`0x20`) + tag number (low 5 bits) |
| Length | DEFINITE: short form `< 128`, else long form `0x80 \| n` + `n` minimal big-endian octets |
| `INTEGER` | minimal two's complement, big-endian, no redundant `00`/`FF` leading byte |
| `OBJECT IDENTIFIER` | first two arcs combined as `40*a0 + a1`, each subidentifier base-128 with continuation bits |
| `SEQUENCE` / `SET` | constructed; contents are the concatenated encodings of the elements |
| `Context (n, d)` | explicit (constructed) context tag `n` wrapping the full encoding of `d`; the same bytes as `explicit (ContextSpecific, n) d` |
| `UtcTime` / `GeneralizedTime` | the digits of the time as characters, ending in `Z` |
| `Raw` | identifier octets from `class`, `constructed` and `tag` (high-tag-number form from 31 up), then `content` as given |

`INTEGER` values are converted with `sml-bigint`'s byte functions, so values
of any size are exact and a 4096-bit modulus costs no more per byte than a
small one. `encode` gathers the pieces of the result in one pass over the
value and joins them once.

### Reference encodings

```
INTEGER 0       -> 02 01 00
INTEGER 127     -> 02 01 7F
INTEGER 128     -> 02 02 00 80
INTEGER ~128    -> 02 01 80
BOOLEAN true    -> 01 01 FF
BOOLEAN false   -> 01 01 00
NULL            -> 05 00
OID 1.2.840.113549.1.1.11 (sha256WithRSAEncryption)
                -> 06 09 2A 86 48 86 F7 0D 01 01 0B
```

### Example

```sml
val msg =
  Asn1.Seq
    [ Asn1.Context (0, Asn1.Int (BigInt.fromInt 2))           (* [0] version *)
    , Asn1.Int (valOf (BigInt.fromString "123456789012345678901234567890"))
    , Asn1.Oid [1, 2, 840, 113549, 1, 1, 11]                  (* sha256WithRSA *)
    , Asn1.PrintableString "example.com"
    , Asn1.Bool true
    , Asn1.Null ]

val der  = Asn1.encode msg          (* 51-byte string, starts 30 31 A0 03 ... *)
val back = Asn1.decode der          (* structurally equal to msg *)
val wide = Asn1.decodeAny der       (* the same, but [0] is a Raw node *)
```

`examples/demo.sml` builds this value, prints the bytes as hex, and decodes
them back, then runs the examples below on the certificate of RFC 8410
section 10.2; `make example` builds and runs it.

### Parse a certificate's outer structure

A signature covers the bytes of `tbsCertificate` as they were sent, so a
verifier must not re-encode them. The TLV reader gives offsets into the input:

```sml
val top = Asn1.readTlv (cert, 0)                 (* {start = 0, contentStart = 4, stop = 304, ...} *)
val [tbs, algorithm, sigValue] = Asn1.children (cert, top)
val signedBytes = Asn1.raw (cert, tbs)           (* bytes 4..229, header included *)
val alg = Asn1.decodeTlv (cert, algorithm)       (* Seq [Oid [1, 3, 101, 112]] *)
val sigBits = Asn1.content (cert, sigValue)      (* unused-bits octet, then 64 bytes *)

(* the value tree: a certificate holds UTCTime and IMPLICIT tags, so decodeAny *)
val Asn1.Seq [Asn1.Seq (version :: serial :: _), _, _] = Asn1.decodeAny cert
val [Asn1.Int v] = Asn1.elements version         (* [0] EXPLICIT INTEGER: v = 2 *)
```

### Times

```sml
val notBefore = {year = 2016, month = 8, day = 1, hour = 12, minute = 19, second = 24, fraction = ""}
Asn1.encode (Asn1.UtcTime notBefore)             (* 17 0D "160801121924Z" *)
Asn1.timeToString notBefore                      (* "2016-08-01T12:19:24Z" *)
Asn1.compareTime (notBefore, notAfter)           (* LESS *)
Asn1.GeneralizedTime {year = 1985, month = 11, day = 6, hour = 21, minute = 6,
                      second = 27, fraction = "3"}   (* "19851106210627.3Z" *)
```

### IMPLICIT tags and other classes

In the wide decoder every context-specific, APPLICATION and PRIVATE element
is a `Raw` node; the schema says what it holds, and these helpers read it:

```sml
(* dNSName [2] IMPLICIT IA5String *)
val dns = Asn1.implicit (Asn1.ContextSpecific, 2) (Asn1.Ia5 "example.com")
Asn1.encode dns                                  (* 82 0B 65 78 61 ... *)
Asn1.decodeAny (Asn1.encode dns)                 (* Raw {class = ContextSpecific, constructed = false,
                                                         tag = 2, content = "example.com"} *)
Asn1.asUniversal 22 dns                          (* Ia5 "example.com" *)

(* [0] EXPLICIT and [0] IMPLICIT SEQUENCE OF look alike on the wire *)
val tagged = Asn1.decodeAny bytes                (* Raw {class = ContextSpecific, constructed = true, ...} *)
Asn1.elements tagged                             (* the elements inside: none, one or several *)
Asn1.asUniversal 16 tagged                       (* the same as a Seq; 17 for a Set, order checked *)

Asn1.explicit (Asn1.Application, 1) Asn1.Null    (* 61 02 05 00 *)
Asn1.explicit (Asn1.ContextSpecific, 0) Asn1.Null   (* A0 02 05 00, as Context (0, Null) encodes *)
Asn1.decodeMany content                          (* the elements inside a constructed Raw node *)
```

A constructed `Raw` node has been checked to hold a series of well-formed DER
elements, to the same rules as everything else. A `REAL` is a primitive `Raw`
node with universal tag 9 whose contents have been checked.

### Other types, named bits, OIDs as text

```sml
Asn1.Ia5 "user@example.com"      Asn1.Numeric "12 34"       Asn1.Visible "Jones"
Asn1.T61 bytes                   Asn1.Bmp "\000A"           Asn1.UniversalStr "\000\000\000A"
Asn1.Enumerated (BigInt.fromInt 1)                          (* 0A 01 01 *)
Asn1.RelativeOid [8571, 3, 2]                               (* 0D 04 C2 7B 03 02 *)

(* keyUsage ::= BIT STRING { digitalSignature (0), ..., keyAgreement (4), ... } *)
Asn1.bitAt (Asn1.decode (Asn1.encode (Asn1.BitStringPartial {unused = 3, bytes = "\008"})), 4)   (* true *)

Asn1.oidToString [2, 5, 29, 15]                  (* "2.5.29.15" *)
Asn1.oidFromString "1.2.840.113549.1.1.11"       (* SOME [1, 2, 840, 113549, 1, 1, 11] *)
Asn1.oidIsPrefix ([2, 5, 29], [2, 5, 29, 15])    (* true *)
Asn1.oidCompare ([1, 2, 9], [1, 2, 10])          (* LESS *)
```

### Errors, prefixes, streams

```sml
Asn1.decodeResult bytes
  (* Err {offset = 7, kind = NonMinimal, message = "non-minimal INTEGER"} *)
Asn1.errorToString e                             (* "byte 7: non-minimal INTEGER" *)
Asn1.decodePrefix (buffer, 0)                    (* (value, offset just past it) *)
Asn1.decodeAny untrusted                         (* raises Asn1 beyond 128 levels *)
Asn1.decodeWith {maxDepth = 32} untrusted        (* raises Asn1 beyond 32 levels *)
Asn1.frameLength "\048\130\001\044"             (* SOME 304: bytes to wait for *)
Asn1.frameLength "\048\130"                      (* NONE: header not complete *)
```

### Comparing and printing

```sml
Asn1.equal (Asn1.decodeAny (Asn1.encode v), v)   (* der is not an equality type *)
Asn1.compare (a, b)                              (* by encoded octets, as SET OF sorts *)
Asn1.size v                                      (* String.size (Asn1.encode v), without encoding;
                                                    Asn1 above 2^31-1 *)
Asn1.toString v
  (* "Seq [Context (0, Int 2), Oid 1.2.840.113549.1.1.11, Bytes 0x0A0B, Utf8 \"hi\"]" *)
```

## Build & test

Requires [MLton](http://mlton.org/) and/or [Poly/ML](https://polyml.org/).

```sh
make test        # build + run the suite under MLton
make test-poly   # run the suite under Poly/ML (use-and-run)
make all-tests   # both
make example     # build + run examples/demo.sml
make clean
```

## Installing with smlpkg

```sh
smlpkg add github.com/sjqtentacles/sml-asn1
smlpkg sync
```

Reference `src/asn1.mlb` from your own `.mlb` (it pulls in the vendored
`sml-bigint`), or, under Poly/ML, `use` the sources in dependency order
(`bigint.sig`, `bigint.sml`, `asn1.sig`, `asn1.sml`) — see the `test-poly`
target in the `Makefile`.

## Layout

Layout B (dependent): own sources live in `src/`; `sml-bigint` is vendored
under `lib/` and loaded first.

```
sml.pkg                                       smlpkg manifest
Makefile                                      MLton + Poly/ML targets
.github/workflows/ci.yml                      CI: MLton + Poly/ML
src/
  asn1.sig / asn1.sml   DER encoder/decoder
  asn1.mlb              public basis (pulls in the vendored sml-bigint)
lib/github.com/sjqtentacles/sml-bigint/       vendored dependency
examples/
  demo.sml              encode a SEQUENCE, print hex, decode back; walk a
                        certificate by offset
  sources.mlb
test/
  harness.sml           shared assertion harness
  test_asn1.sml         reference vectors + round-trips (165 checks)
  old_reference.sml     TEST ONLY: the first release of the library, as
                        structure OldAsn1, for the comparison below
  compat_cases.sml      the cases of that comparison and what is observed
  test_compat.sml       strict decoder, encode, setOf, setByTag against the
                        first release (39 checks over about 100,000 cases)
  test_features.sml     wide decoder, Raw nodes, TLV reader, times, errors,
                        linear-time inputs, fixtures from X.690 / RFC 5280 /
                        RFC 8410, properties (681 checks)
  entry.sml / main.sml
```

## Tests

885 deterministic checks. The first 165: the reference DER vectors above, minimal two's
complement `INTEGER` (including negatives and values past 64 / 128 / 200
bits), `OBJECT IDENTIFIER` arc combination and base-128 subidentifiers,
`OCTET`/`UTF8`/`PrintableString`/`BIT STRING`, nested `SEQUENCE`/`SET`/context
tags, short- and long-form lengths (200- and 300-byte contents), full
`decode (encode x) = x` round-trips, and a battery of malformed inputs that
`decode` must reject (oversized lengths and OID arcs, bad `BIT STRING` padding,
unsorted `SET`s, ill-formed strings).

The next 39 hold the strict decoder to the first release. `old_reference.sml`
is that release's source; every two-octet input, generated TLV trees with
faults mixed in, valid encodings with one change made to them, hostile inputs
written by hand, and values both valid and not are put to the old code and
the new, and `decode`, `decodeOpt`, `encode`, `setOf` and `setByTag` must
give the same value, or the same exception with the same message, every time.
A list of inputs the wide decoder reads (`80 00`, `A0 00`, an `IA5String`,
a key followed by attributes) must be refused with the old message.

The other 681 cover the wide decoder and its depth limit, the `Raw` node and
tagging helpers (with the five "Jones" types of X.690 8.14), the TLV reader
and `frameLength`, both time types, the further string types, `REAL`
contents, the forms of the universal types, error kinds and offsets,
`equal`/`compare`/`size`/`toString`, named bits and OID text. Inputs nested
200,000 levels deep (about 1 MB each) go through every decoder, `encode`,
`size` and `toString`, and `setOf` / `setByTag` sort 60,000 elements: each of
these took from seconds to minutes when the step was quadratic. Fixtures from
the specifications are decoded and re-encoded to identical bytes: the X.690
examples of 8.6.4.2, 8.9.3, 8.20.5 and Annex A, the Ed25519 keys and the
X25519 certificate of RFC 8410 section 10, and the certificate of RFC 5280
Appendix C.1, rebuilt from its annotated dump and checked against the
published size and element offsets. Eight properties run over 400 generated
value trees, every single-bit change to each fixture must either be rejected
with `Asn1` or re-encode to exactly the changed bytes (and what the strict
decoder accepts the wide one must accept as the same bytes), and `INTEGER`
conversion is compared with the original digit-by-digit encoder.

The suite allocates one 256 MB string (to show that `bitAt` cannot overflow
a 32-bit `int`) and decodes megabyte inputs 200,000 levels deep; it runs in
about five seconds and peaks at about 1 GB of memory under Poly/ML and 2 GB
under MLton (whose collector keeps a multiple of the live data).

Run `make all-tests` to verify identical output under both compilers.

## License

MIT — see [LICENSE](LICENSE).
