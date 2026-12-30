(* test_asn1.sml

   Deterministic test suite for sml-asn1.  Reference encodings are checked
   against the DER specification (X.690): INTEGER minimal two's complement,
   BOOLEAN, NULL, OBJECT IDENTIFIER, OCTET STRING, SEQUENCE/SET, long-form
   lengths, and full encode/decode round-trips.  Output is plain text and
   identical across MLton and Poly/ML. *)

structure Asn1Tests =
struct

  open Asn1
  structure B = BigInt

  (* ---- helpers ---- *)

  (* Uppercase, space-separated hex, e.g. "02 01 00" -- matches the way DER
     vectors are written in specs and RFCs. *)
  fun toHex s =
    let
      val digits = "0123456789ABCDEF"
      fun hx c =
        let val n = Char.ord c
        in String.implode [String.sub (digits, n div 16), String.sub (digits, n mod 16)] end
    in
      String.concatWith " " (List.map hx (String.explode s))
    end

  fun bigDec str = valOf (B.fromString str)

  (* structural equality on [der] (BigInt.int is abstract, so [der] is not an
     equality type and we compare INTEGER values via BigInt.compare) *)
  fun derEq (a, b) =
    case (a, b) of
      (Bool x, Bool y) => x = y
    | (Int x, Int y) => B.compare (x, y) = EQUAL
    | (Bytes x, Bytes y) => x = y
    | (BitString x, BitString y) => x = y
    | (BitStringPartial x, BitStringPartial y) => x = y
    | (Null, Null) => true
    | (Oid x, Oid y) => x = y
    | (Utf8 x, Utf8 y) => x = y
    | (PrintableString x, PrintableString y) => x = y
    | (Seq x, Seq y) => listEq (x, y)
    | (Set x, Set y) => listEq (x, y)
    | (Context (tx, dx), Context (ty, dy)) => tx = ty andalso derEq (dx, dy)
    | _ => false
  and listEq ([], []) = true
    | listEq (x :: xs, y :: ys) = derEq (x, y) andalso listEq (xs, ys)
    | listEq _ = false

  (* assert encode v hexes to [expected] *)
  fun checkEnc name (expected, v) =
    Harness.checkString name (expected, toHex (encode v))

  (* assert decode (encode v) is structurally v, and re-encodes identically *)
  fun checkRoundTrip name v =
    let
      val enc = encode v
      val back = decode enc
    in
      Harness.checkBool (name ^ " (decode=value)") (true, derEq (back, v));
      Harness.checkString (name ^ " (re-encode)") (toHex enc, toHex (encode back))
    end

  (* ---- INTEGER ---- *)
  fun integers () =
    let
      val () = Harness.section "INTEGER (minimal two's complement)"
      val () = checkEnc "0"    ("02 01 00", Int (B.fromInt 0))
      val () = checkEnc "127"  ("02 01 7F", Int (B.fromInt 127))
      val () = checkEnc "128"  ("02 02 00 80", Int (B.fromInt 128))
      val () = checkEnc "256"  ("02 02 01 00", Int (B.fromInt 256))
      val () = checkEnc "~1"   ("02 01 FF", Int (B.fromInt ~1))
      val () = checkEnc "~128" ("02 01 80", Int (B.fromInt ~128))
      val () = checkEnc "~129" ("02 02 FF 7F", Int (B.fromInt ~129))
      val () = checkEnc "~256" ("02 02 FF 00", Int (B.fromInt ~256))
      (* a large (>64-bit) integer: 2^64 = 0x1 0000000000000000 *)
      val () = checkEnc "2^64" ("02 09 01 00 00 00 00 00 00 00 00",
                                Int (B.pow (B.fromInt 2, B.fromInt 64)))
      val () = List.app (fn (s, v) => checkRoundTrip ("round-trip " ^ s) (Int v))
        [ ("0", B.fromInt 0)
        , ("255", B.fromInt 255)
        , ("~255", B.fromInt ~255)
        , ("65535", B.fromInt 65535)
        , ("big+", bigDec "123456789012345678901234567890123456789")
        , ("big-", bigDec "~98765432109876543210987654321")
        , ("2^128", B.pow (B.fromInt 2, B.fromInt 128))
        , ("~(2^200)", B.~ (B.pow (B.fromInt 2, B.fromInt 200))) ]
    in () end

  (* ---- BOOLEAN / NULL ---- *)
  fun boolNull () =
    let
      val () = Harness.section "BOOLEAN and NULL"
      val () = checkEnc "true"  ("01 01 FF", Bool true)
      val () = checkEnc "false" ("01 01 00", Bool false)
      val () = checkEnc "null"  ("05 00", Null)
      val () = checkRoundTrip "true"  (Bool true)
      val () = checkRoundTrip "false" (Bool false)
      val () = checkRoundTrip "null"  Null
    in () end

  (* ---- OBJECT IDENTIFIER ---- *)
  fun oids () =
    let
      val () = Harness.section "OBJECT IDENTIFIER"
      (* sha256WithRSAEncryption *)
      val () = checkEnc "1.2.840.113549.1.1.11"
                 ("06 09 2A 86 48 86 F7 0D 01 01 0B",
                  Oid [1, 2, 840, 113549, 1, 1, 11])
      (* rsaEncryption *)
      val () = checkEnc "1.2.840.113549.1.1.1"
                 ("06 09 2A 86 48 86 F7 0D 01 01 01",
                  Oid [1, 2, 840, 113549, 1, 1, 1])
      val () = checkEnc "2.5.4.3 (commonName)" ("06 03 55 04 03", Oid [2, 5, 4, 3])
      val () = checkEnc "1.2.3" ("06 02 2A 03", Oid [1, 2, 3])
      val () = checkEnc "0.39" ("06 01 27", Oid [0, 39])
      val () = checkEnc "2.100.3" ("06 03 81 34 03", Oid [2, 100, 3])
      val () = checkRoundTrip "oid sha256WithRSA" (Oid [1, 2, 840, 113549, 1, 1, 11])
      val () = checkRoundTrip "oid 2.16.840.1.101.3.4.2.1 (sha256)"
                 (Oid [2, 16, 840, 1, 101, 3, 4, 2, 1])
    in () end

  (* ---- strings / octets / bit string ---- *)
  fun strings () =
    let
      val () = Harness.section "OCTET STRING, UTF8String, PrintableString, BIT STRING"
      val () = checkEnc "octet 01 02 03" ("04 03 01 02 03",
                 Bytes (String.implode [Char.chr 1, Char.chr 2, Char.chr 3]))
      val () = checkEnc "octet empty" ("04 00", Bytes "")
      val () = checkEnc "utf8 'hi'" ("0C 02 68 69", Utf8 "hi")
      val () = checkEnc "printable 'AB'" ("13 02 41 42", PrintableString "AB")
      val () = checkEnc "bitstring 0xCAFE" ("03 03 00 CA FE",
                 BitString (String.implode [Char.chr 0xCA, Char.chr 0xFE]))
      val () = checkRoundTrip "octet" (Bytes "hello world")
      val () = checkRoundTrip "utf8"  (Utf8 "h\195\169llo")  (* "héllo" as UTF-8 bytes *)
      val () = checkRoundTrip "printable" (PrintableString "Common Name")
      val () = checkRoundTrip "bitstring" (BitString "\003\255")
    in () end

  (* ---- SEQUENCE / SET / context, nesting, long form ---- *)
  fun structured () =
    let
      val () = Harness.section "SEQUENCE / SET / Context and long-form length"
      val mixed = Seq [ Int (B.fromInt 1)
                      , Bool true
                      , Utf8 "hi"
                      , Null
                      , Oid [1, 2, 840, 113549, 1, 1, 11]
                      , Bytes "xy" ]
      (* SEQUENCE { INTEGER 1, BOOLEAN true, UTF8 "hi", NULL, OID..., OCTET "xy" } *)
      val () = checkEnc "seq mixed"
                 ("30 1B 02 01 01 01 01 FF 0C 02 68 69 05 00 "
                  ^ "06 09 2A 86 48 86 F7 0D 01 01 0B 04 02 78 79", mixed)
      val () = checkRoundTrip "seq mixed" mixed
      val () = checkEnc "empty seq" ("30 00", Seq [])
      val () = checkRoundTrip "set" (Set [Bool false, Int (B.fromInt 1)])
      val () = checkRoundTrip "nested"
                 (Seq [Seq [Int (B.fromInt 7), Set [Bool true, Null]],
                       Context (0, Utf8 "ctx")])
      val () = checkEnc "context [0] explicit" ("A0 02 05 00", Context (0, Null))
      val () = checkRoundTrip "context" (Context (3, Int (B.fromInt 42)))

      (* long-form length: 200-byte OCTET STRING -> 04 81 C8 <200 bytes> *)
      val big = String.implode (List.tabulate (200, fn i => Char.chr (i mod 256)))
      val encBig = encode (Bytes big)
      val () = Harness.checkString "long-form prefix"
                 ("04 81 C8", toHex (String.substring (encBig, 0, 3)))
      val () = Harness.checkInt "long-form total size" (203, String.size encBig)
      val () = checkRoundTrip "long-form octet" (Bytes big)
      (* even longer: 300 bytes -> two length octets 01 2C *)
      val big2 = String.implode (List.tabulate (300, fn i => Char.chr (i mod 256)))
      val encBig2 = encode (Bytes big2)
      val () = Harness.checkString "long-form 2-octet prefix"
                 ("04 82 01 2C", toHex (String.substring (encBig2, 0, 4)))
      val () = checkRoundTrip "long-form octet 300" (Bytes big2)
    in () end

  (* ---- malformed input is rejected ---- *)
  fun malformed () =
    let
      val () = Harness.section "decode rejects malformed / non-DER input"
      fun bytes ns = String.implode (List.map Char.chr ns)
      val () = Harness.checkRaises "empty input" (fn () => decode "")
      val () = Harness.checkRaises "truncated length"
                 (fn () => decode (bytes [0x02]))
      val () = Harness.checkRaises "length exceeds input"
                 (fn () => decode (bytes [0x04, 0x05, 0x01, 0x02]))
      val () = Harness.checkRaises "trailing bytes"
                 (fn () => decode (bytes [0x05, 0x00, 0x00]))
      val () = Harness.checkRaises "non-minimal INTEGER 00 00"
                 (fn () => decode (bytes [0x02, 0x02, 0x00, 0x00]))
      val () = Harness.checkRaises "non-minimal INTEGER 00 7F"
                 (fn () => decode (bytes [0x02, 0x02, 0x00, 0x7F]))
      val () = Harness.checkRaises "non-minimal INTEGER FF FF"
                 (fn () => decode (bytes [0x02, 0x02, 0xFF, 0xFF]))
      val () = Harness.checkRaises "empty INTEGER" (fn () => decode (bytes [0x02, 0x00]))
      val () = Harness.checkRaises "BOOLEAN bad value"
                 (fn () => decode (bytes [0x01, 0x01, 0x01]))
      val () = Harness.checkRaises "BOOLEAN bad length"
                 (fn () => decode (bytes [0x01, 0x02, 0x00, 0xFF]))
      val () = Harness.checkRaises "NULL bad length"
                 (fn () => decode (bytes [0x05, 0x01, 0x00]))
      val () = Harness.checkRaises "non-minimal long-form length"
                 (fn () => decode (bytes [0x04, 0x81, 0x01, 0x41]))
      val () = Harness.checkRaises "indefinite length"
                 (fn () => decode (bytes [0x30, 0x80, 0x00, 0x00]))
      val () = Harness.checkRaises "high-tag-number form"
                 (fn () => decode (bytes [0x1F, 0x01, 0x00]))
      (* decodeOpt returns NONE rather than raising *)
      val () = Harness.checkBool "decodeOpt malformed -> NONE"
                 (true, not (isSome (decodeOpt (bytes [0x02]))))
      val () = Harness.checkBool "decodeOpt valid -> SOME"
                 (true, isSome (decodeOpt (encode Null)))
    in () end

  (* These name the exception, so an escaping Overflow fails the check. *)
  fun outcome f = (ignore (f ()); "ok") handle Asn1 _ => "Asn1" | Overflow => "Overflow" | _ => "other"
  fun fromHex s =
    String.implode (List.map (fn t => Char.chr (valOf (StringCvt.scanString (Int.scan StringCvt.HEX) t)))
                             (String.tokens Char.isSpace s))
  fun accepts (name, hex) =
    Harness.checkString name (hex, toHex (encode (decode (fromHex hex)))
                                   handle Asn1 m => "Asn1 " ^ m | _ => "other exception")
  fun rejects (name, hex) =
    Harness.checkString name ("Asn1", outcome (fn () => decode (fromHex hex)))
  fun unencodable (name, v) =
    Harness.checkString name ("Asn1", outcome (fn () => encode v))

  fun bounds () =
    let
      val () = Harness.section "lengths and OID arcs beyond the host int"
      val () = List.app rejects
        [ ("length 2^31", "04 84 80 00 00 00")
        , ("length 2^31-1", "04 84 7F FF FF FF")
        , ("length 2^62", "04 88 40 00 00 00 00 00 00 00")
        , ("length one past the input", "04 81 80")
        , ("OID subidentifier 2^31", "06 06 2A 88 80 80 80 00")
        , ("first OID subidentifier 2^31", "06 05 88 80 80 80 00")
        , ("OID subidentifier 2^64", "06 0B 2A 82 80 80 80 80 80 80 80 80 00") ]
      val () = accepts ("OID subidentifier 2^31-1", "06 06 2A 87 FF FF FF 7F")
      val () = accepts ("first OID subidentifier 2^31-1", "06 05 87 FF FF FF 7F")
      val () = checkEnc "2.2147483567" ("06 05 87 FF FF FF 7F", Oid [2, 2147483567])
      val () = unencodable ("2.2147483568", Oid [2, 2147483568])
      val () = unencodable ("2.2147483647", Oid [2, 2147483647])
      val () = checkEnc "1.2.2147483647" ("06 06 2A 87 FF FF FF 7F", Oid [1, 2, 2147483647])
    in () end

  fun partialBits () =
    let
      val () = Harness.section "BIT STRING with unused bits (X.690 8.6.2, 11.2.1)"
      val () = accepts ("7 unused bits", "03 02 07 80")
      val () = accepts ("4 unused bits", "03 03 04 FF F0")
      val () = accepts ("empty", "03 01 00")
      val () = Harness.checkBool "decodes to BitStringPartial"
                 (true, derEq (decode (fromHex "03 02 05 A0"),
                               BitStringPartial {unused = 5, bytes = "\160"}))
      val () = checkRoundTrip "partial" (BitStringPartial {unused = 1, bytes = "\001\254"})
      val () = List.app rejects
        [ ("nonzero padding bit", "03 02 01 FF")
        , ("nonzero padding, 7 unused", "03 02 07 C0")
        , ("unused bits in an empty string", "03 01 05")
        , ("8 unused bits", "03 02 08 00") ]
      val () = List.app unencodable
        [ ("encode 0 unused", BitStringPartial {unused = 0, bytes = "\000"})
        , ("encode 8 unused", BitStringPartial {unused = 8, bytes = "\000"})
        , ("encode unused in empty", BitStringPartial {unused = 1, bytes = ""})
        , ("encode nonzero padding", BitStringPartial {unused = 1, bytes = "\001"}) ]
    in () end

  fun setOrder () =
    let
      val () = Harness.section "SET element order (X.690 10.3, 11.6)"
      val i1 = Int (B.fromInt 1) and i2 = Int (B.fromInt 2)
      val () = rejects ("SET { 2, 1 }", "31 06 02 01 02 02 01 01")
      val () = accepts ("SET { 1, 2 }", "31 06 02 01 01 02 01 02")
      val () = accepts ("SET OF with equal elements", "31 06 02 01 01 02 01 01")
      val () = rejects ("INTEGER before BOOLEAN", "31 06 02 01 01 01 01 00")
      (* SEQUENCE is tag 16 (octet 30), PrintableString tag 19 (octet 13) *)
      val () = accepts ("ascending by tag", "31 05 30 00 13 01 41")
      val () = accepts ("ascending by encoding", "31 05 13 01 41 30 00")
      (* by tag only in the first pair, by encoding only in the second *)
      val () = rejects ("neither order throughout", "31 0A 30 00 13 01 41 13 01 40 05 00")
      val () = rejects ("unsorted SET inside a SEQUENCE", "30 08 31 06 02 01 02 02 01 01")
      val () = checkEnc "setOf sorts by encoding"
                 ("31 09 02 01 01 02 01 02 02 01 02", setOf [i2, i1, i2])
      val () = checkEnc "setByTag sorts by tag"
                 ("31 08 02 01 01 30 00 13 01 41", setByTag [PrintableString "A", Seq [], i1])
      val () = checkRoundTrip "setOf" (setOf [Utf8 "b", Utf8 "a", i1])
      val () = checkRoundTrip "setByTag"
                 (setByTag [Context (0, Null), PrintableString "A", Seq [], Bool true])
    in () end

  fun stringContents () =
    let
      val () = Harness.section "PrintableString alphabet and UTF-8 well-formedness"
      val allowed = "AZaz09 '()+,-./:=?"
      val () = checkRoundTrip "whole PrintableString alphabet" (PrintableString allowed)
      val () = List.app (fn c => unencodable ("PrintableString " ^ str c, PrintableString (str c)))
                 [#"@", #"*", #"&", #"_", #"!", #"\""]
      val () = rejects ("PrintableString a@b", "13 03 61 40 62")
      val () = rejects ("PrintableString NUL", "13 01 00")
      val () = List.app accepts
        [ ("U+0080", "0C 02 C2 80"), ("U+07FF", "0C 02 DF BF")
        , ("U+0800", "0C 03 E0 A0 80"), ("U+D7FF", "0C 03 ED 9F BF")
        , ("U+E000", "0C 03 EE 80 80"), ("U+FFFF", "0C 03 EF BF BF")
        , ("U+10000", "0C 04 F0 90 80 80"), ("U+10FFFF", "0C 04 F4 8F BF BF")
        , ("mixed widths", "0C 0A 41 C3 A9 E2 82 AC F0 9F 98 80") ]
      val () = List.app rejects
        [ ("byte FF", "0C 01 FF"), ("lone continuation byte", "0C 01 80")
        , ("overlong 2-byte NUL", "0C 02 C0 80"), ("overlong 2-byte 7F", "0C 02 C1 BF")
        , ("overlong 3-byte", "0C 03 E0 9F BF"), ("overlong 4-byte", "0C 04 F0 8F BF BF")
        , ("surrogate U+D800", "0C 03 ED A0 80"), ("U+110000", "0C 04 F4 90 80 80")
        , ("lead byte F5", "0C 04 F5 80 80 80"), ("truncated 2-byte", "0C 01 C3")
        , ("truncated 3-byte", "0C 02 E2 82"), ("truncated 4-byte", "0C 03 F0 9F 98")
        , ("bad last byte", "0C 03 E2 82 41") ]
      val () = unencodable ("encode malformed UTF-8", Utf8 "\255")
    in () end

  fun run () =
    ( integers ()
    ; boolNull ()
    ; oids ()
    ; strings ()
    ; structured ()
    ; malformed ()
    ; bounds ()
    ; partialBits ()
    ; setOrder ()
    ; stringContents () )
end
