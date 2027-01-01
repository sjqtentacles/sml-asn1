(* demo.sml

   A small command-line demo for sml-asn1: builds a SEQUENCE of mixed ASN.1
   values (including an arbitrary-precision INTEGER carried by sml-bigint),
   DER-encodes it, prints the bytes as hex, then decodes them back and shows
   the round-trip is exact.  It then walks a real certificate (RFC 8410
   section 10.2) with the offset-aware TLV reader, reads its validity and
   extensions, and shows IMPLICIT tags, the strict and the wide decoder side
   by side, structured errors and stream framing. *)

structure A = Asn1
structure B = BigInt

fun line s = print (s ^ "\n")

(* uppercase, space-separated hex, the way DER bytes are written in specs *)
fun toHex s =
  let
    val digits = "0123456789ABCDEF"
    fun hx c =
      let val n = Char.ord c
      in String.implode [String.sub (digits, n div 16), String.sub (digits, n mod 16)] end
  in
    String.concatWith " " (List.map hx (String.explode s))
  end

val () = line "sml-asn1 demo"
val () = line "============="
val () = line ""

(* A made-up certificate-ish SEQUENCE: version, a big serial number, the
   sha256WithRSAEncryption OID, a printable common name, and a flag. *)
val bigSerial = valOf (B.fromString "123456789012345678901234567890")

val msg =
  A.Seq
    [ A.Context (0, A.Int (B.fromInt 2))                  (* [0] version v3 *)
    , A.Int bigSerial                                     (* serial (> 64-bit) *)
    , A.Oid [1, 2, 840, 113549, 1, 1, 11]                 (* sha256WithRSA *)
    , A.PrintableString "example.com"
    , A.Bool true
    , A.Null ]

val der = A.encode msg

val () = line "value:"
val () = line "  SEQUENCE { [0] INTEGER 2, INTEGER 123456789012345678901234567890,"
val () = line "             OID 1.2.840.113549.1.1.11, PrintableString \"example.com\","
val () = line "             BOOLEAN true, NULL }"
val () = line ""
val () = line ("encoded (" ^ Int.toString (String.size der) ^ " bytes):")
val () = line ("  " ^ toHex der)
val () = line ""

val back = A.decode der
val () = line ("decoded serial = " ^
               (case back of
                  A.Seq (_ :: A.Int n :: _) => B.toString n
                | _ => "?"))
val () = line ("round-trip ok  = " ^ Bool.toString (A.equal (back, msg)))
val () = line ("re-encode ok   = " ^ Bool.toString (A.encode back = der))

(* ---- printing values ---- *)

val () = line ""
val () = line "toString:"
val () = line ("  " ^ A.toString back)
val () = line ("size = " ^ Int.toString (A.size msg) ^ " bytes, computed without encoding")

(* ---- a certificate's outer structure, by offset ----

   A signature covers the bytes of tbsCertificate exactly as they were sent,
   so a verifier needs those bytes, not a re-encoding.  readTlv / children
   give offsets into the input; raw copies out one element, header included. *)

fun fromHex s =
  String.implode
    (List.map (fn t => Char.chr (valOf (StringCvt.scanString (Int.scan StringCvt.HEX) t)))
              (String.tokens Char.isSpace s))

(* RFC 8410 section 10.2: an X25519 certificate signed with Ed25519 *)
val cert = fromHex
  "30 82 01 2C 30 81 DF A0 03 02 01 02 02 08 56 01 47 4A 2A 8D C3 30 30 05 \
  \06 03 2B 65 70 30 19 31 17 30 15 06 03 55 04 03 0C 0E 49 45 54 46 20 54 \
  \65 73 74 20 44 65 6D 6F 30 1E 17 0D 31 36 30 38 30 31 31 32 31 39 32 34 \
  \5A 17 0D 34 30 31 32 33 31 32 33 35 39 35 39 5A 30 19 31 17 30 15 06 03 \
  \55 04 03 0C 0E 49 45 54 46 20 54 65 73 74 20 44 65 6D 6F 30 2A 30 05 06 \
  \03 2B 65 6E 03 21 00 85 20 F0 09 89 30 A7 54 74 8B 7D DC B4 3E F7 5A 0D \
  \BF 3A 0D 26 38 1A F4 EB A4 A9 8E AA 9B 4E 6A A3 45 30 43 30 0F 06 03 55 \
  \1D 13 01 01 FF 04 05 30 03 01 01 00 30 0E 06 03 55 1D 0F 01 01 00 04 04 \
  \03 02 03 08 30 20 06 03 55 1D 0E 01 01 00 04 16 04 14 9B 1F 5E ED ED 04 \
  \33 85 E4 F7 BC 62 3C 59 75 B9 0B C8 BB 3B 30 05 06 03 2B 65 70 03 41 00 \
  \AF 23 01 FE DD C9 E6 FF C1 CC A7 3D 74 D6 48 A4 39 80 82 CD DB 69 B1 4E \
  \4D 06 EC F8 1A 25 CE 50 D4 C2 C3 EB 74 6C 4E DD 83 46 85 6E C8 6F 3D CE \
  \1A 18 65 C5 7A C2 7B 50 A0 C3 50 07 F5 E7 D9 07"

fun span (t : A.tlv) =
  "bytes " ^ Int.toString (#start t) ^ ".." ^ Int.toString (#stop t - 1)

val () = line ""
val () = line ("certificate (" ^ Int.toString (String.size cert) ^ " bytes, RFC 8410 section 10.2):")
val () =
  case A.children (cert, A.readTlv (cert, 0)) of
    [tbs, algorithm, signature'] =>
      ( line ("  tbsCertificate      " ^ span tbs ^ "  (the signed bytes: A.raw (cert, tbs))")
      ; line ("  signatureAlgorithm  " ^ span algorithm ^ "  "
              ^ A.toString (A.decodeTlv (cert, algorithm)))
      ; line ("  signatureValue      " ^ span signature' ^ "  "
              ^ Int.toString (String.size (A.content (cert, signature')) - 1) ^ "-byte signature")
      (* decodeTlv is the wide decoder: a certificate holds UTCTime, which the
         strict [decode] refuses.  The wide decoder returns every context tag
         as a Raw node; [elements] lists what is inside one. *)
      ; case A.decodeTlv (cert, tbs) of
          A.Seq [version, _, _, issuer, A.Seq [A.UtcTime notBefore, A.UtcTime notAfter],
                 _, _, extensionsTag] =>
           (case (A.elements version, A.elements extensionsTag) of
              ([A.Int v], [A.Seq extensions]) =>
            ( line ("  version             v" ^ B.toString (B.add (v, B.fromInt 1)))
            ; line ("  issuer              " ^ A.toString issuer)
            ; line ("  valid               " ^ A.timeToString notBefore ^ " to "
                    ^ A.timeToString notAfter)
            ; List.app
                (fn A.Seq (A.Oid oid :: rest) =>
                      line ("  extension " ^ A.oidToString oid
                            ^ (if A.oidIsPrefix ([2, 5, 29], oid) then " (id-ce)" else "")
                            ^ (case (oid, List.last rest) of
                                 (* keyUsage is a BIT STRING of named bits *)
                                 ([2, 5, 29, 15], A.Bytes inner) =>
                                   if A.bitAt (A.decode inner, 4) then ": keyAgreement" else ""
                               | _ => ""))
                  | _ => ())
                extensions )
            | _ => line "  unexpected version or extensions")
        | _ => line "  unexpected tbsCertificate" )
  | _ => line "  unexpected certificate"

(* ---- IMPLICIT tags ---- *)

(* GeneralName ::= CHOICE { ..., dNSName [2] IMPLICIT IA5String, ... } *)
val dnsName = A.implicit (A.ContextSpecific, 2) (A.Ia5 "example.com")
val () = line ""
val () = line "IMPLICIT [2] IA5String \"example.com\":"
val () = line ("  " ^ toHex (A.encode dnsName))
val () = line ("  decodes to " ^ A.toString (A.decodeAny (A.encode dnsName)))
val () = line ("  read as IA5String: " ^ A.toString (A.asUniversal 22 dnsName))

(* ---- two decoders ----

   [decode] is the strict decoder: the subset this library started with, and
   nothing else.  [decodeAny] is the wide decoder: all of DER. *)

fun strict bytes =
  A.toString (A.decode bytes) handle A.Asn1 m => "refused (" ^ m ^ ")"
fun wide bytes =
  A.toString (A.decodeAny bytes) handle A.Asn1 m => "refused (" ^ m ^ ")"
val () = line ""
val () = line "strict and wide decoders:"
val () =
  List.app (fn (what, hex) =>
      ( line ("  " ^ what ^ ": " ^ hex)
      ; line ("    decode     " ^ strict (fromHex hex))
      ; line ("    decodeAny  " ^ wide (fromHex hex)) ))
    [ ("[0] EXPLICIT INTEGER 2", "A0 03 02 01 02")
    , ("[0] with two elements", "A0 04 05 00 05 00")
    , ("the IMPLICIT dNSName", "82 03 61 2E 62")
    , ("an IA5String", "16 02 68 69")
    , ("a non-minimal INTEGER", "02 02 00 01") ]
val () = line ("  the version field of the message above, by decodeAny: "
               ^ (case A.decodeAny der of
                    A.Seq (v :: _) =>
                      String.concatWith ", " (List.map A.toString (A.elements v))
                  | _ => "?"))
val () = line ("  decodeAny stops at " ^ Int.toString A.defaultMaxDepth
               ^ " levels of nesting; decodeWith {maxDepth = n} sets another limit")

(* ---- errors with an offset, and framing ---- *)

val () = line ""
val () =
  case A.decodeResult (fromHex "30 07 02 01 05 02 02 00 7F") of
    A.Ok _ => line "unexpectedly valid"
  | A.Err e => line ("malformed input: " ^ A.errorToString e
                     ^ " [" ^ A.kindToString (#kind e) ^ "]")
val () =
  line ("frameLength after 2 bytes: "
        ^ (case A.frameLength (String.substring (cert, 0, 2)) of
             NONE => "need more" | SOME n => Int.toString n)
        ^ ", after 4 bytes: "
        ^ (case A.frameLength (String.substring (cert, 0, 4)) of
             NONE => "need more" | SOME n => Int.toString n))
