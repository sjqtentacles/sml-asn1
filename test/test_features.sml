(* test_features.sml

   Tests for the parts of sml-asn1 beyond the original common subset: the
   wide decoder ([decodeAny] and the functions built on it), Raw nodes and
   tagging, the offset-aware TLV reader, time and string types, structured
   errors, comparison and display, OID text, and fixtures taken from the
   specifications:

     - ITU-T X.690 clauses 8.6.4.2, 8.9.3, 8.14, 8.20.5 and Annex A;
     - RFC 5280 Appendix C.1 (rebuilt from its annotated dump and checked
       against the published size and element offsets);
     - RFC 8410 section 10 (Ed25519 keys and the X25519 certificate).

   Output is plain text and identical across MLton and Poly/ML. *)

structure Asn1FeatureTests =
struct

  open Asn1
  structure B = BigInt
  structure H = Harness

  val toHex = Asn1Tests.toHex
  val fromHex = Asn1Tests.fromHex
  val outcome = Asn1Tests.outcome
  (* [Asn1Tests.accepts] and [rejects] put the strict decoder to the test;
     these are the same two checks for the wide decoder *)
  fun accepts (name, hex) =
    H.checkString name (hex, toHex (encode (decodeAny (fromHex hex)))
                             handle Asn1 m => "Asn1 " ^ m | _ => "other exception")
  fun rejects (name, hex) =
    H.checkString name ("Asn1", outcome (fn () => decodeAny (fromHex hex)))
  val unencodable = Asn1Tests.unencodable
  val checkEnc = Asn1Tests.checkEnc

  fun big n = Int (B.fromInt n)
  fun chr n = String.str (Char.chr n)

  (* [decodeAny hex] rendered with [toString] *)
  fun decodesTo (name, hex, expected) =
    H.checkString name (expected, toString (decodeAny (fromHex hex))
                                  handle Asn1 m => "Asn1 " ^ m | _ => "other exception")

  fun shows (name, expected, v) = H.checkString name (expected, toString v)

  (* decodeAny (encode v) is v, by [equal] *)
  fun roundTrip name v =
    H.checkBool (name ^ " round-trips")
      (true, equal (decodeAny (encode v), v) handle _ => false)

  fun rejectsBytes (name, bytes) =
    H.checkString name ("Asn1", outcome (fn () => decodeAny bytes))

  fun raisesAsn1 name f = H.checkString name ("Asn1", outcome f)

  (* ---- fixtures ---- *)

  (* RFC 8410 section 10.1: Ed25519 SubjectPublicKeyInfo *)
  val edPublic = fromHex
    "30 2A 30 05 06 03 2B 65 70 03 21 00 19 BF 44 09 69 84 CD FE 85 41 BA C1 \
    \67 DC 3B 96 C8 50 86 AA 30 B6 B6 CB 0C 5C 38 AD 70 31 66 E1"

  (* RFC 8410 section 10.3: Ed25519 PKCS#8 private key *)
  val edPrivate = fromHex
    "30 2E 02 01 00 30 05 06 03 2B 65 70 04 22 04 20 D4 EE 72 DB F9 13 58 4A \
    \D5 B6 D8 F1 F7 69 F8 AD 3A FE 7C 28 CB F1 D4 FB E0 97 A8 8F 44 75 58 42"

  (* RFC 8410 section 10.3: the same key with an attribute and the public key *)
  val edPrivateFull = fromHex
    "30 72 02 01 01 30 05 06 03 2B 65 70 04 22 04 20 D4 EE 72 DB F9 13 58 4A \
    \D5 B6 D8 F1 F7 69 F8 AD 3A FE 7C 28 CB F1 D4 FB E0 97 A8 8F 44 75 58 42 \
    \A0 1F 30 1D 06 0A 2A 86 48 86 F7 0D 01 09 09 14 31 0F 0C 0D 43 75 72 64 \
    \6C 65 20 43 68 61 69 72 73 81 21 00 19 BF 44 09 69 84 CD FE 85 41 BA C1 \
    \67 DC 3B 96 C8 50 86 AA 30 B6 B6 CB 0C 5C 38 AD 70 31 66 E1"

  (* RFC 8410 section 10.2: X25519 certificate signed with Ed25519 *)
  val x25519Cert = fromHex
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

  (* RFC 5280 Appendix C.1, rebuilt from the annotated dump: the modulus,
     the subject key identifier and the signature are the hex blocks printed
     there, everything else is the decoded values it lists. *)
  val c1Modulus =
    "00 C2 D7 97 6D 28 70 AA 5B CF 23 2E 80 70 39 EE DB 6F D5 2D D5 6A 4F 7A \
    \34 2D F9 22 72 47 70 1D EF 80 E9 CA 30 8C 00 C4 9A 6E 5B 45 B4 6E A5 E6 \
    \6C 94 0D FA 91 E9 40 FC 25 9D C7 B7 68 19 56 8F 11 70 6A D7 F1 C9 11 4F \
    \3A 7E 3F 99 8D 6E 76 A5 74 5F 5E A4 55 53 E5 C7 68 36 53 C7 1D 3B 12 A6 \
    \85 FE BD 6E A1 CA DF 35 50 AC 08 D7 B9 B4 7E 5C FE E2 A3 2C D1 23 84 AA \
    \98 C0 9B 66 18 9A 68 47 E9"
  val c1KeyId = "08 68 AF 85 33 C8 39 4A 7A F8 82 93 8E 70 6A 4A 20 84 2C 32"
  val c1Signature =
    "6C F8 02 74 A6 61 E2 64 04 A6 54 0C 6C 72 13 AD 3C 47 FB F6 65 13 A9 85 \
    \90 33 EA 76 A3 26 D9 FC D1 0E 15 5F 28 B7 EF 93 BF 3C F3 E2 3E 7C B9 52 \
    \FC 16 6E 29 AA E1 F4 7A 6F D5 7F EF B3 95 CA F3 66 88 83 4E A1 35 45 84 \
    \CB BC 9B B8 C8 AD C5 5E 46 D9 0B 0E 8D 80 E1 33 2B DC BE 2B 92 7E 4A 43 \
    \A9 6A EF 8A 63 61 B3 6E 47 38 BE E8 0D A3 67 5D F3 FA 91 81 3C 92 BB C5 \
    \5F 25 25 EB 7C E7 D8 A1"

  fun utc (y, mo, d, h, mi, s) : time =
    {year = y, month = mo, day = d, hour = h, minute = mi, second = s, fraction = ""}

  val c1Value =
    let
      val dc = Oid [0, 9, 2342, 19200300, 100, 1, 25]
      fun rdn (attr, v) = Set [Seq [attr, v]]
      val name = Seq [ rdn (dc, Ia5 "com"), rdn (dc, Ia5 "example")
                     , rdn (Oid [2, 5, 4, 3], PrintableString "Example CA") ]
      val sha1WithRsa = Seq [Oid [1, 2, 840, 113549, 1, 1, 5], Null]
      val rsaKey = Seq [decode (fromHex ("02 81 81 " ^ c1Modulus)), big 65537]
      val spki = Seq [ Seq [Oid [1, 2, 840, 113549, 1, 1, 1], Null]
                     , BitString (encode rsaKey) ]
      val extensions =
        explicit (ContextSpecific, 3) (Seq
          [ Seq [Oid [2, 5, 29, 14], Bytes (encode (Bytes (fromHex c1KeyId)))]
          , Seq [ Oid [2, 5, 29, 15], Bool true
                , Bytes (encode (BitStringPartial {unused = 1, bytes = "\006"})) ]
          , Seq [Oid [2, 5, 29, 19], Bool true, Bytes (encode (Seq [Bool true]))] ])
      val tbs = Seq [ explicit (ContextSpecific, 0) (big 2), big 17, sha1WithRsa, name
                    , Seq [ UtcTime (utc (2004, 4, 30, 14, 25, 34))
                          , UtcTime (utc (2005, 4, 30, 14, 25, 34)) ]
                    , name, spki, extensions ]
    in Seq [tbs, sha1WithRsa, BitString (fromHex c1Signature)] end
  val c1Cert = encode c1Value

  (* X.690 Annex A, the personnel record *)
  val personnelRecord = fromHex
    "60 81 85 \
    \61 10 1A 04 4A 6F 68 6E 1A 01 50 1A 05 53 6D 69 74 68 \
    \A0 0A 1A 08 44 69 72 65 63 74 6F 72 \
    \42 01 33 \
    \A1 0A 43 08 31 39 37 31 30 39 31 37 \
    \A2 12 61 10 1A 04 4D 61 72 79 1A 01 54 1A 05 53 6D 69 74 68 \
    \A3 42 \
    \31 1F 61 11 1A 05 52 61 6C 70 68 1A 01 54 1A 05 53 6D 69 74 68 \
    \A0 0A 43 08 31 39 35 37 31 31 31 31 \
    \31 1F 61 11 1A 05 53 75 73 61 6E 1A 01 42 1A 05 4A 6F 6E 65 73 \
    \A0 0A 43 08 31 39 35 39 30 37 31 37"

  val fixtures =
    [ ("RFC 8410 public key", edPublic), ("RFC 8410 private key", edPrivate)
    , ("RFC 8410 private key with attributes", edPrivateFull)
    , ("RFC 8410 certificate", x25519Cert), ("RFC 5280 C.1 certificate", c1Cert)
    , ("X.690 Annex A record", personnelRecord) ]

  (* ---- a seeded generator (the linear congruential constants are the
     "quick and dirty" pair from Numerical Recipes) ---- *)
  val seed : Word32.word ref = ref 0wx2545F491
  fun next () =
    ( seed := Word32.+ (Word32.* (!seed, 0w1664525), 0w1013904223)
    ; Word32.toInt (Word32.>> (!seed, 0w8)) )
  fun below n = next () mod n
  fun genBytes maxLen =
    String.implode (List.tabulate (below (maxLen + 1), fn _ => Char.chr (below 256)))
  fun genFrom (alphabet, maxLen) =
    String.implode (List.tabulate (below (maxLen + 1), fn _ =>
      String.sub (alphabet, below (String.size alphabet))))
  fun genBig () =
    let val v = B.fromBytes (Byte.stringToBytes (genBytes 12))
    in if below 2 = 0 then v else B.~ v end
  fun genTag () =
    case below 4 of
      0 => below 31
    | 1 => 31 + below 100
    | 2 => 128 + below 20000
    | _ => 2147483647 - below 3
  fun genArcs n = List.tabulate (n, fn _ =>
    case below 3 of 0 => below 128 | 1 => below 20000 | _ => 2147483647 - below 1000)
  fun genTime (firstYear, years, fraction) : time =
    {year = firstYear + below years, month = 1 + below 12, day = 1 + below 28,
     hour = below 24, minute = below 60, second = below 60, fraction = fraction}
  val utf8Samples = ["", "plain", "h\195\169llo", "\226\130\172 100", "\240\159\152\128"]
  (* universal types without a constructor: primitive in DER, constructed
     always, and not assigned *)
  val primitiveUniversal = [7, 14, 21, 25, 27, 31, 36, 40, 5000]
  val constructedUniversal = [8, 11, 29, 40, 5000]
  (* REAL contents DER allows (X.690 8.5, 11.3) *)
  val realSamples = ["", "\064", "\065", "\066", "\067", "\128\000\001", "\192\251\005",
                     "\129\004\000\003", "\131\004\001\000\000\000\255",
                     "\0031.E+0", "\003-15.E-2", "\00325.E3"]
  fun pickFrom xs = List.nth (xs, below (List.length xs))

  fun genLeaf () =
    case below 24 of
      0 => Bool (below 2 = 0)
    | 1 => Int (genBig ())
    | 2 => Bytes (genBytes 300)
    | 3 => BitString (genBytes 20)
    | 4 => let val unused = 1 + below 7
               val last = Word.toInt (Word.<< (Word.fromInt (below 256), Word.fromInt unused)) mod 256
           in BitStringPartial {unused = unused, bytes = genBytes 5 ^ chr last} end
    | 5 => Null
    | 6 => (case below 3 of
              0 => Oid (below 2 :: below 40 :: genArcs (below 6))
            | 1 => Oid (2 :: below 5000 :: genArcs (below 6))
            | _ => Oid [2, 2147483567 - below 10])
    | 7 => Utf8 (pickFrom utf8Samples)
    | 8 => PrintableString (genFrom ("ABCxyz019 '()+,-./:=?", 20))
    | 9 => UtcTime (genTime (1950, 100, ""))
    | 10 => GeneralizedTime (genTime (0, 10000,
              if below 2 = 0 then "" else genFrom ("0123456789", 4) ^ genFrom ("123456789", 0) ^ "7"))
    | 11 => Ia5 (String.map (fn c => Char.chr (Char.ord c mod 128)) (genBytes 20))
    | 12 => Numeric (genFrom ("0123456789 ", 20))
    | 13 => Visible (genFrom ("Az09 ~!@#", 20))
    | 14 => T61 (genBytes 20)
    | 15 => Bmp (String.concat (List.tabulate (below 12, fn _ =>
               chr (pickFrom [0, 0, 1, 3, 0x20, 0xD7, 0xE0, 0xFF]) ^ chr (below 256))))
    | 16 => UniversalStr (String.concat (List.tabulate (below 6, fn _ =>
               String.concat [chr 0, chr (below 17),
                              chr (pickFrom [0, 1, 0xD7, 0xE0, 0xFF]), chr (below 256)])))
    | 17 => Enumerated (genBig ())
    | 18 => RelativeOid (genArcs (1 + below 5))
    | 19 => if below 3 = 0
            then Raw {class = Universal, constructed = false, tag = 9,
                      content = pickFrom realSamples}
            else Raw {class = Universal, constructed = false,
                      tag = pickFrom primitiveUniversal, content = genBytes 10}
    | 20 => Raw {class = ContextSpecific, constructed = false, tag = genTag (),
                 content = genBytes 10}
    | _ => Raw {class = if below 2 = 0 then Application else Private,
                constructed = false, tag = genTag (), content = genBytes 10}

  (* Only values [decodeAny] can return: sets in DER order, [Raw] only where
     no other constructor applies, and no [Context]. *)
  fun gen depth =
    if depth = 0 orelse below 3 = 0 then genLeaf ()
    else
      let fun kids n = List.tabulate (n, fn _ => gen (depth - 1))
      in
        case below 6 of
          0 => Seq (kids (below 5))
        | 1 => setOf (kids (below 4))
        | 2 => explicit (ContextSpecific, below 31) (gen (depth - 1))
        | 3 => Raw {class = if below 2 = 0 then Application else Private,
                    constructed = true, tag = genTag (),
                    content = String.concat (List.map encode (kids (below 4)))}
        | 4 => if below 4 = 0
               then Raw {class = Universal, constructed = true,
                         tag = pickFrom constructedUniversal,
                         content = String.concat (List.map encode (kids (below 3)))}
               else Raw {class = ContextSpecific, constructed = true,
                         tag = if below 3 = 0 then genTag () else below 31,
                         content = String.concat (List.map encode (kids (below 4)))}
        | _ => Seq (kids (1 + below 3))
      end

  (* ---- rejections, by exception name ---- *)
  fun strictness () =
    let
      val () = H.section "decodeAny and decode raise Asn1, and only Asn1, on malformed input"
      val () = List.app (fn (name, hex) =>
                 ( rejects (name, hex)
                 ; Asn1Tests.rejects (name ^ " (strict decoder)", hex) ))
        [ ("empty input", ""), ("truncated length", "02")
        , ("length exceeds input", "04 05 01 02"), ("trailing bytes", "05 00 00")
        , ("non-minimal INTEGER 00 00", "02 02 00 00")
        , ("non-minimal INTEGER 00 7F", "02 02 00 7F")
        , ("non-minimal INTEGER FF FF", "02 02 FF FF"), ("empty INTEGER", "02 00")
        , ("BOOLEAN bad value", "01 01 01"), ("BOOLEAN bad length", "01 02 00 FF")
        , ("NULL bad length", "05 01 00")
        , ("non-minimal long-form length", "04 81 01 41")
        , ("indefinite length", "30 80 00 00")
        , ("high-tag-number form for tag 1", "1F 01 00")
        , ("constructed BOOLEAN", "21 01 FF"), ("constructed OCTET STRING", "24 00")
        , ("primitive SEQUENCE", "10 00"), ("primitive SET", "11 00")
        , ("empty OID", "06 00"), ("non-minimal OID", "06 02 80 01")
        , ("truncated OID", "06 01 81"), ("empty BIT STRING", "03 00")
        , ("unused count 8", "03 01 08")
        , ("length with leading zero", "04 82 00 80")
        , ("truncated long-form length", "04 82 01")
        , ("child overrunning its SEQUENCE", "30 02 04 03 41 42 43")
        , ("reserved universal tag 0", "00 00")
        , ("reserved length octet FF", "04 FF") ]
      val () = List.app unencodable
        [ ("Oid [1]", Oid [1]), ("Oid [3,1]", Oid [3, 1]), ("Oid [1,40]", Oid [1, 40])
        , ("Oid [1,~1]", Oid [1, ~1]), ("Context (31, Null)", Context (31, Null))
        , ("Context (~1, Null)", Context (~1, Null))
        , ("error inside a SEQUENCE", Seq [Null, Seq [Oid [1]]]) ]
    in () end

  (* [levels] headers with identifier octet [id] nested around [inner], each
     level holding [lead] in front of the next one.  The sizes are added up
     first and the octets written into one array from the back, so building
     a megabyte of input allocates a megabyte. *)
  fun wrapped (id, levels, lead, inner) =
    let
      fun lenSize n = if n < 128 then 1 else if n < 256 then 2 else if n < 65536 then 3 else 4
      val leadSize = String.size lead
      fun total (0, len) = len
        | total (k, len) = total (k - 1, len + leadSize + 1 + lenSize (len + leadSize))
      val whole = total (levels, String.size inner)
      val a = CharArray.array (whole, #"\000")
      fun put (pos, s) = CharArray.copyVec {src = s, dst = a, di = pos}
      fun set (pos, n) = CharArray.update (a, pos, Char.chr n)
      val () = put (whole - String.size inner, inner)
      (* [pos] is where the contents so far start, [len] their size *)
      fun go (0, _, _) = ()
        | go (k, pos, len) =
            let
              val n = len + leadSize
              val ls = lenSize n
              val p = pos - leadSize - ls
              val () = put (pos - leadSize, lead)
              val () =
                if ls = 1 then set (p, n)
                else
                  ( set (p, 0x80 + ls - 1)
                  ; if ls = 2 then set (p + 1, n)
                    else if ls = 3 then (set (p + 1, n div 256); set (p + 2, n mod 256))
                    else ( set (p + 1, n div 65536); set (p + 2, n div 256 mod 256)
                         ; set (p + 3, n mod 256) ) )
              val () = set (p - 1, id)
            in go (k - 1, p - 1, n + ls + 1) end
      val () = go (levels, whole - String.size inner, String.size inner)
    in CharArray.vector a end

  (* [levels] nested empty SEQUENCEs *)
  fun nested levels = wrapped (0x30, levels, "", "")

  fun depthOf (Seq [d], n) = depthOf (d, n + 1)
    | depthOf (_, n) = n + 1

  fun kindOf s =
    case decodeResult s of
      Ok _ => "ok"
    | Err {kind, ...} => kindToString kind

  fun scale () =
    let
      val () = H.section "deep nesting and large INTEGERs in linear time"
      val deep = nested 20000
      val d = decode deep
      val () = H.checkInt "20,000 nested SEQUENCEs decode (strict decoder, no limit)"
                 (20000, depthOf (d, 0))
      val () = H.checkInt "size of the nested value" (String.size deep, size d)
      val () = H.checkString "decodeWith {maxDepth = 128} refuses it"
                 ("Asn1", outcome (fn () => decodeWith {maxDepth = 128} deep))
      val () = H.checkBool "decodeWith {maxDepth = 19999} accepts it"
                 (true, depthOf (decodeWith {maxDepth = 19999} deep, 0) = 20000)
      val () = H.checkString "decodeWith {maxDepth = 19998} refuses it"
                 ("Asn1", outcome (fn () => decodeWith {maxDepth = 19998} deep))

      val () = H.section "the default depth limit of the wide decoder"
      val () = H.checkInt "defaultMaxDepth" (128, defaultMaxDepth)
      val () = H.checkString "decodeAny refuses 20,000 levels"
                 ("Asn1", outcome (fn () => decodeAny deep))
      val () = H.checkString "decodeResult calls it TooDeep" ("TooDeep", kindOf deep)
      val () = H.checkBool "decodeAnyOpt gives NONE" (true, not (isSome (decodeAnyOpt deep)))
      (* the outermost value is level 0, so 129 nested SEQUENCEs reach level 128 *)
      val () = H.checkString "129 nested SEQUENCEs are within the limit" ("ok", kindOf (nested 129))
      val () = H.checkString "130 are not" ("TooDeep", kindOf (nested 130))
      val () = H.checkString "129 levels around a NULL are within the limit"
                 ("ok", kindOf (wrapped (0x30, 128, "", "\005\000")))
      val () = H.checkString "130 levels around a NULL are not"
                 ("TooDeep", kindOf (wrapped (0x30, 129, "", "\005\000")))
      val () = List.app (fn (name, id) =>
                 H.checkString ("the limit counts " ^ name) ("ok TooDeep",
                   kindOf (wrapped (id, 128, "", "\005\000")) ^ " "
                   ^ kindOf (wrapped (id, 129, "", "\005\000"))))
                 [ ("APPLICATION tags", 0x60), ("context tags", 0xA0), ("PRIVATE tags", 0xE0)
                 , ("SETs", 0x31), ("EXTERNAL", 0x28) ]
      val tooDeep = wrapped (0xA0, 129, "", "\005\000")
      val () = List.app (fn (name, f) => H.checkString (name ^ " has the limit") ("Asn1", outcome f))
                 [ ("decodePrefix", fn () => ignore (decodePrefix (tooDeep, 0)))
                 , ("decodeMany", fn () => ignore (decodeMany tooDeep))
                 , ("decodeTlv", fn () => ignore (decodeTlv (tooDeep, readTlv (tooDeep, 0))))
                 , ("elements", fn () => ignore (elements (decodeAny (wrapped (0xA0, 128, "", "\005\000")))
                                                 ; elements (Raw {class = Private, constructed = true,
                                                                  tag = 0, content = tooDeep})))
                 , ("asUniversal", fn () => ignore (asUniversal 16
                                                      (Raw {class = Private, constructed = true,
                                                            tag = 0, content = tooDeep}))) ]
      val () = H.checkBool "decode (strict) has no limit: 129 explicit tags"
                 (true, isSome (decodeOpt tooDeep))
      val () = H.checkBool "readTlv and children do not descend, so have no limit"
                 (true, List.length (children (tooDeep, readTlv (tooDeep, 0))) = 1)

      (* a 160,000-bit INTEGER, positive and negative *)
      val body = String.implode (List.tabulate (19999, fn i => Char.chr ((i * 131 + 7) mod 256)))
      fun intBytes lead = "\002\130\078\032" ^ chr lead ^ body
      val () = List.app (fn (name, lead) =>
                 H.checkBool name (true, encode (decode (intBytes lead)) = intBytes lead))
                 [ ("20,000-octet positive INTEGER re-encodes", 0x01)
                 , ("20,000-octet negative INTEGER re-encodes", 0x80) ]
      val () = H.checkBool "the negative one is negative"
                 (true, case decode (intBytes 0x80) of
                          Int n => B.compare (n, B.fromInt 0) = LESS | _ => false)
    in () end

  (* ---- linear time (review M1, S5) ----

     Each input here took minutes, or did not finish, when the step it
     exercises was quadratic: 200,000 levels of nesting in about a megabyte.
     Before the fix the nested APPLICATION tags alone took 8 s on MLton and
     112 s on Poly/ML; the first release's decoder copied the contents at
     every level of any constructed type. *)
  fun linearTime () =
    let
      val () = H.section "every decoder is linear: 200,000 levels, about 1 MB each"
      val levels = 200000
      val unlimited = {maxDepth = levels + 2}
      fun rawInside (Raw {constructed, content, ...}) = constructed andalso String.size content > 0
        | rawInside _ = false
      (* decodeWith, decodeResult-style walk and the strict decoder on each shape *)
      fun wide (name, bytes) =
        H.checkBool ("decodeWith: " ^ name) (true,
          (case decodeWith unlimited bytes of
             d => size d = String.size bytes andalso encode d = bytes)
          handle _ => false)
      val app = wrapped (0x60, levels, "", "\005\000")
      val ctx = wrapped (0xA0, levels, "", "\005\000")
      val ctx2 = wrapped (0xA0, levels, "\005\000", "\005\000")
      val priv = wrapped (0xE0, levels, "\004\001\065", "")
      val seq = wrapped (0x30, levels, "", "\005\000")
      val seq2 = wrapped (0x30, levels, "\002\001\007", "")
      val set = wrapped (0x31, levels, "", "\005\000")
      val set2 = wrapped (0x31, levels, "\002\001\007", "\005\000")
      val mixed = wrapped (0x30, levels div 2, "", wrapped (0x60, levels div 2, "", "\005\000"))
      val inRaw = wrapped (0x60, 1, "", wrapped (0x30, levels, "\012\001\065", ""))
      val () = H.checkBool "the inputs are about a megabyte"
                 (true, List.all (fn b => String.size b > 900000 andalso String.size b < 2500000)
                          [app, ctx, ctx2, priv, seq, seq2, set, set2, mixed, inRaw])
      val () = List.app wide
        [ ("nested APPLICATION tags", app), ("nested context tags", ctx)
        , ("nested context tags with two elements each", ctx2)
        , ("nested PRIVATE tags with an OCTET STRING each", priv)
        , ("nested SEQUENCEs", seq), ("nested SEQUENCEs with an INTEGER each", seq2)
        , ("nested SETs", set), ("nested SETs with two elements each", set2)
        , ("SEQUENCEs around APPLICATION tags", mixed)
        , ("SEQUENCEs inside one APPLICATION tag", inRaw) ]
      val () = H.checkBool "a Raw node keeps its contents, and only the outermost copies them"
                 (true, rawInside (decodeWith unlimited app)
                        andalso (case decodeWith unlimited app of
                                   Raw {content, ...} => content = String.extract (app, 5, NONE)
                                 | _ => false))
      val () = List.app (fn (name, bytes) =>
                 H.checkString ("default limit, fast refusal: " ^ name) ("TooDeep", kindOf bytes))
        [("nested APPLICATION tags", app), ("nested context tags", ctx2), ("nested SETs", set2)]
      val () = List.app (fn (name, f, bytes) =>
                 H.checkString (name ^ " on nested APPLICATION tags") ("Asn1", outcome (fn () => f bytes)))
        [ ("decodePrefix", fn b => ignore (decodePrefix (b, 0)), app)
        , ("decodeMany", fn b => ignore (decodeMany b), app)
        , ("decodeTlv", fn b => ignore (decodeTlv (b, readTlv (b, 0))), app) ]
      (* the strict decoder: accepted shapes and refused ones *)
      val () = List.app (fn (name, bytes) =>
                 H.checkBool ("decode (strict): " ^ name) (true,
                   (encode (decode bytes) = bytes) handle _ => false))
        [ ("nested explicit context tags", ctx), ("nested SEQUENCEs", seq)
        , ("nested SEQUENCEs with an INTEGER each", seq2), ("nested SETs", set)
        , ("nested SETs with two elements each", set2) ]
      val () = List.app (fn (name, bytes, message) =>
                 H.checkString ("decode (strict) refuses " ^ name) (message,
                   (ignore (decode bytes); "accepted") handle Asn1 m => m))
        [ ("nested APPLICATION tags", app, "unsupported tag class")
        , ("context tags with two elements", ctx2, "context content is not a single TLV")
        , ("SETs out of order at the bottom",
           wrapped (0x31, levels, "", "\005\000\002\001\007"), "SET elements out of order")
        , ("a fault at the bottom of 200,000 SEQUENCEs",
           wrapped (0x30, levels, "", "\005\001\000"), "NULL length")
        , ("a fault at the bottom of 200,000 context tags",
           wrapped (0xA3, levels, "", "\002\002\000\001"), "non-minimal INTEGER")
        , ("SEQUENCEs around APPLICATION tags", mixed, "unsupported tag class") ]
      (* the TLV reader on the same input *)
      val () = H.checkInt "children, level by level, 2,000 levels down" (2000,
                 let fun down (t, n) =
                       if n = 2000 then n
                       else case children (app, t) of [c] => down (c, n + 1) | _ => n
                 in down (readTlv (app, 0), 0) end)

      val () = H.section "encode, size, toString, compare, equal on deep and long values"
      val deepValue = decode seq2
      val () = H.checkBool "encode of 200,000 nested SEQUENCEs" (true, encode deepValue = seq2)
      val () = H.checkInt "size of it" (String.size seq2, size deepValue)
      (* "Seq [Int 7, " and "]" per level, "Seq [Int 7]" at the bottom *)
      val () = H.checkInt "toString of it" ((levels - 1) * 12 + 11 + (levels - 1),
                 String.size (toString deepValue))
      val () = H.checkBool "compare and equal of it" (true,
                 compare (deepValue, deepValue) = EQUAL andalso equal (deepValue, decode seq2))
      val deepContext = decode ctx
      val () = H.checkBool "encode of 200,000 nested Context values" (true, encode deepContext = ctx)
      val () = H.checkInt "toString of them" (levels * 13 + 4, String.size (toString deepContext))
      val long = Seq (List.tabulate (300000, fn i => big (i mod 1000)))
      val longBytes = encode long
      val () = H.checkInt "a SEQUENCE of 300,000 INTEGERs encodes" (size long, String.size longBytes)
      val () = H.checkBool "and decodes, by both decoders" (true,
                 equal (decode longBytes, long) andalso equal (decodeAny longBytes, long))
      val () = H.checkInt "toString of a 1 MB OCTET STRING" (2 * 1048576 + 8,
                 String.size (toString (Bytes (CharVector.tabulate (1048576, fn i => Char.chr (i mod 256))))))

      val () = H.section "setOf and setByTag sort in n log n"
      val n = 60000
      (* distinct values in no particular order *)
      val scrambled = List.tabulate (n, fn i => big ((i * 7919) mod n))
      val () = H.checkBool "setOf of 60,000 INTEGERs is what decode accepts" (true,
                 case setOf scrambled of
                   s as Set ds => List.length ds = n andalso isSome (decodeOpt (encode s))
                 | _ => false)
      val () = H.checkBool "setOf of 60,000 equal elements keeps them all" (true,
                 case setOf (List.tabulate (n, fn _ => Null)) of
                   Set ds => List.length ds = n | _ => false)
      val tagged = List.tabulate (n, fn i =>
                     Raw {class = Private, constructed = false, tag = (i * 7919) mod n, content = ""})
      val () = H.checkBool "setByTag of 60,000 PRIVATE tags is in tag order" (true,
                 case setByTag tagged of
                   Set ds => ListPair.all (fn (Raw {tag = a, ...}, k) => a = k | _ => false)
                               (ds, List.tabulate (n, fn k => k))
                 | _ => false)
      (* the sort is stable: equal keys keep the order given *)
      val () = H.checkString "setByTag keeps the order of equal tags"
                 ("Set [Bool true, Int 3, Int 1, Int 2, Bytes 0x, Null]",
                  toString (setByTag [Null, big 3, Bytes "", big 1, Bool true, big 2]))
      val () = H.checkString "setOf on a small list"
                 ("Set [Bool true, Int 1, Int 3, Null, Utf8 \"b\"]",
                  toString (setOf [Utf8 "b", big 3, Null, big 1, Bool true]))
    in () end

  (* ---- Raw nodes, tag classes and tagging helpers ---- *)
  fun rawNodes () =
    let
      val () = H.section "Raw nodes: other classes, IMPLICIT tags, high tag numbers"
      val () = List.app decodesTo
        [ ("primitive context tag", "80 00",
           "Raw {class = ContextSpecific, constructed = false, tag = 0, content = 0x}")
        , ("context tag around two elements", "A0 04 05 00 05 00",
           "Raw {class = ContextSpecific, constructed = true, tag = 0, content = 0x05000500}")
        , ("empty constructed context tag", "A0 00",
           "Raw {class = ContextSpecific, constructed = true, tag = 0, content = 0x}")
        , ("context tag around one element", "A3 03 02 01 2A",
           "Raw {class = ContextSpecific, constructed = true, tag = 3, content = 0x02012A}")
        , ("APPLICATION class", "40 00",
           "Raw {class = Application, constructed = false, tag = 0, content = 0x}")
        , ("PRIVATE class", "C1 01 2A",
           "Raw {class = Private, constructed = false, tag = 1, content = 0x2A}")
        , ("REAL is kept raw (PLUS-INFINITY)", "09 01 40",
           "Raw {class = Universal, constructed = false, tag = 9, content = 0x40}")
        , ("tag 31", "5F 1F 01 00",
           "Raw {class = Application, constructed = false, tag = 31, content = 0x00}")
        , ("constructed context tag 128", "BF 81 00 02 05 00",
           "Raw {class = ContextSpecific, constructed = true, tag = 128, content = 0x0500}")
        , ("tag 2^31-1", "1F 87 FF FF FF 7F 00",
           "Raw {class = Universal, constructed = false, tag = 2147483647, content = 0x}") ]
      val () = List.app accepts
        [ ("re-encode primitive context tag", "82 05 4A 6F 6E 65 73")
        , ("re-encode tag 31", "5F 1F 01 00")
        , ("re-encode tag 16384", "9F 81 80 00 00")
        , ("re-encode constructed APPLICATION", "61 05 02 01 01 05 00") ]
      val () = List.app rejects
        [ ("high-tag-number form for tag 30", "1F 1E 00")
        , ("tag number with a leading 80", "1F 80 1F 00")
        , ("tag number 2^31", "1F 88 80 80 80 00 00")
        , ("truncated tag number", "1F 81"), ("lone 5F", "5F")
        , ("constructed APPLICATION with a truncated element", "60 02 02 01")
        , ("constructed APPLICATION with a non-minimal INTEGER", "60 04 02 02 00 00")
        , ("constructed PRIVATE with stray content", "E0 01 05")
        , ("constructed unassigned universal with a bad element", "3E 03 01 01 01") ]
      val () = checkEnc "encode tag 30 in low form" ("DE 00",
                 Raw {class = Private, constructed = false, tag = 30, content = ""})
      val () = checkEnc "encode tag 127" ("DF 7F 00",
                 Raw {class = Private, constructed = false, tag = 127, content = ""})
      val () = checkEnc "encode tag 128" ("DF 81 00 00",
                 Raw {class = Private, constructed = false, tag = 128, content = ""})
      val () = unencodable ("negative tag number",
                 Raw {class = Private, constructed = false, tag = ~1, content = ""})

      (* X.690 8.14: the five types built on VisibleString "Jones" *)
      val type1 = Visible "Jones"
      val type2 = implicit (Application, 3) type1
      val type3 = explicit (ContextSpecific, 2) type2
      val type4 = implicit (Application, 7) type3
      val type5 = implicit (ContextSpecific, 2) type2
      val () = checkEnc "X.690 8.14 Type1" ("1A 05 4A 6F 6E 65 73", type1)
      val () = checkEnc "X.690 8.14 Type2" ("43 05 4A 6F 6E 65 73", type2)
      val () = checkEnc "X.690 8.14 Type3" ("A2 07 43 05 4A 6F 6E 65 73", type3)
      val () = checkEnc "X.690 8.14 Type4" ("67 07 43 05 4A 6F 6E 65 73", type4)
      val () = checkEnc "X.690 8.14 Type5" ("82 05 4A 6F 6E 65 73", type5)
      val () = List.app (fn (n, v) => roundTrip ("Type" ^ n) v)
                 [("1", type1), ("2", type2), ("3", type3), ("4", type4), ("5", type5)]
      val () = shows ("asUniversal reads an IMPLICIT VisibleString",
                      "Visible \"Jones\"", asUniversal 26 type5)
      val () = shows ("asUniversal on a decoded node", "Visible \"Jones\"",
                      asUniversal 26 (decodeAny (fromHex "43 05 4A 6F 6E 65 73")))
      val () = shows ("asUniversal 16 lists the elements", "Seq [Null, Null]",
                      asUniversal 16 (decodeAny (fromHex "A0 04 05 00 05 00")))
      val () = shows ("asUniversal 17 on a one-element [0]", "Set [Null]",
                      asUniversal 17 (Context (0, Null)))
      val () = raisesAsn1 "asUniversal checks the contents"
                 (fn () => asUniversal 2 (decodeAny (fromHex "80 02 00 00")))
      val () = shows ("explicit with a low context tag is the Raw node decodeAny returns",
                      "Raw {class = ContextSpecific, constructed = true, tag = 2, content = 0x0500}",
                      explicit (ContextSpecific, 2) Null)
      val () = H.checkBool "explicit and Context encode alike"
                 (true, encode (explicit (ContextSpecific, 2) Null) = encode (Context (2, Null)))
      val () = checkEnc "explicit APPLICATION tag" ("61 02 05 00", explicit (Application, 1) Null)
      val () = checkEnc "explicit context tag 31" ("BF 1F 02 05 00",
                 explicit (ContextSpecific, 31) Null)
      val () = checkEnc "implicit keeps the constructed bit" ("A0 02 05 00",
                 implicit (ContextSpecific, 0) (Seq [Null]))
      val () = raisesAsn1 "implicit with a negative tag" (fn () => implicit (Private, ~1) Null)
      val () = raisesAsn1 "explicit with a negative tag" (fn () => explicit (Private, ~1) Null)

      val () = H.checkString "decodeMany"
                 ("Null; Bool true; Int 7",
                  String.concatWith "; " (List.map toString
                    (decodeMany (fromHex "05 00 01 01 FF 02 01 07"))))
      val () = H.checkInt "decodeMany of nothing" (0, List.length (decodeMany ""))
      val () = raisesAsn1 "decodeMany with a cut element" (fn () => decodeMany (fromHex "05 00 01"))
    in () end

  (* ---- offset-aware TLV reader ---- *)
  fun className Universal = "U" | className Application = "A"
    | className ContextSpecific = "C" | className Private = "P"
  fun tlvString ({class, constructed, tag, start, contentStart, stop} : tlv) =
    String.concat [className class, if constructed then "c" else "p", Int.toString tag,
                   " ", Int.toString start, "/", Int.toString contentStart,
                   "/", Int.toString stop]

  (* the offsets of every element, in the order a dump lists them *)
  fun walk (s, t : tlv) =
    #start t :: (if #constructed t
                 then List.concat (List.map (fn c => walk (s, c)) (children (s, t)))
                 else [])

  fun nodes d =
    case d of
      Seq ds => List.foldl (fn (x, n) => n + nodes x) 1 ds
    | Set ds => List.foldl (fn (x, n) => n + nodes x) 1 ds
    | Context (_, x) => 1 + nodes x
    | Raw {constructed = true, ...} => List.foldl (fn (x, n) => n + nodes x) 1 (elements d)
    | _ => 1

  fun tlvLayer () =
    let
      val () = H.section "TLV reader: offsets into the input"
      val cert = x25519Cert
      val top = readTlv (cert, 0)
      val () = H.checkString "certificate" ("Uc16 0/4/304", tlvString top)
      val parts = children (cert, top)
      val () = H.checkString "its three parts"
                 ("Uc16 4/7/230, Uc16 230/232/237, Up3 237/239/304",
                  String.concatWith ", " (List.map tlvString parts))
      val tbs = List.nth (parts, 0)
      val () = H.checkBool "raw is the exact signed bytes"
                 (true, raw (cert, tbs) = String.substring (cert, 4, 226))
      val () = H.checkBool "content excludes the header"
                 (true, content (cert, tbs) = String.substring (cert, 7, 223))
      val () = H.checkBool "children tile the content"
                 (true, String.concat (List.map (fn t => raw (cert, t)) parts) = content (cert, top))
      val () = shows ("decodeTlv of the signature algorithm", "Seq [Oid 1.3.101.112]",
                      decodeTlv (cert, List.nth (parts, 1)))
      val () = H.checkBool "readTlv in the middle of the input"
                 (true, readTlv (cert, 230) = List.nth (parts, 1))
      val () = H.checkInt "walk visits as many elements as decodeAny builds"
                 (nodes (decodeAny cert), List.length (walk (cert, top)))
      val () = H.checkString "high tag numbers"
                 ("Cc128 0/4/6", tlvString (readTlv (fromHex "BF 81 00 02 05 00", 0)))
      val () = raisesAsn1 "children of a primitive element"
                 (fn () => children (cert, List.nth (parts, 2)))
      val () = raisesAsn1 "readTlv at the end" (fn () => readTlv (cert, 304))
      val () = raisesAsn1 "readTlv past the end" (fn () => readTlv (cert, 305))
      val () = raisesAsn1 "readTlv at a negative offset" (fn () => readTlv (cert, ~1))
      val () = raisesAsn1 "readTlv of a cut element"
                 (fn () => readTlv (String.substring (cert, 0, 303), 0))
      val () = raisesAsn1 "a tlv from a longer string" (fn () => raw ("abc", top))
      val () = raisesAsn1 "children that do not tile"
                 (fn () => children (fromHex "30 03 05 00 05", readTlv (fromHex "30 03 05 00 05", 0)))
      val () = raisesAsn1 "decodeTlv with a forged stop"
                 (fn () => decodeTlv (cert, {class = Universal, constructed = true, tag = 16,
                                            start = 0, contentStart = 4, stop = 300}))

      (* RFC 5280 C.1: the dump's left-hand column, for every element that
         is not inside a BIT STRING or OCTET STRING *)
      val c1Offsets =
        [ 0, 4, 8, 10, 13, 16, 18, 29, 31, 33, 35, 37, 49, 54, 56, 58, 70, 79, 81
        , 83, 88, 100, 102, 117, 132, 134, 136, 138, 150, 155, 157, 159, 171, 180
        , 182, 184, 189, 201, 204, 206, 217, 219, 363, 365, 367, 369, 374, 398
        , 400, 405, 408, 414, 416, 421, 424, 431, 433, 444, 446 ]
      val () = H.checkInt "RFC 5280 C.1 is 578 bytes" (578, String.size c1Cert)
      val () = H.checkIntList "RFC 5280 C.1 element offsets"
                 (c1Offsets, walk (c1Cert, readTlv (c1Cert, 0)))
      (* the encapsulated RSA key sits at 223, its integers at 226 and 358 *)
      val keyBits = readTlv (c1Cert, 219)
      val () = H.checkIntList "RFC 5280 C.1 encapsulated key offsets"
                 ([223, 226, 358],
                  List.map (fn p => p + #contentStart keyBits + 1)
                    (let val inner = String.extract (content (c1Cert, keyBits), 1, NONE)
                     in walk (inner, readTlv (inner, 0)) end))

      val () = H.section "frameLength: framing DER from a stream"
      fun frame hex = case frameLength (fromHex hex) of
                        NONE => "more" | SOME n => Int.toString n
      fun frameIs (name, hex, expected) =
        H.checkString name (expected, frame hex handle Asn1 _ => "Asn1" | _ => "other")
      val () = List.app frameIs
        [ ("nothing yet", "", "more"), ("identifier only", "30", "more")
        , ("short form", "05 00", "2"), ("short form, contents to come", "04 7F", "129")
        , ("long form, length octets to come", "04 82", "more")
        , ("long form, one more octet to come", "04 82 01", "more")
        , ("long form", "04 82 01 00", "260")
        , ("high tag number to come", "5F 81", "more")
        , ("high tag number", "5F 81 00 03", "7")
        , ("largest size", "04 84 3F FF FF F9", "1073741823")
        , ("one more than the largest size", "04 84 3F FF FF FA", "Asn1")
        , ("five length octets", "04 85 01", "Asn1")
        , ("indefinite", "30 80", "Asn1"), ("non-minimal", "04 81 7F", "Asn1")
        , ("leading zero seen early", "04 82 00", "Asn1")
        , ("bad tag number", "1F 05", "Asn1") ]
      val () = H.checkBool "every prefix of a certificate"
                 (true, List.all (fn k =>
                    frameLength (String.substring (cert, 0, k))
                      = (if k < 4 then NONE else SOME 304))
                    (List.tabulate (305, fn k => k)))
      (* split a stream of three values back into its frames *)
      val stream = String.concat [edPublic, encode Null, edPrivate]
      fun split (s, acc) =
        if s = "" then List.rev acc
        else case frameLength s of
               SOME n => split (String.extract (s, n, NONE), String.substring (s, 0, n) :: acc)
             | NONE => List.rev acc
      val () = H.checkBool "a stream splits into its frames"
                 (true, split (stream, []) = [edPublic, encode Null, edPrivate])
    in () end

  (* ---- time ---- *)
  fun tv (tag, text) = chr tag ^ chr (String.size text) ^ text

  fun times () =
    let
      val () = H.section "UTCTime and GeneralizedTime (X.690 11.7, 11.8)"
      val () = checkEnc "UTCTime from RFC 5280 C.1"
                 ("17 0D 30 34 30 34 33 30 31 34 32 35 33 34 5A",
                  UtcTime (utc (2004, 4, 30, 14, 25, 34)))
      val () = checkEnc "GeneralizedTime"
                 ("18 0F 32 30 35 30 30 31 30 31 30 30 30 30 30 30 5A",
                  GeneralizedTime (utc (2050, 1, 1, 0, 0, 0)))
      fun timeIs (name, tag, text, expected) =
        H.checkString name (expected, toString (decodeAny (tv (tag, text)))
                                      handle Asn1 m => "Asn1 " ^ m)
      val () = List.app timeIs
        [ ("UTCTime year 50 is 1950", 23, "500101000000Z", "UtcTime 1950-01-01T00:00:00Z")
        , ("UTCTime year 49 is 2049", 23, "491231235959Z", "UtcTime 2049-12-31T23:59:59Z")
        , ("UTCTime year 99 is 1999", 23, "990704120000Z", "UtcTime 1999-07-04T12:00:00Z")
        , ("UTCTime year 00 is 2000", 23, "000229000000Z", "UtcTime 2000-02-29T00:00:00Z")
        , ("UTCTime 29 February 2004", 23, "040229000000Z", "UtcTime 2004-02-29T00:00:00Z")
        , ("GeneralizedTime with a fraction", 24, "19851106210627.3Z",
           "GeneralizedTime 1985-11-06T21:06:27.3Z")
        , ("GeneralizedTime year 0", 24, "00000101000000Z",
           "GeneralizedTime 0000-01-01T00:00:00Z")
        , ("GeneralizedTime last instant", 24, "99991231235959.999Z",
           "GeneralizedTime 9999-12-31T23:59:59.999Z")
        , ("GeneralizedTime 29 February 2400", 24, "24000229000000Z",
           "GeneralizedTime 2400-02-29T00:00:00Z") ]
      val () = List.app (fn (name, text) => rejectsBytes ("UTCTime " ^ name, tv (23, text)))
        [ ("without seconds", "0404301425Z"), ("with an offset", "040430142534+0100")
        , ("without Z", "040430142534"), ("with a fraction", "040430142534.5Z")
        , ("30 February", "040230000000Z"), ("29 February 2005", "050229000000Z")
        , ("month 13", "041301000000Z"), ("month 0", "040001000000Z")
        , ("day 0", "040400000000Z"), ("31 April", "040431000000Z")
        , ("hour 24", "040430240000Z"), ("minute 60", "040430146000Z")
        , ("second 60", "040430142560Z"), ("a letter", "04043014253xZ")
        , ("empty", "") ]
      val () = List.app (fn (name, text) => rejectsBytes ("GeneralizedTime " ^ name, tv (24, text)))
        [ ("hours only", "2004043014Z"), ("without seconds", "200404301425Z")
        , ("without Z", "20040430142534"), ("bare point", "20040430142534.Z")
        , ("trailing zero", "20040430142534.50Z"), ("zero fraction", "20040430142534.0Z")
        , ("comma", "20040430142534,5Z"), ("offset", "20040430142534+0000")
        , ("fraction without Z", "20040430142534.5")
        , ("29 February 2100", "21000229000000Z"), ("31 April", "20040431000000Z")
        , ("letters in the fraction", "20040430142534.5xZ"), ("two-digit year", "040430142534Z") ]
      val () = rejectsBytes ("constructed UTCTime", "\055\000")
      val ok = utc (2004, 4, 30, 14, 25, 34)
      fun withFraction f : time =
        {year = 2004, month = 4, day = 30, hour = 14, minute = 25, second = 34, fraction = f}
      val () = List.app unencodable
        [ ("UtcTime 1949", UtcTime (utc (1949, 12, 31, 23, 59, 59)))
        , ("UtcTime 2050", UtcTime (utc (2050, 1, 1, 0, 0, 0)))
        , ("UtcTime with a fraction", UtcTime (withFraction "5"))
        , ("UtcTime month 13", UtcTime (utc (2004, 13, 1, 0, 0, 0)))
        , ("UtcTime 29 February 1900... 2001", UtcTime (utc (2001, 2, 29, 0, 0, 0)))
        , ("GeneralizedTime year 10000", GeneralizedTime (utc (10000, 1, 1, 0, 0, 0)))
        , ("GeneralizedTime year ~1", GeneralizedTime (utc (~1, 1, 1, 0, 0, 0)))
        , ("GeneralizedTime fraction ending in 0", GeneralizedTime (withFraction "50"))
        , ("GeneralizedTime fraction with a letter", GeneralizedTime (withFraction "x"))
        , ("GeneralizedTime second 60", GeneralizedTime (utc (2004, 4, 30, 23, 59, 60)))
        , ("GeneralizedTime hour ~1", GeneralizedTime (utc (2004, 4, 30, ~1, 0, 0))) ]
      val () = roundTrip "UtcTime" (UtcTime ok)
      val () = roundTrip "GeneralizedTime" (GeneralizedTime (withFraction "125"))
      val () = H.checkString "timeToString" ("2004-04-30T14:25:34.125Z",
                                             timeToString (withFraction "125"))
      fun ord LESS = "LESS" | ord EQUAL = "EQUAL" | ord GREATER = "GREATER"
      fun cmp (name, expected, a, b) = H.checkString name (expected, ord (compareTime (a, b)))
      val () = List.app cmp
        [ ("compareTime equal", "EQUAL", ok, ok)
        , ("compareTime by year", "LESS", utc (2003, 12, 31, 23, 59, 59), ok)
        , ("compareTime by month before day", "GREATER", utc (2004, 5, 1, 0, 0, 0), ok)
        , ("compareTime by second", "LESS", ok, utc (2004, 4, 30, 14, 25, 35))
        , ("compareTime .5 after .25", "GREATER", withFraction "5", withFraction "25")
        , ("compareTime .5 equals .50", "EQUAL", withFraction "5", withFraction "50")
        , ("compareTime no fraction first", "LESS", ok, withFraction "001") ]
    in () end

  (* ---- the other universal types ---- *)
  fun moreTypes () =
    let
      val () = H.section "IA5String, NumericString, VisibleString, T61, BMP, Universal, ENUMERATED, RELATIVE-OID"
      val () = checkEnc "Ia5" ("16 05 53 6D 69 74 68", Ia5 "Smith")
      val () = checkEnc "Numeric" ("12 05 31 32 20 33 34", Numeric "12 34")
      val () = checkEnc "Visible" ("1A 05 4A 6F 6E 65 73", Visible "Jones")
      val () = checkEnc "T61" ("14 02 FF 00", T61 "\255\000")
      val () = checkEnc "Bmp" ("1E 04 00 41 03 A9", Bmp "\000A\003\169")
      val () = checkEnc "UniversalStr" ("1C 04 00 00 00 41", UniversalStr "\000\000\000A")
      val () = checkEnc "Enumerated 1" ("0A 01 01", Enumerated (B.fromInt 1))
      val () = checkEnc "Enumerated ~129" ("0A 02 FF 7F", Enumerated (B.fromInt ~129))
      (* X.690 8.20.5 *)
      val () = checkEnc "RelativeOid 8571.3.2" ("0D 04 C2 7B 03 02", RelativeOid [8571, 3, 2])
      val () = List.app decodesTo
        [ ("decode Ia5", "16 02 61 40", "Ia5 \"a@\""), ("decode empty Ia5", "16 00", "Ia5 \"\"")
        , ("decode Numeric", "12 03 31 20 32", "Numeric \"1 2\"")
        , ("decode Visible", "1A 02 7E 20", "Visible \"~ \"")
        , ("decode T61", "14 02 41 E9", "T61 \"A\\233\"")
        , ("decode Bmp", "1E 02 00 41", "Bmp 0x0041")
        , ("decode UniversalStr", "1C 04 00 01 F6 00", "UniversalStr 0x0001F600")
        , ("decode Enumerated", "0A 01 02", "Enumerated 2")
        , ("decode RelativeOid", "0D 04 C2 7B 03 02", "RelativeOid 8571.3.2") ]
      val () = List.app rejects
        [ ("Ia5 byte 80", "16 01 80"), ("Numeric letter", "12 01 41")
        , ("Visible control character", "1A 01 1F"), ("Visible DEL", "1A 01 7F")
        , ("Bmp odd length", "1E 01 00"), ("UniversalStr length 3", "1C 03 00 00 00")
        , ("empty Enumerated", "0A 00"), ("non-minimal Enumerated", "0A 02 00 01")
        , ("empty RelativeOid", "0D 00"), ("non-minimal RelativeOid", "0D 02 80 01")
        , ("truncated RelativeOid", "0D 01 81")
        , ("RelativeOid arc 2^31", "0D 05 88 80 80 80 00")
        , ("constructed Ia5", "36 00"), ("constructed Enumerated", "2A 03 02 01 00") ]
      val () = accepts ("RelativeOid arc 2^31-1", "0D 05 87 FF FF FF 7F")
      val () = List.app unencodable
        [ ("Ia5 \\128", Ia5 "\128"), ("Numeric 1a", Numeric "1a"), ("Visible newline", Visible "\n")
        , ("Bmp of one octet", Bmp "a"), ("UniversalStr of three octets", UniversalStr "abc")
        , ("RelativeOid []", RelativeOid []), ("RelativeOid [~1]", RelativeOid [~1]) ]
      val () = List.app (fn (n, v) => roundTrip n v)
        [ ("Ia5", Ia5 "user@example.com"), ("Numeric", Numeric "0123456789 ")
        , ("Visible", Visible "~ visible ~"), ("T61", T61 "\000\255")
        , ("Bmp", Bmp "\000A\215\255\224\000\255\255"), ("UniversalStr", UniversalStr "\000\001\246\000")
        , ("Enumerated", Enumerated (B.pow (B.fromInt 2, B.fromInt 70)))
        , ("RelativeOid", RelativeOid [0, 127, 128, 2147483647]) ]
    in () end

  (* ---- structured errors, prefix decoding, depth limits ---- *)
  fun errors () =
    let
      val () = H.section "decodeResult: kind and byte offset"
      fun errOf hex =
        case decodeResult (fromHex hex) of
          Ok _ => "ok"
        | Err {offset, kind, ...} => kindToString kind ^ "@" ^ Int.toString offset
      val () = List.app (fn (name, hex, expected) => H.checkString name (expected, errOf hex))
        [ ("valid", "05 00", "ok"), ("empty input", "", "Truncated@0")
        , ("missing length", "02", "Truncated@1")
        , ("contents cut short", "04 05 01 02", "Truncated@0")
        , ("long-form length cut short", "04 82 01", "Truncated@3")
        , ("tag number cut short", "1F 81", "Truncated@2")
        , ("trailing bytes", "05 00 00", "TrailingBytes@2")
        , ("non-minimal INTEGER", "02 02 00 7F", "NonMinimal@2")
        , ("long form for a short length", "04 81 01 41", "NonMinimal@1")
        , ("length with a leading zero", "04 82 00 80", "NonMinimal@2")
        , ("high form for a low tag", "1F 1E 00", "NonMinimal@0")
        , ("non-minimal OID", "06 02 80 01", "NonMinimal@2")
        , ("trailing zero in a fraction", "18 12 32 30 30 34 30 34 33 30 31 34 32 35 33 34 2E 35 30 5A",
           "NonMinimal@2")
        , ("indefinite length", "30 80 00 00", "Indefinite@1")
        , ("BOOLEAN 01", "01 01 01", "BadValue@2")
        , ("element overrunning its SEQUENCE", "30 03 02 02 00", "BadValue@2")
        , ("header overrunning its SEQUENCE", "30 01 02", "BadValue@3")
        , ("nested non-minimal INTEGER", "30 06 30 04 02 02 00 00", "NonMinimal@6")
        , ("unsorted SET", "30 08 31 06 02 01 02 02 01 01", "BadValue@2")
        , ("constructed INTEGER", "22 00", "BadValue@0")
        , ("OID arc 2^31", "06 05 88 80 80 80 00", "OutOfRange@2")
        , ("tag number 2^31", "1F 88 80 80 80 00 00", "OutOfRange@5")
        , ("month 13", "17 0D 30 34 31 33 30 31 30 30 30 30 30 30 5A", "OutOfRange@2")
        , ("reserved tag 0", "00 00", "Unsupported@0")
        , ("reserved length octet", "04 FF", "Unsupported@1") ]
      val () = H.checkString "errorToString" ("byte 2: non-minimal INTEGER",
                 case decodeResult (fromHex "02 02 00 7F") of
                   Err e => errorToString e | Ok _ => "ok")
      val () = H.checkString "the exception carries the same message" ("non-minimal INTEGER",
                 (ignore (decodeAny (fromHex "02 02 00 7F")); "ok") handle Asn1 m => m)
      val () = H.checkString "kindToString"
                 ("Truncated NonMinimal Indefinite BadValue Unsupported TrailingBytes TooDeep OutOfRange",
                  String.concatWith " " (List.map kindToString
                    [Truncated, NonMinimal, Indefinite, BadValue, Unsupported,
                     TrailingBytes, TooDeep, OutOfRange]))
      val () = H.checkBool "every proper prefix of a fixture is Truncated"
                 (true, List.all (fn (_, b) =>
                    List.all (fn k => case decodeResult (String.substring (b, 0, k)) of
                                        Err {kind = Truncated, ...} => true | _ => false)
                             (List.tabulate (String.size b, fn k => k)))
                    fixtures)

      val () = H.section "decodePrefix and decodeWith"
      val two = encode Null ^ encode (Bool true) ^ "junk"
      fun prefix (s, pos) =
        (let val (d, p) = decodePrefix (s, pos) in toString d ^ " then " ^ Int.toString p end)
        handle Asn1 _ => "Asn1"
      val () = H.checkString "first value" ("Null then 2", prefix (two, 0))
      val () = H.checkString "second value" ("Bool true then 5", prefix (two, 2))
      val () = H.checkString "junk" ("Asn1", prefix (two, 5))
      val () = H.checkString "at the end" ("Asn1", prefix (two, 9))
      val () = H.checkString "past the end" ("Asn1", prefix (two, 10))
      val () = H.checkString "negative offset" ("Asn1", prefix (two, ~1))
      fun within (n, hex) = outcome (fn () => decodeWith {maxDepth = n} (fromHex hex))
      val () = List.app (fn (name, n, hex, expected) => H.checkString name (expected, within (n, hex)))
        [ ("depth 0: a primitive", 0, "05 00", "ok")
        , ("depth 0: an empty SEQUENCE", 0, "30 00", "ok")
        , ("depth 0: a SEQUENCE with an element", 0, "30 02 05 00", "Asn1")
        , ("depth 1: a SEQUENCE with an element", 1, "30 02 05 00", "ok")
        , ("depth 1: two levels", 1, "30 04 30 02 05 00", "Asn1")
        , ("depth 2: two levels", 2, "30 04 30 02 05 00", "ok")
        , ("depth 1: an empty SEQUENCE inside", 1, "30 02 30 00", "ok")
        , ("depth 0: an explicit tag", 0, "A0 02 05 00", "Asn1")
        , ("depth 0: a constructed Raw node", 0, "60 02 05 00", "Asn1")
        , ("depth 1: a constructed Raw node", 1, "60 02 05 00", "ok")
        , ("negative depth", ~1, "05 00", "Asn1")
        , ("depth 5: still strict", 5, "05 00 00", "Asn1") ]
      val () = H.checkString "the message names the limit" ("nesting deeper than the limit",
                 (ignore (decodeWith {maxDepth = 0} (fromHex "30 02 05 00")); "ok")
                 handle Asn1 m => m)
    in () end

  (* ---- equal, compare, size, toString, bitAt ---- *)
  fun inspection () =
    let
      val () = H.section "equal, compare, size, toString"
      val sample = Seq [ big ~5, Oid [1, 2, 840], Bytes "\010\011", Utf8 "h\195\169"
                       , Bool true, Null, BitString "\202\254"
                       , Context (0, PrintableString "A"), Set [] ]
      val () = shows ("toString of a SEQUENCE",
                 "Seq [Int ~5, Oid 1.2.840, Bytes 0x0A0B, Utf8 \"h\\195\\169\", Bool true, \
                 \Null, BitString 0xCAFE, Context (0, PrintableString \"A\"), Set []]", sample)
      val () = shows ("toString of an empty OCTET STRING", "Bytes 0x", Bytes "")
      val () = shows ("toString escapes quotes", "Ia5 \"a\\\"b\"", Ia5 "a\"b")
      val () = shows ("toString of a partial BIT STRING",
                 "BitStringPartial {unused = 4, bytes = 0x0A3B5F291CD0}",
                 decode (fromHex "03 07 04 0A 3B 5F 29 1C D0"))
      val () = shows ("toString does not validate", "Oid 1", Oid [1])
      fun eq (name, expected, a, b) = H.checkBool name (expected, equal (a, b))
      val () = List.app eq
        [ ("equal on itself", true, sample, sample)
        , ("equal after a round trip", true, decode (encode sample), sample)
        , ("INTEGER and ENUMERATED differ", false, big 1, Enumerated (B.fromInt 1))
        , ("SEQUENCE and SET differ", false, Seq [Null], Set [Null])
        , ("BIT STRING kinds differ", false, BitString "\128",
           BitStringPartial {unused = 7, bytes = "\128"})
        , ("different lengths", false, Seq [Null], Seq [Null, Null])
        , ("different INTEGERs", false, big 1, big 2)
        , ("equal INTEGERs built differently", true, big 256,
           Int (B.mul (B.fromInt 16, B.fromInt 16)))
        , ("times", true, UtcTime (utc (2004, 4, 30, 14, 25, 34)),
           UtcTime (utc (2004, 4, 30, 14, 25, 34)))
        , ("time types differ", false, UtcTime (utc (2004, 4, 30, 14, 25, 34)),
           GeneralizedTime (utc (2004, 4, 30, 14, 25, 34)))
        , ("Raw nodes", true, implicit (Private, 5) Null, implicit (Private, 5) Null)
        , ("Raw classes differ", false, implicit (Private, 5) Null, implicit (Application, 5) Null)
        , ("Raw and typed differ", false,
           Raw {class = Universal, constructed = false, tag = 5, content = ""}, Null)
        , ("equal does not encode", true, Oid [9, 9], Oid [9, 9]) ]
      fun ord LESS = "LESS" | ord EQUAL = "EQUAL" | ord GREATER = "GREATER"
      fun cmp (name, expected, a, b) =
        H.checkString name (expected, ord (compare (a, b)) handle Asn1 _ => "Asn1")
      val () = List.app cmp
        [ ("compare by contents", "LESS", big 1, big 2)
        , ("compare by tag", "LESS", Bool true, big 0)
        , ("compare by length", "LESS", big 127, big 128)
        , ("compare is by octet, not by value", "GREATER", big ~1, big 1)
        , ("compare equal", "EQUAL", sample, sample)
        , ("compare sees through Raw", "EQUAL",
           Raw {class = Universal, constructed = false, tag = 5, content = ""}, Null)
        , ("compare unencodable", "Asn1", Oid [1], Null) ]
      val () = H.checkBool "setOf is sorted by compare"
                 (true, case setOf [Utf8 "b", big 3, Null, big 1, Bool true] of
                          Set ds => ListPair.all (fn (a, b) => compare (a, b) <> GREATER)
                                      (ds, List.tl ds)
                        | _ => false)
      fun octets n = Bytes (CharVector.tabulate (n, fn i => Char.chr (i mod 251)))
      val () = List.app (fn (n, prefixHex, total) =>
          let val v = octets n
              val e = encode v
              val label = Int.toString n ^ " octets: "
          in
            H.checkString (label ^ "length octets")
              (prefixHex, toHex (String.substring (e, 0, (String.size prefixHex + 1) div 3)));
            H.checkInt (label ^ "size") (total, size v);
            H.checkBool (label ^ "round trip") (true, String.size e = total andalso equal (decode e, v))
          end)
        [ (0, "04 00", 2), (127, "04 7F", 129), (128, "04 81 80", 131)
        , (255, "04 81 FF", 258), (256, "04 82 01 00", 260)
        , (65535, "04 82 FF FF", 65539), (65536, "04 83 01 00 00", 65541) ]
      val () = H.checkInt "size of a nested value" (String.size (encode sample), size sample)
      val () = H.checkInt "size with a high tag number" (5,
                 size (Raw {class = Private, constructed = false, tag = 128, content = "x"}))
      val () = List.app (fn (name, v) => raisesAsn1 ("size of " ^ name) (fn () => size v))
        [ ("a bad PrintableString", PrintableString "@"), ("a bad OID in a SEQUENCE", Seq [Oid [1]])
        , ("a bad Context tag", Context (31, Null)), ("a bad UtcTime", UtcTime (utc (1900, 1, 1, 0, 0, 0)))
        , ("a negative Raw tag", Raw {class = Private, constructed = false, tag = ~1, content = ""}) ]

      val () = H.section "bitAt: named bits (X.690 8.6.2)"
      (* keyUsage of RFC 5280 C.1: keyCertSign (5) and cRLSign (6) *)
      val usage = BitStringPartial {unused = 1, bytes = "\006"}
      val () = H.checkString "keyUsage bits 0..8" ("000001100",
                 String.implode (List.tabulate (9, fn i => if bitAt (usage, i) then #"1" else #"0")))
      val x690 = decode (fromHex "03 07 04 0A 3B 5F 29 1C D0")
      val () = H.checkString "the 44 bits of X.690 8.6.4.2"
                 ("00001010001110110101111100101001000111001101",
                  String.implode (List.tabulate (44, fn i => if bitAt (x690, i) then #"1" else #"0")))
      val () = H.checkBool "beyond the last bit" (false, bitAt (x690, 44))
      val () = H.checkBool "far beyond the last bit" (false, bitAt (x690, 1000))
      val () = H.checkBool "negative index" (false, bitAt (x690, ~1))
      val () = H.checkBool "whole-octet string" (true, bitAt (BitString "\000\001", 15))
      val () = H.checkBool "empty string" (false, bitAt (BitString "", 0))
      val () = raisesAsn1 "bitAt of another type" (fn () => bitAt (Bytes "\255", 0))
    in () end

  (* ---- OID text form ---- *)
  fun oidText () =
    let
      val () = H.section "OID text form"
      val () = H.checkString "oidToString" ("1.2.840.113549.1.1.11",
                                            oidToString [1, 2, 840, 113549, 1, 1, 11])
      fun parsed s = case oidFromString s of
                       NONE => "NONE"
                     | SOME arcs => String.concatWith " " (List.map Int.toString arcs)
      val () = List.app (fn (s, expected) => H.checkString ("oidFromString \"" ^ s ^ "\"") (expected, parsed s))
        [ ("1.2.840.113549.1.1.11", "1 2 840 113549 1 1 11"), ("0.0", "0 0"), ("1.39", "1 39")
        , ("2.999.1", "2 999 1"), ("2.2147483567", "2 2147483567")
        , ("1.2.2147483647", "1 2 2147483647"), ("2.5.4.0", "2 5 4 0")
        , ("", "NONE"), ("1", "NONE"), ("1.", "NONE"), (".1.2", "NONE"), ("1..2", "NONE")
        , ("1.02", "NONE"), ("0.00", "NONE"), ("01.2", "NONE"), ("3.1", "NONE")
        , ("1.40", "NONE"), ("0.40", "NONE"), ("-1.2", "NONE"), ("~1.2", "NONE")
        , ("+1.2", "NONE"), ("1.2 ", "NONE"), (" 1.2", "NONE"), ("1.2.x", "NONE")
        , ("2.2147483568", "NONE"), ("1.2.2147483648", "NONE")
        , ("1.2.99999999999999999999", "NONE"), ("1,2", "NONE") ]
      val () = H.checkBool "what oidFromString accepts, encode accepts"
                 (true, List.all (fn s => case oidFromString s of
                                            SOME arcs => oidToString arcs = s
                                                         andalso isSome (decodeOpt (encode (Oid arcs)))
                                          | NONE => false)
                          ["0.0", "1.39", "2.2147483567", "1.2.2147483647", "2.999.1"])
      fun ord LESS = "LESS" | ord EQUAL = "EQUAL" | ord GREATER = "GREATER"
      val () = List.app (fn (name, expected, a, b) => H.checkString name (expected, ord (oidCompare (a, b))))
        [ ("oidCompare: a prefix sorts first", "LESS", [1, 2], [1, 2, 3])
        , ("oidCompare: by arc", "GREATER", [1, 3], [1, 2, 3])
        , ("oidCompare: numeric, not textual", "LESS", [1, 2, 9], [1, 2, 10])
        , ("oidCompare: equal", "EQUAL", [2, 5, 4, 3], [2, 5, 4, 3]) ]
      val () = List.app (fn (name, expected, p, oid) => H.checkBool name (expected, oidIsPrefix (p, oid)))
        [ ("oidIsPrefix: under an arc", true, [2, 5, 29], [2, 5, 29, 15])
        , ("oidIsPrefix: itself", true, [2, 5, 29], [2, 5, 29])
        , ("oidIsPrefix: longer than the OID", false, [2, 5, 29, 15], [2, 5, 29])
        , ("oidIsPrefix: different arc", false, [2, 5, 4], [2, 5, 29, 15])
        , ("oidIsPrefix: empty prefix", true, [], [2, 5]) ]
    in () end

  (* ---- published encodings ---- *)
  fun published () =
    let
      val () = H.section "fixtures from X.690, RFC 5280 and RFC 8410"
      val () = accepts ("X.690 8.6.4.2 BIT STRING", "03 07 04 0A 3B 5F 29 1C D0")
      val () = checkEnc "X.690 8.9.3 SEQUENCE {name, ok}"
                 ("30 0A 16 05 53 6D 69 74 68 01 01 FF", Seq [Ia5 "Smith", Bool true])
      val () = List.app (fn (name, bytes) =>
                 H.checkBool (name ^ " re-encodes to the same bytes")
                   (true, encode (decodeAny bytes) = bytes handle _ => false))
                 fixtures
      val () = shows ("RFC 8410 public key",
                 "Seq [Seq [Oid 1.3.101.112], BitString \
                 \0x19BF44096984CDFE8541BAC167DC3B96C85086AA30B6B6CB0C5C38AD703166E1]",
                 decode edPublic)
      val () = H.checkString "RFC 8410 private key: the CurvePrivateKey inside"
                 ("Bytes 0xD4EE72DBF913584AD5B6D8F1F769F8AD3AFE7C28CBF1D4FBE097A88F44755842",
                  case decode edPrivate of
                    Seq [Int _, Seq [Oid [1, 3, 101, 112]], Bytes inner] => toString (decode inner)
                  | _ => "unexpected shape")
      val () = H.checkString "RFC 8410 private key: attributes and public key"
                 ("Set [Seq [Oid 1.2.840.113549.1.9.9.20, Set [Utf8 \"Curdle Chairs\"]]] / \
                  \BitString 0x19BF44096984CDFE8541BAC167DC3B96C85086AA30B6B6CB0C5C38AD703166E1",
                  case decodeAny edPrivateFull of
                    Seq [Int _, _, Bytes _, attrs, key] =>
                      toString (asUniversal 17 attrs) ^ " / " ^ toString (asUniversal 3 key)
                  | _ => "unexpected shape")
      val () = H.checkString "RFC 8410 certificate: version, issuer, validity, signature size"
                 ("2 / Seq [Set [Seq [Oid 2.5.4.3, Utf8 \"IETF Test Demo\"]]] / \
                  \2016-08-01T12:19:24Z / 2040-12-31T23:59:59Z / 64",
                  case decodeAny x25519Cert of
                    Seq [Seq (version :: _ :: _ :: issuer
                              :: Seq [UtcTime notBefore, UtcTime notAfter] :: _),
                         _, BitString sigBits] =>
                      (case elements version of
                         [Int v] =>
                           String.concatWith " / "
                             [B.toString v, toString issuer, timeToString notBefore,
                              timeToString notAfter, Int.toString (String.size sigBits)]
                       | _ => "unexpected version")
                  | _ => "unexpected shape")
      val () = H.checkString "the strict decoder refuses that certificate (UTCTime)"
                 ("unsupported universal tag",
                  (ignore (decode x25519Cert); "accepted") handle Asn1 m => m)
      val () = H.checkBool "RFC 5280 C.1 decodes to the value it was built from"
                 (true, equal (decodeAny c1Cert, c1Value))

      (* X.690 Annex A.  The record is a BER example: its outer SET lists its
         elements in declaration order, not in the tag order DER asks for.
         The SET is under an IMPLICIT tag, so only a reader that knows the
         schema can tell; [decodeAny] keeps the bytes as a Raw node. *)
      fun name (given, initial, family) =
        implicit (Application, 1) (Seq [Visible given, Visible initial, Visible family])
      fun date text = implicit (Application, 3) (Visible text)
      fun child (who, born) = [who, Context (0, date born)]
      fun record set =
        implicit (Application, 0) (set
          [ name ("John", "P", "Smith")
          , Context (0, Visible "Director")
          , implicit (Application, 2) (big 51)
          , Context (1, date "19710917")
          , Context (2, name ("Mary", "T", "Smith"))
          , implicit (ContextSpecific, 3)
              (Seq [ set (child (name ("Ralph", "T", "Smith"), "19571111"))
                   , set (child (name ("Susan", "B", "Jones"), "19590717")) ]) ])
      val () = H.checkString "X.690 Annex A personnel record, as published"
                 (toHex personnelRecord, toHex (encode (record Set)))
      val () = raisesAsn1 "read as the SET it is, the published record is out of DER order"
                 (fn () => asUniversal 17 (decodeAny personnelRecord))
      val () = roundTrip "the record with its SETs in tag order" (record setByTag)
      val () = H.checkInt "both forms have the same size" (136, size (record setByTag))
    in () end

  (* ---- INTEGER conversion against the original digit-by-digit code ---- *)
  fun oracleInt n =
    let
      val zero = B.fromInt 0
      val b256 = B.fromInt 256
      fun digitsLE n =
        if B.compare (n, zero) = EQUAL then []
        else let val (q, r) = B.divMod (n, b256) in valOf (B.toInt r) :: digitsLE q end
      fun pow2 k = B.pow (B.fromInt 2, B.fromInt k)
      val bytes =
        case B.compare (n, zero) of
          EQUAL => [0]
        | GREATER =>
            (case List.rev (digitsLE n) of
               be as (hd :: _) => if hd >= 0x80 then 0 :: be else be
             | [] => [0])
        | LESS =>
            let
              fun findK k =
                if B.compare (n, B.~ (pow2 (8 * k - 1))) <> LESS then k else findK (k + 1)
              val k = findK 1
              val be = List.rev (digitsLE (B.add (pow2 (8 * k), n)))
            in List.tabulate (k - List.length be, fn _ => 0) @ be end
    in "\002" ^ chr (List.length bytes) ^ String.implode (List.map Char.chr bytes) end

  fun integers () =
    let
      val () = H.section "INTEGER boundaries"
      fun p k = B.pow (B.fromInt 2, B.fromInt k)
      val one = B.fromInt 1
      val () = List.app (fn (name, hex, v) => checkEnc name (hex, Int v))
        [ ("2^31-1", "02 04 7F FF FF FF", B.sub (p 31, one))
        , ("2^31", "02 05 00 80 00 00 00", p 31)
        , ("~(2^31)", "02 04 80 00 00 00", B.~ (p 31))
        , ("~(2^31)-1", "02 05 FF 7F FF FF FF", B.sub (B.~ (p 31), one))
        , ("2^63-1", "02 08 7F FF FF FF FF FF FF FF", B.sub (p 63, one))
        , ("2^63", "02 09 00 80 00 00 00 00 00 00 00", p 63)
        , ("~(2^63)", "02 08 80 00 00 00 00 00 00 00", B.~ (p 63))
        , ("~(2^63)-1", "02 09 FF 7F FF FF FF FF FF FF FF", B.sub (B.~ (p 63), one)) ]
      fun agrees n =
        let val e = encode (Int n)
        in e = oracleInt n
           andalso (case decode e of Int m => B.compare (m, n) = EQUAL | _ => false)
        end
      val () = H.checkBool "~1100..1100 agree with the digit-by-digit encoder"
                 (true, List.all (fn i => agrees (B.fromInt (i - 1100)))
                          (List.tabulate (2201, fn i => i)))
      val () = H.checkBool "2^k + d and ~(2^k) + d, k up to 520, d in ~2..2"
                 (true, List.all (fn k =>
                    List.all (fn d => agrees (B.add (p k, B.fromInt d))
                                      andalso agrees (B.add (B.~ (p k), B.fromInt d)))
                             [~2, ~1, 0, 1, 2])
                    (List.tabulate (521, fn k => k)))
      val () = H.checkBool "200 random INTEGERs agree"
                 (true, List.all (fn _ => agrees (genBig ())) (List.tabulate (200, fn i => i)))
    in () end

  (* ---- properties over generated values, and mutations of the fixtures ---- *)
  fun properties () =
    let
      val () = H.section "properties over 400 generated values (depth up to 5)"
      val junk = "\255\000junk"
      val failures = Array.array (8, 0)
      fun note (i, ok) = if ok then () else Array.update (failures, i, Array.sub (failures, i) + 1)
      fun try f = f () handle _ => false
      fun one _ =
        let
          val v = gen 5
          val e = encode v
          val n = String.size e
        in
          note (0, try (fn () => equal (decodeAny e, v)));
          note (1, try (fn () => encode (decodeAny e) = e));
          note (2, try (fn () => size v = n));
          note (3, try (fn () => let val (d, p) = decodePrefix (e ^ junk, 0)
                                 in p = n andalso equal (d, v) end));
          (* the frame is known from the header alone: every prefix says
             either "more" or the right size, and what follows is ignored *)
          note (4, try (fn () => frameLength e = SOME n
                                 andalso frameLength (e ^ junk) = SOME n
                                 andalso frameLength "" = NONE
                                 andalso List.all (fn k =>
                                           case frameLength (String.substring (e, 0, k)) of
                                             NONE => k < 12
                                           | SOME m => m = n)
                                         [1, 2, Int.min (3, n), n div 2, n - 1]));
          note (5, try (fn () => let val t = readTlv (e, 0)
                                 in #stop t = n andalso raw (e, t) = e
                                    andalso equal (decodeTlv (e, t), v) end));
          (* the rendering names every element: it is the same for the
             value and for its decoding, differs from that of the value
             wrapped once more, and the order is that of the encodings *)
          note (6, try (fn () => compare (v, v) = EQUAL
                                 andalso toString v = toString (decodeAny e)
                                 andalso toString (Seq [v]) = "Seq [" ^ toString v ^ "]"
                                 andalso compare (v, Seq [v]) = String.compare (e, encode (Seq [v]))));
          note (7, try (fn () => case decodeResult e of Ok d => equal (d, v) | Err _ => false))
        end
      val () = List.app one (List.tabulate (400, fn i => i))
      val () = List.app (fn (i, name) => H.checkInt (name ^ ": failures") (0, Array.sub (failures, i)))
        [ (0, "decodeAny (encode v) = v"), (1, "encode (decodeAny b) = b")
        , (2, "size v = String.size (encode v)"), (3, "decodePrefix ignores what follows")
        , (4, "frameLength finds the end"), (5, "readTlv, raw and decodeTlv agree")
        , (6, "compare and toString follow the value"), (7, "decodeResult agrees with decodeAny") ]

      val () = H.section "every single-bit change to a fixture"
      (* either the change is rejected with Asn1, or what is accepted
         re-encodes to exactly the changed bytes *)
      fun flip (s, bit) =
        CharVector.mapi (fn (i, c) =>
          if i = bit div 8
          then Char.chr (Word.toInt (Word.xorb (Word.fromInt (Char.ord c),
                                                 Word.<< (0w1, Word.fromInt (bit mod 8)))))
          else c) s
      fun sound m =
        (encode (decodeAny m) = m) handle Asn1 _ => true | _ => false
      fun agree m =
        (case (decodeResult m, decodeAnyOpt m) of
           (Ok a, SOME b) => equal (a, b)
         | (Err _, NONE) => true
         | _ => false) handle _ => false
      (* what the strict decoder accepts, the wide one accepts, as the same
         octets; and the strict one never returns a later constructor *)
      fun oldOnly d =
        case d of
          Seq ds => List.all oldOnly ds
        | Set ds => List.all oldOnly ds
        | Context (_, x) => oldOnly x
        | Bool _ => true | Int _ => true | Bytes _ => true | BitString _ => true
        | BitStringPartial _ => true | Null => true | Oid _ => true | Utf8 _ => true
        | PrintableString _ => true
        | _ => false
      fun contained m =
        case decodeOpt m of
          NONE => true
        | SOME d => oldOnly d andalso encode d = m
                    andalso (case decodeAnyOpt m of SOME w => encode w = m | NONE => false)
      val () = List.app (fn (name, bytes) =>
          let
            val bits = List.tabulate (8 * String.size bytes, fn b => b)
            val bad = List.filter (fn b => let val m = flip (bytes, b)
                                           in not (sound m andalso agree m andalso contained m) end) bits
          in
            H.checkInt (name ^ ": unsound outcomes in " ^ Int.toString (List.length bits)
                        ^ " changes") (0, List.length bad)
          end)
        fixtures
    in () end

  (* ---- regression tests for the review of this round: no Overflow or
     Subscript from bitAt and size; the forms and contents X.690 allows;
     one representation for context tags ---- *)
  fun review () =
    let
      val () = H.section "bitAt and size on very large values"
      (* 2^28 octets: 8 * String.size overflows a 32-bit int *)
      val n = 268435456
      val huge = CharVector.tabulate (n, fn i => if i = n - 1 then #"\254" else #"\255")
      fun bit (d, i) = (if bitAt (d, i) then "1" else "0") handle Asn1 _ => "Asn1" | e => exnName e
      val () = List.app (fn (name, d, i, expected) => H.checkString name (expected, bit (d, i)))
        [ ("bit 0 of 2^28 octets", BitString huge, 0, "1")
        , ("bit 2^31-2 of 2^28 octets", BitString huge, 2147483646, "1")
        , ("bit 2^31-1 of 2^28 octets", BitString huge, 2147483647, "0")
        , ("bit 0 of a partial 2^28 octets", BitStringPartial {unused = 1, bytes = huge}, 0, "1")
        , ("its last used bit", BitStringPartial {unused = 1, bytes = huge}, 2147483646, "1")
        , ("its unused bit", BitStringPartial {unused = 1, bytes = huge}, 2147483647, "0") ]
      val part = Bytes (String.substring (huge, 0, 16777216))          (* 2^24 octets *)
      fun sizeOf d = Int.toString (size d) handle Asn1 m => m | e => exnName e
      fun copies k = Seq (List.tabulate (k, fn _ => part))
      (* each copy is 2^24 + 6 octets; 127 fit under 2^31-1 with the header, 128 do not *)
      val () = H.checkString "size just under 2^31" ("2130707200", sizeOf (copies 127))
      val () = H.checkString "size above 2^31-1 is Asn1 on every compiler"
                 ("size: encoding larger than 2^31-1 octets", sizeOf (copies 128))
      val () = H.checkString "size far above" ("size: encoding larger than 2^31-1 octets",
                 sizeOf (Seq [copies 100, Set [copies 100], Context (0, copies 100)]))
      val () = H.checkString "a Raw node counts too" ("size: encoding larger than 2^31-1 octets",
                 sizeOf (Seq (List.tabulate (9, fn _ =>
                           Raw {class = Private, constructed = false, tag = 40, content = huge}))))
      val () = H.checkString "a fault in the value is reported first"
                 ("OID: needs at least two arcs", sizeOf (Seq [Oid [1], copies 128]))

      val () = H.section "bitAt on a BitStringPartial that encode refuses"
      fun partial (u, b) = BitStringPartial {unused = u, bytes = b}
      val () = List.app (fn (name, d, i) => H.checkString name ("Asn1", bit (d, i)))
        [ ("negative unused count", partial (~8, "\255"), 8)
        , ("negative unused count, bit 0", partial (~8, "\255"), 0)
        , ("unused count 0", partial (0, "\255"), 0), ("unused count 8", partial (8, "\000"), 0)
        , ("unused count 100", partial (100, "\000"), 50)
        , ("padding bits set", partial (3, "\255"), 0), ("empty with unused bits", partial (1, ""), 0) ]
      val () = H.checkBool "those are the values encode refuses" (true,
                 List.all (fn d => outcome (fn () => encode d) = "Asn1")
                   [partial (~8, "\255"), partial (0, "\255"), partial (8, "\000"),
                    partial (3, "\255"), partial (1, "")])
      val () = H.checkString "bits of a valid partial string" ("11111000",
                 String.concat (List.tabulate (8, fn i => bit (partial (3, "\248"), i))))
      val () = H.checkString "two octets, 3 unused" ("0000000100101000",
                 String.concat (List.tabulate (16, fn i => bit (partial (3, "\001\040"), i))))

      val () = H.section "the forms and contents X.690 allows (wide decoder)"
      val () = List.app rejects
        [ ("constructed GraphicString", "39 03 04 01 41"), ("constructed GeneralString", "3B 00")
        , ("constructed ObjectDescriptor", "27 00"), ("constructed VideotexString", "35 00")
        , ("constructed TIME", "2E 00"), ("constructed DATE", "3F 1F 00")
        , ("constructed DURATION", "3F 22 00"), ("constructed RELATIVE-OID-IRI", "3F 24 00")
        , ("constructed REAL", "29 00"), ("constructed REAL with contents", "29 03 09 01 40")
        , ("primitive EXTERNAL", "08 00"), ("primitive EMBEDDED PDV", "0B 00")
        , ("primitive CHARACTER STRING", "1D 00")
        , ("reserved universal tag 15", "0F 00"), ("reserved universal tag 15, constructed", "2F 00")
        , ("reserved universal tag 0, constructed", "20 00")
        , ("constructed BMPString", "3E 02 1E 00") ]
      val () = List.app accepts
        [ ("primitive GraphicString", "19 01 41"), ("primitive GeneralString", "1B 00")
        , ("primitive ObjectDescriptor", "07 01 41"), ("primitive TIME", "0E 01 41")
        , ("primitive DATE", "1F 1F 01 41"), ("constructed EXTERNAL", "28 02 05 00")
        , ("constructed EMBEDDED PDV", "2B 00"), ("constructed CHARACTER STRING", "3D 02 05 00")
        , ("unassigned universal tag 37, primitive", "1F 25 01 41")
        , ("unassigned universal tag 37, constructed", "3F 25 02 05 00") ]
      val () = rejects ("constructed EXTERNAL with a bad element", "28 03 01 01 01")
      (* REAL, X.690 8.5 and 11.3 *)
      val () = List.app accepts
        [ ("REAL plus zero", "09 00"), ("REAL PLUS-INFINITY", "09 01 40")
        , ("REAL MINUS-INFINITY", "09 01 41"), ("REAL NOT-A-NUMBER", "09 01 42")
        , ("REAL minus zero", "09 01 43")
        , ("REAL 1 = 1 * 2^0", "09 03 80 00 01"), ("REAL -5 * 2^-5", "09 03 C0 FB 05")
        , ("REAL two exponent octets", "09 04 81 04 00 03")
        , ("REAL exponent -129", "09 04 81 FF 7F 01")
        , ("REAL three exponent octets", "09 05 82 01 00 00 01")
        , ("REAL four exponent octets", "09 07 83 04 01 00 00 00 FF")
        , ("REAL two mantissa octets", "09 04 80 00 01 01")
        , ("REAL decimal 1.E+0", "09 06 03 31 2E 45 2B 30")
        , ("REAL decimal -15.E-2", "09 08 03 2D 31 35 2E 45 2D 32")
        , ("REAL decimal 25.E3", "09 06 03 32 35 2E 45 33")
        , ("REAL decimal 1.E10", "09 06 03 31 2E 45 31 30") ]
      val () = List.app rejects
        [ ("REAL with an even mantissa (the reviewed case)", "09 03 80 FB 06")
        , ("REAL base 8", "09 03 90 00 01"), ("REAL base 16", "09 03 A0 00 01")
        , ("REAL reserved base", "09 03 B0 00 01"), ("REAL scaling factor 1", "09 03 84 00 01")
        , ("REAL zero mantissa", "09 03 80 00 00"), ("REAL mantissa with a leading zero", "09 04 80 00 00 01")
        , ("REAL no mantissa", "09 02 80 00"), ("REAL only the first octet", "09 01 80")
        , ("REAL non-minimal exponent 00 01", "09 04 81 00 01 01")
        , ("REAL non-minimal exponent FF 80", "09 04 81 FF 80 01")
        , ("REAL non-minimal three-octet exponent", "09 05 82 00 00 80 01")
        , ("REAL long exponent form for 3 octets", "09 06 83 03 01 00 00 01")
        , ("REAL long exponent form of length 0", "09 03 83 00 01")
        , ("REAL long exponent form cut short", "09 01 83")
        , ("REAL long exponent form without mantissa", "09 06 83 04 01 00 00 00")
        , ("REAL special value 44", "09 01 44"), ("REAL special value with more octets", "09 02 40 00")
        , ("REAL decimal NR1", "09 02 01 31"), ("REAL decimal NR2", "09 04 02 31 2E 35")
        , ("REAL first octet 00", "09 02 00 31"), ("REAL decimal form 04", "09 06 04 31 2E 45 2B 30")
        , ("REAL decimal with a leading zero", "09 07 03 30 31 2E 45 2B 30")
        , ("REAL decimal with a trailing zero", "09 07 03 31 30 2E 45 2B 30")
        , ("REAL decimal with a plus sign", "09 07 03 2B 31 2E 45 2B 30")
        , ("REAL decimal with a space", "09 07 03 20 31 2E 45 2B 30")
        , ("REAL decimal without the point", "09 05 03 31 45 2B 30")
        , ("REAL decimal with a fraction", "09 07 03 31 2E 35 45 2B 30")
        , ("REAL decimal with a small e", "09 06 03 31 2E 65 2B 30")
        , ("REAL decimal exponent -0", "09 06 03 31 2E 45 2D 30")
        , ("REAL decimal exponent 0", "09 05 03 31 2E 45 30")
        , ("REAL decimal exponent +1", "09 06 03 31 2E 45 2B 31")
        , ("REAL decimal exponent 01", "09 06 03 31 2E 45 30 31")
        , ("REAL decimal exponent +00", "09 07 03 31 2E 45 2B 30 30")
        , ("REAL decimal without an exponent", "09 04 03 31 2E 45")
        , ("REAL decimal without a mantissa", "09 05 03 2E 45 2B 30")
        , ("REAL decimal, a bare minus", "09 02 03 2D"), ("REAL decimal, only the form octet", "09 01 03")
        , ("REAL decimal with trailing octets", "09 07 03 31 2E 45 2B 30 00") ]
      val () = H.checkString "a bad REAL is reported at its contents" ("NonMinimal@2",
                 case decodeResult (fromHex "09 03 80 FB 06") of
                   Err {kind, offset, ...} => kindToString kind ^ "@" ^ Int.toString offset
                 | Ok _ => "ok")
      val () = rejects ("a bad REAL inside a Raw node", "60 05 09 03 80 FB 06")
      val () = accepts ("a good REAL inside a Raw node", "60 05 09 03 C0 FB 05")
      (* BMPString and UniversalString code units *)
      val () = List.app rejects
        [ ("Bmp lone high surrogate (the reviewed case)", "1E 02 D8 00")
        , ("Bmp lone low surrogate", "1E 02 DF FF"), ("Bmp surrogate pair", "1E 04 D8 3D DE 00")
        , ("Bmp surrogate after a letter", "1E 04 00 41 DC 00")
        , ("UniversalStr beyond U+10FFFF (the reviewed case)", "1C 04 FF FF FF FF")
        , ("UniversalStr U+110000", "1C 04 00 11 00 00"), ("UniversalStr first octet 01", "1C 04 01 00 00 41")
        , ("UniversalStr surrogate U+D800", "1C 04 00 00 D8 00")
        , ("UniversalStr surrogate U+DFFF", "1C 04 00 00 DF FF")
        , ("UniversalStr bad second character", "1C 08 00 00 00 41 00 11 00 00") ]
      val () = List.app accepts
        [ ("Bmp U+D7FF and U+E000", "1E 04 D7 FF E0 00"), ("Bmp U+FFFF", "1E 02 FF FF")
        , ("empty Bmp", "1E 00"), ("UniversalStr U+10FFFF", "1C 04 00 10 FF FF")
        , ("UniversalStr U+D7FF, U+E000", "1C 08 00 00 D7 FF 00 00 E0 00")
        , ("UniversalStr U+1D800 (not a surrogate)", "1C 04 00 01 D8 00"), ("empty UniversalStr", "1C 00") ]
      val () = List.app unencodable
        [ ("Bmp with a surrogate pair", Bmp "\216\061\222\000")
        , ("UniversalStr beyond U+10FFFF", UniversalStr "\000\017\000\000")
        , ("UniversalStr with a surrogate", UniversalStr "\000\000\216\000") ]
      val () = List.app (fn (name, v) => raisesAsn1 ("size of " ^ name) (fn () => size v))
        [("a Bmp with a surrogate", Bmp "\216\000"), ("a bad UniversalStr", UniversalStr "\001\000\000\000")]

      val () = H.section "one representation for context tags in the wide decoder"
      val () = List.app decodesTo
        [ ("[0] with no element", "A0 00",
           "Raw {class = ContextSpecific, constructed = true, tag = 0, content = 0x}")
        , ("[0] with one element", "A0 02 05 00",
           "Raw {class = ContextSpecific, constructed = true, tag = 0, content = 0x0500}")
        , ("[0] with two elements", "A0 04 05 00 05 00",
           "Raw {class = ContextSpecific, constructed = true, tag = 0, content = 0x05000500}")
        , ("[30] with one element", "BE 02 05 00",
           "Raw {class = ContextSpecific, constructed = true, tag = 30, content = 0x0500}")
        , ("[31] with one element", "BF 1F 02 05 00",
           "Raw {class = ContextSpecific, constructed = true, tag = 31, content = 0x0500}")
        , ("nested [1] [0]", "A1 04 A0 02 05 00",
           "Raw {class = ContextSpecific, constructed = true, tag = 1, content = 0xA0020500}") ]
      (* the reviewed case: decode (encode v) is v again *)
      val () = List.app (fn (name, v) => roundTrip name v)
        [ ("[0] IMPLICIT SEQUENCE OF with no element", implicit (ContextSpecific, 0) (Seq []))
        , ("[0] IMPLICIT SEQUENCE OF with one element", implicit (ContextSpecific, 0) (Seq [Null]))
        , ("[0] IMPLICIT SEQUENCE OF with two elements", implicit (ContextSpecific, 0) (Seq [Null, Null]))
        , ("[0] EXPLICIT NULL", explicit (ContextSpecific, 0) Null)
        , ("[0] EXPLICIT [1] EXPLICIT NULL", explicit (ContextSpecific, 0) (explicit (ContextSpecific, 1) Null)) ]
      val () = H.checkBool "implicit of a one-element SEQUENCE and explicit of the element are one value"
                 (true, equal (implicit (ContextSpecific, 0) (Seq [Null]), explicit (ContextSpecific, 0) Null))
      val () = H.checkBool "decodeAny never returns Context: 400 generated values with explicit tags"
                 (true, List.all (fn _ =>
                    let
                      fun noContext d =
                        case d of
                          Context _ => false
                        | Seq ds => List.all noContext ds
                        | Set ds => List.all noContext ds
                        | Raw {constructed = true, ...} => List.all noContext (elements d)
                        | _ => true
                    in noContext (decodeAny (encode (gen 4))) end)
                    (List.tabulate (400, fn i => i)))
      val () = H.checkString "a Context value built by hand decodes to the Raw form of it"
                 ("Seq [Raw {class = ContextSpecific, constructed = true, tag = 3, content = 0x02012A}]",
                  toString (decodeAny (encode (Seq [Context (3, big 42)]))))
      fun listed d = String.concatWith "; " (List.map toString (elements d)) handle Asn1 m => "Asn1 " ^ m
      val () = List.app (fn (name, expected, d) => H.checkString ("elements of " ^ name) (expected, listed d))
        [ ("[0] with no element", "", decodeAny (fromHex "A0 00"))
        , ("[0] with one element", "Null", decodeAny (fromHex "A0 02 05 00"))
        , ("[0] with two elements", "Null; Bool true", decodeAny (fromHex "A0 05 05 00 01 01 FF"))
        , ("a Context from the strict decoder", "Null", decode (fromHex "A0 02 05 00"))
        , ("a SEQUENCE", "Int 1; Int 2", Seq [big 1, big 2]), ("a SET", "Null", Set [Null])
        , ("a constructed APPLICATION tag", "Visible \"Jones\"", decodeAny (fromHex "61 07 1A 05 4A 6F 6E 65 73"))
        , ("a primitive context tag", "Asn1 elements: value is primitive", decodeAny (fromHex "80 01 41"))
        , ("an INTEGER", "Asn1 elements: value is primitive", big 1)
        , ("a hand-made Raw with bad contents", "Asn1 non-minimal INTEGER",
           Raw {class = ContextSpecific, constructed = true, tag = 0, content = "\002\002\000\001"}) ]
      val () = H.checkBool "asUniversal 16 agrees with elements for 0, 1 and 2 elements"
                 (true, List.all (fn hex =>
                    let val d = decodeAny (fromHex hex)
                    in equal (asUniversal 16 d, Seq (elements d)) end)
                    ["A0 00", "A0 02 05 00", "A0 04 05 00 05 00"])
    in () end

  fun run () =
    ( strictness ()
    ; scale ()
    ; linearTime ()
    ; review ()
    ; rawNodes ()
    ; tlvLayer ()
    ; times ()
    ; moreTypes ()
    ; errors ()
    ; inspection ()
    ; oidText ()
    ; published ()
    ; integers ()
    ; properties () )
end
