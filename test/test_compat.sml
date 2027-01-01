(* test_compat.sml

   The strict decoder against the first release of the library.

   [Asn1.decode] and [Asn1.decodeOpt] promise, for every input, the value or
   the [Asn1] message the first release gave, and never a constructor that
   release did not have; [encode], [setOf] and [setByTag] promise unchanged
   results on the values that release could express.  This file checks those
   promises differentially: test/old_reference.sml is the first release,
   [NewAsOld] presents the current library through the old signature, and
   the same generated, mutated and hostile cases are put to both.

   The cases and what is observed for each are in compat_cases.sml.

   Output is plain text and identical across MLton and Poly/ML. *)

(* the current library, seen through the first release's signature *)
structure NewAsOld : OLD_ASN1 =
struct
  datatype der =
      Bool of bool
    | Int of BigInt.int
    | Bytes of string
    | BitString of string
    | BitStringPartial of {unused : int, bytes : string}
    | Null
    | Oid of int list
    | Utf8 of string
    | PrintableString of string
    | Seq of der list
    | Set of der list
    | Context of int * der

  exception Asn1 = Asn1.Asn1
  (* the strict decoder returned something the first release could not *)
  exception NewConstructor

  fun up d =
    case d of
      Bool b => Asn1.Bool b
    | Int n => Asn1.Int n
    | Bytes s => Asn1.Bytes s
    | BitString s => Asn1.BitString s
    | BitStringPartial r => Asn1.BitStringPartial r
    | Null => Asn1.Null
    | Oid arcs => Asn1.Oid arcs
    | Utf8 s => Asn1.Utf8 s
    | PrintableString s => Asn1.PrintableString s
    | Seq ds => Asn1.Seq (List.map up ds)
    | Set ds => Asn1.Set (List.map up ds)
    | Context (n, x) => Asn1.Context (n, up x)

  fun down d =
    case d of
      Asn1.Bool b => Bool b
    | Asn1.Int n => Int n
    | Asn1.Bytes s => Bytes s
    | Asn1.BitString s => BitString s
    | Asn1.BitStringPartial r => BitStringPartial r
    | Asn1.Null => Null
    | Asn1.Oid arcs => Oid arcs
    | Asn1.Utf8 s => Utf8 s
    | Asn1.PrintableString s => PrintableString s
    | Asn1.Seq ds => Seq (List.map down ds)
    | Asn1.Set ds => Set (List.map down ds)
    | Asn1.Context (n, x) => Context (n, down x)
    | _ => raise NewConstructor

  fun encode d = Asn1.encode (up d)
  fun setOf ds = down (Asn1.setOf (List.map up ds))
  fun setByTag ds = down (Asn1.setByTag (List.map up ds))
  fun decode s = down (Asn1.decode s)
  fun decodeOpt s = case Asn1.decodeOpt s of NONE => NONE | SOME d => SOME (down d)
end

structure Asn1CompatTests =
struct
  structure H = Harness
  structure Old = CompatDriver (OldAsn1)
  structure New = CompatDriver (NewAsOld)

  (* put every case to both; returns (cases, differences, accepted, hashes) *)
  fun compareAll scale =
    let
      val count = ref 0 and diffs = ref 0 and accepted = ref 0
      val hOld = ref (0w0 : Word32.word) and hNew = ref (0w0 : Word32.word)
      fun one c =
        let
          val a = Old.outcome c
          val b = New.outcome c
        in
          count := !count + 1;
          hOld := Old.mix (!hOld, a);
          hNew := New.mix (!hNew, b);
          if String.isPrefix "decode=Asn1" b orelse String.isPrefix "Asn1" b
             orelse String.isPrefix "encode=Asn1" b then ()
          else accepted := !accepted + 1;
          if a = b then ()
          else ( diffs := !diffs + 1
               ; if !diffs <= 5
                 then print (String.concat ["  first release: ", a, "\n  now:           ", b, "\n"])
                 else () )
        end
      val () = CompatGen.cases scale one
    in
      {cases = !count, differences = !diffs, accepted = !accepted,
       old = Word32.toString (!hOld), new = Word32.toString (!hNew)}
    end

  fun run () =
    let
      val () = H.section "strict decoder, encode, setOf, setByTag against the first release"
      val {cases, differences, accepted, old, new} = compareAll 1
      val () = H.checkInt ("differences in " ^ Int.toString cases ^ " cases ("
                           ^ Int.toString accepted ^ " without an Asn1 error)") (0, differences)
      val () = H.checkString ("hash of all outcomes is " ^ new) (old, new)
      (* the reviewed cases, by message: refused as the first release
         refused them, though the wide decoder reads them *)
      fun hexBytes h =
        String.implode (List.map (fn t => Char.chr (valOf (StringCvt.scanString (Int.scan StringCvt.HEX) t)))
                                 (String.tokens Char.isSpace h))
      fun strict (name, h, message) =
        let val b = hexBytes h
        in
          H.checkString ("decode refuses " ^ name) (message,
            (ignore (Asn1.decode b); "accepted") handle Asn1.Asn1 m => m);
          H.checkBool ("decodeOpt refuses " ^ name) (true, not (isSome (Asn1.decodeOpt b)));
          H.checkBool ("decodeAny reads " ^ name) (true, isSome (Asn1.decodeAnyOpt b))
        end
      val () = List.app strict
        [ ("a primitive context tag", "80 00", "context tag must be constructed (explicit)")
        , ("an empty context tag", "A0 00", "truncated identifier")
        , ("a context tag around two elements", "A0 04 05 00 05 00",
           "context content is not a single TLV")
        , ("an APPLICATION tag", "40 00", "unsupported tag class")
        , ("a PRIVATE tag", "C1 01 2A", "unsupported tag class")
        , ("a high tag number", "5F 1F 01 00", "high-tag-number form unsupported")
        , ("an IA5String", "16 01 61", "unsupported universal tag")
        , ("an ENUMERATED", "0A 01 00", "unsupported universal tag")
        , ("a UTCTime", "17 0D 30 34 30 34 33 30 31 34 32 35 33 34 5A", "unsupported universal tag")
        , ("AlgorithmIdentifier parameters 80 00",
           "30 0D 06 09 2A 86 48 86 F7 0D 01 01 01 80 00",
           "context tag must be constructed (explicit)")
        , ("a key followed by attributes A0 00", "30 07 02 01 00 04 00 A0 00",
           "truncated identifier")
        , ("a key followed by a public key 81 02 00 01", "30 09 02 01 00 04 00 81 02 00 01",
           "context tag must be constructed (explicit)") ]
      val () = H.checkString "an explicit tag is still Context for decode"
                 ("Context (3, Int 42)", Asn1.toString (Asn1.decode (hexBytes "A3 03 02 01 2A")))
    in () end
end
