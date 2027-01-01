(* compat_cases.sml -- TEST ONLY.

   The cases of the comparison between the strict decoder and the first
   release of the library, and what is observed for each case.

   [CompatGen] lists the cases: generated, mutated and hostile inputs, and
   values in the terms of the first release.  [CompatDriver] turns a case
   into a line of text through the first release's signature (OLD_ASN1, see
   old_reference.sml).  Neither mentions a library by name, so the same code
   runs inside the test suite (test_compat.sml) and in a separate program
   built against the old sources as they are in git.

   Deterministic, and identical across MLton and Poly/ML. *)

(* ---- the cases ---- *)
structure CompatGen =
struct
  structure B = BigInt

  (* a value in the terms of the first release *)
  datatype gval =
      GBool of bool
    | GInt of B.int
    | GBytes of string
    | GBitString of string
    | GBitStringPartial of int * string
    | GNull
    | GOid of int list
    | GUtf8 of string
    | GPrintable of string
    | GSeq of gval list
    | GSet of gval list
    | GContext of int * gval

  datatype case' =
      Input of string               (* decode these bytes *)
    | Value of gval                 (* encode this value *)
    | Mutated of gval * int * int   (* encode, change the bytes (kind, seed), decode *)
    | Sorted of gval list           (* setOf and setByTag *)

  (* a seeded generator (the linear congruential constants are the "quick
     and dirty" pair from Numerical Recipes) *)
  val seed : Word32.word ref = ref 0wx1234ABCD
  fun next () =
    ( seed := Word32.+ (Word32.* (!seed, 0w1664525), 0w1013904223)
    ; Word32.toInt (Word32.>> (!seed, 0w8)) )
  fun below n = next () mod n
  fun chr n = String.str (Char.chr n)
  fun pick xs = List.nth (xs, below (List.length xs))
  fun randBytes n = String.implode (List.tabulate (n, fn _ => Char.chr (below 256)))
  fun repeat (n, f) = if n <= 0 then () else (f (); repeat (n - 1, f))

  (* ---- byte strings built as TLV trees, with faults mixed in ---- *)

  val idOctets =
    (* the types of the first release, several times over *)
    [ 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x0C, 0x13, 0x30, 0x31, 0xA0, 0xA1, 0xA3
    , 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x0C, 0x13, 0x30, 0x31, 0xA0, 0xA2, 0xBE
    , 0x02, 0x04, 0x30, 0x30, 0x31, 0x31, 0xA0, 0x30, 0x31, 0x05, 0x01, 0x06
    (* the wrong form of them *)
    , 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x2C, 0x33, 0x10, 0x11, 0x80, 0x81, 0x9E
    (* what the wide decoder added *)
    , 0x0A, 0x0D, 0x12, 0x14, 0x16, 0x17, 0x18, 0x1A, 0x1C, 0x1E, 0x09, 0x07, 0x08
    , 0x28, 0x2A, 0x36, 0x37, 0x38, 0x0F, 0x2F, 0x00, 0x20, 0x0B, 0x1D, 0x3D
    (* other classes, high tag numbers *)
    , 0x40, 0x41, 0x60, 0x61, 0x7E, 0xC0, 0xC5, 0xE0, 0xE1, 0x1F, 0x3F, 0x5F, 0x7F
    , 0x9F, 0xBF, 0xDF, 0xFF ]

  val utf8Pieces = ["a", "z", "\195\169", "\226\130\172", "\240\159\152\128", "\192\128",
                    "\237\160\128", "\244\144\128\128", "\128", "\255", "\224\128\128", ""]
  val printablePieces = ["A", "z", "0", " ", "'", "?", "=", "@", "*", "_", "\000", "\233", ""]

  fun minimalLen n =
    if n < 128 then chr n
    else if n < 256 then "\129" ^ chr n
    else if n < 65536 then "\130" ^ chr (n div 256) ^ chr (n mod 256)
    else "\131" ^ chr (n div 65536) ^ chr (n div 256 mod 256) ^ chr (n mod 256)

  (* usually the right length, sometimes not *)
  fun someLen n =
    case below 40 of
      0 => minimalLen (n + 1)
    | 1 => minimalLen (if n > 0 then n - 1 else 0)
    | 2 => "\129" ^ chr (n mod 256)
    | 3 => "\130\000" ^ chr (n mod 256)
    | 4 => "\130" ^ chr (n div 256 mod 256) ^ chr (n mod 256)
    | 5 => pick ["\128", "\255", "\132\127\255\255\255", "\132\128\000\000\000",
                 "\136\000\000\000\000\000\000\000\001", "\137\001\000\000\000\000\000\000\000\000",
                 "\131\000\000\001", "\129", "\130\001", "\254", "\132\255\255\255\255",
                 "\129\128", "\129\127", "\133\000\000\000\000\005"]
    | 6 => minimalLen (n + 2 + below 300)
    | _ => minimalLen n

  fun primitiveContents id =
    case (id mod 32, below 6) of
      (_, 0) => randBytes (below 5)
    | (1, _) => pick ["\255", "\000", "\001", "", "\255\255", "\127"]
    | (2, _) => pick ["\000", "\127", "\128", "\255", "\000\128", "\000\127", "\255\127",
                      "\255\128", "", "\001\000", "\000\000\001", "\255\255\255"] ^ randBytes (below 3)
    | (3, _) => chr (pick [0, 0, 0, 1, 4, 7, 8, 255]) ^ randBytes (below 3)
                ^ pick ["", "\000", "\128", "\240", "\255", "\016"]
    | (5, _) => pick ["", "", "", "\000"]
    | (6, _) => pick ["\042", "\085\004\003", "\042\134\072\134\247\013\001\001\011", "",
                      "\128\001", "\042\128\001", "\129", "\042\255", "\136\128\128\128\000",
                      "\135\255\255\255\127", "\143\255\255\255\127", "\120", "\080", "\079",
                      "\042\135\255\255\255\127", "\042\136\128\128\128\000"]
    | (12, _) => String.concat (List.tabulate (below 4, fn _ => pick utf8Pieces))
    | (19, _) => String.concat (List.tabulate (below 5, fn _ => pick printablePieces))
    | _ => randBytes (below 6)

  fun node depth =
    let
      val id = pick idOctets
      val ident = if id mod 32 = 31
                  then chr id ^ pick ["\031", "\030", "\129\000", "\128\031", "\127", "",
                                      "\135\255\255\255\127", "\136\128\128\128\000"]
                  else chr id
      val contents =
        if (id div 32) mod 2 = 1 andalso depth > 0 andalso below 8 <> 0
        then String.concat (List.tabulate (pick [0, 1, 1, 1, 2, 2, 3, 4], fn _ => node (depth - 1)))
        else primitiveContents id
    in String.concat [ident, someLen (String.size contents), contents] end

  (* ---- values of the first release, valid and not ---- *)

  fun bigOf () =
    let
      val two = B.fromInt 2
      val v = case below 4 of
                0 => B.fromInt (below 70000 - 35000)
              | 1 => B.add (B.pow (two, B.fromInt (below 300)), B.fromInt (below 5 - 2))
              | 2 => B.fromBytes (Byte.stringToBytes (randBytes (below 40)))
              | _ => B.pow (two, B.fromInt (8 * below 40 + pick [~1, 0, 1] + 7))
    in if below 2 = 0 then v else B.~ v end

  fun arc () = pick [0, 1, 2, 3, 39, 40, 47, 48, 127, 128, 16383, 16384, 2147483647,
                     2147483567, 2147483568, 2147483607, 2147483608, ~1, 113549, 840]

  fun leaf () =
    case below 14 of
      0 => GBool (below 2 = 0)
    | 1 => GInt (bigOf ())
    | 2 => GBytes (randBytes (pick [0, 1, 5, 126, 127, 128, 129, 255, 256, 300]))
    | 3 => GBitString (randBytes (below 5))
    | 4 => GBitStringPartial (pick [1, 2, 4, 7, 7, 3, 0, 8, ~1],
                              randBytes (below 3) ^ pick ["\128", "\000", "\240", "\255", "\064", ""])
    | 5 => GNull
    | 6 => GOid (List.tabulate (pick [0, 1, 2, 2, 3, 4, 6], fn _ => arc ()))
    | 7 => GOid (pick [0, 1, 2] :: below 40 :: List.tabulate (below 5, fn _ => below 300000))
    | 8 => GUtf8 (String.concat (List.tabulate (below 4, fn _ => pick utf8Pieces)))
    | 9 => GPrintable (String.concat (List.tabulate (below 6, fn _ => pick printablePieces)))
    | 10 => GInt (B.fromInt (below 300 - 150))
    | 11 => GPrintable (String.concat (List.tabulate (below 6, fn _ => pick ["A", "b", "9", " ", "-"])))
    | 12 => GUtf8 (pick ["", "plain", "h\195\169llo", "\226\130\172 100"])
    | _ => GBytes (randBytes (below 8))

  fun value depth =
    if depth = 0 orelse below 3 = 0 then leaf ()
    else
      let fun kids n = List.tabulate (n, fn _ => value (depth - 1))
      in
        case below 4 of
          0 => GSeq (kids (below 5))
        | 1 => GSet (kids (below 4))
        | 2 => GContext (pick [0, 1, 2, 3, 30, 30, 15, 31, ~1, 32], value (depth - 1))
        | _ => GSeq (kids (1 + below 3))
      end

  (* only values the first release could encode, whatever the seed *)
  fun soundLeaf () =
    case below 9 of
      0 => GBool (below 2 = 0)
    | 1 => GInt (bigOf ())
    | 2 => GBytes (randBytes (pick [0, 1, 5, 127, 128, 300]))
    | 3 => GBitString (randBytes (below 5))
    | 4 => GNull
    | 5 => GOid (pick [0, 1] :: below 40 :: List.tabulate (below 5, fn _ => below 300000))
    | 6 => GUtf8 (pick ["", "plain", "h\195\169llo", "\226\130\172 100"])
    | 7 => GPrintable (String.concat (List.tabulate (below 6, fn _ => pick ["A", "b", "9", " ", "-"])))
    | _ => GBitStringPartial (4, randBytes (below 3) ^ "\160")
  fun sound depth =
    if depth = 0 orelse below 3 = 0 then soundLeaf ()
    else
      case below 6 of
        0 => GSeq (List.tabulate (below 5, fn _ => sound (depth - 1)))
      | 1 => GSet (List.tabulate (below 2, fn _ => sound (depth - 1)))
      (* a SET OF in order: one-octet INTEGERs ascending *)
      | 2 => let val start = below 100
             in GSet (List.tabulate (below 5, fn i => GInt (B.fromInt (start + 5 * i)))) end
      (* a SET in tag order *)
      | 3 => GSet (List.filter (fn _ => below 3 <> 0)
                     [GBool true, GInt (B.fromInt (below 1000)), GBytes (randBytes (below 4)),
                      GNull, GUtf8 "x", GSeq [], GContext (0, GNull), GContext (2, soundLeaf ())])
      | 4 => GSeq (List.tabulate (1 + below 3, fn _ => sound (depth - 1)))
      | _ => GContext (below 31, sound (depth - 1))

  (* [mutate (kind, seed) bytes]: a deterministic change to [bytes] *)
  fun mutate (kind, sd) s =
    let
      val n = String.size s
      val r = ref (Word32.fromInt sd)
      fun rnd m = ( r := Word32.+ (Word32.* (!r, 0w1664525), 0w1013904223)
                  ; Word32.toInt (Word32.>> (!r, 0w8)) mod m )
      fun sub (i, k) = String.substring (s, i, k)
    in
      if n = 0 then s
      else
        let val i = rnd n
        in
          case kind mod 10 of
            0 => String.concat [sub (0, i),
                   chr (Word.toInt (Word.xorb (Word.fromInt (Char.ord (String.sub (s, i))),
                                                Word.<< (0w1, Word.fromInt (rnd 8))))),
                   sub (i + 1, n - i - 1)]
          | 1 => String.concat [sub (0, i), chr (rnd 256), sub (i + 1, n - i - 1)]
          | 2 => sub (0, i) ^ sub (i + 1, n - i - 1)
          | 3 => String.concat [sub (0, i), chr (rnd 256), sub (i, n - i)]
          | 4 => sub (0, i)
          | 5 => s ^ String.implode (List.tabulate (1 + rnd 3, fn _ => Char.chr (rnd 256)))
          | 6 => let val k = rnd (n - i) + 1
                 in String.concat [sub (0, i + k), sub (i, k), sub (i + k, n - i - k)] end
          | 7 => String.concat [sub (0, i),
                                List.nth (["\160\000", "\128\000", "\005\000", "\064\000",
                                           "\048\000", "\049\000", "\129\002\000\001"], rnd 7),
                                sub (i, n - i)]
          | 8 => s ^ s
          | _ => s
        end
    end

  (* ---- hostile inputs written by hand ---- *)

  fun wrap (id, levels, inner) =
    let fun go (0, acc) = acc
          | go (k, acc) = go (k - 1, String.concat [chr id, minimalLen (String.size acc), acc])
    in go (levels, inner) end

  fun hostile () =
    let
      val big = CharVector.tabulate (70000, fn i => Char.chr (i mod 251))
      val ints = List.tabulate (12, fn i => "\002\001" ^ chr (i * 7))
    in
      [ "", "\048", "\048\128", "\048\128\000\000", "\004\132\127\255\255\255", "\004\132\128\000\000\000"
      , "\004\136\000\000\000\000\000\000\000\001\065", "\004\255", "\004\254" ^ randBytes 130
      , "\004\137\001\000\000\000\000\000\000\000\000", "\031\031\000", "\191\129\000\002\005\000"
      , "\160\000", "\160\000\005\000", "\160\002\005\000", "\160\004\005\000\005\000"
      , "\160\002\005\000\005\000", "\160\003\005\000\005", "\128\000", "\064\000", "\192\000"
      , "\048\002\004\003\065\066\067", "\048\003\004\003\065\066\067", "\048\002\005\000\005\000"
      , "\048\004\160\000\005\000\005\000", "\048\002\160\000\005\000", "\048\004\160\002\005\000"
      , "\049\006\002\001\002\002\001\001", "\049\006\002\001\001\002\001\002"
      , "\049\006\004\001\001\002\001\002", "\049\006\002\001\002\001\001\255"
      , "\049\005\005\000\002\001\001", "\049\004\005\000\005\000", "\049\006\002\001\001\002\001\001"
      , "\049\008\160\002\005\000\129\002\005\000", "\049\004\161\002\005\000"
      , "\049\008\161\002\005\000\160\002\005\000", "\049\008\160\002\005\000\161\002\005\000"
      , "\049\129\003\005\000\005", "\017\000", "\016\000", "\036\000", "\037\000", "\000\000"
      , "\015\000", "\009\000", "\010\001\000", "\022\001\097", "\023\013\048\052\048\052\051\048\049\052\050\053\051\052\090"
      , "\004\129\128" ^ String.substring (big, 0, 128), "\004\129\127" ^ String.substring (big, 0, 127)
      , "\004\130\001\000" ^ String.substring (big, 0, 256), "\004\130\000\255" ^ String.substring (big, 0, 255)
      , "\004\131\001\000\000" ^ String.substring (big, 0, 65536)
      , "\004\131\000\255\255" ^ String.substring (big, 0, 65535)
      , "\004\130\255\255" ^ String.substring (big, 0, 65535)
      , "\004\130\255\255" ^ String.substring (big, 0, 65534)
      , "\012\130\001\044" ^ String.concat (List.tabulate (100, fn _ => "\226\130\172"))
      , "\002\130\001\000\001" ^ String.substring (big, 0, 255)
      , "\002\130\001\000\128" ^ String.substring (big, 0, 255)
      , "\002\130\001\000\000" ^ String.substring (big, 0, 255)
      , "\002\130\001\000\255" ^ String.substring (big, 0, 255)
      , "\049\036" ^ String.concat ints, "\049\036" ^ String.concat (List.rev ints)
      , "\048\036" ^ String.concat (List.rev ints)
      , wrap (0x30, 3000, ""), wrap (0x30, 3000, "\005\000"), wrap (0x31, 2000, "\005\000")
      , wrap (0xA0, 3000, "\005\000"), wrap (0xA0, 3000, ""), wrap (0x60, 2000, "\005\000")
      , wrap (0x30, 2000, "\005\001"), wrap (0xA3, 2000, "\002\002\000\001")
      , wrap (0x31, 500, "\002\001\002\002\001\001"), wrap (0x30, 500, "\128\000")
      , wrap (0x24, 50, "\004\000"), wrap (0x30, 40, wrap (0xA1, 40, wrap (0x31, 40, "\001\001\255")))
      , wrap (0x30, 1000, "") ^ "\000", String.substring (wrap (0x30, 1000, "\005\000"), 0, 2500)
      , wrap (0x30, 1, wrap (0x30, 300, "") ^ "\005") ]
    end

  (* all the cases, [scale] times the random ones; [f] sees each in turn.
     The seed is reset, so every call lists the same cases. *)
  fun cases scale (f : case' -> unit) =
    let
      val () = seed := 0wx1234ABCD
      fun byte i = chr i
    in
      f (Input "");
      List.app (fn i => f (Input (byte i))) (List.tabulate (256, fn i => i));
      (* every two-octet string *)
      List.app (fn i => List.app (fn j => f (Input (byte i ^ byte j)))
                          (List.tabulate (256, fn j => j)))
               (List.tabulate (256, fn i => i));
      List.app (f o Input) (hostile ());
      repeat (4000 * scale, fn () => f (Input (randBytes 3)));
      repeat (2000 * scale, fn () => f (Input (randBytes (4 + below 6))));
      (* three octets with a plausible identifier and length *)
      repeat (3000 * scale, fn () =>
        f (Input (String.concat [chr (pick idOctets), chr (below 4), randBytes (below 4)])));
      repeat (12000 * scale, fn () => f (Input (node (below 5))));
      repeat (3000 * scale, fn () => f (Value (value (below 5))));
      repeat (9000 * scale, fn () =>
        let val v = sound (1 + below 4)
            val k = below 10
        in f (Mutated (v, k, next ())) end);
      repeat (1000 * scale, fn () => f (Mutated (value (below 4), below 10, next ())));
      repeat (1000 * scale, fn () =>
        f (Sorted (List.tabulate (below 7, fn _ =>
                     if below 6 = 0 then value 2 else sound (below 3)))));
      (* INTEGERs around the powers of two *)
      List.app (fn k =>
          List.app (fn d =>
              let val p = B.add (B.pow (B.fromInt 2, B.fromInt k), B.fromInt d)
              in f (Value (GInt p)); f (Value (GInt (B.~ p))) end)
            [~1, 0, 1])
        (List.tabulate (110, fn i => if i < 100 then i else 8 * (12 * i - 1100) - 1))
    end
end

(* ---- what is observed for a case, through the first release's signature ---- *)
functor CompatDriver (A : OLD_ASN1) =
struct
  structure G = CompatGen
  structure B = BigInt

  fun hex s =
    CharVector.tabulate (2 * String.size s, fn i =>
      let val n = Char.ord (String.sub (s, i div 2))
      in String.sub ("0123456789abcdef", if i mod 2 = 0 then n div 16 else n mod 16) end)

  fun conv g =
    case g of
      G.GBool b => A.Bool b
    | G.GInt n => A.Int n
    | G.GBytes s => A.Bytes s
    | G.GBitString s => A.BitString s
    | G.GBitStringPartial (u, s) => A.BitStringPartial {unused = u, bytes = s}
    | G.GNull => A.Null
    | G.GOid arcs => A.Oid arcs
    | G.GUtf8 s => A.Utf8 s
    | G.GPrintable s => A.PrintableString s
    | G.GSeq ds => A.Seq (List.map conv ds)
    | G.GSet ds => A.Set (List.map conv ds)
    | G.GContext (n, d) => A.Context (n, conv d)

  fun show (d, acc) =
    case d of
      A.Bool b => (if b then "T" else "F") :: acc
    | A.Int n =>
        (* sign and magnitude octets: [B.toString] is slow on long values *)
        if B.compare (n, B.fromInt 0) = LESS
        then hex (Byte.bytesToString (B.toBytes (B.~ n))) :: "I-" :: acc
        else hex (Byte.bytesToString (B.toBytes n)) :: "I" :: acc
    | A.Bytes s => hex s :: "B" :: acc
    | A.BitString s => hex s :: "S" :: acc
    | A.BitStringPartial {unused, bytes} => hex bytes :: "/" :: Int.toString unused :: "P" :: acc
    | A.Null => "N" :: acc
    | A.Oid arcs => String.concatWith "." (List.map Int.toString arcs) :: "O" :: acc
    | A.Utf8 s => hex s :: "U" :: acc
    | A.PrintableString s => hex s :: "R" :: acc
    | A.Seq ds => ")" :: List.foldl (fn (x, a) => "," :: show (x, a)) ("Q(" :: acc) ds
    | A.Set ds => ")" :: List.foldl (fn (x, a) => "," :: show (x, a)) ("E(" :: acc) ds
    | A.Context (n, x) => ")" :: show (x, "(" :: Int.toString n :: "C" :: acc)

  fun render d = String.concat (List.rev (show (d, [])))

  (* the result of [f ()], or the exception it raised *)
  fun observe (f : unit -> string) =
    f () handle A.Asn1 m => "Asn1: " ^ m | e => "exception " ^ General.exnName e

  fun decoding s =
    String.concat
      [ "decode=", observe (fn () => render (A.decode s))
      , " decodeOpt=", observe (fn () => case A.decodeOpt s of
                                          NONE => "NONE" | SOME d => "SOME " ^ render d)
      , " again=", observe (fn () => hex (A.encode (A.decode s))) ]

  fun outcome c =
    case c of
      G.Input s => decoding s
    | G.Value g =>
        let val e = observe (fn () => hex (A.encode (conv g)))
        in "encode=" ^ e ^ " "
           ^ observe (fn () => decoding (A.encode (conv g)))
        end
    | G.Mutated (g, kind, sd) =>
        observe (fn () => decoding (G.mutate (kind, sd) (A.encode (conv g))))
    | G.Sorted gs =>
        let val ds = List.map conv gs
        in String.concat
             [ "setOf=", observe (fn () => render (A.setOf ds))
             , " setByTag=", observe (fn () => render (A.setByTag ds))
             , " encoded=", observe (fn () => hex (A.encode (A.setOf ds))) ]
        end

  (* FNV-1a over the outcomes, to compare whole runs *)
  fun mix (h, s) =
    CharVector.foldl (fn (ch, h) =>
        Word32.* (Word32.xorb (h, Word32.fromInt (Char.ord ch)), 0wx01000193))
      (Word32.xorb (h, 0wx9E3779B9)) s
end
