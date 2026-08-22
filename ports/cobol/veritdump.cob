       >>SOURCE FORMAT FREE
       IDENTIFICATION DIVISION.
       PROGRAM-ID. VERITDUMP.
      *> Veritate COBOL port: read a Veritate message and render dump_json,
      *> byte-exact with the other five implementations; re-encode it; and read
      *> a `.verit` FILE (VRTF) — many records plus the schemas to read them.
      *>
      *> Usage: veritdump <file> <byte-length> [mode] [arg]
      *>   (none)              dump_json of a message
      *>   id | genid          the 128-bit schema id (from the envelope / rebuilt)
      *>   reencode <out>      rebuild the message byte-for-byte
      *>   shatest             SHA-256 self-test
      *>   fileinfo            a .verit file: "<records> <generation> <next_id>"
      *>   filerec <i>         record i as "<id><TAB><schema-hex><TAB><json>"
      *>
      *> The file reader shares this program's schema decoder and dump machinery:
      *> a record is copied to the front of MSG and its schema — taken from the
      *> file's own VRSB section rather than from an inline region — is placed
      *> after it, then ENV-SCHEMA-P is pointed at it. Everything downstream is
      *> the code the message path already uses.
       DATA DIVISION.
       WORKING-STORAGE SECTION.
       01 WS-FNAME       PIC X(256).
       01 WS-LEN-TXT     PIC X(16).
       01 WS-MODE        PIC X(8).
       01 WS-ARGC        USAGE BINARY-LONG.
       01 MSG            PIC X(200000).
       01 MSG-LEN        USAGE BINARY-DOUBLE.
       01 WS-HANDLE      PIC X(4) USAGE COMP-X.
       01 WS-OFFSET      PIC X(8) USAGE COMP-X VALUE 0.
       01 WS-COUNT       PIC X(4) USAGE COMP-X.
       01 WS-FLAGS       PIC X USAGE COMP-X VALUE 0.
       01 WS-RC          USAGE BINARY-LONG.

      *> --- cursor + scratch for byte reads ---
       01 P              USAGE BINARY-DOUBLE.
       01 R-U8           USAGE BINARY-LONG.
       01 R-U16          USAGE BINARY-LONG.
       01 R-U32          USAGE BINARY-DOUBLE.
       01 R-U64          USAGE BINARY-DOUBLE.
       01 R-I64          USAGE BINARY-DOUBLE.
       01 B0             USAGE BINARY-LONG.
       01 B1             USAGE BINARY-LONG.
       01 B2             USAGE BINARY-LONG.
       01 B3             USAGE BINARY-LONG.
       01 B4             USAGE BINARY-LONG.
       01 B5             USAGE BINARY-LONG.
       01 B6             USAGE BINARY-LONG.
       01 B7             USAGE BINARY-LONG.
       01 I              USAGE BINARY-LONG.
      *> Bounds guard for every dereference of a wire offset. Wire
      *> Specification 5 requires a typed error, not a silent read: this buffer
      *> is far larger than any message, so without the check an out-of-bounds
      *> offset would quietly read zero-fill and render wrong data instead of
      *> being refused.
       01 BND-N          USAGE BINARY-DOUBLE.
      *> Last valid byte in MSG, inclusive. For a message this is its length.
      *> The file reader places a record at the front and its schema after it,
      *> so it narrows this to the record while walking the value arena and
      *> widens it to the schema while decoding that — an offset forged inside
      *> a record must not be able to reach into the schema bytes.
       01 BND-END        USAGE BINARY-DOUBLE.

      *> f32/f64 reinterpretation (x86 little-endian == wire order)
       01 FBUF.
          05 FBYTES      PIC X(8).
       01 FVAL8 REDEFINES FBUF USAGE COMP-2.
       01 FBUF4.
          05 FBYTES4     PIC X(4).
       01 FVAL4 REDEFINES FBUF4 USAGE COMP-1.
       01 DVAL           USAGE COMP-2.

      *> --- .verit file (VRTF) ---
      *> The file image. Read whole, like a message: this port targets datasets
      *> a batch job can hold, not multi-gigabyte archives.
       01 VF             PIC X(200000).
       01 VF-LEN         USAGE BINARY-DOUBLE.
       01 VF-REC-IDX     USAGE BINARY-DOUBLE VALUE 0.
       01 WS-IDX-TXT     PIC X(16).
       01 VQ             USAGE BINARY-DOUBLE.
       01 VR-U32         USAGE BINARY-DOUBLE.
       01 VR-U64         USAGE BINARY-DOUBLE.
      *> Footer (spec 7). 64 bytes, the last of a commit.
       01 VFT-GEN        USAGE BINARY-DOUBLE.
       01 VFT-IDXOFF     USAGE BINARY-DOUBLE.
       01 VFT-SCHOFF     USAGE BINARY-DOUBLE.
       01 VFT-SCHLEN     USAGE BINARY-DOUBLE.
       01 VFT-CNT        USAGE BINARY-DOUBLE.
       01 VFT-FLEN       USAGE BINARY-DOUBLE.
       01 VFT-NEXTID     USAGE BINARY-DOUBLE.
       01 VF-FOOT-P      USAGE BINARY-DOUBLE.
       01 VF-OK          USAGE BINARY-LONG.
      *> Schema section: one entry per schema the file carries.
       01 VS-CT          USAGE BINARY-LONG VALUE 0.
       01 VS-TAB.
          05 VS-ENT OCCURS 64 TIMES.
             10 VS-OFF   USAGE BINARY-DOUBLE.
             10 VS-LEN   USAGE BINARY-DOUBLE.
             10 VS-ID    PIC X(16).
      *> One index entry, read on demand (they are a fixed stride apart, so no
      *> table is needed and a hostile record_count cannot size an allocation).
       01 VE-ID          USAGE BINARY-DOUBLE.
       01 VE-OFF         USAGE BINARY-DOUBLE.
       01 VE-LEN         USAGE BINARY-DOUBLE.
       01 VE-SID         PIC X(16).
       01 VE-PREV-ID     USAGE BINARY-DOUBLE.
       01 VF-I           USAGE BINARY-DOUBLE.
       01 VF-J           USAGE BINARY-LONG.
       01 VF-FOUND       USAGE BINARY-LONG.
       01 VF-SCHP        USAGE BINARY-DOUBLE.
      *> CRC-32 (IEEE, reflected poly 0xEDB88320) — the footer's commit check.
       01 CRC-V          USAGE BINARY-DOUBLE.
       01 CRC-P          USAGE BINARY-DOUBLE.
       01 CRC-N          USAGE BINARY-DOUBLE.
       01 CRC-I          USAGE BINARY-DOUBLE.
       01 CRC-K          USAGE BINARY-LONG.
       01 CRC-LOW        USAGE BINARY-DOUBLE.
       01 VNUM-ED        PIC Z(18)9.
       01 VOUT-LINE      PIC X(65000).
       01 VOUT-LEN       USAGE BINARY-DOUBLE.
       01 VTAB           PIC X VALUE X"09".

      *> --- envelope ---
       01 ENV-FLAGS      USAGE BINARY-LONG.
       01 ENV-ROOT-OFF   USAGE BINARY-DOUBLE.
       01 ENV-SCHEMA-LEN USAGE BINARY-DOUBLE.
       01 ENV-SCHEMA-P   USAGE BINARY-DOUBLE.
       01 SCHEMA-ID-HEX  PIC X(32).
      *> schema id re-derived from the decoded tables (canonical re-encode +
      *> SHA-256), compared against the envelope id to reject a tampered or
      *> non-canonical inline schema on the read path.
       01 GENID-HEX      PIC X(32).
       01 GID-LEN        USAGE BINARY-DOUBLE VALUE 0.

      *> --- decoded schema tables ---
       01 SCH-TYPE-CT    USAGE BINARY-LONG.
       01 SCH-ROOT       USAGE BINARY-LONG.
       01 TYPES.
          05 TY OCCURS 256.
             10 TY-KIND    PIC 9.         *> 0 struct, 1 enum
             10 TY-MODE    PIC 9.         *> 0 sparse, 2 dense, 3 packed
             10 TY-NAME    PIC X(64).
             10 TY-NAME-LN USAGE BINARY-LONG.
             10 TY-FCT     USAGE BINARY-LONG.
             10 TY-F0      USAGE BINARY-LONG.
             10 TY-VCT     USAGE BINARY-LONG.
             10 TY-V0      USAGE BINARY-LONG.
             10 TY-BMBYTES USAGE BINARY-LONG.
             10 TY-SIZE    USAGE BINARY-LONG.
             10 TY-ALIGN   USAGE BINARY-LONG.
       01 FIELD-CT       USAGE BINARY-LONG.
       01 FIELDS.
          05 FL OCCURS 4096.
             10 F-ID      USAGE BINARY-LONG.
             10 F-NAME    PIC X(64).
             10 F-NAME-LN USAGE BINARY-LONG.
             10 F-CODE    USAGE BINARY-LONG.   *> root wire type code
             10 F-INDEX   USAGE BINARY-LONG.   *> struct/enum type index
             10 F-TE      USAGE BINARY-LONG.   *> root TypeExpr node index
             10 F-SLOT    USAGE BINARY-LONG.
             10 F-PBYTE   USAGE BINARY-LONG.
             10 F-PMASK   USAGE BINARY-LONG.
             10 F-SIZE    USAGE BINARY-LONG.
             10 F-ALIGN   USAGE BINARY-LONG.
             10 F-HAS-DEF USAGE BINARY-LONG.
             10 F-DEF-VAL USAGE BINARY-DOUBLE.
             10 F-DEF-BYTES PIC X(8).
       01 VAR-CT         USAGE BINARY-LONG.
       01 EVARS.
          05 EV OCCURS 2048.
             10 EV-VALUE  USAGE BINARY-DOUBLE.
             10 EV-NAME   PIC X(64).
             10 EV-NAME-LN USAGE BINARY-LONG.

      *> --- TypeExpr node tree (recursive types: list/map/union) ---
       01 TE-CT          USAGE BINARY-LONG.
       01 TETAB.
          05 TE OCCURS 8192.
             10 TE-CODE   USAGE BINARY-LONG.
             10 TE-IDX    USAGE BINARY-LONG.   *> struct/enum type index
             10 TE-C1     USAGE BINARY-LONG.   *> list elem / map key
             10 TE-C2     USAGE BINARY-LONG.   *> map value
             10 TE-V0     USAGE BINARY-LONG.   *> union first variant slot
             10 TE-VCT    USAGE BINARY-LONG.   *> union variant count
       01 UV-CT           USAGE BINARY-LONG.
       01 UVTAB.
          05 UV-NODE OCCURS 8192 USAGE BINARY-LONG.
      *> parse stack for the prefix-encoded TypeExpr
       01 PSP            USAGE BINARY-LONG.
       01 PSTAB.
          05 PS OCCURS 256.
             10 PS-PARENT  USAGE BINARY-LONG.
             10 PS-KIND    USAGE BINARY-LONG.  *> 1 list, 2 map, 3 union
             10 PS-REMAIN  USAGE BINARY-LONG.
             10 PS-UVBASE  USAGE BINARY-LONG.
             10 PS-UVFILLED USAGE BINARY-LONG.
       01 CURNODE        USAGE BINARY-LONG.
       01 TE-ROOT        USAGE BINARY-LONG.
       01 PT-ROOT-SET    USAGE BINARY-LONG.
       01 KK             USAGE BINARY-LONG.
       01 UVI            USAGE BINARY-LONG.

      *> --- output ---
       01 OUT            PIC X(200000).
       01 OUT-LEN        USAGE BINARY-DOUBLE VALUE 0.
       01 HEXCH          PIC X(16) VALUE "0123456789abcdef".
       01 INT-ED         PIC -(19)9.
       01 FLT-ED         PIC -(20)9.9(15).
       01 NSTR           PIC X(48).
       01 NLEN           USAGE BINARY-LONG.

      *> layout working
       01 CURPOS         USAGE BINARY-LONG.
       01 MAXAL          USAGE BINARY-LONG.
       01 FA             USAGE BINARY-LONG.
       01 FB             USAGE BINARY-LONG.
       01 TMP            USAGE BINARY-LONG.
       01 TMP1           USAGE BINARY-LONG.
       01 SWAPPED        USAGE BINARY-LONG.
       01 ORDER-TAB.
          05 ORD-F OCCURS 4096 USAGE BINARY-LONG.
       01 EIDX           USAGE BINARY-LONG.
       01 VLO            USAGE BINARY-LONG.
       01 VHI            USAGE BINARY-LONG.
       01 VJ             USAGE BINARY-LONG.

      *> heap/blob scratch
       01 HEAP-OFF       USAGE BINARY-DOUBLE.
       01 BLOB-LEN       USAGE BINARY-DOUBLE.
       01 K              USAGE BINARY-DOUBLE.

      *> --- render stack machine ---
       01 RSP            USAGE BINARY-LONG.
       01 RSTAB.
          05 RS OCCURS 512.
             10 RF-KIND   USAGE BINARY-LONG.  *> 1 struct 2 list 3 map 4 union
             10 RF-STAGE  USAGE BINARY-LONG.
             10 RF-TI     USAGE BINARY-LONG.  *> struct type index (1-based)
             10 RF-TE     USAGE BINARY-LONG.  *> composite TypeExpr node
             10 RF-BASE   USAGE BINARY-DOUBLE.
             10 RF-N      USAGE BINARY-LONG.
             10 RF-IX     USAGE BINARY-LONG.
             10 RF-FIRST  USAGE BINARY-LONG.
             10 RF-STRIDE USAGE BINARY-LONG.
             10 RF-INLINE USAGE BINARY-LONG.
             10 RF-STI    USAGE BINARY-LONG.
             10 RF-ELEMTE USAGE BINARY-LONG.
             10 RF-KSLOT  USAGE BINARY-LONG.
             10 RF-VSLOT  USAGE BINARY-LONG.
             10 RF-KTE    USAGE BINARY-LONG.
             10 RF-VTE    USAGE BINARY-LONG.
             10 RF-TAG    USAGE BINARY-DOUBLE.
             10 RF-BM     USAGE BINARY-DOUBLE.

      *> render working
       01 PK-DSTART      USAGE BINARY-LONG.
       01 PK-PSZ         USAGE BINARY-LONG.
       01 PK-OFF         USAGE BINARY-LONG.
       01 PK-Q           USAGE BINARY-LONG.
       01 PK-PRES        USAGE BINARY-LONG.
       01 PK-QFA         USAGE BINARY-LONG.
       01 PK-QSZ         USAGE BINARY-LONG.
       01 VAL-TE         USAGE BINARY-LONG.
       01 VAL-SLOT       USAGE BINARY-DOUBLE.
       01 VCODE          USAGE BINARY-LONG.
       01 ISZ            USAGE BINARY-LONG.
       01 EN-TI          USAGE BINARY-LONG.
       01 SUBBASE        USAGE BINARY-DOUBLE.
       01 LOFF           USAGE BINARY-DOUBLE.
       01 MOFF           USAGE BINARY-DOUBLE.
       01 UOFF           USAGE BINARY-DOUBLE.
       01 RPTI           USAGE BINARY-LONG.
      *> element / slot metrics
       01 VM-TE          USAGE BINARY-LONG.
       01 VM-STRIDE      USAGE BINARY-LONG.
       01 VM-ALIGN       USAGE BINARY-LONG.
       01 VM-INLINE      USAGE BINARY-LONG.
       01 VM-STI         USAGE BINARY-LONG.
       01 VMC            USAGE BINARY-LONG.
       01 SM-TE          USAGE BINARY-LONG.
       01 SM-SIZE        USAGE BINARY-LONG.
       01 SM-ALIGN       USAGE BINARY-LONG.
       01 SMC            USAGE BINARY-LONG.
      *> struct step
       01 STI            USAGE BINARY-LONG.
       01 CAND           USAGE BINARY-LONG.
       01 FOUND          USAGE BINARY-LONG.
       01 NFC            USAGE BINARY-LONG.
       01 HASANY         USAGE BINARY-LONG.
       01 USEDEF         USAGE BINARY-LONG.
       01 ISPRES         USAGE BINARY-LONG.
       01 TMPM           USAGE BINARY-LONG.
      *> list step
       01 ELTE           USAGE BINARY-LONG.
       01 LBASE          USAGE BINARY-DOUBLE.
       01 ESLOT          USAGE BINARY-DOUBLE.
      *> map step
       01 MBASE          USAGE BINARY-DOUBLE.
       01 KTE            USAGE BINARY-LONG.
       01 VTE            USAGE BINARY-LONG.
       01 KTE2           USAGE BINARY-LONG.
       01 KSZ            USAGE BINARY-LONG.
       01 KAL            USAGE BINARY-LONG.
       01 VSZ            USAGE BINARY-LONG.
       01 VALN           USAGE BINARY-LONG.
       01 SLOT-K         USAGE BINARY-LONG.
       01 SLOT-V         USAGE BINARY-LONG.
       01 CURX           USAGE BINARY-LONG.
       01 ENTALIGN       USAGE BINARY-LONG.
       01 ENTSIZE        USAGE BINARY-LONG.
       01 EBASE2         USAGE BINARY-DOUBLE.
       01 KSLOTADDR      USAGE BINARY-DOUBLE.
       01 VSLOTADDR      USAGE BINARY-DOUBLE.
      *> union step
       01 UBASE          USAGE BINARY-DOUBLE.
       01 VARTE          USAGE BINARY-LONG.
       01 POFF           USAGE BINARY-LONG.
       01 PSLOT          USAGE BINARY-DOUBLE.
      *> defaults
       01 SCHEND         USAGE BINARY-DOUBLE.
       01 DEF-CT         USAGE BINARY-LONG.
       01 DJ             USAGE BINARY-LONG.
       01 DTI            USAGE BINARY-LONG.
       01 DFID           USAGE BINARY-LONG.
       01 DTI1           USAGE BINARY-LONG.
       01 FLO            USAGE BINARY-LONG.
       01 FHI            USAGE BINARY-LONG.
       01 DFOUND         USAGE BINARY-LONG.
       01 FJ             USAGE BINARY-LONG.
       01 DFA            USAGE BINARY-LONG.
       01 DSZ            USAGE BINARY-LONG.

      *> ===== encoder (transcode: MSG -> WBUF, fresh offsets) =====
       01 WBUF           PIC X(200000).
       01 WLEN           USAGE BINARY-DOUBLE.
       01 WS-OUTNAME     PIC X(256).
       01 OH-HANDLE      PIC X(4) USAGE COMP-X.
       01 OH-OFFSET      PIC X(8) USAGE COMP-X VALUE 0.
       01 OH-COUNT       PIC X(4) USAGE COMP-X.
       01 OH-FLAGS       PIC X USAGE COMP-X VALUE 0.
       01 JSP            USAGE BINARY-LONG.
       01 JSTAB.
          05 JOBS OCCURS 8192.
             10 JT-TE    USAGE BINARY-LONG.
             10 JT-SRC   USAGE BINARY-DOUBLE.
             10 JT-PATCH USAGE BINARY-DOUBLE.
       01 PJ-TE          USAGE BINARY-LONG.
       01 PJ-SRC         USAGE BINARY-DOUBLE.
       01 PJ-PATCH       USAGE BINARY-DOUBLE.
       01 E-CTE          USAGE BINARY-LONG.
       01 E-TI           USAGE BINARY-LONG.
       01 E-SRC          USAGE BINARY-DOUBLE.
       01 E-PATCH        USAGE BINARY-DOUBLE.
       01 E-OFF          USAGE BINARY-DOUBLE.
       01 E-POS          USAGE BINARY-LONG.
       01 E-FA           USAGE BINARY-LONG.
       01 E-CODE         USAGE BINARY-LONG.
       01 E-SCAL         USAGE BINARY-LONG.
       01 E-KSCAL        USAGE BINARY-LONG.
       01 E-VSCAL        USAGE BINARY-LONG.
       01 E-CHILD        USAGE BINARY-DOUBLE.
       01 E-SLOTW        USAGE BINARY-DOUBLE.
       01 E-COUNT        USAGE BINARY-LONG.
       01 E-LEN          USAGE BINARY-LONG.
       01 E-STRIDE       USAGE BINARY-LONG.
       01 E-EALIGN       USAGE BINARY-LONG.
       01 E-EBASE        USAGE BINARY-DOUBLE.
       01 E-SRCEB        USAGE BINARY-DOUBLE.
       01 E-INLINE       USAGE BINARY-LONG.
       01 E-STI          USAGE BINARY-LONG.
       01 E-ELTE         USAGE BINARY-LONG.
       01 E-I            USAGE BINARY-LONG.
       01 E-TAG          USAGE BINARY-DOUBLE.
       01 E-VARTE        USAGE BINARY-LONG.
       01 E-POFF         USAGE BINARY-LONG.
       01 E-PALIGN       USAGE BINARY-LONG.
       01 E-BALIGN       USAGE BINARY-LONG.
       01 E-BSIZE        USAGE BINARY-LONG.
       01 E-BM           USAGE BINARY-DOUBLE.
       01 E-DSTART       USAGE BINARY-LONG.
       01 E-Q            USAGE BINARY-LONG.
       01 E-QSZ          USAGE BINARY-LONG.
       01 E-PSZ          USAGE BINARY-LONG.
       01 E-QFA          USAGE BINARY-LONG.
       01 E-FOFF         USAGE BINARY-LONG.
       01 E-PRESENT      USAGE BINARY-LONG.
       01 E-PRESENT2     USAGE BINARY-LONG.
       01 E-KTE          USAGE BINARY-LONG.
       01 E-VTE          USAGE BINARY-LONG.
       01 E-KSZ          USAGE BINARY-LONG.
       01 E-KAL          USAGE BINARY-LONG.
       01 E-VSZ          USAGE BINARY-LONG.
       01 E-VAL          USAGE BINARY-LONG.
       01 E-KSLOT        USAGE BINARY-LONG.
       01 E-VSLOT        USAGE BINARY-LONG.
       01 E-ENTSZ        USAGE BINARY-LONG.
       01 E-ENTAL        USAGE BINARY-LONG.
       01 E-CURX         USAGE BINARY-LONG.
       01 E-EB2S         USAGE BINARY-DOUBLE.
       01 E-EB2W         USAGE BINARY-DOUBLE.
       01 W-V            USAGE BINARY-DOUBLE.
       01 W-B0           USAGE BINARY-LONG.
       01 PAT-AT         USAGE BINARY-DOUBLE.
       01 PAT-VAL        USAGE BINARY-DOUBLE.
       01 CP-SRC         USAGE BINARY-DOUBLE.
       01 CP-DST         USAGE BINARY-DOUBLE.
       01 CP-N           USAGE BINARY-LONG.

      *> ===== SHA-256 (FIPS 180-4) for the 128-bit schema id =====
       01 SH-K-HEX.
          05 FILLER PIC X(128) VALUE
             "428a2f9871374491b5c0fbcfe9b5dba53956c25b59f111f1923f82a4ab1c5ed5d807aa9812835b01243185be550c7dc372be5d7480deb1fe9bdc06a7c19bf174".
          05 FILLER PIC X(128) VALUE
             "e49b69c1efbe47860fc19dc6240ca1cc2de92c6f4a7484aa5cb0a9dc76f988da983e5152a831c66db00327c8bf597fc7c6e00bf3d5a7914706ca635114292967".
          05 FILLER PIC X(128) VALUE
             "27b70a852e1b21384d2c6dfc53380d13650a7354766a0abb81c2c92e92722c85a2bfe8a1a81a664bc24b8b70c76c51a3d192e819d6990624f40e3585106aa070".
          05 FILLER PIC X(128) VALUE
             "19a4c1161e376c082748774c34b0bcb5391c0cb34ed8aa4a5b9cca4f682e6ff3748f82ee78a5636f84c878148cc7020890befffaa4506cebbef9a3f7c67178f2".
       01 SH-K-HEXR REDEFINES SH-K-HEX PIC X(512).
       01 SH-H0-HEX  PIC X(64) VALUE
          "6a09e667bb67ae853c6ef372a54ff53a510e527f9b05688c1f83d9ab5be0cd19".
       01 SH-KV-TAB.
          05 SH-KV OCCURS 64 USAGE BINARY-DOUBLE.
       01 SH-H0-TAB.
          05 SH-H0V OCCURS 8 USAGE BINARY-DOUBLE.
       01 SH-H-TAB.
          05 SH-H OCCURS 8 USAGE BINARY-DOUBLE.
       01 SH-W-TAB.
          05 SH-W OCCURS 64 USAGE BINARY-DOUBLE.
       01 SHABUF       PIC X(9000).
       01 SHA-DIGEST   PIC X(32).
       01 SHA-MSGLEN   USAGE BINARY-DOUBLE.
       01 SHA-PLEN     USAGE BINARY-DOUBLE.
       01 SHA-BITS     USAGE BINARY-DOUBLE.
       01 SHA-T        USAGE BINARY-DOUBLE.
       01 SHA-B        USAGE BINARY-LONG.
       01 SHA-POS      USAGE BINARY-DOUBLE.
       01 SHA-P0       USAGE BINARY-DOUBLE.
       01 SHA-NBLK     USAGE BINARY-LONG.
       01 SHA-BLK      USAGE BINARY-LONG.
       01 SHA-BASE     USAGE BINARY-LONG.
       01 SHA-I        USAGE BINARY-LONG.
       01 SHA-IDX      USAGE BINARY-LONG.
       01 SHA-IDX1     USAGE BINARY-LONG.
       01 SHA-IDX2     USAGE BINARY-LONG.
       01 SHA-INITED   USAGE BINARY-LONG VALUE 0.
       01 AA           USAGE BINARY-DOUBLE.
       01 BB           USAGE BINARY-DOUBLE.
       01 CC           USAGE BINARY-DOUBLE.
       01 DD           USAGE BINARY-DOUBLE.
       01 EE           USAGE BINARY-DOUBLE.
       01 FFV          USAGE BINARY-DOUBLE.
       01 GG           USAGE BINARY-DOUBLE.
       01 HHV          USAGE BINARY-DOUBLE.
       01 SS0          USAGE BINARY-DOUBLE.
       01 SS1          USAGE BINARY-DOUBLE.
       01 CHV          USAGE BINARY-DOUBLE.
       01 MAJV         USAGE BINARY-DOUBLE.
       01 T1V          USAGE BINARY-DOUBLE.
       01 T2V          USAGE BINARY-DOUBLE.
       01 T3V          USAGE BINARY-DOUBLE.
       01 TT1          USAGE BINARY-DOUBLE.
       01 TT2          USAGE BINARY-DOUBLE.
       01 NOTV         USAGE BINARY-DOUBLE.
       01 CH1          USAGE BINARY-DOUBLE.
       01 CH2          USAGE BINARY-DOUBLE.
       01 M1           USAGE BINARY-DOUBLE.
       01 M2           USAGE BINARY-DOUBLE.
       01 M3           USAGE BINARY-DOUBLE.
       01 XA           USAGE BINARY-DOUBLE.
       01 XB           USAGE BINARY-DOUBLE.
       01 XR           USAGE BINARY-DOUBLE.
       01 XBIT         USAGE BINARY-DOUBLE.
       01 XTA          USAGE BINARY-DOUBLE.
       01 XTB          USAGE BINARY-DOUBLE.
       01 XBA          USAGE BINARY-LONG.
       01 XBB          USAGE BINARY-LONG.
       01 XK           USAGE BINARY-LONG.
       01 ROT-X        USAGE BINARY-DOUBLE.
       01 ROT-N        USAGE BINARY-LONG.
       01 ROT-R        USAGE BINARY-DOUBLE.
       01 ROT-HI       USAGE BINARY-DOUBLE.
       01 ROT-LO       USAGE BINARY-DOUBLE.
       01 SHR-X        USAGE BINARY-DOUBLE.
       01 SHR-N        USAGE BINARY-LONG.
       01 SHR-R        USAGE BINARY-DOUBLE.
       01 HX8          PIC X(8).
       01 HXVAL        USAGE BINARY-DOUBLE.
       01 HXI          USAGE BINARY-LONG.
       01 HXJ          USAGE BINARY-LONG.
       01 HXC          PIC X.
       01 HXN          USAGE BINARY-LONG.
      *> canonical schema re-encoder scratch
       01 CE-I         USAGE BINARY-LONG.
       01 CE-J         USAGE BINARY-LONG.
       01 CE-FA        USAGE BINARY-LONG.
       01 CE-EV        USAGE BINARY-LONG.
       01 CE-DEFCT     USAGE BINARY-LONG.
       01 APV          USAGE BINARY-DOUBLE.
       01 APB          USAGE BINARY-LONG.
       01 SCH-W-START  USAGE BINARY-DOUBLE.
       01 SCHLEN       USAGE BINARY-DOUBLE.
       01 SER-ROOT     USAGE BINARY-LONG.
       01 SER-K        USAGE BINARY-LONG.
       01 SER-UV       USAGE BINARY-LONG.
       01 SSP          USAGE BINARY-LONG.
       01 SSTAB.
          05 SSTK OCCURS 512 USAGE BINARY-LONG.
       01 SN           USAGE BINARY-LONG.

       PROCEDURE DIVISION.
       MAIN.
           DISPLAY 1 UPON ARGUMENT-NUMBER
           ACCEPT WS-FNAME FROM ARGUMENT-VALUE
           DISPLAY 2 UPON ARGUMENT-NUMBER
           ACCEPT WS-LEN-TXT FROM ARGUMENT-VALUE
           MOVE FUNCTION NUMVAL(WS-LEN-TXT) TO MSG-LEN
           MOVE SPACES TO WS-MODE
           ACCEPT WS-ARGC FROM ARGUMENT-NUMBER
           IF WS-ARGC >= 3
              DISPLAY 3 UPON ARGUMENT-NUMBER
              ACCEPT WS-MODE FROM ARGUMENT-VALUE
           END-IF
           IF WS-MODE = "shatest"
              PERFORM SHA-SELFTEST
              STOP RUN
           END-IF
           IF WS-MODE = "fileinfo" OR WS-MODE = "filerec"
              IF WS-MODE = "filerec"
                 DISPLAY 4 UPON ARGUMENT-NUMBER
                 ACCEPT WS-IDX-TXT FROM ARGUMENT-VALUE
                 MOVE FUNCTION NUMVAL(WS-IDX-TXT) TO VF-REC-IDX
              END-IF
              PERFORM VF-MAIN
              STOP RUN
           END-IF
           IF WS-MODE = "reencode"
              DISPLAY 4 UPON ARGUMENT-NUMBER
              ACCEPT WS-OUTNAME FROM ARGUMENT-VALUE
           END-IF
           PERFORM READ-FILE
           MOVE MSG-LEN TO BND-END
           PERFORM PARSE-ENVELOPE
           IF WS-MODE = "id"
              DISPLAY SCHEMA-ID-HEX
              STOP RUN
           END-IF
           PERFORM DECODE-SCHEMA
           IF WS-MODE = "genid"
              PERFORM GEN-SCHEMA-ID
              STOP RUN
           END-IF
           PERFORM COMPUTE-LAYOUTS
           IF WS-MODE = "reencode"
              PERFORM ENCODE-ROOT
              PERFORM WRITE-OUT
              STOP RUN
           END-IF
           PERFORM CHECK-SCHEMA-ID
           PERFORM DUMP-ROOT
           DISPLAY OUT(1:OUT-LEN)
           STOP RUN.

       READ-FILE.
           CALL "CBL_OPEN_FILE" USING WS-FNAME, X"01", X"00", X"00",
              WS-HANDLE RETURNING WS-RC
           IF WS-RC NOT = 0 DISPLAY "cannot open" STOP RUN END-IF
           MOVE MSG-LEN TO WS-COUNT
           MOVE 0 TO WS-OFFSET
           CALL "CBL_READ_FILE" USING WS-HANDLE, WS-OFFSET, WS-COUNT,
              WS-FLAGS, MSG RETURNING WS-RC
           CALL "CBL_CLOSE_FILE" USING WS-HANDLE.

      *> ---- byte readers (P is 1-based cursor into MSG) ----
      *> Every primitive read passes through CHK-BOUNDS first, so a forged
      *> offset is refused wherever it is followed.
       CHK-BOUNDS.
           IF P < 1 OR P + BND-N - 1 > BND-END
              DISPLAY "veritdump: offset out of bounds" UPON SYSERR
              MOVE 3 TO RETURN-CODE
              STOP RUN
           END-IF.

       RD-U8.
           MOVE 1 TO BND-N PERFORM CHK-BOUNDS
           COMPUTE R-U8 = FUNCTION ORD(MSG(P:1)) - 1
           ADD 1 TO P.
       RD-U16.
           MOVE 2 TO BND-N PERFORM CHK-BOUNDS
           COMPUTE B0 = FUNCTION ORD(MSG(P:1)) - 1
           COMPUTE B1 = FUNCTION ORD(MSG(P + 1:1)) - 1
           COMPUTE R-U16 = B0 + B1 * 256
           ADD 2 TO P.
       RD-U32.
           MOVE 4 TO BND-N PERFORM CHK-BOUNDS
           COMPUTE B0 = FUNCTION ORD(MSG(P:1)) - 1
           COMPUTE B1 = FUNCTION ORD(MSG(P + 1:1)) - 1
           COMPUTE B2 = FUNCTION ORD(MSG(P + 2:1)) - 1
           COMPUTE B3 = FUNCTION ORD(MSG(P + 3:1)) - 1
           COMPUTE R-U32 = B0 + B1 * 256 + B2 * 65536 + B3 * 16777216
           ADD 4 TO P.
       RD-U64-8.
           MOVE 8 TO BND-N PERFORM CHK-BOUNDS
           COMPUTE B0 = FUNCTION ORD(MSG(P:1)) - 1
           COMPUTE B1 = FUNCTION ORD(MSG(P + 1:1)) - 1
           COMPUTE B2 = FUNCTION ORD(MSG(P + 2:1)) - 1
           COMPUTE B3 = FUNCTION ORD(MSG(P + 3:1)) - 1
           COMPUTE B4 = FUNCTION ORD(MSG(P + 4:1)) - 1
           COMPUTE B5 = FUNCTION ORD(MSG(P + 5:1)) - 1
           COMPUTE B6 = FUNCTION ORD(MSG(P + 6:1)) - 1
           COMPUTE B7 = FUNCTION ORD(MSG(P + 7:1)) - 1
           COMPUTE R-U64 = B0 + B1 * 256 + B2 * 65536 + B3 * 16777216
              + B4 * 4294967296 + B5 * 1099511627776
              + B6 * 281474976710656 + B7 * 72057594037927936
           ADD 8 TO P.

      *> ---- envelope ----
       PARSE-ENVELOPE.
      *> Wire Specification 1.1: reject a buffer that is not a Veritate message,
      *> and reject a version digit this build does not implement — distinctly,
      *> so a vN message can never be silently misread as vM.
           IF MSG(1:3) NOT = "VRT"
              DISPLAY "veritdump: bad magic" UPON SYSERR
              MOVE 3 TO RETURN-CODE
              STOP RUN
           END-IF
           IF MSG(4:1) NOT = "2"
              DISPLAY "veritdump: unsupported wire version" UPON SYSERR
              MOVE 3 TO RETURN-CODE
              STOP RUN
           END-IF
      *> Wire Specification 1.3: an undefined flag bit or a nonzero reserved
      *> field means the header is not one this version wrote, so it is refused
      *> rather than interpreted.
           MOVE 5 TO P
           PERFORM RD-U16
           MOVE R-U16 TO ENV-FLAGS
           IF ENV-FLAGS > 1
              DISPLAY "veritdump: malformed header: unknown flag bit set"
                 UPON SYSERR
              MOVE 3 TO RETURN-CODE
              STOP RUN
           END-IF
           MOVE 7 TO P
           PERFORM RD-U16
           IF R-U16 NOT = 0
              DISPLAY "veritdump: malformed header: reserved field is not zero"
                 UPON SYSERR
              MOVE 3 TO RETURN-CODE
              STOP RUN
           END-IF
           MOVE 1 TO I
           PERFORM 16 TIMES
              COMPUTE B0 = FUNCTION ORD(MSG(9 + 16 - I:1)) - 1
              COMPUTE B1 = FUNCTION MOD(B0, 16)
              COMPUTE B2 = (B0 - B1) / 16
              MOVE HEXCH(B2 + 1:1) TO SCHEMA-ID-HEX(I * 2 - 1:1)
              MOVE HEXCH(B1 + 1:1) TO SCHEMA-ID-HEX(I * 2:1)
              ADD 1 TO I
           END-PERFORM
           MOVE 25 TO P
           PERFORM RD-U32
           MOVE R-U32 TO ENV-ROOT-OFF
           MOVE 29 TO P
           PERFORM RD-U32
           MOVE R-U32 TO ENV-SCHEMA-LEN
           MOVE 33 TO ENV-SCHEMA-P.

      *> Reject a schema/message that would overflow a fixed table, rather than
      *> writing out of bounds (a hostile inline schema — e.g. a long chain of
      *> distinct structs — otherwise corrupts memory / aborts). Mirrors the
      *> depth/size limits the other implementations enforce.
       BAD-CAP.
           DISPLAY "veritdump: schema exceeds a capacity limit" UPON SYSERR
           MOVE 3 TO RETURN-CODE
           STOP RUN.

      *> ---- schema decode (VSC1) ----
       DECODE-SCHEMA.
           COMPUTE P = ENV-SCHEMA-P + 4    *> skip VSC1 magic
           PERFORM RD-U16
           MOVE R-U16 TO SCH-TYPE-CT
           IF SCH-TYPE-CT > 256 PERFORM BAD-CAP END-IF
           MOVE 0 TO FIELD-CT
           MOVE 0 TO VAR-CT
           MOVE 0 TO TE-CT
           MOVE 0 TO UV-CT
           PERFORM VARYING I FROM 1 BY 1 UNTIL I > SCH-TYPE-CT
              PERFORM DECODE-ONE-TYPE
           END-PERFORM
           PERFORM RD-U16
           MOVE R-U16 TO SCH-ROOT
           PERFORM DECODE-DEFAULTS.

       DECODE-ONE-TYPE.
           PERFORM RD-U8
           EVALUATE R-U8
              WHEN 0 MOVE 0 TO TY-KIND(I) MOVE 0 TO TY-MODE(I)
              WHEN 2 MOVE 0 TO TY-KIND(I) MOVE 2 TO TY-MODE(I)
              WHEN 3 MOVE 0 TO TY-KIND(I) MOVE 3 TO TY-MODE(I)
              WHEN OTHER MOVE 1 TO TY-KIND(I)
           END-EVALUATE
           PERFORM RD-NAME-INTO-TY
           IF TY-KIND(I) = 0
              PERFORM RD-U16
              MOVE R-U16 TO TY-FCT(I)
              COMPUTE TY-F0(I) = FIELD-CT + 1
              PERFORM VARYING TMP FROM 1 BY 1 UNTIL TMP > TY-FCT(I)
                 PERFORM DECODE-ONE-FIELD
              END-PERFORM
           ELSE
              PERFORM RD-U16
              MOVE R-U16 TO TY-VCT(I)
              COMPUTE TY-V0(I) = VAR-CT + 1
              PERFORM VARYING TMP FROM 1 BY 1 UNTIL TMP > TY-VCT(I)
                 PERFORM DECODE-ONE-VARIANT
              END-PERFORM
           END-IF.

       RD-NAME-INTO-TY.
           PERFORM RD-U16
           MOVE R-U16 TO TY-NAME-LN(I)
           MOVE SPACES TO TY-NAME(I)
           IF TY-NAME-LN(I) > 0
              MOVE MSG(P:TY-NAME-LN(I)) TO TY-NAME(I)
              ADD TY-NAME-LN(I) TO P
           END-IF.

       DECODE-ONE-FIELD.
           ADD 1 TO FIELD-CT
           IF FIELD-CT > 4096 PERFORM BAD-CAP END-IF
           PERFORM RD-U16
           MOVE R-U16 TO F-ID(FIELD-CT)
           PERFORM RD-U16
           MOVE R-U16 TO F-NAME-LN(FIELD-CT)
           MOVE SPACES TO F-NAME(FIELD-CT)
           IF F-NAME-LN(FIELD-CT) > 0
              MOVE MSG(P:F-NAME-LN(FIELD-CT)) TO F-NAME(FIELD-CT)
              ADD F-NAME-LN(FIELD-CT) TO P
           END-IF
           MOVE 0 TO F-HAS-DEF(FIELD-CT)
           PERFORM PARSE-TE
           MOVE TE-ROOT TO F-TE(FIELD-CT)
           MOVE TE-CODE(TE-ROOT) TO F-CODE(FIELD-CT)
           MOVE TE-IDX(TE-ROOT) TO F-INDEX(FIELD-CT)
           PERFORM SET-FIELD-SIZE-ALIGN.

       SET-FIELD-SIZE-ALIGN.
           EVALUATE F-CODE(FIELD-CT)
              WHEN 1 WHEN 2 WHEN 6
                 MOVE 1 TO F-SIZE(FIELD-CT) MOVE 1 TO F-ALIGN(FIELD-CT)
              WHEN 3 WHEN 7
                 MOVE 2 TO F-SIZE(FIELD-CT) MOVE 2 TO F-ALIGN(FIELD-CT)
              WHEN 4 WHEN 8 WHEN 10 WHEN 33
                 MOVE 4 TO F-SIZE(FIELD-CT) MOVE 4 TO F-ALIGN(FIELD-CT)
              WHEN 5 WHEN 9 WHEN 11
                 MOVE 8 TO F-SIZE(FIELD-CT) MOVE 8 TO F-ALIGN(FIELD-CT)
              WHEN OTHER
                 MOVE 4 TO F-SIZE(FIELD-CT) MOVE 4 TO F-ALIGN(FIELD-CT)
           END-EVALUATE.

       DECODE-ONE-VARIANT.
           ADD 1 TO VAR-CT
           IF VAR-CT > 2048 PERFORM BAD-CAP END-IF
           PERFORM RD-U32
           MOVE R-U32 TO EV-VALUE(VAR-CT)
           PERFORM RD-U16
           MOVE R-U16 TO EV-NAME-LN(VAR-CT)
           MOVE SPACES TO EV-NAME(VAR-CT)
           IF EV-NAME-LN(VAR-CT) > 0
              MOVE MSG(P:EV-NAME-LN(VAR-CT)) TO EV-NAME(VAR-CT)
              ADD EV-NAME-LN(VAR-CT) TO P
           END-IF.

      *> ---- TypeExpr prefix parse into TE tree (iterative) ----
       PARSE-TE.
           MOVE 0 TO PSP
           MOVE 0 TO PT-ROOT-SET
           PERFORM PARSE-STEP UNTIL PSP = 0 AND PT-ROOT-SET = 1.

       PARSE-STEP.
           ADD 1 TO TE-CT
           IF TE-CT > 8192 PERFORM BAD-CAP END-IF
           IF PSP > 250 PERFORM BAD-CAP END-IF
           MOVE TE-CT TO CURNODE
           MOVE 0 TO TE-IDX(CURNODE)
           MOVE 0 TO TE-C1(CURNODE)
           MOVE 0 TO TE-C2(CURNODE)
           MOVE 0 TO TE-V0(CURNODE)
           MOVE 0 TO TE-VCT(CURNODE)
           PERFORM RD-U8
           MOVE R-U8 TO TE-CODE(CURNODE)
           EVALUATE R-U8
              WHEN 32 PERFORM RD-U16 MOVE R-U16 TO TE-IDX(CURNODE)
              WHEN 33 PERFORM RD-U16 MOVE R-U16 TO TE-IDX(CURNODE)
              WHEN OTHER CONTINUE
           END-EVALUATE
           IF PSP = 0
              MOVE CURNODE TO TE-ROOT
              MOVE 1 TO PT-ROOT-SET
           ELSE
              PERFORM ATTACH-CURNODE
           END-IF
           EVALUATE TE-CODE(CURNODE)
              WHEN 34
                 ADD 1 TO PSP
                 MOVE CURNODE TO PS-PARENT(PSP)
                 MOVE 1 TO PS-KIND(PSP)
                 MOVE 1 TO PS-REMAIN(PSP)
              WHEN 35
                 ADD 1 TO PSP
                 MOVE CURNODE TO PS-PARENT(PSP)
                 MOVE 2 TO PS-KIND(PSP)
                 MOVE 2 TO PS-REMAIN(PSP)
              WHEN 36
                 PERFORM RD-U16
                 MOVE R-U16 TO TE-VCT(CURNODE)
                 COMPUTE TE-V0(CURNODE) = UV-CT + 1
                 ADD TE-VCT(CURNODE) TO UV-CT
                 IF UV-CT > 8192 PERFORM BAD-CAP END-IF
                 ADD 1 TO PSP
                 MOVE CURNODE TO PS-PARENT(PSP)
                 MOVE 3 TO PS-KIND(PSP)
                 MOVE TE-VCT(CURNODE) TO PS-REMAIN(PSP)
                 MOVE TE-V0(CURNODE) TO PS-UVBASE(PSP)
                 MOVE 0 TO PS-UVFILLED(PSP)
              WHEN OTHER CONTINUE
           END-EVALUATE.

       ATTACH-CURNODE.
           MOVE PS-KIND(PSP) TO KK
           MOVE PS-PARENT(PSP) TO FA
           EVALUATE KK
              WHEN 1
                 MOVE CURNODE TO TE-C1(FA)
                 MOVE 0 TO PS-REMAIN(PSP)
              WHEN 2
                 IF PS-REMAIN(PSP) = 2
                    MOVE CURNODE TO TE-C1(FA)
                 ELSE
                    MOVE CURNODE TO TE-C2(FA)
                 END-IF
                 SUBTRACT 1 FROM PS-REMAIN(PSP)
              WHEN 3
                 COMPUTE UVI = PS-UVBASE(PSP) + PS-UVFILLED(PSP)
                 MOVE CURNODE TO UV-NODE(UVI)
                 ADD 1 TO PS-UVFILLED(PSP)
                 SUBTRACT 1 FROM PS-REMAIN(PSP)
           END-EVALUATE
           PERFORM UNTIL PSP = 0 OR PS-REMAIN(PSP) > 0
              SUBTRACT 1 FROM PSP
           END-PERFORM.

      *> ---- defaults section (scalar defaults, appended after root) ----
       DECODE-DEFAULTS.
           COMPUTE SCHEND = ENV-SCHEMA-P + ENV-SCHEMA-LEN
           IF P < SCHEND
              PERFORM RD-U16
              MOVE R-U16 TO DEF-CT
      *> a present-but-empty defaults section is non-canonical (the encoder
      *> omits it entirely when there are no defaults)
              IF DEF-CT = 0
                 DISPLAY "veritdump: empty defaults section" UPON SYSERR
                 MOVE 3 TO RETURN-CODE
                 STOP RUN
              END-IF
              PERFORM VARYING DJ FROM 1 BY 1 UNTIL DJ > DEF-CT
                 PERFORM RD-U16
                 MOVE R-U16 TO DTI
                 PERFORM RD-U16
                 MOVE R-U16 TO DFID
                 COMPUTE DTI1 = DTI + 1
                 MOVE TY-F0(DTI1) TO FLO
                 COMPUTE FHI = TY-F0(DTI1) + TY-FCT(DTI1) - 1
                 MOVE 0 TO DFOUND
                 MOVE FLO TO DFA
                 PERFORM VARYING FJ FROM FLO BY 1
                    UNTIL FJ > FHI OR DFOUND = 1
                    IF F-ID(FJ) = DFID
                       MOVE FJ TO DFA MOVE 1 TO DFOUND
                    END-IF
                 END-PERFORM
                 MOVE F-SIZE(DFA) TO DSZ
                 MOVE SPACES TO F-DEF-BYTES(DFA)
                 MOVE MSG(P:DSZ) TO F-DEF-BYTES(DFA)
                 PERFORM READ-UINT-DSZ
                 MOVE R-U64 TO F-DEF-VAL(DFA)
                 MOVE 1 TO F-HAS-DEF(DFA)
              END-PERFORM
           END-IF.

       READ-UINT-DSZ.
           EVALUATE DSZ
              WHEN 1 PERFORM RD-U8 MOVE R-U8 TO R-U64
              WHEN 2 PERFORM RD-U16 MOVE R-U16 TO R-U64
              WHEN 4 PERFORM RD-U32 MOVE R-U32 TO R-U64
              WHEN 8 PERFORM RD-U64-8
           END-EVALUATE.

      *> ---- fixed sparse/dense layout for every struct type ----
       COMPUTE-LAYOUTS.
           PERFORM VARYING I FROM 1 BY 1 UNTIL I > SCH-TYPE-CT
              IF TY-KIND(I) = 0
                 PERFORM COMPUTE-ONE-LAYOUT
              END-IF
           END-PERFORM.

       COMPUTE-ONE-LAYOUT.
           IF TY-MODE(I) = 2
              MOVE 0 TO TY-BMBYTES(I)
           ELSE
              COMPUTE TY-BMBYTES(I) = (TY-FCT(I) + 7) / 8
           END-IF
           PERFORM VARYING TMP FROM 1 BY 1 UNTIL TMP > TY-FCT(I)
              COMPUTE ORD-F(TMP) = TY-F0(I) + TMP - 1
           END-PERFORM
           MOVE 1 TO SWAPPED
           PERFORM UNTIL SWAPPED = 0
              MOVE 0 TO SWAPPED
              PERFORM VARYING TMP FROM 1 BY 1
                 UNTIL TMP >= TY-FCT(I)
                 COMPUTE TMP1 = TMP + 1
                 MOVE ORD-F(TMP) TO FA
                 MOVE ORD-F(TMP1) TO FB
                 IF (F-ALIGN(FB) > F-ALIGN(FA)) OR
                    (F-ALIGN(FB) = F-ALIGN(FA) AND F-ID(FB) < F-ID(FA))
                    MOVE FB TO ORD-F(TMP)
                    MOVE FA TO ORD-F(TMP1)
                    MOVE 1 TO SWAPPED
                 END-IF
              END-PERFORM
           END-PERFORM
           MOVE TY-BMBYTES(I) TO CURPOS
           MOVE 1 TO MAXAL
           PERFORM VARYING TMP FROM 1 BY 1 UNTIL TMP > TY-FCT(I)
              MOVE ORD-F(TMP) TO FA
              IF F-ALIGN(FA) > MAXAL MOVE F-ALIGN(FA) TO MAXAL END-IF
              PERFORM ALIGN-CURPOS
              MOVE CURPOS TO F-SLOT(FA)
              ADD F-SIZE(FA) TO CURPOS
           END-PERFORM
           PERFORM VARYING TMP FROM 1 BY 1 UNTIL TMP > TY-FCT(I)
              COMPUTE FA = TY-F0(I) + TMP - 1
              IF TY-MODE(I) = 2
                 MOVE 0 TO F-PBYTE(FA) MOVE 0 TO F-PMASK(FA)
              ELSE
                 COMPUTE F-PBYTE(FA) = FUNCTION INTEGER((TMP - 1) / 8)
                 COMPUTE VJ = FUNCTION REM(TMP - 1, 8)
                 MOVE 1 TO F-PMASK(FA)
                 PERFORM VJ TIMES
                    COMPUTE F-PMASK(FA) = F-PMASK(FA) * 2
                 END-PERFORM
              END-IF
           END-PERFORM
           MOVE MAXAL TO TY-ALIGN(I)
           PERFORM ALIGN-CURPOS-SIZE
           MOVE CURPOS TO TY-SIZE(I).

       ALIGN-CURPOS.
           COMPUTE CURPOS =
              FUNCTION INTEGER((CURPOS + F-ALIGN(FA) - 1) / F-ALIGN(FA))
              * F-ALIGN(FA).
       ALIGN-CURPOS-SIZE.
           COMPUTE CURPOS =
              FUNCTION INTEGER((CURPOS + MAXAL - 1) / MAXAL) * MAXAL.

      *> ================= render stack machine =================
       DUMP-ROOT.
           MOVE 0 TO RSP
           ADD 1 TO RSP
           MOVE 1 TO RF-KIND(RSP)
           MOVE 0 TO RF-STAGE(RSP)
           COMPUTE RF-TI(RSP) = SCH-ROOT + 1
           MOVE ENV-ROOT-OFF TO RF-BASE(RSP)
           PERFORM ENGINE-STEP UNTIL RSP = 0.

       ENGINE-STEP.
      *> each step pushes at most one frame; keep a margin under RS OCCURS 512
           IF RSP > 500 PERFORM BAD-CAP END-IF
           EVALUATE RF-KIND(RSP)
              WHEN 1 PERFORM DO-STRUCT
              WHEN 2 PERFORM DO-LIST
              WHEN 3 PERFORM DO-MAP
              WHEN 4 PERFORM DO-UNION
           END-EVALUATE.

       DO-STRUCT.
           IF RF-STAGE(RSP) = 0
              PERFORM OUT-LBRACE
              MOVE 0 TO RF-IX(RSP)
              MOVE 1 TO RF-FIRST(RSP)
              MOVE 1 TO RF-STAGE(RSP)
              IF TY-MODE(RF-TI(RSP)) = 3
                 PERFORM READ-STRUCT-BM
              END-IF
           ELSE
              MOVE RF-TI(RSP) TO STI
              MOVE RF-IX(RSP) TO CAND
              MOVE 0 TO FOUND
              MOVE TY-FCT(STI) TO NFC
              PERFORM UNTIL FOUND = 1 OR CAND >= NFC
                 ADD 1 TO CAND
                 COMPUTE FA = TY-F0(STI) + CAND - 1
                 PERFORM CHECK-PRESENCE-DEF
                 IF HASANY = 1 MOVE 1 TO FOUND END-IF
              END-PERFORM
              MOVE CAND TO RF-IX(RSP)
              IF FOUND = 0
                 PERFORM OUT-RBRACE
                 SUBTRACT 1 FROM RSP
              ELSE
                 IF RF-FIRST(RSP) = 0 PERFORM OUT-COMMA END-IF
                 MOVE 0 TO RF-FIRST(RSP)
                 PERFORM OUT-FIELD-NAME
                 PERFORM OUT-COLON
                 IF USEDEF = 1
                    PERFORM RENDER-DEFAULT
                 ELSE
                    MOVE F-TE(FA) TO VAL-TE
                    IF TY-MODE(STI) = 3
                       PERFORM PACKED-VAL-SLOT
                    ELSE
                       COMPUTE VAL-SLOT = RF-BASE(RSP) + F-SLOT(FA) + 1
                    END-IF
                    PERFORM RENDER-VALUE
                 END-IF
              END-IF
           END-IF.

      *> ---- packed layout: per-message popcount field offset ----
       READ-STRUCT-BM.
           MOVE 0 TO RF-BM(RSP)
           PERFORM VARYING TMP FROM TY-BMBYTES(RF-TI(RSP)) BY -1
              UNTIL TMP < 1
              COMPUTE P = RF-BASE(RSP) + TMP
              COMPUTE B0 = FUNCTION ORD(MSG(P:1)) - 1
              COMPUTE RF-BM(RSP) = RF-BM(RSP) * 256 + B0
           END-PERFORM.

      *> offset of the present field at 1-based position CAND (field FA) in the
      *> packed block, from the message bitmap RF-BM: data_start + bytes used by
      *> present fields in larger size classes + present same-class earlier ones.
       PACKED-VAL-SLOT.
           COMPUTE PK-DSTART = FUNCTION INTEGER(
              (TY-BMBYTES(STI) + TY-ALIGN(STI) - 1) / TY-ALIGN(STI))
              * TY-ALIGN(STI)
           MOVE F-SIZE(FA) TO PK-PSZ
           MOVE PK-DSTART TO PK-OFF
           PERFORM VARYING PK-Q FROM 1 BY 1 UNTIL PK-Q > TY-FCT(STI)
              IF PK-Q NOT = CAND
                 COMPUTE TMPM = PK-Q - 1
                 COMPUTE PK-PRES = FUNCTION MOD(
                    FUNCTION INTEGER(RF-BM(RSP) / (2 ** TMPM)), 2)
                 IF PK-PRES = 1
                    COMPUTE PK-QFA = TY-F0(STI) + PK-Q - 1
                    MOVE F-SIZE(PK-QFA) TO PK-QSZ
                    IF PK-QSZ > PK-PSZ
                       ADD PK-QSZ TO PK-OFF
                    ELSE
                       IF PK-QSZ = PK-PSZ AND PK-Q < CAND
                          ADD PK-QSZ TO PK-OFF
                       END-IF
                    END-IF
                 END-IF
              END-IF
           END-PERFORM
           COMPUTE VAL-SLOT = RF-BASE(RSP) + PK-OFF + 1.

       CHECK-PRESENCE-DEF.
           IF F-PMASK(FA) = 0
              MOVE 1 TO ISPRES
           ELSE
              COMPUTE P = RF-BASE(RSP) + F-PBYTE(FA) + 1
              PERFORM RD-U8
              COMPUTE TMPM =
                 FUNCTION MOD(FUNCTION INTEGER(R-U8 / F-PMASK(FA)), 2)
              IF TMPM = 1 MOVE 1 TO ISPRES ELSE MOVE 0 TO ISPRES END-IF
           END-IF
           IF ISPRES = 1
              MOVE 1 TO HASANY
              MOVE 0 TO USEDEF
           ELSE
              IF F-HAS-DEF(FA) = 1
                 MOVE 1 TO HASANY
                 MOVE 1 TO USEDEF
              ELSE
                 MOVE 0 TO HASANY
                 MOVE 0 TO USEDEF
              END-IF
           END-IF.

       DO-LIST.
           IF RF-STAGE(RSP) = 0
              MOVE RF-BASE(RSP) TO LBASE
              COMPUTE P = LBASE + 1
              PERFORM RD-U32
              MOVE R-U32 TO RF-N(RSP)
              MOVE TE-C1(RF-TE(RSP)) TO ELTE
              MOVE ELTE TO VM-TE
              PERFORM ELEM-METRICS
              MOVE VM-STRIDE TO RF-STRIDE(RSP)
              MOVE VM-INLINE TO RF-INLINE(RSP)
              MOVE VM-STI TO RF-STI(RSP)
              MOVE ELTE TO RF-ELEMTE(RSP)
              COMPUTE RF-BASE(RSP) =
                 FUNCTION INTEGER((LBASE + 4 + VM-ALIGN - 1) / VM-ALIGN)
                 * VM-ALIGN
              PERFORM OUT-LBRACK
              MOVE 0 TO RF-IX(RSP)
              MOVE 1 TO RF-FIRST(RSP)
              MOVE 1 TO RF-STAGE(RSP)
           ELSE
              IF RF-IX(RSP) >= RF-N(RSP)
                 PERFORM OUT-RBRACK
                 SUBTRACT 1 FROM RSP
              ELSE
                 IF RF-FIRST(RSP) = 0 PERFORM OUT-COMMA END-IF
                 MOVE 0 TO RF-FIRST(RSP)
                 COMPUTE ESLOT =
                    RF-BASE(RSP) + RF-IX(RSP) * RF-STRIDE(RSP)
                 ADD 1 TO RF-IX(RSP)
                 IF RF-INLINE(RSP) = 1
                    MOVE RF-STI(RSP) TO RPTI
                    MOVE ESLOT TO SUBBASE
                    PERFORM PUSH-STRUCT
                 ELSE
                    MOVE RF-ELEMTE(RSP) TO VAL-TE
                    COMPUTE VAL-SLOT = ESLOT + 1
                    PERFORM RENDER-VALUE
                 END-IF
              END-IF
           END-IF.

       DO-MAP.
           IF RF-STAGE(RSP) = 0
              MOVE RF-BASE(RSP) TO MBASE
              MOVE TE-C1(RF-TE(RSP)) TO KTE
              MOVE TE-C2(RF-TE(RSP)) TO VTE
              MOVE KTE TO SM-TE PERFORM SLOT-METRICS
              MOVE SM-SIZE TO KSZ MOVE SM-ALIGN TO KAL
              MOVE VTE TO SM-TE PERFORM SLOT-METRICS
              MOVE SM-SIZE TO VSZ MOVE SM-ALIGN TO VALN
              IF VALN > KAL
                 MOVE 0 TO SLOT-V
                 COMPUTE SLOT-K =
                    FUNCTION INTEGER((VSZ + KAL - 1) / KAL) * KAL
                 COMPUTE CURX = SLOT-K + KSZ
              ELSE
                 MOVE 0 TO SLOT-K
                 COMPUTE SLOT-V =
                    FUNCTION INTEGER((KSZ + VALN - 1) / VALN) * VALN
                 COMPUTE CURX = SLOT-V + VSZ
              END-IF
              MOVE KAL TO ENTALIGN
              IF VALN > ENTALIGN MOVE VALN TO ENTALIGN END-IF
              COMPUTE ENTSIZE =
                 FUNCTION INTEGER((CURX + ENTALIGN - 1) / ENTALIGN)
                 * ENTALIGN
              COMPUTE P = MBASE + 1
              PERFORM RD-U32
              MOVE R-U32 TO RF-N(RSP)
              COMPUTE RF-BASE(RSP) =
                 FUNCTION INTEGER((MBASE + 4 + ENTALIGN - 1) / ENTALIGN)
                 * ENTALIGN
              MOVE ENTSIZE TO RF-STRIDE(RSP)
              MOVE SLOT-K TO RF-KSLOT(RSP)
              MOVE SLOT-V TO RF-VSLOT(RSP)
              MOVE KTE TO RF-KTE(RSP)
              MOVE VTE TO RF-VTE(RSP)
              PERFORM OUT-LBRACE
              MOVE 0 TO RF-IX(RSP)
              MOVE 1 TO RF-FIRST(RSP)
              MOVE 1 TO RF-STAGE(RSP)
           ELSE
              IF RF-IX(RSP) >= RF-N(RSP)
                 PERFORM OUT-RBRACE
                 SUBTRACT 1 FROM RSP
              ELSE
                 IF RF-FIRST(RSP) = 0 PERFORM OUT-COMMA END-IF
                 MOVE 0 TO RF-FIRST(RSP)
                 COMPUTE EBASE2 =
                    RF-BASE(RSP) + RF-IX(RSP) * RF-STRIDE(RSP)
                 COMPUTE KSLOTADDR = EBASE2 + RF-KSLOT(RSP) + 1
                 COMPUTE VSLOTADDR = EBASE2 + RF-VSLOT(RSP) + 1
                 MOVE RF-KTE(RSP) TO KTE2
                 PERFORM EMIT-MAP-KEY
                 PERFORM OUT-COLON
                 ADD 1 TO RF-IX(RSP)
                 MOVE RF-VTE(RSP) TO VAL-TE
                 MOVE VSLOTADDR TO VAL-SLOT
                 PERFORM RENDER-VALUE
              END-IF
           END-IF.

       DO-UNION.
           IF RF-STAGE(RSP) = 0
              MOVE RF-BASE(RSP) TO UBASE
              COMPUTE P = UBASE + 1
              PERFORM RD-U32
              MOVE R-U32 TO RF-TAG(RSP)
              PERFORM OUT-LBRACE
              PERFORM OUT-QUOTE
              MOVE RF-TAG(RSP) TO INT-ED
              PERFORM EMIT-INT-ED
              PERFORM OUT-QUOTE
              PERFORM OUT-COLON
              COMPUTE UVI = TE-V0(RF-TE(RSP)) + RF-TAG(RSP)
              MOVE UV-NODE(UVI) TO VARTE
              MOVE VARTE TO SM-TE
              PERFORM SLOT-METRICS
              COMPUTE POFF =
                 FUNCTION INTEGER((4 + SM-ALIGN - 1) / SM-ALIGN)
                 * SM-ALIGN
              COMPUTE PSLOT = UBASE + POFF + 1
              MOVE 1 TO RF-STAGE(RSP)
              MOVE VARTE TO VAL-TE
              MOVE PSLOT TO VAL-SLOT
              PERFORM RENDER-VALUE
           ELSE
              PERFORM OUT-RBRACE
              SUBTRACT 1 FROM RSP
           END-IF.

      *> render a single value (VAL-TE, VAL-SLOT). Composites push a frame.
       RENDER-VALUE.
           MOVE TE-CODE(VAL-TE) TO VCODE
           EVALUATE VCODE
              WHEN 1
                 MOVE VAL-SLOT TO P
                 PERFORM RD-U8
                 IF R-U8 = 0 PERFORM OUT-FALSE ELSE PERFORM OUT-TRUE
                 END-IF
              WHEN 2 WHEN 3 WHEN 4 WHEN 5
                 MOVE VAL-SLOT TO P
                 PERFORM READ-UINT-CODE
                 MOVE R-U64 TO INT-ED
                 PERFORM EMIT-INT-ED
              WHEN 6 WHEN 7 WHEN 8 WHEN 9
                 MOVE VAL-SLOT TO P
                 PERFORM READ-INT-CODE
                 MOVE R-I64 TO INT-ED
                 PERFORM EMIT-INT-ED
              WHEN 10
                 MOVE VAL-SLOT TO P
                 MOVE MSG(P:4) TO FBYTES4
                 MOVE FVAL4 TO DVAL
                 PERFORM OUT-FLOAT
              WHEN 11
                 MOVE VAL-SLOT TO P
                 MOVE MSG(P:8) TO FBYTES
                 MOVE FVAL8 TO DVAL
                 PERFORM OUT-FLOAT
              WHEN 16
                 MOVE VAL-SLOT TO P
                 PERFORM DV-STR-AT
              WHEN 17
                 MOVE VAL-SLOT TO P
                 PERFORM DV-BYTES-AT
              WHEN 33
                 MOVE VAL-SLOT TO P
                 PERFORM RD-U32
                 MOVE R-U32 TO R-U64
                 COMPUTE EN-TI = TE-IDX(VAL-TE) + 1
                 PERFORM OUT-ENUM-NAME
              WHEN 32
                 MOVE VAL-SLOT TO P
                 PERFORM RD-U32
                 MOVE R-U32 TO SUBBASE
                 COMPUTE RPTI = TE-IDX(VAL-TE) + 1
                 PERFORM PUSH-STRUCT
              WHEN 34
                 MOVE VAL-SLOT TO P
                 PERFORM RD-U32
                 MOVE R-U32 TO LOFF
                 PERFORM PUSH-LIST
              WHEN 35
                 MOVE VAL-SLOT TO P
                 PERFORM RD-U32
                 MOVE R-U32 TO MOFF
                 PERFORM PUSH-MAP
              WHEN 36
                 MOVE VAL-SLOT TO P
                 PERFORM RD-U32
                 MOVE R-U32 TO UOFF
                 PERFORM PUSH-UNION
           END-EVALUATE.

       PUSH-STRUCT.
           ADD 1 TO RSP
           MOVE 1 TO RF-KIND(RSP)
           MOVE 0 TO RF-STAGE(RSP)
           MOVE RPTI TO RF-TI(RSP)
           MOVE SUBBASE TO RF-BASE(RSP).
       PUSH-LIST.
           ADD 1 TO RSP
           MOVE 2 TO RF-KIND(RSP)
           MOVE 0 TO RF-STAGE(RSP)
           MOVE VAL-TE TO RF-TE(RSP)
           MOVE LOFF TO RF-BASE(RSP).
       PUSH-MAP.
           ADD 1 TO RSP
           MOVE 3 TO RF-KIND(RSP)
           MOVE 0 TO RF-STAGE(RSP)
           MOVE VAL-TE TO RF-TE(RSP)
           MOVE MOFF TO RF-BASE(RSP).
       PUSH-UNION.
           ADD 1 TO RSP
           MOVE 4 TO RF-KIND(RSP)
           MOVE 0 TO RF-STAGE(RSP)
           MOVE VAL-TE TO RF-TE(RSP)
           MOVE UOFF TO RF-BASE(RSP).

       READ-UINT-CODE.
           EVALUATE VCODE
              WHEN 2 PERFORM RD-U8 MOVE R-U8 TO R-U64
              WHEN 3 PERFORM RD-U16 MOVE R-U16 TO R-U64
              WHEN 4 PERFORM RD-U32 MOVE R-U32 TO R-U64
              WHEN 5 PERFORM RD-U64-8
           END-EVALUATE.
       READ-INT-CODE.
           EVALUATE VCODE
              WHEN 6 PERFORM RD-U8 MOVE R-U8 TO R-U64 MOVE 1 TO ISZ
              WHEN 7 PERFORM RD-U16 MOVE R-U16 TO R-U64 MOVE 2 TO ISZ
              WHEN 8 PERFORM RD-U32 MOVE R-U32 TO R-U64 MOVE 4 TO ISZ
              WHEN 9 PERFORM RD-U64-8 MOVE 8 TO ISZ
           END-EVALUATE
           MOVE R-U64 TO R-I64
           EVALUATE ISZ
              WHEN 1 IF R-I64 >= 128 COMPUTE R-I64 = R-I64 - 256 END-IF
              WHEN 2 IF R-I64 >= 32768 COMPUTE R-I64 = R-I64 - 65536
                     END-IF
              WHEN 4 IF R-I64 >= 2147483648
                        COMPUTE R-I64 = R-I64 - 4294967296 END-IF
              WHEN 8 CONTINUE
           END-EVALUATE.

       DV-STR-AT.
           PERFORM RD-U32
           MOVE R-U32 TO HEAP-OFF
           COMPUTE P = HEAP-OFF + 1
           PERFORM RD-U32
           MOVE R-U32 TO BLOB-LEN
      *> The byte loop below reads MSG directly, so the whole extent is proven
      *> in bounds here rather than per byte.
           COMPUTE P = HEAP-OFF + 5
           MOVE BLOB-LEN TO BND-N
           PERFORM CHK-BOUNDS
           PERFORM OUT-QUOTE
           IF BLOB-LEN > 0
              COMPUTE K = HEAP-OFF + 5
              PERFORM OUT-JSON-STRING
           END-IF
           PERFORM OUT-QUOTE.
       DV-BYTES-AT.
           PERFORM RD-U32
           MOVE R-U32 TO HEAP-OFF
           COMPUTE P = HEAP-OFF + 1
           PERFORM RD-U32
           MOVE R-U32 TO BLOB-LEN
           COMPUTE P = HEAP-OFF + 5
           MOVE BLOB-LEN TO BND-N
           PERFORM CHK-BOUNDS
           PERFORM OUT-QUOTE
           COMPUTE K = HEAP-OFF + 5
           PERFORM VARYING TMP FROM 1 BY 1 UNTIL TMP > BLOB-LEN
              COMPUTE B0 = FUNCTION ORD(MSG(K:1)) - 1
              COMPUTE B1 = FUNCTION MOD(B0, 16)
              COMPUTE B2 = (B0 - B1) / 16
              PERFORM OUT-CH-HI
              ADD 1 TO K
           END-PERFORM
           PERFORM OUT-QUOTE.
       OUT-CH-HI.
           MOVE HEXCH(B2 + 1:1) TO OUT(OUT-LEN + 1:1)
           MOVE HEXCH(B1 + 1:1) TO OUT(OUT-LEN + 2:1)
           ADD 2 TO OUT-LEN.

      *> element metrics for a list element (inline fixed struct aware)
       ELEM-METRICS.
           MOVE 0 TO VM-INLINE
           MOVE 0 TO VM-STI
           MOVE TE-CODE(VM-TE) TO VMC
           EVALUATE VMC
              WHEN 1 WHEN 2 WHEN 6
                 MOVE 1 TO VM-STRIDE MOVE 1 TO VM-ALIGN
              WHEN 3 WHEN 7
                 MOVE 2 TO VM-STRIDE MOVE 2 TO VM-ALIGN
              WHEN 4 WHEN 8 WHEN 10 WHEN 33
                 MOVE 4 TO VM-STRIDE MOVE 4 TO VM-ALIGN
              WHEN 5 WHEN 9 WHEN 11
                 MOVE 8 TO VM-STRIDE MOVE 8 TO VM-ALIGN
              WHEN 32
                 COMPUTE VM-STI = TE-IDX(VM-TE) + 1
                 IF TY-MODE(VM-STI) = 3
                    MOVE 4 TO VM-STRIDE MOVE 4 TO VM-ALIGN
                 ELSE
                    MOVE TY-SIZE(VM-STI) TO VM-STRIDE
                    MOVE TY-ALIGN(VM-STI) TO VM-ALIGN
                    MOVE 1 TO VM-INLINE
                 END-IF
              WHEN OTHER
                 MOVE 4 TO VM-STRIDE MOVE 4 TO VM-ALIGN
           END-EVALUATE.

      *> slot metrics (heap types are the 4-byte ref class)
       SLOT-METRICS.
           MOVE TE-CODE(SM-TE) TO SMC
           EVALUATE SMC
              WHEN 1 WHEN 2 WHEN 6
                 MOVE 1 TO SM-SIZE MOVE 1 TO SM-ALIGN
              WHEN 3 WHEN 7
                 MOVE 2 TO SM-SIZE MOVE 2 TO SM-ALIGN
              WHEN 5 WHEN 9 WHEN 11
                 MOVE 8 TO SM-SIZE MOVE 8 TO SM-ALIGN
              WHEN OTHER
                 MOVE 4 TO SM-SIZE MOVE 4 TO SM-ALIGN
           END-EVALUATE.

       EMIT-MAP-KEY.
           MOVE TE-CODE(KTE2) TO VCODE
           PERFORM OUT-QUOTE
           EVALUATE VCODE
              WHEN 16
                 MOVE KSLOTADDR TO P
                 PERFORM RD-U32
                 MOVE R-U32 TO HEAP-OFF
                 COMPUTE P = HEAP-OFF + 1
                 PERFORM RD-U32
                 MOVE R-U32 TO BLOB-LEN
                 IF BLOB-LEN > 0
                    COMPUTE K = HEAP-OFF + 5
                    PERFORM OUT-JSON-STRING
                 END-IF
              WHEN 1
                 MOVE KSLOTADDR TO P
                 PERFORM RD-U8
                 IF R-U8 = 0 PERFORM OUT-FALSE ELSE PERFORM OUT-TRUE
                 END-IF
              WHEN 2 WHEN 3 WHEN 4 WHEN 5
                 MOVE KSLOTADDR TO P
                 PERFORM READ-UINT-CODE
                 MOVE R-U64 TO INT-ED
                 PERFORM EMIT-INT-ED
              WHEN 6 WHEN 7 WHEN 8 WHEN 9
                 MOVE KSLOTADDR TO P
                 PERFORM READ-INT-CODE
                 MOVE R-I64 TO INT-ED
                 PERFORM EMIT-INT-ED
              WHEN 33
                 MOVE KSLOTADDR TO P
                 PERFORM RD-U32
                 MOVE R-U32 TO R-U64
                 COMPUTE EN-TI = TE-IDX(KTE2) + 1
                 PERFORM ENUM-NAME-RAW
           END-EVALUATE
           PERFORM OUT-QUOTE.

       RENDER-DEFAULT.
           MOVE F-CODE(FA) TO VCODE
           EVALUATE VCODE
              WHEN 1
                 IF F-DEF-VAL(FA) = 0 PERFORM OUT-FALSE
                 ELSE PERFORM OUT-TRUE END-IF
              WHEN 2 WHEN 3 WHEN 4 WHEN 5
                 MOVE F-DEF-VAL(FA) TO INT-ED
                 PERFORM EMIT-INT-ED
              WHEN 6 WHEN 7 WHEN 8 WHEN 9
                 MOVE F-DEF-VAL(FA) TO R-I64
                 MOVE F-SIZE(FA) TO ISZ
                 EVALUATE ISZ
                    WHEN 1 IF R-I64 >= 128
                              COMPUTE R-I64 = R-I64 - 256 END-IF
                    WHEN 2 IF R-I64 >= 32768
                              COMPUTE R-I64 = R-I64 - 65536 END-IF
                    WHEN 4 IF R-I64 >= 2147483648
                              COMPUTE R-I64 = R-I64 - 4294967296 END-IF
                    WHEN 8 CONTINUE
                 END-EVALUATE
                 MOVE R-I64 TO INT-ED
                 PERFORM EMIT-INT-ED
              WHEN 10
                 MOVE F-DEF-BYTES(FA)(1:4) TO FBYTES4
                 MOVE FVAL4 TO DVAL
                 PERFORM OUT-FLOAT
              WHEN 11
                 MOVE F-DEF-BYTES(FA) TO FBYTES
                 MOVE FVAL8 TO DVAL
                 PERFORM OUT-FLOAT
              WHEN 33
                 MOVE F-DEF-VAL(FA) TO R-U64
                 COMPUTE EN-TI = F-INDEX(FA) + 1
                 PERFORM OUT-ENUM-NAME
           END-EVALUATE.

      *> ---- output helpers ----
       OUT-LBRACE. MOVE "{" TO OUT(OUT-LEN + 1:1) ADD 1 TO OUT-LEN.
       OUT-RBRACE. MOVE "}" TO OUT(OUT-LEN + 1:1) ADD 1 TO OUT-LEN.
       OUT-LBRACK. MOVE "[" TO OUT(OUT-LEN + 1:1) ADD 1 TO OUT-LEN.
       OUT-RBRACK. MOVE "]" TO OUT(OUT-LEN + 1:1) ADD 1 TO OUT-LEN.
       OUT-COMMA.  MOVE "," TO OUT(OUT-LEN + 1:1) ADD 1 TO OUT-LEN.
       OUT-COLON.  MOVE ":" TO OUT(OUT-LEN + 1:1) ADD 1 TO OUT-LEN.
       OUT-QUOTE.  MOVE '"' TO OUT(OUT-LEN + 1:1) ADD 1 TO OUT-LEN.
       OUT-TRUE.
           MOVE "true" TO OUT(OUT-LEN + 1:4) ADD 4 TO OUT-LEN.
       OUT-FALSE.
           MOVE "false" TO OUT(OUT-LEN + 1:5) ADD 5 TO OUT-LEN.
       OUT-NULL.
           MOVE "null" TO OUT(OUT-LEN + 1:4) ADD 4 TO OUT-LEN.

       OUT-FIELD-NAME.
           PERFORM OUT-QUOTE
           MOVE F-NAME(FA)(1:F-NAME-LN(FA))
              TO OUT(OUT-LEN + 1:F-NAME-LN(FA))
           ADD F-NAME-LN(FA) TO OUT-LEN
           PERFORM OUT-QUOTE.

       OUT-JSON-STRING.
           PERFORM VARYING TMP FROM 1 BY 1 UNTIL TMP > BLOB-LEN
              MOVE MSG(K:1) TO OUT(OUT-LEN + 1:1)
              ADD 1 TO OUT-LEN
              ADD 1 TO K
           END-PERFORM.

       EMIT-INT-ED.
           MOVE INT-ED TO NSTR
           MOVE FUNCTION TRIM(NSTR) TO NSTR
           MOVE FUNCTION LENGTH(FUNCTION TRIM(NSTR)) TO NLEN
           MOVE NSTR(1:NLEN) TO OUT(OUT-LEN + 1:NLEN)
           ADD NLEN TO OUT-LEN.

       ENUM-NAME-RAW.
      *> emit just the variant name letters for value R-U64 / enum EN-TI
           MOVE TY-V0(EN-TI) TO VLO
           COMPUTE VHI = TY-V0(EN-TI) + TY-VCT(EN-TI) - 1
           MOVE 0 TO ISPRES
           PERFORM VARYING VJ FROM VLO BY 1 UNTIL VJ > VHI
              IF EV-VALUE(VJ) = R-U64 AND ISPRES = 0
                 MOVE EV-NAME(VJ)(1:EV-NAME-LN(VJ))
                    TO OUT(OUT-LEN + 1:EV-NAME-LN(VJ))
                 ADD EV-NAME-LN(VJ) TO OUT-LEN
                 MOVE 1 TO ISPRES
              END-IF
           END-PERFORM.

       OUT-ENUM-NAME.
           PERFORM OUT-QUOTE
           PERFORM ENUM-NAME-RAW
           PERFORM OUT-QUOTE.

       OUT-FLOAT.
           IF DVAL = FUNCTION INTEGER-PART(DVAL)
              MOVE DVAL TO INT-ED
              PERFORM EMIT-INT-ED
           ELSE
              MOVE DVAL TO FLT-ED
              MOVE FLT-ED TO NSTR
              MOVE FUNCTION TRIM(NSTR) TO NSTR
              MOVE FUNCTION LENGTH(FUNCTION TRIM(NSTR)) TO NLEN
              PERFORM UNTIL NLEN <= 1 OR NSTR(NLEN:1) NOT = "0"
                 SUBTRACT 1 FROM NLEN
              END-PERFORM
              IF NSTR(NLEN:1) = "." SUBTRACT 1 FROM NLEN END-IF
              MOVE NSTR(1:NLEN) TO OUT(OUT-LEN + 1:NLEN)
              ADD NLEN TO OUT-LEN
           END-IF.

      *> ================= encoder =================
      *> Transcode: rebuild the message from the decoded schema + the source
      *> values, computing every offset/padding from scratch (only leaf DATA is
      *> read from the source). A correct encoder reproduces the input byte for
      *> byte — the same proof the five ports' interop `verify` asserts.
      *> Full from-scratch reconstruction: the header, the canonical schema, the
      *> 128-bit id (SHA-256 of that schema), and the value arena are all built
      *> from the decoded schema + values — nothing is copied from the source
      *> envelope/schema region. Only leaf value DATA comes from the source.
       ENCODE-ROOT.
           MOVE LOW-VALUES TO WBUF
           MOVE 0 TO WLEN
           MOVE 0 TO JSP
      *> header: magic, flags, reserved
           MOVE "VRT2" TO WBUF(1:4)
           MOVE 4 TO WLEN
           IF ENV-SCHEMA-LEN > 0
              MOVE 1 TO APV
           ELSE
              MOVE 0 TO APV
           END-IF
           PERFORM W-APP-U16
           MOVE 0 TO APV
           PERFORM W-APP-U16
      *> leave id(16) + root_off(4) + schema_len(4) as zero placeholders
           MOVE 32 TO WLEN
           IF ENV-SCHEMA-LEN > 0
              MOVE 32 TO SCH-W-START
              PERFORM ENCODE-CANON-SCHEMA
              COMPUTE SCHLEN = WLEN - SCH-W-START
              MOVE 28 TO PAT-AT
              MOVE SCHLEN TO PAT-VAL
              PERFORM W-PUT-U32-AT
      *> schema id = SHA-256(canonical schema), first 16 bytes, stored LE of the
      *> big-endian u128 -> envelope byte (8+j) = digest byte (15-j)
              MOVE WBUF(33:SCHLEN) TO SHABUF(1:SCHLEN)
              MOVE SCHLEN TO SHA-MSGLEN
              PERFORM SHA256-BYTES
              PERFORM VARYING SHA-I FROM 0 BY 1 UNTIL SHA-I > 15
                 COMPUTE SHA-POS = 9 + SHA-I
                 COMPUTE SHA-P0 = 16 - SHA-I
                 MOVE SHA-DIGEST(SHA-P0:1) TO WBUF(SHA-POS:1)
              END-PERFORM
           ELSE
      *> hash-only: schema absent, so carry the id through from the source
              MOVE 8 TO CP-SRC MOVE 8 TO CP-DST MOVE 16 TO CP-N
              PERFORM COPY-BYTES
           END-IF
           COMPUTE WLEN = FUNCTION INTEGER((WLEN + 7) / 8) * 8
           COMPUTE E-TI = SCH-ROOT + 1
           MOVE ENV-ROOT-OFF TO E-SRC
           MOVE -1 TO E-PATCH
           PERFORM ENCODE-STRUCT-BLOCK
           MOVE 24 TO PAT-AT
           MOVE E-OFF TO PAT-VAL
           PERFORM W-PUT-U32-AT
           PERFORM UNTIL JSP = 0
              PERFORM ENCODE-POP-JOB
           END-PERFORM.

       ENCODE-POP-JOB.
           MOVE JT-TE(JSP) TO E-CTE
           MOVE JT-SRC(JSP) TO E-SRC
           MOVE JT-PATCH(JSP) TO E-PATCH
           SUBTRACT 1 FROM JSP
           MOVE TE-CODE(E-CTE) TO E-CODE
           EVALUATE E-CODE
              WHEN 16 PERFORM ENCODE-STRBYTES
              WHEN 17 PERFORM ENCODE-STRBYTES
              WHEN 32
                 COMPUTE E-TI = TE-IDX(E-CTE) + 1
                 PERFORM ENCODE-STRUCT-BLOCK
              WHEN 34 PERFORM ENCODE-LIST-OBJ
              WHEN 35 PERFORM ENCODE-MAP-OBJ
              WHEN 36 PERFORM ENCODE-UNION-OBJ
           END-EVALUATE.

       ENCODE-STRUCT-BLOCK.
           IF TY-MODE(E-TI) = 3
              PERFORM ENCODE-PACKED-BLOCK
           ELSE
              PERFORM ENCODE-FIXED-BLOCK
           END-IF
           IF E-PATCH >= 0
              MOVE E-PATCH TO PAT-AT
              MOVE E-OFF TO PAT-VAL
              PERFORM W-PUT-U32-AT
           END-IF.

       ENCODE-FIXED-BLOCK.
           COMPUTE WLEN = FUNCTION INTEGER((WLEN + TY-ALIGN(E-TI) - 1)
              / TY-ALIGN(E-TI)) * TY-ALIGN(E-TI)
           MOVE WLEN TO E-OFF
           ADD TY-SIZE(E-TI) TO WLEN
           PERFORM VARYING E-POS FROM 1 BY 1 UNTIL E-POS > TY-FCT(E-TI)
              COMPUTE E-FA = TY-F0(E-TI) + E-POS - 1
              PERFORM ENC-FIELD-PRESENT
              IF E-PRESENT = 1
                 IF F-PMASK(E-FA) NOT = 0
                    PERFORM ENC-SET-PRES-BIT
                 END-IF
                 MOVE F-CODE(E-FA) TO E-CODE
                 PERFORM SET-ENC-SCAL
                 IF E-SCAL = 1
                    COMPUTE CP-SRC = E-SRC + F-SLOT(E-FA)
                    COMPUTE CP-DST = E-OFF + F-SLOT(E-FA)
                    MOVE F-SIZE(E-FA) TO CP-N
                    PERFORM COPY-BYTES
                 END-IF
              END-IF
           END-PERFORM
           PERFORM VARYING E-POS FROM TY-FCT(E-TI) BY -1
              UNTIL E-POS < 1
              COMPUTE E-FA = TY-F0(E-TI) + E-POS - 1
              PERFORM ENC-FIELD-PRESENT
              IF E-PRESENT = 1
                 MOVE F-CODE(E-FA) TO E-CODE
                 PERFORM SET-ENC-SCAL
                 IF E-SCAL = 0
                    COMPUTE P = E-SRC + F-SLOT(E-FA) + 1
                    PERFORM RD-U32
                    MOVE R-U32 TO E-CHILD
                    COMPUTE E-SLOTW = E-OFF + F-SLOT(E-FA)
                    MOVE F-TE(E-FA) TO PJ-TE
                    MOVE E-CHILD TO PJ-SRC
                    MOVE E-SLOTW TO PJ-PATCH
                    PERFORM PUSH-JOB
                 END-IF
              END-IF
           END-PERFORM.

       ENC-FIELD-PRESENT.
           IF F-PMASK(E-FA) = 0
              MOVE 1 TO E-PRESENT
           ELSE
              COMPUTE P = E-SRC + F-PBYTE(E-FA) + 1
              PERFORM RD-U8
              COMPUTE TMPM = FUNCTION MOD(
                 FUNCTION INTEGER(R-U8 / F-PMASK(E-FA)), 2)
              IF TMPM = 1 MOVE 1 TO E-PRESENT ELSE MOVE 0 TO E-PRESENT
              END-IF
           END-IF.

       ENC-SET-PRES-BIT.
           COMPUTE PAT-AT = E-OFF + F-PBYTE(E-FA)
           COMPUTE W-B0 = FUNCTION ORD(WBUF(PAT-AT + 1:1)) - 1
           COMPUTE TMPM = FUNCTION MOD(
              FUNCTION INTEGER(W-B0 / F-PMASK(E-FA)), 2)
           IF TMPM = 0
              COMPUTE W-B0 = W-B0 + F-PMASK(E-FA)
              MOVE FUNCTION CHAR(W-B0 + 1) TO WBUF(PAT-AT + 1:1)
           END-IF.

       SET-ENC-SCAL.
           EVALUATE E-CODE
              WHEN 16 WHEN 17 WHEN 32 WHEN 34 WHEN 35 WHEN 36
                 MOVE 0 TO E-SCAL
              WHEN OTHER MOVE 1 TO E-SCAL
           END-EVALUATE.

       PUSH-JOB.
           ADD 1 TO JSP
           IF JSP > 8192 PERFORM BAD-CAP END-IF
           MOVE PJ-TE TO JT-TE(JSP)
           MOVE PJ-SRC TO JT-SRC(JSP)
           MOVE PJ-PATCH TO JT-PATCH(JSP).

       ENCODE-STRBYTES.
           COMPUTE WLEN = FUNCTION INTEGER((WLEN + 3) / 4) * 4
           MOVE WLEN TO E-OFF
           COMPUTE P = E-SRC + 1
           PERFORM RD-U32
           MOVE R-U32 TO E-LEN
           MOVE E-SRC TO CP-SRC
           MOVE WLEN TO CP-DST
           COMPUTE CP-N = 4 + E-LEN
           PERFORM COPY-BYTES
           ADD CP-N TO WLEN
           MOVE E-PATCH TO PAT-AT
           MOVE E-OFF TO PAT-VAL
           PERFORM W-PUT-U32-AT.

       ENCODE-LIST-OBJ.
           MOVE TE-C1(E-CTE) TO E-ELTE
           MOVE E-ELTE TO VM-TE
           PERFORM ELEM-METRICS
           MOVE VM-STRIDE TO E-STRIDE
           MOVE VM-ALIGN TO E-EALIGN
           MOVE VM-INLINE TO E-INLINE
           MOVE VM-STI TO E-STI
           COMPUTE WLEN = FUNCTION INTEGER((WLEN + 3) / 4) * 4
           MOVE WLEN TO E-OFF
           COMPUTE P = E-SRC + 1
           PERFORM RD-U32
           MOVE R-U32 TO E-COUNT
           MOVE E-SRC TO CP-SRC
           MOVE WLEN TO CP-DST
           MOVE 4 TO CP-N
           PERFORM COPY-BYTES
           ADD 4 TO WLEN
           COMPUTE WLEN = FUNCTION INTEGER((WLEN + E-EALIGN - 1)
              / E-EALIGN) * E-EALIGN
           MOVE WLEN TO E-EBASE
           COMPUTE E-SRCEB = FUNCTION INTEGER((E-SRC + 4 + E-EALIGN - 1)
              / E-EALIGN) * E-EALIGN
           MOVE TE-CODE(E-ELTE) TO E-CODE
           PERFORM SET-ENC-SCAL
           IF E-SCAL = 1 OR E-INLINE = 1
              COMPUTE CP-N = E-COUNT * E-STRIDE
              MOVE E-SRCEB TO CP-SRC
              MOVE E-EBASE TO CP-DST
              PERFORM COPY-BYTES
              ADD CP-N TO WLEN
           ELSE
              COMPUTE WLEN = WLEN + E-COUNT * 4
              PERFORM VARYING E-I FROM E-COUNT BY -1 UNTIL E-I < 1
                 COMPUTE P = E-SRCEB + (E-I - 1) * 4 + 1
                 PERFORM RD-U32
                 MOVE R-U32 TO E-CHILD
                 COMPUTE E-SLOTW = E-EBASE + (E-I - 1) * 4
                 MOVE E-ELTE TO PJ-TE
                 MOVE E-CHILD TO PJ-SRC
                 MOVE E-SLOTW TO PJ-PATCH
                 PERFORM PUSH-JOB
              END-PERFORM
           END-IF
           MOVE E-PATCH TO PAT-AT
           MOVE E-OFF TO PAT-VAL
           PERFORM W-PUT-U32-AT.

       ENCODE-MAP-OBJ.
           MOVE TE-C1(E-CTE) TO E-KTE
           MOVE TE-C2(E-CTE) TO E-VTE
           MOVE E-KTE TO SM-TE PERFORM SLOT-METRICS
           MOVE SM-SIZE TO E-KSZ MOVE SM-ALIGN TO E-KAL
           MOVE E-VTE TO SM-TE PERFORM SLOT-METRICS
           MOVE SM-SIZE TO E-VSZ MOVE SM-ALIGN TO E-VAL
           IF E-VAL > E-KAL
              MOVE 0 TO E-VSLOT
              COMPUTE E-KSLOT = FUNCTION INTEGER((E-VSZ + E-KAL - 1)
                 / E-KAL) * E-KAL
              COMPUTE E-CURX = E-KSLOT + E-KSZ
           ELSE
              MOVE 0 TO E-KSLOT
              COMPUTE E-VSLOT = FUNCTION INTEGER((E-KSZ + E-VAL - 1)
                 / E-VAL) * E-VAL
              COMPUTE E-CURX = E-VSLOT + E-VSZ
           END-IF
           MOVE E-KAL TO E-ENTAL
           IF E-VAL > E-ENTAL MOVE E-VAL TO E-ENTAL END-IF
           COMPUTE E-ENTSZ = FUNCTION INTEGER((E-CURX + E-ENTAL - 1)
              / E-ENTAL) * E-ENTAL
           COMPUTE WLEN = FUNCTION INTEGER((WLEN + 3) / 4) * 4
           MOVE WLEN TO E-OFF
           COMPUTE P = E-SRC + 1
           PERFORM RD-U32
           MOVE R-U32 TO E-COUNT
           MOVE E-SRC TO CP-SRC
           MOVE WLEN TO CP-DST
           MOVE 4 TO CP-N
           PERFORM COPY-BYTES
           ADD 4 TO WLEN
           COMPUTE WLEN = FUNCTION INTEGER((WLEN + E-ENTAL - 1)
              / E-ENTAL) * E-ENTAL
           MOVE WLEN TO E-EBASE
           COMPUTE E-SRCEB = FUNCTION INTEGER((E-SRC + 4 + E-ENTAL - 1)
              / E-ENTAL) * E-ENTAL
           COMPUTE WLEN = WLEN + E-COUNT * E-ENTSZ
           MOVE TE-CODE(E-KTE) TO E-CODE PERFORM SET-ENC-SCAL
           MOVE E-SCAL TO E-KSCAL
           MOVE TE-CODE(E-VTE) TO E-CODE PERFORM SET-ENC-SCAL
           MOVE E-SCAL TO E-VSCAL
           PERFORM VARYING E-I FROM 1 BY 1 UNTIL E-I > E-COUNT
              COMPUTE E-EB2S = E-SRCEB + (E-I - 1) * E-ENTSZ
              COMPUTE E-EB2W = E-EBASE + (E-I - 1) * E-ENTSZ
              IF E-KSCAL = 1
                 COMPUTE CP-SRC = E-EB2S + E-KSLOT
                 COMPUTE CP-DST = E-EB2W + E-KSLOT
                 MOVE E-KSZ TO CP-N PERFORM COPY-BYTES
              END-IF
              IF E-VSCAL = 1
                 COMPUTE CP-SRC = E-EB2S + E-VSLOT
                 COMPUTE CP-DST = E-EB2W + E-VSLOT
                 MOVE E-VSZ TO CP-N PERFORM COPY-BYTES
              END-IF
           END-PERFORM
           PERFORM VARYING E-I FROM E-COUNT BY -1 UNTIL E-I < 1
              COMPUTE E-EB2S = E-SRCEB + (E-I - 1) * E-ENTSZ
              COMPUTE E-EB2W = E-EBASE + (E-I - 1) * E-ENTSZ
              IF E-VSCAL = 0
                 COMPUTE P = E-EB2S + E-VSLOT + 1
                 PERFORM RD-U32
                 MOVE R-U32 TO E-CHILD
                 COMPUTE E-SLOTW = E-EB2W + E-VSLOT
                 MOVE E-VTE TO PJ-TE
                 MOVE E-CHILD TO PJ-SRC
                 MOVE E-SLOTW TO PJ-PATCH
                 PERFORM PUSH-JOB
              END-IF
              IF E-KSCAL = 0
                 COMPUTE P = E-EB2S + E-KSLOT + 1
                 PERFORM RD-U32
                 MOVE R-U32 TO E-CHILD
                 COMPUTE E-SLOTW = E-EB2W + E-KSLOT
                 MOVE E-KTE TO PJ-TE
                 MOVE E-CHILD TO PJ-SRC
                 MOVE E-SLOTW TO PJ-PATCH
                 PERFORM PUSH-JOB
              END-IF
           END-PERFORM
           MOVE E-PATCH TO PAT-AT
           MOVE E-OFF TO PAT-VAL
           PERFORM W-PUT-U32-AT.

       ENCODE-UNION-OBJ.
           COMPUTE P = E-SRC + 1
           PERFORM RD-U32
           MOVE R-U32 TO E-TAG
           COMPUTE UVI = TE-V0(E-CTE) + E-TAG
           MOVE UV-NODE(UVI) TO E-VARTE
           MOVE E-VARTE TO SM-TE
           PERFORM SLOT-METRICS
           MOVE SM-ALIGN TO E-PALIGN
           MOVE SM-SIZE TO E-PSZ
           COMPUTE E-POFF = FUNCTION INTEGER((4 + E-PALIGN - 1)
              / E-PALIGN) * E-PALIGN
           MOVE 4 TO E-BALIGN
           IF E-PALIGN > E-BALIGN MOVE E-PALIGN TO E-BALIGN END-IF
           COMPUTE E-BSIZE = FUNCTION INTEGER(
              (E-POFF + E-PSZ + E-BALIGN - 1) / E-BALIGN) * E-BALIGN
           COMPUTE WLEN = FUNCTION INTEGER((WLEN + E-BALIGN - 1)
              / E-BALIGN) * E-BALIGN
           MOVE WLEN TO E-OFF
           ADD E-BSIZE TO WLEN
           MOVE E-OFF TO PAT-AT
           MOVE E-TAG TO PAT-VAL
           PERFORM W-PUT-U32-AT
           MOVE TE-CODE(E-VARTE) TO E-CODE
           PERFORM SET-ENC-SCAL
           COMPUTE E-SLOTW = E-OFF + E-POFF
           IF E-SCAL = 1
              COMPUTE CP-SRC = E-SRC + E-POFF
              MOVE E-SLOTW TO CP-DST
              MOVE E-PSZ TO CP-N
              PERFORM COPY-BYTES
           ELSE
              COMPUTE P = E-SRC + E-POFF + 1
              PERFORM RD-U32
              MOVE R-U32 TO E-CHILD
              MOVE E-VARTE TO PJ-TE
              MOVE E-CHILD TO PJ-SRC
              MOVE E-SLOTW TO PJ-PATCH
              PERFORM PUSH-JOB
           END-IF
           MOVE E-PATCH TO PAT-AT
           MOVE E-OFF TO PAT-VAL
           PERFORM W-PUT-U32-AT.

       ENCODE-PACKED-BLOCK.
           MOVE 0 TO E-BM
           PERFORM VARYING E-I FROM TY-BMBYTES(E-TI) BY -1
              UNTIL E-I < 1
              COMPUTE P = E-SRC + E-I
              COMPUTE W-B0 = FUNCTION ORD(MSG(P:1)) - 1
              COMPUTE E-BM = E-BM * 256 + W-B0
           END-PERFORM
           COMPUTE E-DSTART = FUNCTION INTEGER(
              (TY-BMBYTES(E-TI) + TY-ALIGN(E-TI) - 1) / TY-ALIGN(E-TI))
              * TY-ALIGN(E-TI)
           MOVE E-DSTART TO E-BSIZE
           PERFORM VARYING E-POS FROM 1 BY 1 UNTIL E-POS > TY-FCT(E-TI)
              PERFORM ENC-BIT-PRESENT
              IF E-PRESENT = 1
                 COMPUTE E-QFA = TY-F0(E-TI) + E-POS - 1
                 ADD F-SIZE(E-QFA) TO E-BSIZE
              END-IF
           END-PERFORM
           COMPUTE E-BSIZE = FUNCTION INTEGER(
              (E-BSIZE + TY-ALIGN(E-TI) - 1) / TY-ALIGN(E-TI))
              * TY-ALIGN(E-TI)
           COMPUTE WLEN = FUNCTION INTEGER((WLEN + TY-ALIGN(E-TI) - 1)
              / TY-ALIGN(E-TI)) * TY-ALIGN(E-TI)
           MOVE WLEN TO E-OFF
           ADD E-BSIZE TO WLEN
           MOVE E-SRC TO CP-SRC
           MOVE E-OFF TO CP-DST
           MOVE TY-BMBYTES(E-TI) TO CP-N
           PERFORM COPY-BYTES
           PERFORM VARYING E-POS FROM 1 BY 1 UNTIL E-POS > TY-FCT(E-TI)
              PERFORM ENC-BIT-PRESENT
              IF E-PRESENT = 1
                 COMPUTE E-FA = TY-F0(E-TI) + E-POS - 1
                 PERFORM ENC-PACKED-OFFSET
                 MOVE F-CODE(E-FA) TO E-CODE
                 PERFORM SET-ENC-SCAL
                 IF E-SCAL = 1
                    COMPUTE CP-SRC = E-SRC + E-FOFF
                    COMPUTE CP-DST = E-OFF + E-FOFF
                    MOVE F-SIZE(E-FA) TO CP-N
                    PERFORM COPY-BYTES
                 END-IF
              END-IF
           END-PERFORM
           PERFORM VARYING E-POS FROM TY-FCT(E-TI) BY -1
              UNTIL E-POS < 1
              PERFORM ENC-BIT-PRESENT
              IF E-PRESENT = 1
                 COMPUTE E-FA = TY-F0(E-TI) + E-POS - 1
                 MOVE F-CODE(E-FA) TO E-CODE
                 PERFORM SET-ENC-SCAL
                 IF E-SCAL = 0
                    PERFORM ENC-PACKED-OFFSET
                    COMPUTE P = E-SRC + E-FOFF + 1
                    PERFORM RD-U32
                    MOVE R-U32 TO E-CHILD
                    COMPUTE E-SLOTW = E-OFF + E-FOFF
                    MOVE F-TE(E-FA) TO PJ-TE
                    MOVE E-CHILD TO PJ-SRC
                    MOVE E-SLOTW TO PJ-PATCH
                    PERFORM PUSH-JOB
                 END-IF
              END-IF
           END-PERFORM.

       ENC-BIT-PRESENT.
           COMPUTE TMPM = E-POS - 1
           COMPUTE E-PRESENT = FUNCTION MOD(
              FUNCTION INTEGER(E-BM / (2 ** TMPM)), 2).

       ENC-PACKED-OFFSET.
           MOVE F-SIZE(E-FA) TO E-PSZ
           MOVE E-DSTART TO E-FOFF
           PERFORM VARYING E-Q FROM 1 BY 1 UNTIL E-Q > TY-FCT(E-TI)
              IF E-Q NOT = E-POS
                 COMPUTE TMPM = E-Q - 1
                 COMPUTE E-PRESENT2 = FUNCTION MOD(
                    FUNCTION INTEGER(E-BM / (2 ** TMPM)), 2)
                 IF E-PRESENT2 = 1
                    COMPUTE E-QFA = TY-F0(E-TI) + E-Q - 1
                    MOVE F-SIZE(E-QFA) TO E-QSZ
                    IF E-QSZ > E-PSZ
                       ADD E-QSZ TO E-FOFF
                    ELSE
                       IF E-QSZ = E-PSZ AND E-Q < E-POS
                          ADD E-QSZ TO E-FOFF
                       END-IF
                    END-IF
                 END-IF
              END-IF
           END-PERFORM.

       COPY-BYTES.
           IF CP-N > 0
              MOVE MSG(CP-SRC + 1:CP-N) TO WBUF(CP-DST + 1:CP-N)
           END-IF.

       W-PUT-U32-AT.
           MOVE PAT-VAL TO W-V
           COMPUTE W-B0 = FUNCTION MOD(W-V, 256)
           MOVE FUNCTION CHAR(W-B0 + 1) TO WBUF(PAT-AT + 1:1)
           COMPUTE W-V = FUNCTION INTEGER(W-V / 256)
           COMPUTE W-B0 = FUNCTION MOD(W-V, 256)
           MOVE FUNCTION CHAR(W-B0 + 1) TO WBUF(PAT-AT + 2:1)
           COMPUTE W-V = FUNCTION INTEGER(W-V / 256)
           COMPUTE W-B0 = FUNCTION MOD(W-V, 256)
           MOVE FUNCTION CHAR(W-B0 + 1) TO WBUF(PAT-AT + 3:1)
           COMPUTE W-V = FUNCTION INTEGER(W-V / 256)
           COMPUTE W-B0 = FUNCTION MOD(W-V, 256)
           MOVE FUNCTION CHAR(W-B0 + 1) TO WBUF(PAT-AT + 4:1).

       WRITE-OUT.
           CALL "CBL_CREATE_FILE" USING WS-OUTNAME, X"02", X"00",
              X"00", OH-HANDLE RETURNING WS-RC
           IF WS-RC NOT = 0 DISPLAY "cannot create out" STOP RUN END-IF
           MOVE WLEN TO OH-COUNT
           MOVE 0 TO OH-OFFSET
           CALL "CBL_WRITE_FILE" USING OH-HANDLE, OH-OFFSET, OH-COUNT,
              OH-FLAGS, WBUF RETURNING WS-RC
           CALL "CBL_CLOSE_FILE" USING OH-HANDLE.

      *> ---- append helpers (write at WLEN, advance) ----
       W-APP-U8.
           MOVE FUNCTION CHAR(APB + 1) TO WBUF(WLEN + 1:1)
           ADD 1 TO WLEN.
       W-APP-U16.
           COMPUTE APB = FUNCTION MOD(APV, 256)
           MOVE FUNCTION CHAR(APB + 1) TO WBUF(WLEN + 1:1)
           COMPUTE APB = FUNCTION INTEGER(APV / 256)
           MOVE FUNCTION CHAR(APB + 1) TO WBUF(WLEN + 2:1)
           ADD 2 TO WLEN.
       W-APP-U32.
           MOVE WLEN TO PAT-AT
           MOVE APV TO PAT-VAL
           PERFORM W-PUT-U32-AT
           ADD 4 TO WLEN.

      *> ---- canonical schema (VSC1) re-encode from decoded tables ----
       ENCODE-CANON-SCHEMA.
           MOVE "VSC1" TO WBUF(WLEN + 1:4)
           ADD 4 TO WLEN
           MOVE SCH-TYPE-CT TO APV PERFORM W-APP-U16
           PERFORM VARYING CE-I FROM 1 BY 1 UNTIL CE-I > SCH-TYPE-CT
              IF TY-KIND(CE-I) = 1
                 MOVE 1 TO APB PERFORM W-APP-U8
              ELSE
                 MOVE TY-MODE(CE-I) TO APB PERFORM W-APP-U8
              END-IF
              MOVE TY-NAME-LN(CE-I) TO APV PERFORM W-APP-U16
              IF TY-NAME-LN(CE-I) > 0
                 MOVE TY-NAME(CE-I)(1:TY-NAME-LN(CE-I))
                    TO WBUF(WLEN + 1:TY-NAME-LN(CE-I))
                 ADD TY-NAME-LN(CE-I) TO WLEN
              END-IF
              IF TY-KIND(CE-I) = 0
                 MOVE TY-FCT(CE-I) TO APV PERFORM W-APP-U16
                 PERFORM VARYING CE-J FROM 1 BY 1
                    UNTIL CE-J > TY-FCT(CE-I)
                    COMPUTE CE-FA = TY-F0(CE-I) + CE-J - 1
                    MOVE F-ID(CE-FA) TO APV PERFORM W-APP-U16
                    MOVE F-NAME-LN(CE-FA) TO APV PERFORM W-APP-U16
                    IF F-NAME-LN(CE-FA) > 0
                       MOVE F-NAME(CE-FA)(1:F-NAME-LN(CE-FA))
                          TO WBUF(WLEN + 1:F-NAME-LN(CE-FA))
                       ADD F-NAME-LN(CE-FA) TO WLEN
                    END-IF
                    MOVE F-TE(CE-FA) TO SER-ROOT
                    PERFORM SER-TE
                 END-PERFORM
              ELSE
                 MOVE TY-VCT(CE-I) TO APV PERFORM W-APP-U16
                 PERFORM VARYING CE-J FROM 1 BY 1
                    UNTIL CE-J > TY-VCT(CE-I)
                    COMPUTE CE-EV = TY-V0(CE-I) + CE-J - 1
                    MOVE EV-VALUE(CE-EV) TO APV PERFORM W-APP-U32
                    MOVE EV-NAME-LN(CE-EV) TO APV PERFORM W-APP-U16
                    IF EV-NAME-LN(CE-EV) > 0
                       MOVE EV-NAME(CE-EV)(1:EV-NAME-LN(CE-EV))
                          TO WBUF(WLEN + 1:EV-NAME-LN(CE-EV))
                       ADD EV-NAME-LN(CE-EV) TO WLEN
                    END-IF
                 END-PERFORM
              END-IF
           END-PERFORM
           MOVE SCH-ROOT TO APV PERFORM W-APP-U16
           MOVE 0 TO CE-DEFCT
           PERFORM VARYING CE-I FROM 1 BY 1 UNTIL CE-I > SCH-TYPE-CT
              IF TY-KIND(CE-I) = 0
                 PERFORM VARYING CE-J FROM 1 BY 1
                    UNTIL CE-J > TY-FCT(CE-I)
                    COMPUTE CE-FA = TY-F0(CE-I) + CE-J - 1
                    IF F-HAS-DEF(CE-FA) = 1 ADD 1 TO CE-DEFCT END-IF
                 END-PERFORM
              END-IF
           END-PERFORM
           IF CE-DEFCT > 0
              MOVE CE-DEFCT TO APV PERFORM W-APP-U16
              PERFORM VARYING CE-I FROM 1 BY 1 UNTIL CE-I > SCH-TYPE-CT
                 IF TY-KIND(CE-I) = 0
                    PERFORM VARYING CE-J FROM 1 BY 1
                       UNTIL CE-J > TY-FCT(CE-I)
                       COMPUTE CE-FA = TY-F0(CE-I) + CE-J - 1
                       IF F-HAS-DEF(CE-FA) = 1
                          COMPUTE APV = CE-I - 1 PERFORM W-APP-U16
                          MOVE F-ID(CE-FA) TO APV PERFORM W-APP-U16
                          MOVE F-DEF-BYTES(CE-FA)(1:F-SIZE(CE-FA))
                             TO WBUF(WLEN + 1:F-SIZE(CE-FA))
                          ADD F-SIZE(CE-FA) TO WLEN
                       END-IF
                    END-PERFORM
                 END-IF
              END-PERFORM
           END-IF.

      *> Derive the 128-bit schema id purely from the decoded schema: re-encode
      *> the canonical bytes and SHA-256 them, independent of the source
      *> envelope. Proves the canonical encoder + SHA-256 compute the right id.
       GEN-SCHEMA-ID.
           PERFORM COMPUTE-GENID
           DISPLAY GENID-HEX.

      *> Re-derive the 128-bit id from the decoded tables into GENID-HEX (no
      *> output). Shared by the `genid` diagnostic and the read-path integrity
      *> check.
       COMPUTE-GENID.
           MOVE LOW-VALUES TO WBUF
           MOVE 32 TO WLEN
           PERFORM ENCODE-CANON-SCHEMA
           COMPUTE SCHLEN = WLEN - 32
           MOVE WBUF(33:SCHLEN) TO SHABUF(1:SCHLEN)
           MOVE SCHLEN TO SHA-MSGLEN
           PERFORM SHA256-BYTES
           MOVE SPACES TO GENID-HEX
           MOVE 0 TO GID-LEN
           PERFORM VARYING SHA-I FROM 1 BY 1 UNTIL SHA-I > 16
              COMPUTE B0 = FUNCTION ORD(SHA-DIGEST(SHA-I:1)) - 1
              COMPUTE B1 = FUNCTION MOD(B0, 16)
              COMPUTE B2 = (B0 - B1) / 16
              MOVE HEXCH(B2 + 1:1) TO GENID-HEX(GID-LEN + 1:1)
              MOVE HEXCH(B1 + 1:1) TO GENID-HEX(GID-LEN + 2:1)
              ADD 2 TO GID-LEN
           END-PERFORM.

      *> Read-path integrity guard: the envelope's stated schema id must equal
      *> the id re-derived from the inline schema's decoded tables. Rejects a
      *> message whose inline schema was tampered or is non-canonical (the other
      *> five implementations reject the same via SchemaIdMismatch / strict
      *> canonical decode).
       CHECK-SCHEMA-ID.
           PERFORM COMPUTE-GENID
           IF GENID-HEX NOT = SCHEMA-ID-HEX
              DISPLAY "veritdump: schema id mismatch (inline schema "
                 "does not match the envelope id)" UPON SYSERR
              MOVE 3 TO RETURN-CODE
              STOP RUN
           END-IF.

      *> serialize one TypeExpr subtree (prefix order) via an explicit stack
       SER-TE.
           MOVE 0 TO SSP
           ADD 1 TO SSP
           MOVE SER-ROOT TO SSTK(SSP)
           PERFORM UNTIL SSP = 0
              MOVE SSTK(SSP) TO SN
              SUBTRACT 1 FROM SSP
              MOVE TE-CODE(SN) TO APB PERFORM W-APP-U8
              EVALUATE TE-CODE(SN)
                 WHEN 32 MOVE TE-IDX(SN) TO APV PERFORM W-APP-U16
                 WHEN 33 MOVE TE-IDX(SN) TO APV PERFORM W-APP-U16
                 WHEN 34
                    ADD 1 TO SSP
                    MOVE TE-C1(SN) TO SSTK(SSP)
                 WHEN 35
                    ADD 1 TO SSP
                    MOVE TE-C2(SN) TO SSTK(SSP)
                    ADD 1 TO SSP
                    MOVE TE-C1(SN) TO SSTK(SSP)
                 WHEN 36
                    MOVE TE-VCT(SN) TO APV PERFORM W-APP-U16
                    PERFORM VARYING SER-K FROM TE-VCT(SN) BY -1
                       UNTIL SER-K < 1
                       COMPUTE SER-UV = TE-V0(SN) + SER-K - 1
                       ADD 1 TO SSP
                       MOVE UV-NODE(SER-UV) TO SSTK(SSP)
                    END-PERFORM
                 WHEN OTHER CONTINUE
              END-EVALUATE
           END-PERFORM.

      *> ================= .verit file (VRTF) =================
      *> A self-contained file: records, the schemas to read them, an index,
      *> and a footer that commits the lot. See the File Format Specification.
      *>
      *> The reader shares this program's schema decoder and dump machinery. A
      *> record is copied to the front of MSG and its schema — taken from the
      *> file's own VRSB section rather than from an inline region — is placed
      *> after it; ENV-SCHEMA-P is then pointed at that schema. Everything
      *> downstream is the code the message path already uses.

      *> Every structural rejection lands here. A hostile file must be refused
      *> with a message and a nonzero status, never a partial read and never a
      *> table overrun (the discipline ADR-0012 forced on this port).
       VF-BAD.
           DISPLAY "veritdump: " VOUT-LINE(1:VOUT-LEN) UPON SYSERR
           MOVE 3 TO RETURN-CODE
           STOP RUN.

       VF-MAIN.
           PERFORM VF-READ
           PERFORM VF-CHECK-HEADER
           PERFORM VF-FIND-FOOTER
           PERFORM VF-PARSE-BUNDLE
           PERFORM VF-VALIDATE-INDEX
           IF WS-MODE = "fileinfo"
              PERFORM VF-SHOW-INFO
           ELSE
              PERFORM VF-DUMP-RECORD
           END-IF.

       VF-READ.
           CALL "CBL_OPEN_FILE" USING WS-FNAME, X"01", X"00", X"00",
              WS-HANDLE RETURNING WS-RC
           IF WS-RC NOT = 0
              MOVE "cannot open file" TO VOUT-LINE
              MOVE 16 TO VOUT-LEN PERFORM VF-BAD
           END-IF
           MOVE MSG-LEN TO VF-LEN
           MOVE VF-LEN TO WS-COUNT
           MOVE 0 TO WS-OFFSET
           CALL "CBL_READ_FILE" USING WS-HANDLE, WS-OFFSET, WS-COUNT,
              WS-FLAGS, VF RETURNING WS-RC
           CALL "CBL_CLOSE_FILE" USING WS-HANDLE.

      *> ---- byte readers over VF (VQ is a 1-based cursor) ----
       VF-RD-U32.
           COMPUTE B0 = FUNCTION ORD(VF(VQ:1)) - 1
           COMPUTE B1 = FUNCTION ORD(VF(VQ + 1:1)) - 1
           COMPUTE B2 = FUNCTION ORD(VF(VQ + 2:1)) - 1
           COMPUTE B3 = FUNCTION ORD(VF(VQ + 3:1)) - 1
           COMPUTE VR-U32 = B0 + B1 * 256 + B2 * 65536 + B3 * 16777216.

      *> A u64 read that refuses anything above 2^48. COBOL's widest binary is
      *> signed 64-bit, so a forged offset near 2^63 would overflow arithmetic
      *> before any bounds check could catch it. 256 TB is far past what this
      *> port can hold anyway, so the limit costs nothing and closes the hole.
       VF-RD-U64.
           COMPUTE B0 = FUNCTION ORD(VF(VQ:1)) - 1
           COMPUTE B1 = FUNCTION ORD(VF(VQ + 1:1)) - 1
           COMPUTE B2 = FUNCTION ORD(VF(VQ + 2:1)) - 1
           COMPUTE B3 = FUNCTION ORD(VF(VQ + 3:1)) - 1
           COMPUTE B4 = FUNCTION ORD(VF(VQ + 4:1)) - 1
           COMPUTE B5 = FUNCTION ORD(VF(VQ + 5:1)) - 1
           COMPUTE B6 = FUNCTION ORD(VF(VQ + 6:1)) - 1
           COMPUTE B7 = FUNCTION ORD(VF(VQ + 7:1)) - 1
           IF B6 NOT = 0 OR B7 NOT = 0
              MOVE "bad .verit file: value exceeds this port's 2^48 limit"
                 TO VOUT-LINE
              MOVE 52 TO VOUT-LEN PERFORM VF-BAD
           END-IF
           COMPUTE VR-U64 = B0 + B1 * 256 + B2 * 65536 + B3 * 16777216
              + B4 * 4294967296 + B5 * 1099511627776.

      *> ---- header (spec 3) ----
       VF-CHECK-HEADER.
           IF VF-LEN < 32
              MOVE "bad .verit file: truncated" TO VOUT-LINE
              MOVE 26 TO VOUT-LEN PERFORM VF-BAD
           END-IF
           IF VF(1:4) = "VRTC"
              MOVE "bad .verit file: deprecated .vertc container"
                 TO VOUT-LINE
              MOVE 44 TO VOUT-LEN PERFORM VF-BAD
           END-IF
           IF VF(1:4) NOT = "VRTF"
              MOVE "bad .verit file: bad magic" TO VOUT-LINE
              MOVE 26 TO VOUT-LEN PERFORM VF-BAD
           END-IF
           COMPUTE B0 = FUNCTION ORD(VF(5:1)) - 1
           IF B0 NOT = 1
              MOVE "bad .verit file: unsupported version" TO VOUT-LINE
              MOVE 36 TO VOUT-LEN PERFORM VF-BAD
           END-IF
           COMPUTE B1 = FUNCTION ORD(VF(6:1)) - 1
           COMPUTE B2 = FUNCTION ORD(VF(7:1)) - 1
           COMPUTE B3 = FUNCTION ORD(VF(8:1)) - 1
           IF B1 NOT = 0 OR B2 NOT = 0 OR B3 NOT = 0
              MOVE "bad .verit file: nonzero reserved header field"
                 TO VOUT-LINE
              MOVE 46 TO VOUT-LEN PERFORM VF-BAD
           END-IF
      *> required_features: an unknown bit means the file cannot be read
      *> correctly. optional_features (bytes 12..16) are ignored by design.
           MOVE 9 TO VQ PERFORM VF-RD-U32
           IF VR-U32 NOT = 0
              MOVE "bad .verit file: unsupported required feature bits"
                 TO VOUT-LINE
              MOVE 50 TO VOUT-LEN PERFORM VF-BAD
           END-IF
           MOVE 17 TO VQ PERFORM VF-RD-U64
           IF VR-U64 NOT = 0
              MOVE "bad .verit file: nonzero reserved header field"
                 TO VOUT-LINE
              MOVE 46 TO VOUT-LEN PERFORM VF-BAD
           END-IF
           MOVE 25 TO VQ PERFORM VF-RD-U64
           IF VR-U64 NOT = 0
              MOVE "bad .verit file: nonzero reserved header field"
                 TO VOUT-LINE
              MOVE 46 TO VOUT-LEN PERFORM VF-BAD
           END-IF.

      *> ---- CRC-32 over VF(CRC-P : CRC-N), result in CRC-V ----
      *> Bitwise, reusing this program's XOR32 helper. It only ever covers the
      *> 56-byte footer prefix, so a table would cost more than it saves.
       VF-CRC32.
           MOVE 4294967295 TO CRC-V
           MOVE 1 TO CRC-I
           PERFORM UNTIL CRC-I > CRC-N
              COMPUTE B0 = FUNCTION ORD(VF(CRC-P + CRC-I - 1:1)) - 1
              MOVE CRC-V TO XA MOVE B0 TO XB PERFORM XOR32
              MOVE XR TO CRC-V
              MOVE 1 TO CRC-K
              PERFORM 8 TIMES
                 COMPUTE CRC-LOW = FUNCTION MOD(CRC-V, 2)
                 COMPUTE CRC-V = FUNCTION INTEGER(CRC-V / 2)
                 IF CRC-LOW = 1
                    MOVE CRC-V TO XA MOVE 3988292384 TO XB
                    PERFORM XOR32
                    MOVE XR TO CRC-V
                 END-IF
              END-PERFORM
              ADD 1 TO CRC-I
           END-PERFORM
           MOVE CRC-V TO XA MOVE 4294967295 TO XB PERFORM XOR32
           MOVE XR TO CRC-V.

      *> ---- footer scan (spec 7.2) ----
      *> Scan back from the end over 8-aligned offsets. A candidate is accepted
      *> only if the trailing magic, the CRC, the zero reserved field, and the
      *> self-referential file_len == position + 64 all agree — which pins a
      *> footer to its own position, so VRTF bytes inside record data cannot be
      *> mistaken for one. The first hit is the newest generation, so an intact
      *> file resolves immediately and one torn mid-commit transparently opens
      *> at the previous generation.
       VF-FIND-FOOTER.
           IF VF-LEN < 96
              MOVE "bad .verit file: truncated" TO VOUT-LINE
              MOVE 26 TO VOUT-LEN PERFORM VF-BAD
           END-IF
           COMPUTE VF-FOOT-P = VF-LEN - 64
           COMPUTE VF-FOOT-P = VF-FOOT-P - FUNCTION MOD(VF-FOOT-P, 8)
           MOVE 0 TO VF-OK
           PERFORM UNTIL VF-OK = 1 OR VF-FOOT-P < 32
              PERFORM VF-TRY-FOOTER
              IF VF-OK = 0 SUBTRACT 8 FROM VF-FOOT-P END-IF
           END-PERFORM
           IF VF-OK = 0
              MOVE "no valid footer in .verit file" TO VOUT-LINE
              MOVE 30 TO VOUT-LEN PERFORM VF-BAD
           END-IF.

      *> Try the candidate at VF-FOOT-P (0-based). Sets VF-OK and the fields.
       VF-TRY-FOOTER.
           MOVE 0 TO VF-OK
           IF VF(VF-FOOT-P + 61:4) NOT = "VRTF" EXIT PARAGRAPH END-IF
           COMPUTE CRC-P = VF-FOOT-P + 1
           MOVE 56 TO CRC-N
           PERFORM VF-CRC32
           COMPUTE VQ = VF-FOOT-P + 57 PERFORM VF-RD-U32
           IF VR-U32 NOT = CRC-V EXIT PARAGRAPH END-IF
           COMPUTE VQ = VF-FOOT-P + 49 PERFORM VF-RD-U64
           IF VR-U64 NOT = 0 EXIT PARAGRAPH END-IF
           COMPUTE VQ = VF-FOOT-P + 33 PERFORM VF-RD-U64
           IF VR-U64 NOT = VF-FOOT-P + 64 EXIT PARAGRAPH END-IF
           MOVE VR-U64 TO VFT-FLEN
           COMPUTE VQ = VF-FOOT-P + 1 PERFORM VF-RD-U64
           MOVE VR-U64 TO VFT-GEN
           COMPUTE VQ = VF-FOOT-P + 9 PERFORM VF-RD-U64
           MOVE VR-U64 TO VFT-IDXOFF
           COMPUTE VQ = VF-FOOT-P + 17 PERFORM VF-RD-U64
           MOVE VR-U64 TO VFT-SCHOFF
           COMPUTE VQ = VF-FOOT-P + 25 PERFORM VF-RD-U32
           MOVE VR-U32 TO VFT-SCHLEN
           COMPUTE VQ = VF-FOOT-P + 29 PERFORM VF-RD-U32
           MOVE VR-U32 TO VFT-CNT
           COMPUTE VQ = VF-FOOT-P + 41 PERFORM VF-RD-U64
           MOVE VR-U64 TO VFT-NEXTID
           MOVE 1 TO VF-OK.

      *> ---- schema section (VRSB, spec 5) ----
      *> Every schema the index references must be here, or the file is not
      *> self-contained and is refused.
       VF-PARSE-BUNDLE.
           IF VFT-SCHOFF < 32 OR VFT-IDXOFF < VFT-SCHOFF
              MOVE "bad .verit file: schema section overlaps" TO VOUT-LINE
              MOVE 40 TO VOUT-LEN PERFORM VF-BAD
           END-IF
           IF VFT-SCHOFF + VFT-SCHLEN > VFT-IDXOFF
              MOVE "bad .verit file: schema section overlaps the index"
                 TO VOUT-LINE
              MOVE 49 TO VOUT-LEN PERFORM VF-BAD
           END-IF
           IF VFT-FLEN > VF-LEN
              MOVE "bad .verit file: footer claims more bytes than the image"
                 TO VOUT-LINE
              MOVE 55 TO VOUT-LEN PERFORM VF-BAD
           END-IF
           IF FUNCTION MOD(VFT-SCHOFF, 8) NOT = 0
              OR FUNCTION MOD(VFT-IDXOFF, 8) NOT = 0
              MOVE "bad .verit file: misaligned schema or index offset"
                 TO VOUT-LINE
              MOVE 50 TO VOUT-LEN PERFORM VF-BAD
           END-IF
      *> record_count is attacker-controlled: proven by arithmetic before
      *> anything is indexed (spec 10).
           IF VFT-IDXOFF + VFT-CNT * 40 NOT = VFT-FLEN - 64
              MOVE "bad .verit file: index does not end at the footer"
                 TO VOUT-LINE
              MOVE 48 TO VOUT-LEN PERFORM VF-BAD
           END-IF
           IF VFT-SCHLEN < 12
              MOVE "bad .verit file: schema bundle truncated" TO VOUT-LINE
              MOVE 40 TO VOUT-LEN PERFORM VF-BAD
           END-IF
           COMPUTE VQ = VFT-SCHOFF + 1
           IF VF(VQ:4) NOT = "VRSB"
              MOVE "bad .verit file: bad schema-bundle magic" TO VOUT-LINE
              MOVE 40 TO VOUT-LEN PERFORM VF-BAD
           END-IF
           COMPUTE B0 = FUNCTION ORD(VF(VQ + 4:1)) - 1
           IF B0 NOT = 1
              MOVE "bad .verit file: unsupported schema-bundle version"
                 TO VOUT-LINE
              MOVE 49 TO VOUT-LEN PERFORM VF-BAD
           END-IF
           COMPUTE VQ = VFT-SCHOFF + 9 PERFORM VF-RD-U32
           MOVE VR-U32 TO VS-CT
           IF VS-CT > 64
              MOVE "bad .verit file: more schemas than this port holds"
                 TO VOUT-LINE
              MOVE 49 TO VOUT-LEN PERFORM VF-BAD
           END-IF
           COMPUTE VQ = VFT-SCHOFF + 13
           MOVE 1 TO VF-J
           PERFORM UNTIL VF-J > VS-CT
              IF VQ + 3 > VFT-SCHOFF + VFT-SCHLEN
                 MOVE "bad .verit file: schema bundle truncated"
                    TO VOUT-LINE
                 MOVE 40 TO VOUT-LEN PERFORM VF-BAD
              END-IF
              PERFORM VF-RD-U32
              MOVE VR-U32 TO VS-LEN(VF-J)
              COMPUTE VQ = VQ + 4
              IF VQ + VS-LEN(VF-J) - 1 > VFT-SCHOFF + VFT-SCHLEN
                 MOVE "bad .verit file: schema bundle entry out of bounds"
                    TO VOUT-LINE
                 MOVE 49 TO VOUT-LEN PERFORM VF-BAD
              END-IF
              MOVE VQ TO VS-OFF(VF-J)
      *> The id is recomputed from the canonical bytes rather than trusted, so
      *> a tampered bundle is rejected instead of believed.
              PERFORM VF-SCHEMA-ID-OF
              COMPUTE VQ = VQ + VS-LEN(VF-J)
              ADD 1 TO VF-J
           END-PERFORM
           IF VQ NOT = VFT-SCHOFF + VFT-SCHLEN + 1
              MOVE "bad .verit file: trailing bytes after schema bundle"
                 TO VOUT-LINE
              MOVE 50 TO VOUT-LEN PERFORM VF-BAD
           END-IF.

      *> SHA-256 over this bundle entry's canonical bytes; first 16 bytes,
      *> stored little-endian, are the id as it appears on the wire.
       VF-SCHEMA-ID-OF.
           MOVE VF(VS-OFF(VF-J):VS-LEN(VF-J)) TO SHABUF(1:VS-LEN(VF-J))
           MOVE VS-LEN(VF-J) TO SHA-MSGLEN
           PERFORM SHA256-BYTES
      *> The id is the first 128 bits read big-endian, and the wire stores it
      *> little-endian — so the stored form is the digest reversed. VS-ID holds
      *> the wire form, ready to compare with an index entry byte for byte.
           MOVE 1 TO VF-I
           PERFORM 16 TIMES
              MOVE SHA-DIGEST(17 - VF-I:1) TO VS-ID(VF-J)(VF-I:1)
              ADD 1 TO VF-I
           END-PERFORM.


      *> ---- index (spec 6) ----
      *> Validate every entry once, so a later access cannot go out of bounds
      *> and the strictly-ascending id rule a binary search rests on is
      *> established rather than assumed.
       VF-VALIDATE-INDEX.
           MOVE 0 TO VE-PREV-ID
           MOVE 0 TO VF-I
           PERFORM UNTIL VF-I >= VFT-CNT
              PERFORM VF-READ-ENTRY
              IF VE-ID = 0
                 MOVE "bad .verit file: record id 0 is reserved"
                    TO VOUT-LINE
                 MOVE 40 TO VOUT-LEN PERFORM VF-BAD
              END-IF
              IF VE-ID NOT > VE-PREV-ID
                 MOVE "bad .verit file: record ids are not ascending"
                    TO VOUT-LINE
                 MOVE 46 TO VOUT-LEN PERFORM VF-BAD
              END-IF
              MOVE VE-ID TO VE-PREV-ID
              IF FUNCTION MOD(VE-OFF, 8) NOT = 0
                 MOVE "bad .verit file: misaligned record" TO VOUT-LINE
                 MOVE 34 TO VOUT-LEN PERFORM VF-BAD
              END-IF
              IF VE-OFF < 32
                 MOVE "bad .verit file: record overlaps the header"
                    TO VOUT-LINE
                 MOVE 43 TO VOUT-LEN PERFORM VF-BAD
              END-IF
              IF VE-OFF + VE-LEN > VFT-SCHOFF
                 MOVE "bad .verit file: record outside the record region"
                    TO VOUT-LINE
                 MOVE 48 TO VOUT-LEN PERFORM VF-BAD
              END-IF
              PERFORM VF-FIND-SCHEMA
              IF VF-FOUND = 0
                 MOVE "bad .verit file: index references a schema the section "
                    & "does not contain" TO VOUT-LINE
                 MOVE 71 TO VOUT-LEN PERFORM VF-BAD
              END-IF
              ADD 1 TO VF-I
           END-PERFORM
           IF VFT-NEXTID NOT > VE-PREV-ID
              MOVE "bad .verit file: next_record_id does not exceed every id"
                 TO VOUT-LINE
              MOVE 55 TO VOUT-LEN PERFORM VF-BAD
           END-IF.

      *> Read index entry VF-I (0-based) into VE-*.
       VF-READ-ENTRY.
           COMPUTE VQ = VFT-IDXOFF + VF-I * 40 + 1
           PERFORM VF-RD-U64
           MOVE VR-U64 TO VE-ID
           COMPUTE VQ = VQ + 8 PERFORM VF-RD-U64
           MOVE VR-U64 TO VE-OFF
           COMPUTE VQ = VQ + 8 PERFORM VF-RD-U64
           MOVE VR-U64 TO VE-LEN
           COMPUTE VQ = VQ + 8
           MOVE VF(VQ:16) TO VE-SID.

      *> Locate VE-SID in the schema section. Sets VF-FOUND / VF-J.
       VF-FIND-SCHEMA.
           MOVE 0 TO VF-FOUND
           MOVE 1 TO VF-J
           PERFORM UNTIL VF-J > VS-CT OR VF-FOUND = 1
              IF VS-ID(VF-J) = VE-SID
                 MOVE 1 TO VF-FOUND
              ELSE
                 ADD 1 TO VF-J
              END-IF
           END-PERFORM.

      *> ---- output ----
       VF-SHOW-INFO.
           MOVE SPACES TO VOUT-LINE
           MOVE 0 TO VOUT-LEN
           MOVE VFT-CNT TO VNUM-ED PERFORM VF-APPEND-NUM
           MOVE VFT-GEN TO VNUM-ED PERFORM VF-APPEND-NUM
           MOVE VFT-NEXTID TO VNUM-ED PERFORM VF-APPEND-NUM
           DISPLAY VOUT-LINE(1:VOUT-LEN - 1).

       VF-APPEND-NUM.
           MOVE FUNCTION TRIM(VNUM-ED) TO VOUT-LINE(VOUT-LEN + 1:)
           COMPUTE VOUT-LEN = VOUT-LEN
              + FUNCTION LENGTH(FUNCTION TRIM(VNUM-ED)) + 1
           MOVE " " TO VOUT-LINE(VOUT-LEN:1).

      *> Record VF-REC-IDX as "<id><TAB><schema-hex><TAB><json>" — the same
      *> three columns the corpus manifests carry, so the harness can compare
      *> them directly.
       VF-DUMP-RECORD.
           IF VF-REC-IDX < 0 OR VF-REC-IDX >= VFT-CNT
              MOVE "record index out of range" TO VOUT-LINE
              MOVE 24 TO VOUT-LEN PERFORM VF-BAD
           END-IF
           MOVE VF-REC-IDX TO VF-I
           PERFORM VF-READ-ENTRY
           PERFORM VF-FIND-SCHEMA
      *> Copy the record to the front of MSG, then its schema after it, and
      *> point ENV-SCHEMA-P at that. From here the message path runs unchanged.
           MOVE LOW-VALUES TO MSG
           MOVE VF(VE-OFF + 1:VE-LEN) TO MSG(1:VE-LEN)
           MOVE VE-LEN TO MSG-LEN
           COMPUTE VF-SCHP = VE-LEN + 8 - FUNCTION MOD(VE-LEN, 8) + 1
           MOVE VF(VS-OFF(VF-J):VS-LEN(VF-J))
              TO MSG(VF-SCHP:VS-LEN(VF-J))
           MOVE VE-LEN TO BND-END
           PERFORM PARSE-ENVELOPE
      *> PARSE-ENVELOPE took the schema length from the RECORD's envelope,
      *> which is 0 for a hash-only record. DECODE-DEFAULTS bounds itself with
      *> it, so leaving it would silently skip every schema's defaults section
      *> — and then CHECK-SCHEMA-ID would fail, because the id is recomputed
      *> from a schema missing its defaults. Take both from the section entry.
           MOVE VF-SCHP TO ENV-SCHEMA-P
           MOVE VS-LEN(VF-J) TO ENV-SCHEMA-LEN
      *> Widen to cover the schema while it is decoded, then narrow back to the
      *> record so a forged offset in the value arena cannot reach the schema.
           COMPUTE BND-END = VF-SCHP + VS-LEN(VF-J) - 1
           PERFORM DECODE-SCHEMA
           MOVE VE-LEN TO BND-END
           PERFORM COMPUTE-LAYOUTS
           PERFORM CHECK-SCHEMA-ID
           PERFORM DUMP-ROOT
           MOVE SPACES TO VOUT-LINE
           MOVE 0 TO VOUT-LEN
           MOVE VE-ID TO VNUM-ED
           MOVE FUNCTION TRIM(VNUM-ED) TO VOUT-LINE(1:)
           COMPUTE VOUT-LEN = FUNCTION LENGTH(FUNCTION TRIM(VNUM-ED))
           MOVE VTAB TO VOUT-LINE(VOUT-LEN + 1:1)
           ADD 1 TO VOUT-LEN
           MOVE SCHEMA-ID-HEX TO VOUT-LINE(VOUT-LEN + 1:32)
           ADD 32 TO VOUT-LEN
           MOVE VTAB TO VOUT-LINE(VOUT-LEN + 1:1)
           ADD 1 TO VOUT-LEN
           MOVE OUT(1:OUT-LEN) TO VOUT-LINE(VOUT-LEN + 1:OUT-LEN)
           ADD OUT-LEN TO VOUT-LEN
           DISPLAY VOUT-LINE(1:VOUT-LEN).

      *> ================= SHA-256 =================
       SHA-INIT.
           IF SHA-INITED = 0
              PERFORM VARYING SHA-I FROM 1 BY 1 UNTIL SHA-I > 64
                 COMPUTE HXI = (SHA-I - 1) * 8 + 1
                 MOVE SH-K-HEXR(HXI:8) TO HX8
                 PERFORM HEXPARSE
                 MOVE HXVAL TO SH-KV(SHA-I)
              END-PERFORM
              PERFORM VARYING SHA-I FROM 1 BY 1 UNTIL SHA-I > 8
                 COMPUTE HXI = (SHA-I - 1) * 8 + 1
                 MOVE SH-H0-HEX(HXI:8) TO HX8
                 PERFORM HEXPARSE
                 MOVE HXVAL TO SH-H0V(SHA-I)
              END-PERFORM
              MOVE 1 TO SHA-INITED
           END-IF.

      *> hash SHABUF(1:SHA-MSGLEN) -> SHA-DIGEST (32 bytes)
       SHA256-BYTES.
           PERFORM SHA-INIT
           MOVE SHA-MSGLEN TO SHA-PLEN
           ADD 1 TO SHA-PLEN
           MOVE FUNCTION CHAR(129) TO SHABUF(SHA-PLEN:1)
           PERFORM UNTIL FUNCTION MOD(SHA-PLEN, 64) = 56
              ADD 1 TO SHA-PLEN
              MOVE FUNCTION CHAR(1) TO SHABUF(SHA-PLEN:1)
           END-PERFORM
           COMPUTE SHA-BITS = SHA-MSGLEN * 8
           MOVE SHA-BITS TO SHA-T
           PERFORM VARYING SHA-I FROM 8 BY -1 UNTIL SHA-I < 1
              COMPUTE SHA-B = FUNCTION MOD(SHA-T, 256)
              COMPUTE SHA-T = FUNCTION INTEGER(SHA-T / 256)
              COMPUTE SHA-POS = SHA-PLEN + SHA-I
              MOVE FUNCTION CHAR(SHA-B + 1) TO SHABUF(SHA-POS:1)
           END-PERFORM
           ADD 8 TO SHA-PLEN
           PERFORM VARYING SHA-I FROM 1 BY 1 UNTIL SHA-I > 8
              MOVE SH-H0V(SHA-I) TO SH-H(SHA-I)
           END-PERFORM
           COMPUTE SHA-NBLK = SHA-PLEN / 64
           PERFORM VARYING SHA-BLK FROM 0 BY 1 UNTIL SHA-BLK >= SHA-NBLK
              COMPUTE SHA-BASE = SHA-BLK * 64
              PERFORM SHA-BLOCK
           END-PERFORM
           PERFORM VARYING SHA-I FROM 1 BY 1 UNTIL SHA-I > 8
              MOVE SH-H(SHA-I) TO APV
              COMPUTE SHA-P0 = (SHA-I - 1) * 4 + 1
              PERFORM SHA-WORD-BE
           END-PERFORM.

      *> write the 32-bit value APV big-endian into SHA-DIGEST(SHA-P0:4)
       SHA-WORD-BE.
           MOVE APV TO SHA-T
           COMPUTE SHA-B = FUNCTION MOD(SHA-T, 256)
           COMPUTE SHA-POS = SHA-P0 + 3
           MOVE FUNCTION CHAR(SHA-B + 1) TO SHA-DIGEST(SHA-POS:1)
           COMPUTE SHA-T = FUNCTION INTEGER(SHA-T / 256)
           COMPUTE SHA-B = FUNCTION MOD(SHA-T, 256)
           COMPUTE SHA-POS = SHA-P0 + 2
           MOVE FUNCTION CHAR(SHA-B + 1) TO SHA-DIGEST(SHA-POS:1)
           COMPUTE SHA-T = FUNCTION INTEGER(SHA-T / 256)
           COMPUTE SHA-B = FUNCTION MOD(SHA-T, 256)
           COMPUTE SHA-POS = SHA-P0 + 1
           MOVE FUNCTION CHAR(SHA-B + 1) TO SHA-DIGEST(SHA-POS:1)
           COMPUTE SHA-T = FUNCTION INTEGER(SHA-T / 256)
           COMPUTE SHA-B = FUNCTION MOD(SHA-T, 256)
           MOVE FUNCTION CHAR(SHA-B + 1) TO SHA-DIGEST(SHA-P0:1).

       SHA-BLOCK.
           PERFORM VARYING SHA-I FROM 1 BY 1 UNTIL SHA-I > 16
              COMPUTE SHA-P0 = SHA-BASE + (SHA-I - 1) * 4 + 1
              COMPUTE B0 = FUNCTION ORD(SHABUF(SHA-P0:1)) - 1
              COMPUTE B1 = FUNCTION ORD(SHABUF(SHA-P0 + 1:1)) - 1
              COMPUTE B2 = FUNCTION ORD(SHABUF(SHA-P0 + 2:1)) - 1
              COMPUTE B3 = FUNCTION ORD(SHABUF(SHA-P0 + 3:1)) - 1
              COMPUTE SH-W(SHA-I) =
                 B0 * 16777216 + B1 * 65536 + B2 * 256 + B3
           END-PERFORM
           PERFORM VARYING SHA-I FROM 17 BY 1 UNTIL SHA-I > 64
              COMPUTE SHA-IDX = SHA-I - 15
              MOVE SH-W(SHA-IDX) TO ROT-X MOVE 7 TO ROT-N
              PERFORM ROTR32 MOVE ROT-R TO T1V
              MOVE SH-W(SHA-IDX) TO ROT-X MOVE 18 TO ROT-N
              PERFORM ROTR32 MOVE ROT-R TO T2V
              MOVE SH-W(SHA-IDX) TO SHR-X MOVE 3 TO SHR-N
              PERFORM SHR32 MOVE SHR-R TO T3V
              MOVE T1V TO XA MOVE T2V TO XB PERFORM XOR32
              MOVE XR TO XA MOVE T3V TO XB PERFORM XOR32
              MOVE XR TO SS0
              COMPUTE SHA-IDX = SHA-I - 2
              MOVE SH-W(SHA-IDX) TO ROT-X MOVE 17 TO ROT-N
              PERFORM ROTR32 MOVE ROT-R TO T1V
              MOVE SH-W(SHA-IDX) TO ROT-X MOVE 19 TO ROT-N
              PERFORM ROTR32 MOVE ROT-R TO T2V
              MOVE SH-W(SHA-IDX) TO SHR-X MOVE 10 TO SHR-N
              PERFORM SHR32 MOVE SHR-R TO T3V
              MOVE T1V TO XA MOVE T2V TO XB PERFORM XOR32
              MOVE XR TO XA MOVE T3V TO XB PERFORM XOR32
              MOVE XR TO SS1
              COMPUTE SHA-IDX1 = SHA-I - 16
              COMPUTE SHA-IDX2 = SHA-I - 7
              COMPUTE SH-W(SHA-I) = FUNCTION MOD(
                 SH-W(SHA-IDX1) + SS0 + SH-W(SHA-IDX2) + SS1, 4294967296)
           END-PERFORM
           MOVE SH-H(1) TO AA
           MOVE SH-H(2) TO BB
           MOVE SH-H(3) TO CC
           MOVE SH-H(4) TO DD
           MOVE SH-H(5) TO EE
           MOVE SH-H(6) TO FFV
           MOVE SH-H(7) TO GG
           MOVE SH-H(8) TO HHV
           PERFORM VARYING SHA-I FROM 1 BY 1 UNTIL SHA-I > 64
              MOVE EE TO ROT-X MOVE 6 TO ROT-N PERFORM ROTR32
              MOVE ROT-R TO T1V
              MOVE EE TO ROT-X MOVE 11 TO ROT-N PERFORM ROTR32
              MOVE ROT-R TO T2V
              MOVE EE TO ROT-X MOVE 25 TO ROT-N PERFORM ROTR32
              MOVE ROT-R TO T3V
              MOVE T1V TO XA MOVE T2V TO XB PERFORM XOR32
              MOVE XR TO XA MOVE T3V TO XB PERFORM XOR32
              MOVE XR TO SS1
              MOVE EE TO XA MOVE FFV TO XB PERFORM AND32
              MOVE XR TO CH1
              COMPUTE NOTV = 4294967295 - EE
              MOVE NOTV TO XA MOVE GG TO XB PERFORM AND32
              MOVE XR TO CH2
              MOVE CH1 TO XA MOVE CH2 TO XB PERFORM XOR32
              MOVE XR TO CHV
              COMPUTE TT1 = FUNCTION MOD(
                 HHV + SS1 + CHV + SH-KV(SHA-I) + SH-W(SHA-I), 4294967296)
              MOVE AA TO ROT-X MOVE 2 TO ROT-N PERFORM ROTR32
              MOVE ROT-R TO T1V
              MOVE AA TO ROT-X MOVE 13 TO ROT-N PERFORM ROTR32
              MOVE ROT-R TO T2V
              MOVE AA TO ROT-X MOVE 22 TO ROT-N PERFORM ROTR32
              MOVE ROT-R TO T3V
              MOVE T1V TO XA MOVE T2V TO XB PERFORM XOR32
              MOVE XR TO XA MOVE T3V TO XB PERFORM XOR32
              MOVE XR TO SS0
              MOVE AA TO XA MOVE BB TO XB PERFORM AND32 MOVE XR TO M1
              MOVE AA TO XA MOVE CC TO XB PERFORM AND32 MOVE XR TO M2
              MOVE BB TO XA MOVE CC TO XB PERFORM AND32 MOVE XR TO M3
              MOVE M1 TO XA MOVE M2 TO XB PERFORM XOR32
              MOVE XR TO XA MOVE M3 TO XB PERFORM XOR32
              MOVE XR TO MAJV
              COMPUTE TT2 = FUNCTION MOD(SS0 + MAJV, 4294967296)
              MOVE GG TO HHV
              MOVE FFV TO GG
              MOVE EE TO FFV
              COMPUTE EE = FUNCTION MOD(DD + TT1, 4294967296)
              MOVE CC TO DD
              MOVE BB TO CC
              MOVE AA TO BB
              COMPUTE AA = FUNCTION MOD(TT1 + TT2, 4294967296)
           END-PERFORM
           COMPUTE SH-H(1) = FUNCTION MOD(SH-H(1) + AA, 4294967296)
           COMPUTE SH-H(2) = FUNCTION MOD(SH-H(2) + BB, 4294967296)
           COMPUTE SH-H(3) = FUNCTION MOD(SH-H(3) + CC, 4294967296)
           COMPUTE SH-H(4) = FUNCTION MOD(SH-H(4) + DD, 4294967296)
           COMPUTE SH-H(5) = FUNCTION MOD(SH-H(5) + EE, 4294967296)
           COMPUTE SH-H(6) = FUNCTION MOD(SH-H(6) + FFV, 4294967296)
           COMPUTE SH-H(7) = FUNCTION MOD(SH-H(7) + GG, 4294967296)
           COMPUTE SH-H(8) = FUNCTION MOD(SH-H(8) + HHV, 4294967296).

       ROTR32.
           COMPUTE ROT-HI = FUNCTION INTEGER(ROT-X / (2 ** ROT-N))
           COMPUTE ROT-LO = FUNCTION MOD(
              ROT-X * (2 ** (32 - ROT-N)), 4294967296)
           COMPUTE ROT-R = ROT-HI + ROT-LO.

       SHR32.
           COMPUTE SHR-R = FUNCTION INTEGER(SHR-X / (2 ** SHR-N)).

       XOR32.
           MOVE 0 TO XR
           MOVE 1 TO XBIT
           MOVE XA TO XTA
           MOVE XB TO XTB
           PERFORM 32 TIMES
              COMPUTE XBA = FUNCTION MOD(XTA, 2)
              COMPUTE XBB = FUNCTION MOD(XTB, 2)
              IF XBA NOT = XBB
                 COMPUTE XR = XR + XBIT
              END-IF
              COMPUTE XTA = FUNCTION INTEGER(XTA / 2)
              COMPUTE XTB = FUNCTION INTEGER(XTB / 2)
              COMPUTE XBIT = XBIT * 2
           END-PERFORM.

       AND32.
           MOVE 0 TO XR
           MOVE 1 TO XBIT
           MOVE XA TO XTA
           MOVE XB TO XTB
           PERFORM 32 TIMES
              COMPUTE XBA = FUNCTION MOD(XTA, 2)
              COMPUTE XBB = FUNCTION MOD(XTB, 2)
              IF XBA = 1 AND XBB = 1
                 COMPUTE XR = XR + XBIT
              END-IF
              COMPUTE XTA = FUNCTION INTEGER(XTA / 2)
              COMPUTE XTB = FUNCTION INTEGER(XTB / 2)
              COMPUTE XBIT = XBIT * 2
           END-PERFORM.

       HEXPARSE.
           MOVE 0 TO HXVAL
           PERFORM VARYING HXI FROM 1 BY 1 UNTIL HXI > 8
              MOVE HX8(HXI:1) TO HXC
              PERFORM HEXNIB
              COMPUTE HXVAL = HXVAL * 16 + HXN
           END-PERFORM.
       HEXNIB.
           MOVE 0 TO HXN
           PERFORM VARYING HXJ FROM 1 BY 1 UNTIL HXJ > 16
              IF HEXCH(HXJ:1) = HXC
                 COMPUTE HXN = HXJ - 1
              END-IF
           END-PERFORM.

       SHA-SELFTEST.
      *> FIPS 180-4 vectors: "abc" and the empty string
           MOVE FUNCTION CHAR(98) TO SHABUF(1:1)
           MOVE FUNCTION CHAR(99) TO SHABUF(2:1)
           MOVE FUNCTION CHAR(100) TO SHABUF(3:1)
           MOVE 3 TO SHA-MSGLEN
           PERFORM SHA256-BYTES
           PERFORM SHA-PRINT-DIGEST
           MOVE 0 TO SHA-MSGLEN
           PERFORM SHA256-BYTES
           PERFORM SHA-PRINT-DIGEST.
       SHA-PRINT-DIGEST.
           MOVE SPACES TO OUT
           MOVE 0 TO OUT-LEN
           PERFORM VARYING SHA-I FROM 1 BY 1 UNTIL SHA-I > 32
              COMPUTE B0 = FUNCTION ORD(SHA-DIGEST(SHA-I:1)) - 1
              COMPUTE B1 = FUNCTION MOD(B0, 16)
              COMPUTE B2 = (B0 - B1) / 16
              MOVE HEXCH(B2 + 1:1) TO OUT(OUT-LEN + 1:1)
              MOVE HEXCH(B1 + 1:1) TO OUT(OUT-LEN + 2:1)
              ADD 2 TO OUT-LEN
           END-PERFORM
           DISPLAY OUT(1:OUT-LEN).
