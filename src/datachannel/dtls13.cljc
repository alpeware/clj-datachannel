(ns datachannel.dtls13
  "BIP-047 Phase 3A: Pure Sans-IO RFC 9147 DTLS 1.3 + X25519MLKEM768 (0x11EC) core.
   Implements:
   - RFC 5869 / RFC 8446 / RFC 9147 HKDF-SHA256 key schedule & traffic key derivation
   - RFC 9147 Unified Record Layer (001C S L E E) with AES-128-GCM AEAD + AES-128-ECB `sn_key` masking
   - MTU-safe handshake fragmentation (<= 1,200 B UDP datagrams) & BIP-028 bounded reassembly
   - RFC 9147 §7 ACK (ContentType 26) record encode/decode & HRR <= 1 cap
   - Exact 3-outcome WebRTC version+group negotiation & RFC 8446 §4.1.3 DOWNGRD\\x01 sentinel
   - X25519MLKEM768 (0x11EC) wire shares (1,216 B client / 1,120 B server), 64 B IKM combiner,
     and pluggable `IDtlsKemProvider` (JDK 25+ native -> BC 1.87 reflection probe -> vendored Noble JS)."
  (:require [datachannel.buffer :as b]
            #?(:cljs ["datachannel.noble-mlkem768"])
            #?(:cljs [goog.object :as gobj]))
  #?(:clj
     (:import [javax.crypto Cipher]
              [javax.crypto.spec GCMParameterSpec SecretKeySpec])))

#?(:cljs
   (def ^:private node-crypto
     (when (exists? js/require)
       (js/require "node:crypto"))))

;; =============================================================================
;; 1. RFC 9147 / RFC 8446 / IANA Constants
;; =============================================================================

(def ^:const DTLS-VERSION-1-2 "DTLS 1.2 protocol version (0xFEFD)." 0xFEFD)
(def ^:const DTLS-VERSION-1-3 "DTLS 1.3 protocol version (0xFEFC)." 0xFEFC)

(def ^:const GROUP-SECP256R1 "IANA NamedGroup secp256r1 (0x0017)." 0x0017)
(def ^:const GROUP-X25519 "IANA NamedGroup x25519 (0x001D)." 0x001D)
(def ^:const GROUP-X25519MLKEM768 "IANA NamedGroup X25519MLKEM768 (0x11EC)." 0x11EC)

(def ^:const CONTENT-TYPE-ALERT "DTLS Alert content type (21)." 21)
(def ^:const CONTENT-TYPE-HANDSHAKE "DTLS Handshake content type (22)." 22)
(def ^:const CONTENT-TYPE-APP-DATA "DTLS Application Data content type (23)." 23)
(def ^:const CONTENT-TYPE-ACK "RFC 9147 §7 DTLS 1.3 ACK content type (26)." 26)

(def ^:const MLKEM768-EK-BYTES "FIPS 203 ML-KEM-768 encapsulation key length (1,184 B)." 1184)
(def ^:const MLKEM768-DK-BYTES "FIPS 203 ML-KEM-768 decapsulation key length (2,400 B)." 2400)
(def ^:const MLKEM768-CT-BYTES "FIPS 203 ML-KEM-768 ciphertext length (1,088 B)." 1088)
(def ^:const MLKEM768-SS-BYTES "FIPS 203 ML-KEM-768 shared secret length (32 B)." 32)
(def ^:const X25519-PUB-BYTES "X25519 public key / shared secret length (32 B)." 32)

(def ^:const X25519MLKEM768-CLIENT-SHARE-BYTES
  "draft-ietf-tls-ecdhe-mlkem client key_share length: 1,184 B ek || 32 B X25519 pub."
  1216)

(def ^:const X25519MLKEM768-SERVER-SHARE-BYTES
  "draft-ietf-tls-ecdhe-mlkem server key_share length: 1,088 B ct || 32 B X25519 pub."
  1120)

(def ^:const X25519MLKEM768-IKM-BYTES
  "draft-ietf-tls-ecdhe-mlkem combined IKM length: 32 B ML-KEM ss || 32 B X25519 ss."
  64)

(def ^:const DEFAULT-MAX-DATAGRAM-BYTES
  "Conservative UDP datagram MTU cap (1,200 B) for IPv6/NAT-safe DTLS 1.3 fragmentation."
  1200)

(def ^:const MAX-HS-MSG-BYTES
  "BIP-028 bounded maximum handshake message size (64 KiB)."
  65536)

(def ^:const MAX-FRAG-CACHE-ENTRIES
  "BIP-028 bounded maximum incomplete handshake messages in `:frag-cache` (32)."
  32)

(def ^:const MAX-HRR-PER-HANDSHAKE
  "RFC 9147 HelloRetryRequest cap per handshake (<= 1)."
  1)

(def DOWNGRD-TLS12-SENTINEL
  "RFC 8446 §4.1.3 / RFC 9147 §5.3 ServerHello.random[24..31] DTLS 1.2 downgrade sentinel."
  (b/bytes-from-seq [0x44 0x4F 0x57 0x4E 0x47 0x52 0x44 0x01]))

(defn- fail-diagnose
  ([reason] (fail-diagnose reason nil))
  ([reason details]
   (cond-> {:ok? false
            :error reason
            :diagnose (cond-> {:effect :diagnose :reason reason}
                        (map? details) (merge details))}
     (map? details) (merge details))))

(defn- all-zero-bytes?
  [bs]
  (let [n (b/blength bs)]
    (loop [i 0
           acc 0]
      (if (= i n)
        (zero? acc)
        (recur (inc i) (bit-or acc (b/bget-u8 bs i)))))))

(defn- constant-time-bytes=
  [a b-arr]
  (let [na (b/blength a)
        nb (b/blength b-arr)]
    (if (not= na nb)
      false
      (loop [i 0
             diff 0]
        (if (= i na)
          (zero? diff)
          (recur (inc i) (bit-or diff (bit-xor (b/bget-u8 a i) (b/bget-u8 b-arr i)))))))))

(defn- read-u16
  [bs idx]
  (bit-or (bit-shift-left (b/bget-u8 bs idx) 8)
          (b/bget-u8 bs (inc idx))))

(defn- read-u24
  [bs idx]
  (bit-or (bit-shift-left (b/bget-u8 bs idx) 16)
          (bit-shift-left (b/bget-u8 bs (+ idx 1)) 8)
          (b/bget-u8 bs (+ idx 2))))

(defn- write-u16!
  [bs idx v]
  (b/bset-u8! bs idx (bit-and (unsigned-bit-shift-right (long v) 8) 0xFF))
  (b/bset-u8! bs (inc idx) (bit-and (long v) 0xFF))
  bs)

(defn- write-u24!
  [bs idx v]
  (b/bset-u8! bs idx (bit-and (unsigned-bit-shift-right (long v) 16) 0xFF))
  (b/bset-u8! bs (+ idx 1) (bit-and (unsigned-bit-shift-right (long v) 8) 0xFF))
  (b/bset-u8! bs (+ idx 2) (bit-and (long v) 0xFF))
  bs)

(defn- read-u64-safe
  [bs idx]
  (loop [i 0
         acc 0]
    (if (= i 8)
      acc
      (recur (inc i) (+ (* acc 256) (b/bget-u8 bs (+ idx i)))))))

(defn- write-u64!
  [bs idx v]
  (loop [i 7
         rem-v (long v)]
    (when (>= i 0)
      (b/bset-u8! bs (+ idx i) (int (mod rem-v 256)))
      (recur (dec i) (quot rem-v 256))))
  bs)

;; =============================================================================
;; 2. RFC 5869 / RFC 8446 / RFC 9147 HKDF-SHA256 Key Schedule
;; =============================================================================

(defn hkdf-extract
  "RFC 5869 §2.2 HKDF-Extract(salt, IKM) using HMAC-SHA256."
  [salt ikm]
  (let [eff-salt (if (and salt (pos? (b/blength salt)))
                   salt
                   (b/alloc-bytes 32))]
    (b/hmac-sha256 eff-salt ikm)))

(defn hkdf-expand
  "RFC 5869 §2.3 HKDF-Expand(PRK, info, L) using HMAC-SHA256."
  [prk info length]
  (let [target-len (long length)]
    (if (zero? target-len)
      b/empty-bytes
      (let [n (long (quot (+ target-len 31) 32))
            info-bs (or info b/empty-bytes)]
        (loop [i 1
               t-prev b/empty-bytes
               acc []]
          (if (> i n)
            (b/bslice (b/bconcat acc) 0 target-len)
            (let [counter (b/bytes-from-seq [i])
                  t-i (b/hmac-sha256 prk (b/bconcat [t-prev info-bs counter]))]
              (recur (inc i) t-i (conj acc t-i)))))))))

(defn hkdf-expand-label
  "RFC 9147 §5.9 / RFC 8446 §7.1 HKDF-Expand-Label(Secret, Label, Context, Length)
   with mandatory 6-byte `\"dtls13\"` prefix (no trailing space, distinct from TLS 1.3's `\"tls13 \"`)."
  [secret label context length]
  (let [full-label (b/utf8->bytes (str "dtls13" label))
        ctx-bs (or context b/empty-bytes)
        llen (b/blength full-label)
        clen (b/blength ctx-bs)
        info (b/alloc-bytes (+ 2 1 llen 1 clen))]
    (write-u16! info 0 length)
    (b/bset-u8! info 2 llen)
    (b/bcopy! full-label 0 info 3 llen)
    (b/bset-u8! info (+ 3 llen) clen)
    (b/bcopy! ctx-bs 0 info (+ 4 llen) clen)
    (hkdf-expand secret info length)))

(defn derive-secret
  "RFC 8446 §7.1 Derive-Secret(Secret, Label, Transcript-Hash)."
  [secret label transcript-hash]
  (hkdf-expand-label secret label (or transcript-hash (b/sha256-bytes b/empty-bytes)) 32))

(defn derive-traffic-keys
  "RFC 9147 §4.2.3 Derives AES-128-GCM traffic `{:key (16 B) :iv (12 B) :sn-key (16 B)}`
   from a 32-byte DTLS 1.3 traffic secret."
  [traffic-secret]
  {:key (hkdf-expand-label traffic-secret "key" b/empty-bytes 16)
   :iv (hkdf-expand-label traffic-secret "iv" b/empty-bytes 12)
   :sn-key (hkdf-expand-label traffic-secret "sn" b/empty-bytes 16)})

(defn derive-handshake-schedule
  "RFC 8446 §7.1 DTLS 1.3 key schedule from `shared-secret` (e.g., 64 B X25519MLKEM768 IKM)
   and `transcript-hash` (SHA-256 of ClientHello || ServerHello)."
  [shared-secret transcript-hash]
  (let [zeros32 (b/alloc-bytes 32)
        empty-hash (b/sha256-bytes b/empty-bytes)
        early-secret (hkdf-extract zeros32 zeros32)
        derived-hs (derive-secret early-secret "derived" empty-hash)
        handshake-secret (hkdf-extract derived-hs shared-secret)
        c-hs-ts (derive-secret handshake-secret "c hs traffic" transcript-hash)
        s-hs-ts (derive-secret handshake-secret "s hs traffic" transcript-hash)
        derived-ms (derive-secret handshake-secret "derived" empty-hash)
        master-secret (hkdf-extract derived-ms zeros32)]
    {:early-secret early-secret
     :handshake-secret handshake-secret
     :client-hs-traffic-secret c-hs-ts
     :server-hs-traffic-secret s-hs-ts
     :master-secret master-secret}))

;; =============================================================================
;; 3. Portable AES-128-GCM & AES-128-ECB (`sn_key`) Primitives
;; =============================================================================

(defn- aes-128-ecb-block
  "Encrypts a single 16-byte block with AES-128-ECB (RFC 9147 §4.2.3 `sn_key` mask)."
  [key16 block16]
  #?(:clj
     (let [cipher (Cipher/getInstance "AES/ECB/NoPadding")
           ks (SecretKeySpec. ^bytes key16 "AES")]
       (.init cipher Cipher/ENCRYPT_MODE ks)
       (.doFinal cipher ^bytes block16))
     :cljs
     (let [cipher (js-invoke node-crypto "createCipheriv" "aes-128-ecb" (js/Buffer.from key16) nil)]
       (js-invoke cipher "setAutoPadding" false)
       (let [out (js/Buffer.concat #js [(js-invoke cipher "update" (js/Buffer.from block16))
                                        (js-invoke cipher "final")])]
         (js/Uint8Array. out)))))

(defn- aes-128-gcm-encrypt
  "Encrypts `plaintext` with AES-128-GCM under `key16`, `nonce12`, `aad`, returning `ciphertext || tag16`."
  [key16 nonce12 aad plaintext]
  #?(:clj
     (let [cipher (Cipher/getInstance "AES/GCM/NoPadding")
           ks (SecretKeySpec. ^bytes key16 "AES")
           spec (GCMParameterSpec. 128 ^bytes nonce12)]
       (.init cipher Cipher/ENCRYPT_MODE ks spec)
       (when (and aad (pos? (b/blength aad)))
         (.updateAAD cipher ^bytes aad))
       (.doFinal cipher ^bytes plaintext))
     :cljs
     (let [cipher (js-invoke node-crypto "createCipheriv" "aes-128-gcm" (js/Buffer.from key16) (js/Buffer.from nonce12))]
       (when (and aad (pos? (b/blength aad)))
         (js-invoke cipher "setAAD" (js/Buffer.from aad)))
       (let [ct (js/Buffer.concat #js [(js-invoke cipher "update" (js/Buffer.from plaintext))
                                       (js-invoke cipher "final")])
             tag (js-invoke cipher "getAuthTag")]
         (js/Uint8Array. (js/Buffer.concat #js [ct tag]))))))

(defn- aes-128-gcm-decrypt
  "Decrypts `ct-and-tag` (`ciphertext || tag16`) with AES-128-GCM, returning plaintext bytes or nil on auth failure."
  [key16 nonce12 aad ct-and-tag]
  (let [total (b/blength ct-and-tag)]
    (when (>= total 16)
      (try
        #?(:clj
           (let [cipher (Cipher/getInstance "AES/GCM/NoPadding")
                 ks (SecretKeySpec. ^bytes key16 "AES")
                 spec (GCMParameterSpec. 128 ^bytes nonce12)]
             (.init cipher Cipher/DECRYPT_MODE ks spec)
             (when (and aad (pos? (b/blength aad)))
               (.updateAAD cipher ^bytes aad))
             (.doFinal cipher ^bytes ct-and-tag))
           :cljs
           (let [ct-len (- total 16)
                 ct (js/Buffer.from (b/bslice ct-and-tag 0 ct-len))
                 tag (js/Buffer.from (b/bslice ct-and-tag ct-len total))
                 decipher (js-invoke node-crypto "createDecipheriv" "aes-128-gcm" (js/Buffer.from key16) (js/Buffer.from nonce12))]
             (when (and aad (pos? (b/blength aad)))
               (js-invoke decipher "setAAD" (js/Buffer.from aad)))
             (js-invoke decipher "setAuthTag" tag)
             (js/Uint8Array. (js/Buffer.concat #js [(js-invoke decipher "update" ct)
                                                    (js-invoke decipher "final")]))))
        (catch #?(:clj Throwable :cljs :default) _ nil)))))

(defn build-record-nonce
  "RFC 9147 §4.2 / RFC 8446 §5.3: Each DTLS 1.3 epoch has its own traffic key + IV, so the
   per-record AEAD nonce is `iv12 XOR (16 zero bits || 48-bit seq_num)` in the trailing 8 bytes."
  [iv12 seq-num]
  (let [nonce (b/bslice iv12 0 12)
        seq-buf (b/alloc-bytes 8)]
    ;; Leading 2 bytes of seq-buf stay 0x0000; 48-bit sequence number in bytes 2..7
    ;; Use quot/mod (safe up to 2^53 in JS, avoiding 32-bit JS bitwise shift truncation!)
    (loop [i 5
           rem-s (long seq-num)]
      (when (>= i 0)
        (b/bset-u8! seq-buf (+ 2 i) (int (mod rem-s 256)))
        (recur (dec i) (quot rem-s 256))))
    (dotimes [i 8]
      (b/bset-u8! nonce (+ 4 i) (bit-xor (b/bget-u8 nonce (+ 4 i)) (b/bget-u8 seq-buf i))))
    nonce))

;; =============================================================================
;; 4. RFC 9147 Unified Record Layer (`001C S L E E` + `sn_key` Masking)
;; =============================================================================

(defn compute-sn-mask
  "RFC 9147 §4.2.3 computes the 2-byte sequence-number XOR mask as the first 2 bytes
   of AES-128-ECB(sn_key, ciphertext[0..15])."
  [sn-key ciphertext]
  (when (>= (b/blength ciphertext) 16)
    (let [mask16 (aes-128-ecb-block sn-key (b/bslice ciphertext 0 16))]
      (read-u16 mask16 0))))

(defn encode-unified-record
  "Encodes a DTLS 1.3 ciphertext record using the RFC 9147 Unified Header (`0010 S L E E` =
   no CID, optional 16-bit vs 8-bit seq-num `S`, optional 16-bit length `L`, 2-bit low epoch `EE`),
   AES-128-GCM AEAD over `plaintext || content-type` with the unmasked header as AAD, and `sn_key`
   XOR masking on the transmitted sequence number (default `:seq16? true :has-len? true`)."
  [{:keys [epoch seq-num key iv sn-key content-type plaintext seq16? has-len?]
    :or {seq16? true has-len? true}}]
  (let [plain-bs (or plaintext b/empty-bytes)
        inner (b/bconcat [plain-bs (b/bytes-from-seq [(bit-and (long content-type) 0xFF)])])
        ct-len (+ (b/blength inner) 16)
        hdr-byte (bit-or 0x20
                         (if seq16? 0x08 0x00)
                         (if has-len? 0x04 0x00)
                         (bit-and (long epoch) 0x03))
        seq-len (if seq16? 2 1)
        hdr-len (+ 1 seq-len (if has-len? 2 0))
        aad-hdr (b/alloc-bytes hdr-len)
        _ (b/bset-u8! aad-hdr 0 hdr-byte)
        _ (if seq16?
            (write-u16! aad-hdr 1 (bit-and (long seq-num) 0xFFFF))
            (b/bset-u8! aad-hdr 1 (bit-and (long seq-num) 0xFF)))
        _ (when has-len?
            (write-u16! aad-hdr (+ 1 seq-len) ct-len))
        nonce (build-record-nonce iv seq-num)
        ct (aes-128-gcm-encrypt key nonce aad-hdr inner)
        mask (compute-sn-mask sn-key ct)
        wire-hdr (b/bslice aad-hdr 0 hdr-len)]
    (if seq16?
      (write-u16! wire-hdr 1 (bit-xor (bit-and (long seq-num) 0xFFFF) mask))
      (b/bset-u8! wire-hdr 1 (bit-xor (bit-and (long seq-num) 0xFF)
                                      (bit-and (unsigned-bit-shift-right mask 8) 0xFF))))
    (b/bconcat [wire-hdr ct])))

(defn reconstruct-seq-num
  "RFC 9147 §4.2.2 reconstructs the full 48-bit sequence number from the 16-bit (or 8-bit)
   wire sequence number and the receiver's expected `next-rx-seq` (default 0) by choosing the
   valid 48-bit value congruent to `wire-seq (mod modulus)` numerically closest to `next-rx-seq`."
  ([wire-seq16 next-rx-seq]
   (reconstruct-seq-num wire-seq16 next-rx-seq 65536))
  ([wire-seq next-rx-seq modulus]
   (let [m (long modulus)
         w (mod (long wire-seq) m)
         expected (max 0 (long (or next-rx-seq 0)))
         max-seq 281474976710655 ;; (2^48 - 1)
         epoch-hi (long (* (quot expected m) m))
         c0 (+ epoch-hi w)
         candidates (filter #(and (>= % 0) (<= % max-seq))
                            [(- c0 m) c0 (+ c0 m)])]
     (first (sort-by #(Math/abs (- (long %) expected)) candidates)))))

(defn decode-unified-record
  "Decodes and authenticates an RFC 9147 DTLS 1.3 unified-header record (`0010 S L E E`),
   supporting all 4 `(S, L)` flag combinations (`S=0` 8-bit seq / `S=1` 16-bit seq,
   `L=0` implicit datagram length / `L=1` explicit 16-bit length) as emitted by Chrome/BoringSSL,
   reconstructing the full 48-bit sequence number via `:next-rx-seq` (RFC 9147 §4.2.2).
   Returns `{:ok? true :epoch :seq-num :content-type :plaintext}` or fail-closed `:diagnose`."
  [record-bytes {:keys [epoch key iv sn-key next-rx-seq]}]
  (let [rlen (b/blength record-bytes)]
    (if (< rlen 19)
      (fail-diagnose :dtls13-record-too-short {:length rlen})
      (let [hdr-byte (b/bget-u8 record-bytes 0)
            fixed-bits (bit-and hdr-byte 0xE0)
            has-cid? (pos? (bit-and hdr-byte 0x10))
            seq16? (pos? (bit-and hdr-byte 0x08))
            has-len? (pos? (bit-and hdr-byte 0x04))
            epoch-low (bit-and hdr-byte 0x03)
            seq-len (if seq16? 2 1)
            hdr-len (+ 1 seq-len (if has-len? 2 0))]
        (cond
          (not= fixed-bits 0x20)
          (fail-diagnose :dtls13-invalid-unified-header {:hdr-byte hdr-byte})

          has-cid?
          (fail-diagnose :dtls13-unsupported-header-flags {:hdr-byte hdr-byte})

          (not= epoch-low (bit-and (long epoch) 0x03))
          (fail-diagnose :dtls13-epoch-mismatch {:expected-low (bit-and (long epoch) 0x03)
                                                 :actual-low epoch-low})

          (< rlen (+ hdr-len 17))
          (fail-diagnose :dtls13-record-too-short {:length rlen :hdr-len hdr-len})

          :else
          (let [ct-len (if has-len?
                         (read-u16 record-bytes (+ 1 seq-len))
                         (- rlen hdr-len))]
            (if (or (< ct-len 17) (not= rlen (+ hdr-len ct-len)))
              (fail-diagnose :dtls13-record-length-mismatch {:expected (+ hdr-len ct-len) :actual rlen})
              (let [ct (b/bslice record-bytes hdr-len rlen)
                    mask (compute-sn-mask sn-key ct)
                    aad-hdr (b/bslice record-bytes 0 hdr-len)
                    seq-num (if seq16?
                              (let [masked-seq (read-u16 record-bytes 1)
                                    seq16 (bit-xor masked-seq mask)]
                                (write-u16! aad-hdr 1 seq16)
                                (reconstruct-seq-num seq16 next-rx-seq 65536))
                              (let [masked-seq (b/bget-u8 record-bytes 1)
                                    mask8 (bit-and (unsigned-bit-shift-right mask 8) 0xFF)
                                    seq8 (bit-xor masked-seq mask8)]
                                (b/bset-u8! aad-hdr 1 seq8)
                                (reconstruct-seq-num seq8 next-rx-seq 256)))
                    nonce (build-record-nonce iv seq-num)
                    inner (aes-128-gcm-decrypt key nonce aad-hdr ct)]
                (if-not inner
                  (fail-diagnose :dtls13-aead-auth-failed {:epoch epoch :seq-num seq-num})
                  ;; Strip RFC 8446 §5.4 trailing zero padding to locate inner content type
                  (let [idx (loop [i (dec (b/blength inner))]
                              (cond
                                (< i 0) -1
                                (zero? (b/bget-u8 inner i)) (recur (dec i))
                                :else i))]
                    (if (< idx 0)
                      (fail-diagnose :dtls13-empty-inner-plaintext)
                      {:ok? true
                       :epoch epoch
                       :seq-num seq-num
                       :content-type (b/bget-u8 inner idx)
                       :plaintext (b/bslice inner 0 idx)})))))))))))

;; =============================================================================
;; 5. MTU-Safe Handshake Fragmentation & BIP-028 Bounded Reassembly
;; =============================================================================

(defn fragment-handshake-msg
  "Fragments a DTLS handshake message (`msg-type`, `msg-seq`, `body`) into 12-byte-header
   handshake fragments such that BOTH plaintext (`13 + 12 = 25 B`) AND encrypted DTLS 1.3
   (`5 B unified hdr + 12 B hs hdr + 1 B inner ctype + 16 B GCM tag = 34 B`) wrapped records
   stay `<= max-datagram-bytes` (default `1,200 B`)."
  ([msg-type msg-seq body]
   (fragment-handshake-msg msg-type msg-seq body DEFAULT-MAX-DATAGRAM-BYTES))
  ([msg-type msg-seq body max-datagram-bytes]
   (let [total-len (b/blength body)
         max-frag (max 1 (- (long max-datagram-bytes) 34))]
     (if (zero? total-len)
       (let [hdr (b/alloc-bytes 12)]
         (b/bset-u8! hdr 0 (bit-and (long msg-type) 0xFF))
         (write-u24! hdr 1 0)
         (write-u16! hdr 4 msg-seq)
         (write-u24! hdr 6 0)
         (write-u24! hdr 9 0)
         [hdr])
       (loop [off 0
              acc []]
         (if (>= off total-len)
           acc
           (let [flen (min max-frag (- total-len off))
                 frag (b/alloc-bytes (+ 12 flen))]
             (b/bset-u8! frag 0 (bit-and (long msg-type) 0xFF))
             (write-u24! frag 1 total-len)
             (write-u16! frag 4 msg-seq)
             (write-u24! frag 6 off)
             (write-u24! frag 9 flen)
             (b/bcopy! body off frag 12 flen)
             (recur (+ off flen) (conj acc frag)))))))))

(defn init-frag-reassembler
  "Initializes a pure BIP-028 bounded DTLS handshake fragment reassembler."
  []
  {:frag-cache {}
   :max-hs-msg-bytes MAX-HS-MSG-BYTES
   :max-frag-cache-entries MAX-FRAG-CACHE-ENTRIES})

(defn ingest-handshake-fragment
  "Ingests a single 12-byte-header DTLS handshake fragment into `reassembler`, enforcing
   BIP-028 bounds (`<= 65,536 B` message, `<= 32` concurrent incomplete entries).
   Returns `{:ok? true :reassembler r' :completed [{:msg-type :msg-seq :body} ...]}` or fail-closed `:diagnose`."
  [reassembler frag-bytes]
  (let [n (b/blength frag-bytes)
        max-msg (long (or (:max-hs-msg-bytes reassembler) MAX-HS-MSG-BYTES))
        max-entries (long (or (:max-frag-cache-entries reassembler) MAX-FRAG-CACHE-ENTRIES))]
    (if (< n 12)
      (fail-diagnose :malformed-hs-fragment {:length n})
      (let [msg-type (b/bget-u8 frag-bytes 0)
            total-len (read-u24 frag-bytes 1)
            msg-seq (read-u16 frag-bytes 4)
            frag-off (read-u24 frag-bytes 6)
            frag-len (read-u24 frag-bytes 9)
            cache (:frag-cache reassembler)]
        (cond
          (> total-len max-msg)
          (fail-diagnose :hs-msg-too-large {:total-len total-len :max-hs-msg-bytes max-msg})

          (or (not= n (+ 12 frag-len)) (> (+ frag-off frag-len) total-len))
          (fail-diagnose :malformed-hs-fragment {:frag-off frag-off :frag-len frag-len :total-len total-len})

          (and (not (contains? cache msg-seq))
               (>= (count cache) max-entries))
          (fail-diagnose :frag-cache-overflow {:entries (count cache) :max-entries max-entries})

          :else
          (let [existing (get cache msg-seq)
                ;; Allocate or reuse contiguous buffer + received interval set
                entry (or existing {:msg-type msg-type
                                    :total-len total-len
                                    :buf (b/alloc-bytes total-len)
                                    :received (b/alloc-bytes total-len)})]
            (if (or (not= (:msg-type entry) msg-type)
                    (not= (:total-len entry) total-len))
              (fail-diagnose :hs-fragment-mismatch {:msg-seq msg-seq})
              (let [buf (:buf entry)
                    rec-arr (:received entry)]
                (b/bcopy! frag-bytes 12 buf frag-off frag-len)
                (dotimes [i frag-len]
                  (b/bset-u8! rec-arr (+ frag-off i) 1))
                (let [complete? (loop [i 0]
                                  (cond
                                    (= i total-len) true
                                    (pos? (b/bget-u8 rec-arr i)) (recur (inc i))
                                    :else false))]
                  (if complete?
                    {:ok? true
                     :reassembler (update reassembler :frag-cache dissoc msg-seq)
                     :completed [{:msg-type msg-type
                                  :msg-seq msg-seq
                                  :body buf}]}
                    {:ok? true
                     :reassembler (assoc-in reassembler [:frag-cache msg-seq] entry)
                     :completed []}))))))))))

;; =============================================================================
;; 6. RFC 9147 §7 ACK (ContentType 26) & HRR <= 1 Cap
;; =============================================================================

(defn encode-ack-record
  "RFC 9147 §7 encodes an `ACK` message payload: 2-byte byte-length followed by
   `(uint64 epoch, uint64 sequence_number)` pairs."
  [record-numbers]
  (let [cnt (count record-numbers)
        body-bytes (* cnt 16)
        out (b/alloc-bytes (+ 2 body-bytes))]
    (write-u16! out 0 body-bytes)
    (doseq [[idx {:keys [epoch seq]}] (map-indexed vector record-numbers)]
      (let [off (+ 2 (* idx 16))]
        (write-u64! out off (long epoch))
        (write-u64! out (+ off 8) (long seq))))
    out))

(defn decode-ack-record
  "RFC 9147 §7 decodes an `ACK` payload fail-closed."
  [payload]
  (let [n (b/blength payload)]
    (if (< n 2)
      (fail-diagnose :malformed-ack-record {:length n})
      (let [body-len (read-u16 payload 0)]
        (if (or (not= n (+ 2 body-len))
                (not (zero? (mod body-len 16))))
          (fail-diagnose :malformed-ack-record {:length n :body-len body-len})
          (let [cnt (quot body-len 16)
                pairs (mapv (fn [i]
                              (let [off (+ 2 (* i 16))]
                                {:epoch (read-u64-safe payload off)
                                 :seq (read-u64-safe payload (+ off 8))}))
                            (range cnt))]
            {:ok? true :record-numbers pairs}))))))

(defn track-hrr
  "Tracks HelloRetryRequest count in handshake state, enforcing RFC 9147 `<= 1` HRR cap."
  [hs-state]
  (let [cur (long (or (:hrr-count hs-state) 0))]
    (if (>= cur MAX-HRR-PER-HANDSHAKE)
      (fail-diagnose :hrr-limit-exceeded {:hrr-count cur :max MAX-HRR-PER-HANDSHAKE})
      {:ok? true :state (assoc hs-state :hrr-count (inc cur))})))

;; =============================================================================
;; 7. 3-Outcome Negotiation & RFC 8446 §4.1.3 Anti-Downgrade Sentinel
;; =============================================================================

(defn negotiate-dtls-params
  "Negotiates DTLS version and NamedGroup using RFC 8446 server preference order per the
   exact 3-outcome matrix in `BIP-047-PHASE-3.md r2`:
   1. DTLS 1.3 + `X25519MLKEM768` (`0x11EC`) when both support 1.3 and `0x11EC`.
   2. DTLS 1.3 + `x25519` (`0x001D`) when both support 1.3 and peer lacks `0x11EC` (e.g., Safari 27+).
   3. DTLS 1.2 + `x25519`/`secp256r1` when peer only supports DTLS 1.2."
  [client-versions client-groups server-versions server-groups]
  (let [c-vers (set client-versions)
        c-grps (set client-groups)
        chosen-v (some #(when (contains? c-vers %) %) server-versions)
        chosen-g (some #(when (contains? c-grps %) %)
                       (if (= chosen-v DTLS-VERSION-1-3)
                         server-groups
                         (remove #(= % GROUP-X25519MLKEM768) server-groups)))]
    (cond
      (nil? chosen-v)
      (fail-diagnose :no-common-dtls-version {:client client-versions :server server-versions})

      (nil? chosen-g)
      (fail-diagnose :no-common-named-group {:version chosen-v :client client-groups :server server-groups})

      :else
      {:ok? true :version chosen-v :group chosen-g})))

(defn check-downgrade-sentinel
  "RFC 8446 §4.1.3 / RFC 9147 §5.3 checks `ServerHello.random[24..31]` for the
   `DOWNGRD\\x01` sentinel when DTLS 1.2 is negotiated by a DTLS 1.3-capable client."
  [server-random negotiated-version]
  (if (< (b/blength server-random) 32)
    (fail-diagnose :malformed-server-random {:length (b/blength server-random)})
    (if (and (= negotiated-version DTLS-VERSION-1-2)
             (constant-time-bytes= (b/bslice server-random 24 32) DOWNGRD-TLS12-SENTINEL))
      (fail-diagnose :dtls13-downgrade-detected {:negotiated-version negotiated-version})
      {:ok? true})))

;; =============================================================================
;; 8. X25519MLKEM768 (0x11EC) Wire Shares, 64 B IKM Combiner & `IDtlsKemProvider`
;; =============================================================================

(defn encode-x25519mlkem768-client-share
  "Encodes `1,216 B` `X25519MLKEM768` client key_share (`1,184 B ML-KEM-768 ek || 32 B X25519 pub`)."
  [mlkem768-ek x25519-pub]
  (when (and (= MLKEM768-EK-BYTES (b/blength mlkem768-ek))
             (= X25519-PUB-BYTES (b/blength x25519-pub)))
    (b/bconcat [mlkem768-ek x25519-pub])))

(defn decode-x25519mlkem768-client-share
  "Decodes `1,216 B` `X25519MLKEM768` client key_share fail-closed."
  [share-bytes]
  (if (not= X25519MLKEM768-CLIENT-SHARE-BYTES (b/blength share-bytes))
    (fail-diagnose :invalid-x25519mlkem768-client-share {:length (b/blength share-bytes)})
    {:ok? true
     :mlkem768-ek (b/bslice share-bytes 0 MLKEM768-EK-BYTES)
     :x25519-pub (b/bslice share-bytes MLKEM768-EK-BYTES X25519MLKEM768-CLIENT-SHARE-BYTES)}))

(defn encode-x25519mlkem768-server-share
  "Encodes `1,120 B` `X25519MLKEM768` server key_share (`1,088 B ML-KEM-768 ct || 32 B X25519 pub`)."
  [mlkem768-ct x25519-pub]
  (when (and (= MLKEM768-CT-BYTES (b/blength mlkem768-ct))
             (= X25519-PUB-BYTES (b/blength x25519-pub)))
    (b/bconcat [mlkem768-ct x25519-pub])))

(defn decode-x25519mlkem768-server-share
  "Decodes `1,120 B` `X25519MLKEM768` server key_share fail-closed."
  [share-bytes]
  (if (not= X25519MLKEM768-SERVER-SHARE-BYTES (b/blength share-bytes))
    (fail-diagnose :invalid-x25519mlkem768-server-share {:length (b/blength share-bytes)})
    {:ok? true
     :mlkem768-ct (b/bslice share-bytes 0 MLKEM768-CT-BYTES)
     :x25519-pub (b/bslice share-bytes MLKEM768-CT-BYTES X25519MLKEM768-SERVER-SHARE-BYTES)}))

(defn combine-x25519mlkem768-secrets
  "Combines `32 B` ML-KEM-768 shared secret and `32 B` X25519 shared secret into the `64 B`
   RFC `draft-ietf-tls-ecdhe-mlkem` `IKM = ss_mlkem768 || ss_x25519`, rejecting all-zero X25519
   or wrong-length secrets fail-closed."
  [mlkem-ss x25519-ss]
  (cond
    (not= MLKEM768-SS-BYTES (b/blength mlkem-ss))
    (fail-diagnose :invalid-mlkem-secret-length {:length (b/blength mlkem-ss)})

    (not= X25519-PUB-BYTES (b/blength x25519-ss))
    (fail-diagnose :invalid-x25519-secret-length {:length (b/blength x25519-ss)})

    (all-zero-bytes? mlkem-ss)
    (fail-diagnose :degenerate-mlkem-secret)

    (all-zero-bytes? x25519-ss)
    (fail-diagnose :degenerate-x25519-secret)

    :else
    {:ok? true :ikm (b/bconcat [mlkem-ss x25519-ss])}))

(defprotocol IDtlsKemProvider
  "Pluggable FIPS 203 ML-KEM-768 provider for `clj-datachannel` DTLS 1.3 `0x11EC`.
   Runtime precedence: (1) explicit caller-injected provider -> (2) JDK 25+ native JCA ->
   (3) BouncyCastle 1.87 runtime reflection probe on JVM; vendored `@noble/post-quantum` on Node.js.
   Note (`Axiom seq 1896 L2`): `:dk` is provider-opaque (`86 B` PKCS#8 seed on JDK 25+ native,
   `2,400 B` raw on BC 1.87 / Noble JS); callers must always pair `:dk` with the same provider."
  (kem-name [provider]
    "Returns provider identifier keyword.")
  (mlkem768-keypair [provider]
    "Generates a fresh ML-KEM-768 keypair `{:ek <1184 B> :dk <provider-opaque>}`.")
  (mlkem768-encapsulate [provider ek-bytes]
    "Encapsulates to `ek-bytes` (1,184 B), returning `{:ct <1088 B> :ss <32 B>}`.")
  (mlkem768-decapsulate [provider dk-bytes ct-bytes]
    "Decapsulates `ct-bytes` (1,088 B) with provider-paired `dk-bytes`, returning `{:ss <32 B>}`."))

#?(:cljs
   (defn make-noble-kem-provider
     "Returns an `IDtlsKemProvider` backed by the vendored zero-npm `@noble/post-quantum@0.8.0` `ml_kem768`."
     []
     (when-let [noble (gobj/get js/globalThis "__BITECHO_NOBLE_MLKEM768__")]
       (reify IDtlsKemProvider
         (kem-name [_] :noble-mlkem768)
         (mlkem768-keypair [_]
           (let [kp (js-invoke noble "keygen")]
             {:ek (js/Uint8Array. (gobj/get kp "publicKey"))
              :dk (js/Uint8Array. (gobj/get kp "secretKey"))}))
         (mlkem768-encapsulate [_ ek-bytes]
           (let [res (js-invoke noble "encapsulate" (js/Uint8Array. ek-bytes))]
             {:ct (js/Uint8Array. (gobj/get res "cipherText"))
              :ss (js/Uint8Array. (gobj/get res "sharedSecret"))}))
         (mlkem768-decapsulate [_ dk-bytes ct-bytes]
           {:ss (js/Uint8Array. (js-invoke noble "decapsulate" (js/Uint8Array. ct-bytes) (js/Uint8Array. dk-bytes)))})))))

#?(:clj
   (def ^:private mlkem768-spki-header
     "Standard 22-byte X.509 SPKI DER prefix for OID 2.16.840.1.101.3.4.4.2 (id-alg-ml-kem-768)."
     (b/bytes-from-seq [0x30 0x82 0x04 0xB2 0x30 0x0B 0x06 0x09 0x60 0x86 0x48 0x01
                        0x65 0x03 0x04 0x04 0x02 0x03 0x82 0x04 0xA1 0x00])))

#?(:clj
   (defn- try-bc-kem-provider
     "Probes BouncyCastle 1.87 `org.bouncycastle.crypto.{generators,kems,params}.MLKEM*` via runtime
      reflection so `clj-datachannel/deps.edn` keeps zero compile-time BC dependency."
     []
     (try
       (let [params-cls (Class/forName "org.bouncycastle.crypto.params.MLKEMParameters")
             mlkem768-param (.get (.getField params-cls "ml_kem_768") nil)
             kpg-cls (Class/forName "org.bouncycastle.crypto.generators.MLKEMKeyPairGenerator")
             kpg-params-cls (Class/forName "org.bouncycastle.crypto.params.MLKEMKeyGenerationParameters")
             pub-cls (Class/forName "org.bouncycastle.crypto.params.MLKEMPublicKeyParameters")
             priv-cls (Class/forName "org.bouncycastle.crypto.params.MLKEMPrivateKeyParameters")
             gen-cls (Class/forName "org.bouncycastle.crypto.kems.MLKEMGenerator")
             ext-cls (Class/forName "org.bouncycastle.crypto.kems.MLKEMExtractor")
             rand-inst (java.security.SecureRandom.)]
         (reify IDtlsKemProvider
           (kem-name [_] :bc-mlkem768)
           (mlkem768-keypair [_]
             (let [kpg (.newInstance (.getDeclaredConstructor kpg-cls (into-array Class [])) (object-array 0))
                   kpg-p (.newInstance (.getDeclaredConstructor kpg-params-cls (into-array Class [java.security.SecureRandom params-cls]))
                                       (object-array [rand-inst mlkem768-param]))
                   _ (.invoke (.getMethod kpg-cls "init" (into-array Class [(Class/forName "org.bouncycastle.crypto.KeyGenerationParameters")]))
                              kpg (object-array [kpg-p]))
                   pair (.invoke (.getMethod kpg-cls "generateKeyPair" (into-array Class [])) kpg (object-array 0))
                   pub (.invoke (.getMethod (.getClass pair) "getPublic" (into-array Class [])) pair (object-array 0))
                   priv (.invoke (.getMethod (.getClass pair) "getPrivate" (into-array Class [])) pair (object-array 0))]
               {:ek (.invoke (.getMethod pub-cls "getEncoded" (into-array Class [])) pub (object-array 0))
                :dk (.invoke (.getMethod priv-cls "getEncoded" (into-array Class [])) priv (object-array 0))}))
           (mlkem768-encapsulate [_ ek-bytes]
             (let [pub (.newInstance (.getDeclaredConstructor pub-cls (into-array Class [params-cls (Class/forName "[B")]))
                                     (object-array [mlkem768-param ek-bytes]))
                   g (.newInstance (.getDeclaredConstructor gen-cls (into-array Class [java.security.SecureRandom]))
                                   (object-array [rand-inst]))
                   sw (.invoke (.getMethod gen-cls "generateEncapsulated" (into-array Class [(Class/forName "org.bouncycastle.crypto.params.AsymmetricKeyParameter")]))
                               g (object-array [pub]))]
               {:ct (.invoke (.getMethod (.getClass sw) "getEncapsulation" (into-array Class [])) sw (object-array 0))
                :ss (.invoke (.getMethod (.getClass sw) "getSecret" (into-array Class [])) sw (object-array 0))}))
           (mlkem768-decapsulate [_ dk-bytes ct-bytes]
             (let [priv (.newInstance (.getDeclaredConstructor priv-cls (into-array Class [params-cls (Class/forName "[B")]))
                                      (object-array [mlkem768-param dk-bytes]))
                   ext (.newInstance (.getDeclaredConstructor ext-cls (into-array Class [priv-cls]))
                                     (object-array [priv]))]
               {:ss (.invoke (.getMethod ext-cls "extractSecret" (into-array Class [(Class/forName "[B")]))
                             ext (object-array [ct-bytes]))}))))
       (catch Throwable _ nil))))

#?(:clj
   (defn- try-jdk-kem-provider
     "Probes JDK 24/25+ native JCA `javax.crypto.KEM` + `KeyPairGenerator \"ML-KEM-768\"` via reflection."
     []
     (try
       (let [kem-cls (Class/forName "javax.crypto.KEM")
             kpg-m (.getMethod java.security.KeyPairGenerator "getInstance" (into-array Class [String]))
             kf-m (.getMethod java.security.KeyFactory "getInstance" (into-array Class [String]))
             kem-inst (.invoke (.getMethod kem-cls "getInstance" (into-array Class [String])) nil (object-array ["ML-KEM-768"]))
             _ (.invoke kpg-m nil (object-array ["ML-KEM-768"]))
             _ (.invoke kf-m nil (object-array ["ML-KEM-768"]))]
         (reify IDtlsKemProvider
           (kem-name [_] :jdk-native-mlkem768)
           (mlkem768-keypair [_]
             (let [kpg (.invoke kpg-m nil (object-array ["ML-KEM-768"]))
                   kp (.generateKeyPair ^java.security.KeyPairGenerator kpg)
                   pub-enc (.getEncoded (.getPublic kp))
                   priv-enc (.getEncoded (.getPrivate kp))]
               {:ek (if (> (b/blength pub-enc) MLKEM768-EK-BYTES)
                      (b/bslice pub-enc (- (b/blength pub-enc) MLKEM768-EK-BYTES) (b/blength pub-enc))
                      pub-enc)
                :dk priv-enc}))
           (mlkem768-encapsulate [_ ek-bytes]
             (let [kf ^java.security.KeyFactory (.invoke kf-m nil (object-array ["ML-KEM-768"]))
                   spki-ek (if (= MLKEM768-EK-BYTES (b/blength ek-bytes))
                             (b/bconcat [mlkem768-spki-header ek-bytes])
                             ek-bytes)
                   pub (.generatePublic kf (java.security.spec.X509EncodedKeySpec. spki-ek))
                   enc-m (.getMethod kem-cls "newEncapsulator" (into-array Class [java.security.PublicKey]))
                   encr (.invoke enc-m kem-inst (object-array [pub]))
                   encd (.invoke (.getMethod (.getClass encr) "encapsulate" (into-array Class [])) encr (object-array 0))]
               {:ct (.invoke (.getMethod (.getClass encd) "encapsulation" (into-array Class [])) encd (object-array 0))
                :ss (.getEncoded ^javax.crypto.SecretKey (.invoke (.getMethod (.getClass encd) "key" (into-array Class [])) encd (object-array 0)))}))
           (mlkem768-decapsulate [_ dk-bytes ct-bytes]
             (let [kf ^java.security.KeyFactory (.invoke kf-m nil (object-array ["ML-KEM-768"]))
                   priv (.generatePrivate kf (java.security.spec.PKCS8EncodedKeySpec. dk-bytes))
                   dec-m (.getMethod kem-cls "newDecapsulator" (into-array Class [java.security.PrivateKey]))
                   decr (.invoke dec-m kem-inst (object-array [priv]))
                   sk ^javax.crypto.SecretKey (.invoke (.getMethod (.getClass decr) "decapsulate" (into-array Class [(Class/forName "[B")])) decr (object-array [ct-bytes]))]
               {:ss (.getEncoded sk)}))))
       (catch Throwable _ nil))))

(defn default-kem-provider
  "Returns the default `IDtlsKemProvider` for the active runtime (or `nil` if no ML-KEM-768
   provider is on the classpath, in which case callers inject one or fall back to `x25519`).
   JVM precedence: JDK 25+ native JCA -> BouncyCastle 1.87 runtime probe."
  []
  #?(:clj (or (try-jdk-kem-provider) (try-bc-kem-provider))
     :cljs (make-noble-kem-provider)))

;; =============================================================================
;; 9. Portable X25519 Ephemeral Key Exchange & CertificateVerify (JVM + Node.js)
;; =============================================================================

#?(:clj
   (def ^:private x25519-spki-header
     "12-byte X.509 SPKI DER prefix for X25519 (OID 1.3.101.110)."
     (b/bytes-from-seq [0x30 0x2A 0x30 0x05 0x06 0x03 0x2B 0x65 0x6E 0x03 0x21 0x00])))

(defn x25519-keypair
  "Generates an ephemeral X25519 keypair `{:pub <32 B raw> :priv <platform-private-key>}`."
  []
  #?(:clj
     (let [kpg (java.security.KeyPairGenerator/getInstance "X25519")
           kp (.generateKeyPair kpg)
           spki (.getEncoded (.getPublic kp))
           raw-pub (b/bslice spki (- (b/blength spki) 32) (b/blength spki))]
       {:pub raw-pub :priv (.getPrivate kp)})
     :cljs
     (let [kp (js-invoke node-crypto "generateKeyPairSync" "x25519")
           pub-key (gobj/get kp "publicKey")
           spki (js-invoke pub-key "export" #js {"type" "spki" "format" "der"})
           raw-pub (js/Uint8Array. (.subarray spki (- (.-length spki) 32)))]
       {:pub raw-pub :priv (gobj/get kp "privateKey")})))

(defn x25519-dh
  "Computes the 32-byte X25519 shared secret from local `:priv` and remote `peer-pub32`."
  [priv peer-pub32]
  (when (= 32 (b/blength peer-pub32))
    #?(:clj
       (let [kf (java.security.KeyFactory/getInstance "X25519")
             pub (.generatePublic kf (java.security.spec.X509EncodedKeySpec.
                                      (b/bconcat [x25519-spki-header peer-pub32])))
             ka (javax.crypto.KeyAgreement/getInstance "X25519")]
         (.init ka ^java.security.PrivateKey priv)
         (.doPhase ka pub true)
         (.generateSecret ka))
       :cljs
       (let [spki (js/Buffer.concat #js [(js/Buffer.from #js [0x30 0x2A 0x30 0x05 0x06 0x03 0x2B 0x65 0x6E 0x03 0x21 0x00])
                                         (js/Buffer.from peer-pub32)])
             peer-key (js-invoke node-crypto "createPublicKey" #js {"key" spki "format" "der" "type" "spki"})
             ss (js-invoke node-crypto "diffieHellman" #js {"privateKey" priv "publicKey" peer-key})]
         (js/Uint8Array. ss)))))

(defn- cert-verify-input
  "RFC 8446 §4.4.3 CertificateVerify signing content: 64*0x20 || context-str || 0x00 || transcript-hash."
  [server? transcript-hash]
  (let [pad64 (b/bytes-from-seq (repeat 64 0x20))
        ctx-str (b/utf8->bytes (if server?
                                 "TLS 1.3, server CertificateVerify"
                                 "TLS 1.3, client CertificateVerify"))]
    (b/bconcat [pad64 ctx-str (b/bytes-from-seq [0]) transcript-hash])))

(def ^:const SIG-ECDSA-SECP256R1-SHA256 "RFC 8446 §4.2.3 ecdsa_secp256r1_sha256 (0x0403)." 0x0403)
(def ^:const SIG-RSA-PSS-RSAE-SHA256 "RFC 8446 §4.2.3 rsa_pss_rsae_sha256 (0x0804)." 0x0804)

(defn sign-certificate-verify
  "Signs RFC 8446 §4.4.3 CertificateVerify transcript using the local DTLS private key.
   Uses `ecdsa_secp256r1_sha256` (0x0403) for EC keys and RFC 8446 §4.2.3 `rsa_pss_rsae_sha256`
   (0x0804, RSASSA-PSS SHA-256 / MGF1-SHA256 / saltLen=32) for RSA keys.
   Returns `nil` fail-closed for unsupported key algorithms (e.g. Ed25519) instead of throwing."
  [priv-key server? transcript-hash]
  (let [msg (cert-verify-input server? transcript-hash)]
    #?(:clj
       (let [key-alg (.getAlgorithm ^java.security.PrivateKey priv-key)]
         (cond
           (= key-alg "EC")
           (let [sig (java.security.Signature/getInstance "SHA256withECDSA")]
             (.initSign sig ^java.security.PrivateKey priv-key)
             (.update sig ^bytes msg)
             {:scheme SIG-ECDSA-SECP256R1-SHA256
              :sig (.sign sig)})

           (= key-alg "RSA")
           (let [sig (java.security.Signature/getInstance "RSASSA-PSS")
                 pss (java.security.spec.PSSParameterSpec.
                      "SHA-256" "MGF1" java.security.spec.MGF1ParameterSpec/SHA256 32 1)]
             (.setParameter sig pss)
             (.initSign sig ^java.security.PrivateKey priv-key)
             (.update sig ^bytes msg)
             {:scheme SIG-RSA-PSS-RSAE-SHA256
              :sig (.sign sig)})

           :else nil))
       :cljs
       (let [ktype (gobj/get priv-key "asymmetricKeyType")]
         (cond
           (= ktype "ec")
           (let [sig-buf (js-invoke node-crypto "sign" "sha256" (js/Buffer.from msg) priv-key)]
             {:scheme SIG-ECDSA-SECP256R1-SHA256
              :sig (js/Uint8Array. sig-buf)})

           (= ktype "rsa")
           (let [consts (gobj/get node-crypto "constants")
                 sig-buf (js-invoke node-crypto "sign" "sha256" (js/Buffer.from msg)
                                    #js {"key" priv-key
                                         "padding" (gobj/get consts "RSA_PKCS1_PSS_PADDING")
                                         "saltLength" (gobj/get consts "RSA_PSS_SALTLEN_DIGEST")})]
             {:scheme SIG-RSA-PSS-RSAE-SHA256
              :sig (js/Uint8Array. sig-buf)})

           :else nil)))))

(defn verify-certificate-verify
  "Verifies RFC 8446 §4.4.3 CertificateVerify signature against peer's DER X.509 certificate.
   Accepts only RFC 8446 §4.2.3 schemes `0x0403` (ECDSA-P256-SHA256) and `0x0804` (RSA-PSS-RSAE-SHA256);
   explicitly rejects legacy PKCS#1 v1.5 `0x0401`."
  [peer-cert-der server? transcript-hash scheme sig-bytes]
  (let [msg (cert-verify-input server? transcript-hash)]
    (try
      #?(:clj
         (let [cf (java.security.cert.CertificateFactory/getInstance "X.509")
               cert (.generateCertificate cf (java.io.ByteArrayInputStream. ^bytes peer-cert-der))
               pub (.getPublicKey cert)]
           (cond
             (= scheme SIG-ECDSA-SECP256R1-SHA256)
             (let [verifier (java.security.Signature/getInstance "SHA256withECDSA")]
               (.initVerify verifier pub)
               (.update verifier ^bytes msg)
               (boolean (.verify verifier ^bytes sig-bytes)))

             (= scheme SIG-RSA-PSS-RSAE-SHA256)
             (let [verifier (java.security.Signature/getInstance "RSASSA-PSS")
                   pss (java.security.spec.PSSParameterSpec.
                        "SHA-256" "MGF1" java.security.spec.MGF1ParameterSpec/SHA256 32 1)]
               (.setParameter verifier pss)
               (.initVerify verifier pub)
               (.update verifier ^bytes msg)
               (boolean (.verify verifier ^bytes sig-bytes)))

             :else false))
         :cljs
         (let [X509Ctor (gobj/get node-crypto "X509Certificate")
               x509 (new X509Ctor (js/Buffer.from peer-cert-der))
               pub (gobj/get x509 "publicKey")
               consts (gobj/get node-crypto "constants")]
           (cond
             (= scheme SIG-ECDSA-SECP256R1-SHA256)
             (boolean (js-invoke node-crypto "verify" "sha256" (js/Buffer.from msg) pub (js/Buffer.from sig-bytes)))

             (= scheme SIG-RSA-PSS-RSAE-SHA256)
             (boolean (js-invoke node-crypto "verify" "sha256" (js/Buffer.from msg)
                                 #js {"key" pub
                                      "padding" (gobj/get consts "RSA_PKCS1_PSS_PADDING")
                                      "saltLength" (gobj/get consts "RSA_PSS_SALTLEN_DIGEST")}
                                 (js/Buffer.from sig-bytes)))

             :else false)))
      (catch #?(:clj Throwable :cljs :default) _ false))))

;; =============================================================================
;; 10. Pure RFC 9147 DTLS 1.3 Handshake Codec & State Machine
;; =============================================================================

(def ^:const HS-CLIENT-HELLO "DTLS 1.3 ClientHello handshake type (1)." 1)
(def ^:const HS-SERVER-HELLO "DTLS 1.3 ServerHello handshake type (2)." 2)
(def ^:const HS-HELLO-VERIFY-REQUEST "DTLS 1.2 HelloVerifyRequest handshake type (3)." 3)
(def ^:const HS-ENCRYPTED-EXTENSIONS "DTLS 1.3 EncryptedExtensions handshake type (8)." 8)
(def ^:const HS-CERTIFICATE "DTLS 1.3 Certificate handshake type (11)." 11)
(def ^:const HS-CERTIFICATE-REQUEST "DTLS 1.3 CertificateRequest handshake type (13)." 13)
(def ^:const HS-CERTIFICATE-VERIFY "DTLS 1.3 CertificateVerify handshake type (15)." 15)
(def ^:const HS-FINISHED "DTLS 1.3 Finished handshake type (20)." 20)

(def ^:const EXT-SUPPORTED-GROUPS "TLS supported_groups extension type (0x000A)." 0x000A)
(def ^:const EXT-SIGNATURE-ALGORITHMS "TLS signature_algorithms extension type (0x000D)." 0x000D)
(def ^:const EXT-SUPPORTED-VERSIONS "TLS supported_versions extension type (0x002B)." 0x002B)
(def ^:const EXT-KEY-SHARE "TLS key_share extension type (0x0033)." 0x0033)

(defn group-id->name
  "Maps IANA NamedGroup codepoint to human-readable diagnostic string."
  [g]
  (cond
    (= g GROUP-X25519MLKEM768) "X25519MLKEM768"
    (= g GROUP-X25519) "x25519"
    (= g GROUP-SECP256R1) "secp256r1"
    :else (str g)))

(defn derive-app-traffic-secrets
  "RFC 8446 §7.1 derives epoch-3 application traffic secrets from `master-secret`
   and the transcript hash through Server Finished."
  [master-secret transcript-hash]
  {:client-app-secret (derive-secret master-secret "c ap traffic" transcript-hash)
   :server-app-secret (derive-secret master-secret "s ap traffic" transcript-hash)})

(defn compute-finished-verify-data
  "RFC 8446 §4.4.4 computes `HMAC-SHA256(finished_key, transcript_hash)`."
  [traffic-secret transcript-hash]
  (let [finished-key (hkdf-expand-label traffic-secret "finished" b/empty-bytes 32)]
    (b/hmac-sha256 finished-key transcript-hash)))

(defn wrap-plaintext-record
  "Wraps a DTLS epoch-0 plaintext record with `legacy_record_version = 0xFEFD` (RFC 9147 §5.1)."
  [content-type epoch seq-num fragment]
  (let [flen (b/blength fragment)
        hdr (b/alloc-bytes 13)]
    (b/bset-u8! hdr 0 (bit-and (long content-type) 0xFF))
    (write-u16! hdr 1 DTLS-VERSION-1-2)
    (write-u16! hdr 3 epoch)
    ;; 48-bit seq_num in bytes 5..10
    (loop [i 5
           rem-s (long seq-num)]
      (when (>= i 0)
        (b/bset-u8! hdr (+ 5 i) (int (mod rem-s 256)))
        (recur (dec i) (quot rem-s 256))))
    (write-u16! hdr 11 flen)
    (b/bconcat [hdr fragment])))

(defn- encode-ext
  [ext-type data-bytes]
  (let [n (b/blength data-bytes)
        hdr (b/alloc-bytes 4)]
    (write-u16! hdr 0 ext-type)
    (write-u16! hdr 2 n)
    (b/bconcat [hdr data-bytes])))

(defn- encode-vec16
  [body-bytes]
  (let [hdr (b/alloc-bytes 2)]
    (write-u16! hdr 0 (b/blength body-bytes))
    (b/bconcat [hdr body-bytes])))

(defn- encode-hs-for-transcript
  "Canonical TLS 1.3 handshake message bytes (4-byte header: type + u24 len + body) for transcript hashing."
  [msg-type body]
  (let [hdr (b/alloc-bytes 4)]
    (b/bset-u8! hdr 0 (bit-and (long msg-type) 0xFF))
    (write-u24! hdr 1 (b/blength body))
    (b/bconcat [hdr body])))

(defn- parse-extensions
  [bs off end]
  (loop [pos off
         exts {}]
    (if (> (+ pos 4) end)
      exts
      (let [etype (read-u16 bs pos)
            elen (read-u16 bs (+ pos 2))
            vstart (+ pos 4)
            vend (+ vstart elen)]
        (if (> vend end)
          exts
          (recur vend (assoc exts etype (b/bslice bs vstart vend))))))))

(defn encode-client-hello-body
  "Encodes RFC 9147 DTLS 1.3 ClientHello body (`legacy_version = 0xFEFD`, optional `session-id`,
   `supported_versions`, `supported_groups`, `signature_algorithms`, and `key_share`)."
  [{:keys [random session-id versions groups key-shares]}]
  (let [sid (or session-id b/empty-bytes)
        sid-len (b/blength sid)
        sv-bytes (let [buf (b/alloc-bytes (+ 1 (* 2 (count versions))))]
                   (b/bset-u8! buf 0 (* 2 (count versions)))
                   (doseq [[idx v] (map-indexed vector versions)]
                     (write-u16! buf (+ 1 (* 2 idx)) v))
                   buf)
        sg-bytes (let [buf (b/alloc-bytes (+ 2 (* 2 (count groups))))]
                   (write-u16! buf 0 (* 2 (count groups)))
                   (doseq [[idx g] (map-indexed vector groups)]
                     (write-u16! buf (+ 2 (* 2 idx)) g))
                   buf)
        ks-entries (b/bconcat
                    (for [{:keys [group key-exchange]} key-shares]
                      (let [hdr (b/alloc-bytes 4)]
                        (write-u16! hdr 0 group)
                        (write-u16! hdr 2 (b/blength key-exchange))
                        (b/bconcat [hdr key-exchange]))))
        ks-bytes (encode-vec16 ks-entries)
        sa-bytes (b/bytes-from-seq [0x00 0x04
                                    0x04 0x03 ;; ecdsa_secp256r1_sha256
                                    0x08 0x04]) ;; rsa_pss_rsae_sha256
        exts (encode-vec16 (b/bconcat [(encode-ext EXT-SUPPORTED-VERSIONS sv-bytes)
                                       (encode-ext EXT-SUPPORTED-GROUPS sg-bytes)
                                       (encode-ext EXT-SIGNATURE-ALGORITHMS sa-bytes)
                                       (encode-ext EXT-KEY-SHARE ks-bytes)]))
        fixed (b/bytes-from-seq [0xFE 0xFD]) ;; legacy_version = DTLS 1.2
        sid-hdr (b/bytes-from-seq [(bit-and sid-len 0xFF)])
        tail (b/bytes-from-seq [0x00 ;; cookie len = 0
                                0x00 0x02 0x13 0x01 ;; cipher_suites = [TLS_AES_128_GCM_SHA256]
                                0x01 0x00])] ;; compression = [null]
    (b/bconcat [fixed random sid-hdr sid tail exts])))

(defn parse-client-hello-body
  "Parses a DTLS ClientHello body, returning `{:ok? true :legacy-version :random :versions :groups :key-shares}`."
  [body]
  (let [n (b/blength body)]
    (if (< n 42)
      (fail-diagnose :malformed-client-hello {:length n})
      (let [legacy-v (read-u16 body 0)
            random (b/bslice body 2 34)
            sid-len (b/bget-u8 body 34)
            pos1 (+ 35 sid-len)]
        (if (>= pos1 n)
          (fail-diagnose :malformed-client-hello)
          (let [cookie-len (b/bget-u8 body pos1)
                pos2 (+ pos1 1 cookie-len)]
            (if (> (+ pos2 2) n)
              (fail-diagnose :malformed-client-hello)
              (let [cs-len (read-u16 body pos2)
                    pos3 (+ pos2 2 cs-len)]
                (if (>= pos3 n)
                  (fail-diagnose :malformed-client-hello)
                  (let [comp-len (b/bget-u8 body pos3)
                        pos4 (+ pos3 1 comp-len)
                        exts (if (<= (+ pos4 2) n)
                               (let [ext-len (read-u16 body pos4)]
                                 (parse-extensions body (+ pos4 2) (min n (+ pos4 2 ext-len))))
                               {})
                        sv-raw (get exts EXT-SUPPORTED-VERSIONS)
                        versions (if (and sv-raw (>= (b/blength sv-raw) 3))
                                   (let [vlen (b/bget-u8 sv-raw 0)]
                                     (mapv #(read-u16 sv-raw (+ 1 (* 2 %))) (range (quot vlen 2))))
                                   [legacy-v])
                        sg-raw (get exts EXT-SUPPORTED-GROUPS)
                        groups (if (and sg-raw (>= (b/blength sg-raw) 4))
                                 (let [glen (read-u16 sg-raw 0)]
                                   (mapv #(read-u16 sg-raw (+ 2 (* 2 %))) (range (quot glen 2))))
                                 [])
                        sa-raw (get exts EXT-SIGNATURE-ALGORITHMS)
                        sig-algs (if (and sa-raw (>= (b/blength sa-raw) 4))
                                   (let [salen (read-u16 sa-raw 0)]
                                     (mapv #(read-u16 sa-raw (+ 2 (* 2 %))) (range (quot salen 2))))
                                   [])
                        ks-raw (get exts EXT-KEY-SHARE)
                        key-shares (if (and ks-raw (>= (b/blength ks-raw) 2))
                                     (let [klen (read-u16 ks-raw 0)
                                           kend (min (b/blength ks-raw) (+ 2 klen))]
                                       (loop [p 2
                                              acc {}]
                                         (if (> (+ p 4) kend)
                                           acc
                                           (let [g (read-u16 ks-raw p)
                                                 gl (read-u16 ks-raw (+ p 2))
                                                 ve (+ p 4 gl)]
                                             (if (> ve kend)
                                               acc
                                               (recur ve (assoc acc g (b/bslice ks-raw (+ p 4) ve))))))))
                                     {})]
                    {:ok? true
                     :legacy-version legacy-v
                     :random random
                     :session-id (b/bslice body 35 pos1)
                     :versions versions
                     :groups groups
                     :signature-algorithms sig-algs
                     :key-shares key-shares}))))))))))

(defn client-hello-offers-dtls13?
  "Returns true if raw ClientHello handshake body offers DTLS 1.3 (`0xFEFC`) in `supported_versions`."
  [ch-body]
  (let [p (parse-client-hello-body ch-body)]
    (boolean (and (:ok? p) (some #(= % DTLS-VERSION-1-3) (:versions p))))))

(defn encode-server-hello-body
  "Encodes RFC 9147 DTLS 1.3 ServerHello body (`legacy_version = 0xFEFD`, `legacy_session_id_echo`,
   `supported_versions = 0xFEFC`, and selected `key_share`)."
  [{:keys [random session-id group key-exchange]}]
  (let [sid (or session-id b/empty-bytes)
        sid-hdr (b/bytes-from-seq [(bit-and (b/blength sid) 0xFF)])
        sv-bytes (let [b2 (b/alloc-bytes 2)] (write-u16! b2 0 DTLS-VERSION-1-3) b2)
        ks-hdr (b/alloc-bytes 4)
        _ (write-u16! ks-hdr 0 group)
        _ (write-u16! ks-hdr 2 (b/blength key-exchange))
        ks-bytes (b/bconcat [ks-hdr key-exchange])
        exts (encode-vec16 (b/bconcat [(encode-ext EXT-SUPPORTED-VERSIONS sv-bytes)
                                       (encode-ext EXT-KEY-SHARE ks-bytes)]))
        fixed (b/bytes-from-seq [0xFE 0xFD])
        tail (b/bytes-from-seq [0x13 0x01 0x00])]
    (b/bconcat [fixed random sid-hdr sid tail exts])))

(defn parse-server-hello-body
  "Parses a DTLS ServerHello body, returning `{:ok? true :legacy-version :random :session-id :version :group :key-exchange}`."
  [body]
  (let [n (b/blength body)]
    (if (< n 38)
      (fail-diagnose :malformed-server-hello {:length n})
      (let [legacy-v (read-u16 body 0)
            random (b/bslice body 2 34)
            sid-len (b/bget-u8 body 34)
            sid (if (<= (+ 35 sid-len) n)
                  (b/bslice body 35 (+ 35 sid-len))
                  b/empty-bytes)
            pos1 (+ 35 sid-len 3) ;; cipher_suite(2) + compression(1)
            exts (if (<= (+ pos1 2) n)
                   (let [ext-len (read-u16 body pos1)]
                     (parse-extensions body (+ pos1 2) (min n (+ pos1 2 ext-len))))
                   {})
            sv-raw (get exts EXT-SUPPORTED-VERSIONS)
            version (if (and sv-raw (>= (b/blength sv-raw) 2))
                      (read-u16 sv-raw 0)
                      legacy-v)
            ks-raw (get exts EXT-KEY-SHARE)
            ks-group (when (and ks-raw (>= (b/blength ks-raw) 4)) (read-u16 ks-raw 0))
            ks-len (when (and ks-raw (>= (b/blength ks-raw) 4)) (read-u16 ks-raw 2))
            ks-bytes (when (and ks-len (<= (+ 4 ks-len) (b/blength ks-raw)))
                       (b/bslice ks-raw 4 (+ 4 ks-len)))]
        {:ok? true
         :legacy-version legacy-v
         :random random
         :session-id sid
         :version version
         :group ks-group
         :key-exchange ks-bytes}))))

(defn- encode-certificate-request-body
  "RFC 8446 §4.3.2 encodes DTLS 1.3 CertificateRequest with empty context and mandatory
   `signature_algorithms` extension (`0x000D`) so real browsers (Chrome/BoringSSL, Firefox, Safari)
   emit client `Certificate` + `CertificateVerify` for WebRTC mutual fingerprint auth."
  []
  (let [sa-bytes (b/bytes-from-seq [0x00 0x0A
                                    0x04 0x03 ;; ecdsa_secp256r1_sha256
                                    0x05 0x03 ;; ecdsa_secp384r1_sha384
                                    0x08 0x04 ;; rsa_pss_rsae_sha256
                                    0x08 0x05 ;; rsa_pss_rsae_sha384
                                    0x08 0x06]) ;; rsa_pss_rsae_sha512
        exts (encode-vec16 (encode-ext EXT-SIGNATURE-ALGORITHMS sa-bytes))]
    (b/bconcat [(b/bytes-from-seq [0x00]) exts])))

(defn- encode-certificate-body
  [cert-der]
  (let [clen (b/blength cert-der)
        entry (b/alloc-bytes (+ 3 clen 2))]
    (write-u24! entry 0 clen)
    (b/bcopy! cert-der 0 entry 3 clen)
    (write-u16! entry (+ 3 clen) 0)
    (let [out (b/alloc-bytes (+ 1 3 (b/blength entry)))]
      (b/bset-u8! out 0 0) ;; certificate_request_context = ""
      (write-u24! out 1 (b/blength entry))
      (b/bcopy! entry 0 out 4 (b/blength entry))
      out)))

(defn- parse-certificate-body
  [body]
  (let [n (b/blength body)]
    (when (>= n 7)
      (let [ctx-len (b/bget-u8 body 0)
            pos1 (+ 1 ctx-len)]
        (when (<= (+ pos1 6) n)
          (let [cert-len (read-u24 body (+ pos1 3))]
            (when (<= (+ pos1 6 cert-len) n)
              (b/bslice body (+ pos1 6) (+ pos1 6 cert-len)))))))))

(defn- encode-cert-verify-body
  [scheme sig-bytes]
  (let [slen (b/blength sig-bytes)
        out (b/alloc-bytes (+ 4 slen))]
    (write-u16! out 0 scheme)
    (write-u16! out 2 slen)
    (b/bcopy! sig-bytes 0 out 4 slen)
    out))

(defn- parse-cert-verify-body
  [body]
  (let [n (b/blength body)]
    (when (>= n 4)
      (let [scheme (read-u16 body 0)
            slen (read-u16 body 2)]
        (when (= n (+ 4 slen))
          {:scheme scheme :sig (b/bslice body 4 n)})))))

(defn- random-bytes
  [n]
  #?(:clj
     (let [out (byte-array (int n))]
       (.nextBytes (java.security.SecureRandom.) out)
       out)
     :cljs
     (js/Uint8Array. (js-invoke node-crypto "randomBytes" n))))

(defn- emit-plaintext-hs-packets
  [state msg-type body]
  (let [mseq (:tx-hs-seq state)
        frags (fragment-handshake-msg msg-type mseq body DEFAULT-MAX-DATAGRAM-BYTES)]
    (loop [fs frags
           ep0-seq (:tx-ep0-seq state)
           pkts []
           items []]
      (if (empty? fs)
        [(assoc state :tx-hs-seq (inc mseq) :tx-ep0-seq ep0-seq) pkts items]
        (let [f (first fs)]
          (recur (rest fs)
                 (inc ep0-seq)
                 (conj pkts (wrap-plaintext-record CONTENT-TYPE-HANDSHAKE 0 ep0-seq f))
                 (conj items {:epoch 0 :frag f})))))))

(defn- emit-encrypted-hs-packets
  [state msg-type body]
  (let [mseq (:tx-hs-seq state)
        frags (fragment-handshake-msg msg-type mseq body DEFAULT-MAX-DATAGRAM-BYTES)
        tx-keys (:tx-hs-keys state)]
    (loop [fs frags
           ep2-seq (:tx-ep2-seq state)
           pkts []
           items []]
      (if (empty? fs)
        [(assoc state :tx-hs-seq (inc mseq) :tx-ep2-seq ep2-seq) pkts items]
        (let [f (first fs)]
          (recur (rest fs)
                 (inc ep2-seq)
                 (conj pkts (encode-unified-record {:epoch 2
                                                    :seq-num ep2-seq
                                                    :key (:key tx-keys)
                                                    :iv (:iv tx-keys)
                                                    :sn-key (:sn-key tx-keys)
                                                    :content-type CONTENT-TYPE-HANDSHAKE
                                                    :plaintext f}))
                 (conj items {:epoch 2 :content-type CONTENT-TYPE-HANDSHAKE :plaintext f})))))))

(defn retransmit-dtls13-flight
  "Pure RFC 9147 §5.2 flight retransmission: re-wraps `:last-flight-items` with fresh,
   monotonically increasing record sequence numbers (never reusing AEAD nonces) and
   returns `[new-state packets]`."
  [state]
  (let [items (:last-flight-items state)]
    (if (or (= :failed (:phase state)) (empty? items))
      [state []]
      (let [tx-keys (:tx-hs-keys state)]
        (reduce (fn [[st pkts] item]
                  (if (zero? (:epoch item))
                    (let [s (:tx-ep0-seq st)
                          pkt (wrap-plaintext-record CONTENT-TYPE-HANDSHAKE 0 s (:frag item))]
                      [(assoc st :tx-ep0-seq (inc s)) (conj pkts pkt)])
                    (let [s (:tx-ep2-seq st)
                          pkt (encode-unified-record {:epoch 2
                                                      :seq-num s
                                                      :key (:key tx-keys)
                                                      :iv (:iv tx-keys)
                                                      :sn-key (:sn-key tx-keys)
                                                      :content-type (:content-type item)
                                                      :plaintext (:plaintext item)})]
                      [(assoc st :tx-ep2-seq (inc s)) (conj pkts pkt)])))
                [state []]
                items)))))

(defn init-dtls13-state
  "Initializes pure RFC 9147 DTLS 1.3 handshake + record state for client or server."
  [{:keys [cert-der priv-key client-mode kem-provider supported-groups]}]
  (let [prov (or kem-provider (default-kem-provider))
        default-groups (if prov
                         [GROUP-X25519MLKEM768 GROUP-X25519]
                         [GROUP-X25519])
        eff-groups (vec (or supported-groups default-groups))]
    {:phase :init
     :client-mode (boolean client-mode)
     :cert-der cert-der
     :priv-key priv-key
     :kem-provider prov
     :supported-versions [DTLS-VERSION-1-3 DTLS-VERSION-1-2]
     :supported-groups eff-groups
     :negotiated-version nil
     :negotiated-group nil
     :peer-cert-der nil
     :cert-verified? false
     :rx-acks []
     :last-flight-items []
     :last-ack-payload nil
     :pending-ep2-hs {}
     :rx-ep2-next-msg-seq 1
     :transcript []
     :tx-hs-seq 0
     :tx-ep0-seq 0
     :tx-ep2-seq 0
     :tx-ep3-seq 0
     :rx-ep2-next-seq 0
     :rx-ep3-next-seq 0
     :reassembler-ep0 (init-frag-reassembler)
     :reassembler-ep2 (init-frag-reassembler)
     :hrr-count 0
     :diagnostics []}))

(defn- append-transcript
  [state msg-type body]
  (update state :transcript conj (encode-hs-for-transcript msg-type body)))

(defn- transcript-hash
  [state]
  (b/sha256-bytes (b/bconcat (:transcript state))))

(defn start-client-handshake
  "Pure transition: generates ephemeral X25519 (+ ML-KEM-768 if configured) keypairs,
   builds RFC 9147 ClientHello, and returns `[new-state packets]`."
  [state]
  (let [x-kp (x25519-keypair)
        prov (:kem-provider state)
        offer-pqc? (and prov (some #(= % GROUP-X25519MLKEM768) (:supported-groups state)))
        kem-kp (when offer-pqc? (mlkem768-keypair prov))
        shares (cond-> []
                 kem-kp (conj {:group GROUP-X25519MLKEM768
                               :key-exchange (encode-x25519mlkem768-client-share (:ek kem-kp) (:pub x-kp))})
                 true (conj {:group GROUP-X25519
                             :key-exchange (:pub x-kp)}))
        ch-body (encode-client-hello-body {:random (random-bytes 32)
                                           :versions (:supported-versions state)
                                           :groups (:supported-groups state)
                                           :key-shares shares})
        s1 (-> state
               (assoc :phase :wait-server-hello
                      :x25519-kp x-kp
                      :mlkem-kp kem-kp)
               (append-transcript HS-CLIENT-HELLO ch-body))
        [s2 pkts items] (emit-plaintext-hs-packets s1 HS-CLIENT-HELLO ch-body)]
    [(assoc s2 :last-flight-items items) pkts]))

(defn- process-server-client-hello
  [state ch-body]
  (let [parsed (parse-client-hello-body ch-body)]
    (if-not (:ok? parsed)
      [(assoc (update state :diagnostics conj (:diagnose parsed)) :phase :failed) []]
      (if-not (some #(= % DTLS-VERSION-1-3) (:versions parsed))
        [(assoc state :phase :fallback-dtls12 :negotiated-version DTLS-VERSION-1-2) []]
        (let [offered-shares (:key-shares parsed)
              effective-groups (if (seq offered-shares)
                                 (let [with-share (vec (filter #(contains? offered-shares %) (:groups parsed)))]
                                   (if (seq with-share) with-share (:groups parsed)))
                                 (:groups parsed))
              neg (negotiate-dtls-params (:versions parsed) effective-groups
                                         (:supported-versions state) (:supported-groups state))]
          (cond
            (not (:ok? neg))
            [(assoc (update state :diagnostics conj (:diagnose neg)) :phase :failed) []]

            (not= DTLS-VERSION-1-3 (:version neg))
            [(assoc state :phase :fallback-dtls12 :negotiated-version DTLS-VERSION-1-2) []]

            :else
            (let [grp (:group neg)
                  peer-share (get offered-shares grp)
                  x-kp (x25519-keypair)
                  kex-res (if (= grp GROUP-X25519MLKEM768)
                            (let [dec-s (decode-x25519mlkem768-client-share peer-share)]
                              (if-not (:ok? dec-s)
                                dec-s
                                (let [enc (mlkem768-encapsulate (:kem-provider state) (:mlkem768-ek dec-s))
                                      x-ss (x25519-dh (:priv x-kp) (:x25519-pub dec-s))
                                      comb (combine-x25519mlkem768-secrets (:ss enc) x-ss)]
                                  (if-not (:ok? comb)
                                    comb
                                    {:ok? true
                                     :shared-secret (:ikm comb)
                                     :server-share (encode-x25519mlkem768-server-share (:ct enc) (:pub x-kp))}))))
                            (let [x-ss (x25519-dh (:priv x-kp) peer-share)]
                              (if (or (nil? x-ss) (all-zero-bytes? x-ss))
                                (fail-diagnose :degenerate-x25519-secret)
                                {:ok? true :shared-secret x-ss :server-share (:pub x-kp)})))]
              (if-not (:ok? kex-res)
                [(assoc (update state :diagnostics conj (:diagnose kex-res)) :phase :failed) []]
                (let [sh-body (encode-server-hello-body {:random (random-bytes 32)
                                                         :session-id (:session-id parsed)
                                                         :group grp
                                                         :key-exchange (:server-share kex-res)})
                      s1 (-> state
                             (assoc :negotiated-version DTLS-VERSION-1-3
                                    :negotiated-group grp)
                             (append-transcript HS-CLIENT-HELLO ch-body)
                             (append-transcript HS-SERVER-HELLO sh-body))
                      th-sh (transcript-hash s1)
                      sched (derive-handshake-schedule (:shared-secret kex-res) th-sh)
                      s-hs-keys (derive-traffic-keys (:server-hs-traffic-secret sched))
                      c-hs-keys (derive-traffic-keys (:client-hs-traffic-secret sched))
                      s2 (assoc s1
                                :schedule sched
                                :tx-hs-keys s-hs-keys
                                :rx-hs-keys c-hs-keys)
                      [s3 pkts-sh items-sh] (emit-plaintext-hs-packets s2 HS-SERVER-HELLO sh-body)
                      ee-body (b/bytes-from-seq [0x00 0x00])
                      s4 (append-transcript s3 HS-ENCRYPTED-EXTENSIONS ee-body)
                      [s5 pkts-ee items-ee] (emit-encrypted-hs-packets s4 HS-ENCRYPTED-EXTENSIONS ee-body)
                      cr-body (encode-certificate-request-body)
                      s5b (append-transcript s5 HS-CERTIFICATE-REQUEST cr-body)
                      [s5c pkts-cr items-cr] (emit-encrypted-hs-packets s5b HS-CERTIFICATE-REQUEST cr-body)
                      cert-body (encode-certificate-body (:cert-der s5c))
                      s6 (append-transcript s5c HS-CERTIFICATE cert-body)
                      [s7 pkts-cert items-cert] (emit-encrypted-hs-packets s6 HS-CERTIFICATE cert-body)
                      cv-sig (sign-certificate-verify (:priv-key s7) true (transcript-hash s7))]
                  (if-not cv-sig
                    [(assoc (update s7 :diagnostics conj {:effect :diagnose :reason :unsupported-key-algorithm}) :phase :failed) []]
                    (let [cv-body (encode-cert-verify-body (:scheme cv-sig) (:sig cv-sig))
                          s8 (append-transcript s7 HS-CERTIFICATE-VERIFY cv-body)
                          [s9 pkts-cv items-cv] (emit-encrypted-hs-packets s8 HS-CERTIFICATE-VERIFY cv-body)
                          fin-body (compute-finished-verify-data (:server-hs-traffic-secret sched) (transcript-hash s9))
                          s10 (append-transcript s9 HS-FINISHED fin-body)
                          [s11 pkts-fin items-fin] (emit-encrypted-hs-packets s10 HS-FINISHED fin-body)
                          app-secrets (derive-app-traffic-secrets (:master-secret sched) (transcript-hash s11))
                          s12 (assoc s11
                                     :phase :wait-client-finished
                                     :last-flight-items (vec (concat items-sh items-ee items-cr items-cert items-cv items-fin))
                                     :tx-app-keys (derive-traffic-keys (:server-app-secret app-secrets))
                                     :rx-app-keys (derive-traffic-keys (:client-app-secret app-secrets)))]
                      [s12 (vec (concat pkts-sh pkts-ee pkts-cr pkts-cert pkts-cv pkts-fin))])))))))))))

(defn- process-client-server-hello
  [state sh-body]
  (let [parsed (parse-server-hello-body sh-body)]
    (if-not (:ok? parsed)
      [(update state :diagnostics conj (:diagnose parsed)) []]
      (let [dg (check-downgrade-sentinel (:random parsed) (:version parsed))]
        (if-not (:ok? dg)
          [(assoc (update state :diagnostics conj (:diagnose dg)) :phase :failed) []]
          (if (not= DTLS-VERSION-1-3 (:version parsed))
            [(assoc state :phase :fallback-dtls12 :negotiated-version (:version parsed)) []]
            (let [grp (:group parsed)
                  peer-share (:key-exchange parsed)
                  x-kp (:x25519-kp state)
                  kex-res (if (= grp GROUP-X25519MLKEM768)
                            (let [dec-s (decode-x25519mlkem768-server-share peer-share)]
                              (if-not (:ok? dec-s)
                                dec-s
                                (let [dec-k (mlkem768-decapsulate (:kem-provider state)
                                                                  (get-in state [:mlkem-kp :dk])
                                                                  (:mlkem768-ct dec-s))
                                      x-ss (x25519-dh (:priv x-kp) (:x25519-pub dec-s))
                                      comb (combine-x25519mlkem768-secrets (:ss dec-k) x-ss)]
                                  (if-not (:ok? comb)
                                    comb
                                    {:ok? true :shared-secret (:ikm comb)}))))
                            (let [x-ss (x25519-dh (:priv x-kp) peer-share)]
                              (if (or (nil? x-ss) (all-zero-bytes? x-ss))
                                (fail-diagnose :degenerate-x25519-secret)
                                {:ok? true :shared-secret x-ss})))]
              (if-not (:ok? kex-res)
                [(assoc (update state :diagnostics conj (:diagnose kex-res)) :phase :failed) []]
                (let [s1 (-> state
                             (assoc :negotiated-version DTLS-VERSION-1-3
                                    :negotiated-group grp)
                             (append-transcript HS-SERVER-HELLO sh-body))
                      sched (derive-handshake-schedule (:shared-secret kex-res) (transcript-hash s1))]
                  [(assoc s1
                          :phase :wait-server-flight
                          :schedule sched
                          :tx-hs-keys (derive-traffic-keys (:client-hs-traffic-secret sched))
                          :rx-hs-keys (derive-traffic-keys (:server-hs-traffic-secret sched)))
                   []])))))))))

(defn- process-encrypted-hs-msg
  [state {:keys [msg-type body]}]
  (let [client? (:client-mode state)]
    (cond
      (= msg-type HS-ENCRYPTED-EXTENSIONS)
      [(append-transcript state HS-ENCRYPTED-EXTENSIONS body) []]

      (= msg-type HS-CERTIFICATE-REQUEST)
      [(append-transcript state HS-CERTIFICATE-REQUEST body) []]

      (= msg-type HS-CERTIFICATE)
      (if-let [peer-der (parse-certificate-body body)]
        [(-> state
             (assoc :peer-cert-der peer-der :cert-verified? false)
             (append-transcript HS-CERTIFICATE body))
         []]
        [(assoc (update state :diagnostics conj {:effect :diagnose :reason :malformed-certificate}) :phase :failed) []])

      (= msg-type HS-CERTIFICATE-VERIFY)
      (let [cv (parse-cert-verify-body body)
            ok? (and cv (:peer-cert-der state)
                     (verify-certificate-verify (:peer-cert-der state) client? (transcript-hash state) (:scheme cv) (:sig cv)))]
        (if ok?
          [(-> state
               (assoc :cert-verified? true)
               (append-transcript HS-CERTIFICATE-VERIFY body))
           []]
          [(assoc (update state :diagnostics conj {:effect :diagnose :reason :invalid-certificate-verify}) :phase :failed) []]))

      (= msg-type HS-FINISHED)
      (if-not (and (:peer-cert-der state) (:cert-verified? state))
        [(assoc (update state :diagnostics conj {:effect :diagnose :reason :unauthenticated-peer}) :phase :failed) []]
        (let [expected-secret (if client?
                                (get-in state [:schedule :server-hs-traffic-secret])
                                (get-in state [:schedule :client-hs-traffic-secret]))
              expected-fin (compute-finished-verify-data expected-secret (transcript-hash state))]
          (if-not (constant-time-bytes= body expected-fin)
            [(assoc (update state :diagnostics conj {:effect :diagnose :reason :invalid-finished}) :phase :failed) []]
            (let [s1 (append-transcript state HS-FINISHED body)]
              (if client?
                (let [app-secrets (derive-app-traffic-secrets (get-in s1 [:schedule :master-secret]) (transcript-hash s1))
                      cert-body (encode-certificate-body (:cert-der s1))
                      s2 (append-transcript s1 HS-CERTIFICATE cert-body)
                      [s3 pkts-cert items-cert] (emit-encrypted-hs-packets s2 HS-CERTIFICATE cert-body)
                      cv-sig (sign-certificate-verify (:priv-key s3) false (transcript-hash s3))]
                  (if-not cv-sig
                    [(assoc (update s3 :diagnostics conj {:effect :diagnose :reason :unsupported-key-algorithm}) :phase :failed) []]
                    (let [cv-body (encode-cert-verify-body (:scheme cv-sig) (:sig cv-sig))
                          s4 (append-transcript s3 HS-CERTIFICATE-VERIFY cv-body)
                          [s5 pkts-cv items-cv] (emit-encrypted-hs-packets s4 HS-CERTIFICATE-VERIFY cv-body)
                          c-fin-body (compute-finished-verify-data (get-in s5 [:schedule :client-hs-traffic-secret]) (transcript-hash s5))
                          s6 (append-transcript s5 HS-FINISHED c-fin-body)
                          [s7 pkts-fin items-fin] (emit-encrypted-hs-packets s6 HS-FINISHED c-fin-body)
                          s8 (assoc s7
                                    :phase :finished
                                    :last-flight-items (vec (concat items-cert items-cv items-fin))
                                    :tx-app-keys (derive-traffic-keys (:client-app-secret app-secrets))
                                    :rx-app-keys (derive-traffic-keys (:server-app-secret app-secrets)))]
                      [s8 (vec (concat pkts-cert pkts-cv pkts-fin))])))
                ;; Server received valid Client Finished -> emit epoch-2 ACK, clear flight & finish!
                (let [ack-payload (encode-ack-record [{:epoch 2 :seq (dec (:rx-ep2-next-seq s1))}])
                      ack-rec (encode-unified-record {:epoch 2
                                                      :seq-num (:tx-ep2-seq s1)
                                                      :key (get-in s1 [:tx-hs-keys :key])
                                                      :iv (get-in s1 [:tx-hs-keys :iv])
                                                      :sn-key (get-in s1 [:tx-hs-keys :sn-key])
                                                      :content-type CONTENT-TYPE-ACK
                                                      :plaintext ack-payload})]
                  [(assoc s1
                          :phase :finished
                          :last-flight-items []
                          :last-ack-payload ack-payload
                          :tx-ep2-seq (inc (:tx-ep2-seq s1)))
                   [ack-rec]]))))))

      :else [state []])))

(defn- drain-pending-ep2-hs
  [state]
  (loop [st state
         pkts []]
    (let [expected (:rx-ep2-next-msg-seq st)
          msg (get-in st [:pending-ep2-hs expected])]
      (if (or (nil? msg) (= :failed (:phase st)))
        [st pkts]
        (let [st1 (-> st
                      (update :pending-ep2-hs dissoc expected)
                      (assoc :rx-ep2-next-msg-seq (inc expected)))
              [st2 p2] (process-encrypted-hs-msg st1 msg)]
          (recur st2 (into pkts p2)))))))

(defn- ingest-ep2-completed-msgs
  [state completed]
  (reduce (fn [[st pkts app] {:keys [msg-seq] :as msg}]
            (let [expected (:rx-ep2-next-msg-seq st)]
              (cond
                (= :failed (:phase st))
                [st pkts app]

                (< msg-seq expected)
                ;; Duplicate retransmit of already-processed handshake message
                (if (and (not (:client-mode st))
                         (= :finished (:phase st))
                         (:last-ack-payload st)
                         (= HS-FINISHED (:msg-type msg)))
                  (let [ack-rec (encode-unified-record {:epoch 2
                                                        :seq-num (:tx-ep2-seq st)
                                                        :key (get-in st [:tx-hs-keys :key])
                                                        :iv (get-in st [:tx-hs-keys :iv])
                                                        :sn-key (get-in st [:tx-hs-keys :sn-key])
                                                        :content-type CONTENT-TYPE-ACK
                                                        :plaintext (:last-ack-payload st)})]
                    [(update st :tx-ep2-seq inc) (conj pkts ack-rec) app])
                  [st pkts app])

                (and (nil? (get-in st [:pending-ep2-hs msg-seq]))
                     (>= (count (:pending-ep2-hs st)) MAX-FRAG-CACHE-ENTRIES))
                [(update st :diagnostics conj {:effect :diagnose :reason :ep2-hs-queue-overflow}) pkts app]

                :else
                (let [st1 (assoc-in st [:pending-ep2-hs msg-seq] msg)
                      [st2 p2] (drain-pending-ep2-hs st1)]
                  [st2 (into pkts p2) app]))))
          [state [] b/empty-bytes]
          completed))

(defn- ingest-handshake-fragments
  "Ingests one or more concatenated DTLS handshake fragments from a single record payload
   (BoringSSL/Chrome frequently coalesces Certificate + CertificateVerify + Finished in one record)."
  [reassembler payload-bytes]
  (let [n (b/blength payload-bytes)]
    (if (< n 12)
      (fail-diagnose :malformed-hs-fragment {:length n})
      (loop [off 0
             r reassembler
             completed []]
        (if (>= off n)
          {:ok? true :reassembler r :completed completed}
          (if (< (- n off) 12)
            (fail-diagnose :malformed-hs-fragment {:offset off :remaining (- n off)})
            (let [frag-len (read-u24 payload-bytes (+ off 9))
                  end (+ off 12 frag-len)]
              (if (> end n)
                (fail-diagnose :malformed-hs-fragment {:offset off :frag-len frag-len :length n})
                (let [res (ingest-handshake-fragment r (b/bslice payload-bytes off end))]
                  (if-not (:ok? res)
                    res
                    (recur end (:reassembler res) (into completed (:completed res)))))))))))))

(defn- split-dtls-datagram-records
  "Splits a UDP datagram containing one or more coalesced DTLS 1.3 unified records and/or
   plaintext epoch-0 records into individual record byte slices (RFC 9147 §4)."
  [in-bytes]
  (let [n (b/blength in-bytes)]
    (loop [off 0
           recs []]
      (if (>= off n)
        recs
        (let [b0 (b/bget-u8 in-bytes off)]
          (cond
            ;; Unified Header DTLS 1.3 ciphertext record (001C S L E E)
            (= 0x20 (bit-and b0 0xE0))
            (let [seq16? (pos? (bit-and b0 0x08))
                  has-len? (pos? (bit-and b0 0x04))
                  seq-len (if seq16? 2 1)
                  hdr-len (+ 1 seq-len (if has-len? 2 0))]
              (if (and has-len? (<= (+ off hdr-len) n))
                (let [ct-len (read-u16 in-bytes (+ off 1 seq-len))
                      rec-end (+ off hdr-len ct-len)]
                  (if (<= rec-end n)
                    (recur rec-end (conj recs (b/bslice in-bytes off rec-end)))
                    (conj recs (b/bslice in-bytes off n))))
                ;; L=0 (or truncated): consumes rest of datagram
                (conj recs (b/bslice in-bytes off n))))

            ;; Plaintext DTLS record (13-byte header)
            (<= (+ off 13) n)
            (let [flen (read-u16 in-bytes (+ off 11))
                  rec-end (+ off 13 flen)]
              (if (<= rec-end n)
                (recur rec-end (conj recs (b/bslice in-bytes off rec-end)))
                (conj recs (b/bslice in-bytes off n))))

            :else
            (conj recs (b/bslice in-bytes off n))))))))

(defn- step-dtls13-single-record
  [state in-bytes]
  (let [n (b/blength in-bytes)]
    (cond
      (= :failed (:phase state))
      [state [] b/empty-bytes]

      (zero? n)
      [state [] b/empty-bytes]

      ;; Unified Header DTLS 1.3 ciphertext record (001C S L E E)
      (= 0x20 (bit-and (b/bget-u8 in-bytes 0) 0xE0))
      (let [ep-low (bit-and (b/bget-u8 in-bytes 0) 0x03)]
        (cond
          (and (= ep-low 2) (:rx-hs-keys state))
          (let [dec-r (decode-unified-record in-bytes (assoc (:rx-hs-keys state)
                                                             :epoch 2
                                                             :next-rx-seq (:rx-ep2-next-seq state)))]
            (if-not (:ok? dec-r)
              [(update state :diagnostics conj (:diagnose dec-r)) [] b/empty-bytes]
              (let [s1 (assoc state :rx-ep2-next-seq (inc (max (:rx-ep2-next-seq state) (:seq-num dec-r))))]
                (cond
                  (= CONTENT-TYPE-HANDSHAKE (:content-type dec-r))
                  (let [ing (ingest-handshake-fragments (:reassembler-ep2 s1) (:plaintext dec-r))]
                    (if-not (:ok? ing)
                      [(update s1 :diagnostics conj (:diagnose ing)) [] b/empty-bytes]
                      (let [s2 (assoc s1 :reassembler-ep2 (:reassembler ing))]
                        (ingest-ep2-completed-msgs s2 (:completed ing)))))

                  (= CONTENT-TYPE-ACK (:content-type dec-r))
                  (let [ack-res (decode-ack-record (:plaintext dec-r))]
                    (if (:ok? ack-res)
                      [(-> s1
                           (update :rx-acks into (:record-numbers ack-res))
                           (assoc :last-flight-items []))
                       []
                       b/empty-bytes]
                      [(update s1 :diagnostics conj (:diagnose ack-res)) [] b/empty-bytes]))

                  :else
                  [s1 [] b/empty-bytes]))))

          (and (= ep-low 3) (:rx-app-keys state))
          (let [dec-r (decode-unified-record in-bytes (assoc (:rx-app-keys state)
                                                             :epoch 3
                                                             :next-rx-seq (:rx-ep3-next-seq state)))]
            (if-not (:ok? dec-r)
              [(update state :diagnostics conj (:diagnose dec-r)) [] b/empty-bytes]
              (let [s1 (assoc state
                              :rx-ep3-next-seq (inc (max (:rx-ep3-next-seq state) (:seq-num dec-r)))
                              :last-flight-items [])]
                [s1 [] (if (= CONTENT-TYPE-APP-DATA (:content-type dec-r))
                         (:plaintext dec-r)
                         b/empty-bytes)])))

          :else
          [state [] b/empty-bytes]))

      ;; Plaintext epoch-0 DTLS Alert (ContentType 21) while waiting for ServerHello -> DTLS 1.2 fallback signal
      (and (:client-mode state)
           (= :wait-server-hello (:phase state))
           (>= n 13)
           (= CONTENT-TYPE-ALERT (b/bget-u8 in-bytes 0)))
      [(assoc state :phase :fallback-dtls12 :negotiated-version DTLS-VERSION-1-2) [] b/empty-bytes]

      ;; Plaintext epoch-0 DTLS record (ContentType 22 = Handshake)
      (and (>= n 13) (= CONTENT-TYPE-HANDSHAKE (b/bget-u8 in-bytes 0)))
      (let [flen (read-u16 in-bytes 11)]
        (if (not= n (+ 13 flen))
          [(update state :diagnostics conj {:effect :diagnose :reason :dtls13-record-length-mismatch}) [] b/empty-bytes]
          (let [frag (b/bslice in-bytes 13 n)
                ing (ingest-handshake-fragments (:reassembler-ep0 state) frag)]
            (if-not (:ok? ing)
              [(update state :diagnostics conj (:diagnose ing)) [] b/empty-bytes]
              (let [s1 (assoc state :reassembler-ep0 (:reassembler ing))]
                (reduce (fn [[st pkts app] {:keys [msg-type body]}]
                          (cond
                            (and (not (:client-mode st)) (= msg-type HS-CLIENT-HELLO))
                            (cond
                              (= :init (:phase st))
                              (let [[st' p'] (process-server-client-hello st body)]
                                [st' (into pkts p') app])

                              (= :wait-client-finished (:phase st))
                              (let [[st' p'] (retransmit-dtls13-flight st)]
                                [st' (into pkts p') app])

                              :else [st pkts app])

                            (and (:client-mode st) (= :wait-server-hello (:phase st)) (= msg-type HS-HELLO-VERIFY-REQUEST))
                            [(assoc st :phase :fallback-dtls12 :negotiated-version DTLS-VERSION-1-2) pkts app]

                            (and (:client-mode st) (= :wait-server-hello (:phase st)) (= msg-type HS-SERVER-HELLO))
                            (let [[st' p'] (process-client-server-hello st body)]
                              [st' (into pkts p') app])

                            :else [st pkts app]))
                        [s1 [] b/empty-bytes]
                        (:completed ing)))))))

      :else
      [state [] b/empty-bytes])))

(defn step-dtls13
  "Pure RFC 9147 DTLS 1.3 state machine step: ingests a UDP datagram containing one or more
   coalesced DTLS records (plaintext epoch-0 or unified epoch-2/3) and returns
   `[new-state out-packets app-data]`."
  [state in-bytes]
  (let [n (b/blength in-bytes)]
    (cond
      (= :failed (:phase state))
      [state [] b/empty-bytes]

      (zero? n)
      (if (and (:client-mode state) (= :init (:phase state)))
        (let [[s' pkts] (start-client-handshake state)]
          [s' pkts b/empty-bytes])
        [state [] b/empty-bytes])

      :else
      (let [[s' pkts app-chunks]
            (reduce (fn [[st acc-pkts acc-app] rec]
                      (let [[st' p' a'] (step-dtls13-single-record st rec)]
                        [st'
                         (into acc-pkts p')
                         (if (pos? (b/blength a')) (conj acc-app a') acc-app)]))
                    [state [] []]
                    (split-dtls-datagram-records in-bytes))]
        [s' pkts (if (seq app-chunks) (b/bconcat app-chunks) b/empty-bytes)]))))

(defn wrap-dtls13-app-data
  "Pure epoch-3 application data encryption returning `[new-state {:status :ok :bytes ...}]`."
  [state plain-bytes]
  (if (and (= :finished (:phase state)) (:tx-app-keys state))
    (let [rec (encode-unified-record {:epoch 3
                                      :seq-num (:tx-ep3-seq state)
                                      :key (get-in state [:tx-app-keys :key])
                                      :iv (get-in state [:tx-app-keys :iv])
                                      :sn-key (get-in state [:tx-app-keys :sn-key])
                                      :content-type CONTENT-TYPE-APP-DATA
                                      :plaintext plain-bytes})]
      [(update state :tx-ep3-seq inc) {:status :ok :bytes rec}])
    [state {:status :not-ready :bytes nil}]))

(defn unwrap-dtls13-app-data
  "Pure epoch-3 application data decryption supporting coalesced records (including late
   epoch-2 ACKs alongside epoch-3 app-data) and returning `[new-state {:status :ok/:error :bytes ...}]`."
  [state net-bytes]
  (if (and (= :finished (:phase state)) (:rx-app-keys state))
    (let [recs (split-dtls-datagram-records net-bytes)]
      (loop [rs recs
             st state
             chunks []]
        (if (empty? rs)
          [st {:status :ok
               :bytes (if (seq chunks) (b/bconcat chunks) b/empty-bytes)}]
          (let [rec (first rs)
                b0 (when (pos? (b/blength rec)) (b/bget-u8 rec 0))
                ep-low (when (and b0 (= 0x20 (bit-and b0 0xE0))) (bit-and b0 0x03))]
            (cond
              (= ep-low 3)
              (let [dec-r (decode-unified-record rec (assoc (:rx-app-keys st)
                                                            :epoch 3
                                                            :next-rx-seq (:rx-ep3-next-seq st)))]
                (if (:ok? dec-r)
                  (let [st' (assoc st
                                   :rx-ep3-next-seq (inc (max (:rx-ep3-next-seq st) (:seq-num dec-r)))
                                   :last-flight-items [])
                        chunks' (if (= CONTENT-TYPE-APP-DATA (:content-type dec-r))
                                  (conj chunks (:plaintext dec-r))
                                  chunks)]
                    (recur (rest rs) st' chunks'))
                  [(update st :diagnostics conj (:diagnose dec-r))
                   {:status :error :error (:error dec-r) :bytes nil}]))

              (= ep-low 2)
              (let [[st' _ _] (step-dtls13-single-record st rec)]
                (recur (rest rs) st' chunks))

              :else
              [(update st :diagnostics conj {:effect :diagnose :reason :dtls13-unexpected-app-record})
               {:status :error :error :dtls13-unexpected-app-record :bytes nil}])))))
    [state {:status :not-ready :bytes nil}]))
