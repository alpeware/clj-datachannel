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
            #?(:cljs ["datachannel.noble-mlkem768"]))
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
  "RFC 8446 §7.1 / RFC 9147 HKDF-Expand-Label(Secret, Label, Context, Length)
   with mandatory `\"tls13 \"` prefix."
  [secret label context length]
  (let [full-label (b/utf8->bytes (str "tls13 " label))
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
     (let [cipher (.createCipheriv node-crypto "aes-128-ecb" (js/Buffer.from key16) nil)]
       (.setAutoPadding cipher false)
       (let [out (js/Buffer.concat #js [(.update cipher (js/Buffer.from block16)) (.final cipher)])]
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
     (let [cipher (.createCipheriv node-crypto "aes-128-gcm" (js/Buffer.from key16) (js/Buffer.from nonce12))]
       (when (and aad (pos? (b/blength aad)))
         (.setAAD cipher (js/Buffer.from aad)))
       (let [ct (js/Buffer.concat #js [(.update cipher (js/Buffer.from plaintext)) (.final cipher)])
             tag (.getAuthTag cipher)]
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
                 decipher (.createDecipheriv node-crypto "aes-128-gcm" (js/Buffer.from key16) (js/Buffer.from nonce12))]
             (when (and aad (pos? (b/blength aad)))
               (.setAAD decipher (js/Buffer.from aad)))
             (.setAuthTag decipher tag)
             (js/Uint8Array. (js/Buffer.concat #js [(.update decipher ct) (.final decipher)]))))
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
  "Encodes a DTLS 1.3 ciphertext record using the RFC 9147 Unified Header (`0010 11EE` =
   no CID, 16-bit seq-num `S=1`, 16-bit length `L=1`, 2-bit low epoch `EE`), AES-128-GCM AEAD
   over `plaintext || content-type` with the unmasked header as AAD, and `sn_key` XOR masking
   on the transmitted 16-bit sequence number."
  [{:keys [epoch seq-num key iv sn-key content-type plaintext]}]
  (let [plain-bs (or plaintext b/empty-bytes)
        inner (b/bconcat [plain-bs (b/bytes-from-seq [(bit-and (long content-type) 0xFF)])])
        ct-len (+ (b/blength inner) 16)
        hdr-byte (bit-or 0x20 0x08 0x04 (bit-and (long epoch) 0x03))
        aad-hdr (b/alloc-bytes 5)
        _ (b/bset-u8! aad-hdr 0 hdr-byte)
        _ (write-u16! aad-hdr 1 (bit-and (long seq-num) 0xFFFF))
        _ (write-u16! aad-hdr 3 ct-len)
        nonce (build-record-nonce iv seq-num)
        ct (aes-128-gcm-encrypt key nonce aad-hdr inner)
        mask (compute-sn-mask sn-key ct)
        masked-seq (bit-xor (bit-and (long seq-num) 0xFFFF) mask)
        wire-hdr (b/bslice aad-hdr 0 5)]
    (write-u16! wire-hdr 1 masked-seq)
    (b/bconcat [wire-hdr ct])))

(defn reconstruct-seq-num
  "RFC 9147 §4.2.2 reconstructs the full 48-bit sequence number from the 16-bit wire
   `wire-seq16` and the receiver's expected `next-rx-seq` (default 0) by choosing the
   valid 48-bit value congruent to `wire-seq16 (mod 65536)` numerically closest to `next-rx-seq`."
  [wire-seq16 next-rx-seq]
  (let [w16 (bit-and (long wire-seq16) 0xFFFF)
        expected (max 0 (long (or next-rx-seq 0)))
        max-seq 281474976710655 ;; (2^48 - 1)
        epoch-hi (long (* (quot expected 65536) 65536))
        c0 (+ epoch-hi w16)
        candidates (filter #(and (>= % 0) (<= % max-seq))
                           [(- c0 65536) c0 (+ c0 65536)])]
    (first (sort-by #(Math/abs (- (long %) expected)) candidates))))

(defn decode-unified-record
  "Decodes and authenticates an RFC 9147 DTLS 1.3 unified-header record (`0010 11EE`),
   reconstructing the full 48-bit sequence number via `:next-rx-seq` (RFC 9147 §4.2.2).
   Returns `{:ok? true :epoch :seq-num :content-type :plaintext}` or fail-closed `:diagnose`."
  [record-bytes {:keys [epoch key iv sn-key next-rx-seq]}]
  (let [rlen (b/blength record-bytes)]
    (if (< rlen 22)
      (fail-diagnose :dtls13-record-too-short {:length rlen})
      (let [hdr-byte (b/bget-u8 record-bytes 0)
            fixed-bits (bit-and hdr-byte 0xE0)
            has-cid? (pos? (bit-and hdr-byte 0x10))
            seq16? (pos? (bit-and hdr-byte 0x08))
            has-len? (pos? (bit-and hdr-byte 0x04))
            epoch-low (bit-and hdr-byte 0x03)]
        (cond
          (not= fixed-bits 0x20)
          (fail-diagnose :dtls13-invalid-unified-header {:hdr-byte hdr-byte})

          (or has-cid? (not seq16?) (not has-len?))
          (fail-diagnose :dtls13-unsupported-header-flags {:hdr-byte hdr-byte})

          (not= epoch-low (bit-and (long epoch) 0x03))
          (fail-diagnose :dtls13-epoch-mismatch {:expected-low (bit-and (long epoch) 0x03)
                                                 :actual-low epoch-low})

          :else
          (let [masked-seq (read-u16 record-bytes 1)
                ct-len (read-u16 record-bytes 3)]
            (if (or (< ct-len 17) (not= rlen (+ 5 ct-len)))
              (fail-diagnose :dtls13-record-length-mismatch {:expected (+ 5 ct-len) :actual rlen})
              (let [ct (b/bslice record-bytes 5 rlen)
                    mask (compute-sn-mask sn-key ct)
                    seq16 (bit-xor masked-seq mask)
                    seq-num (reconstruct-seq-num seq16 next-rx-seq)
                    aad-hdr (b/bslice record-bytes 0 5)
                    _ (write-u16! aad-hdr 1 seq16)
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
   (3) BouncyCastle 1.87 runtime reflection probe on JVM; vendored `@noble/post-quantum` on Node.js."
  (kem-name [provider]
    "Returns provider identifier keyword.")
  (mlkem768-keypair [provider]
    "Generates a fresh ML-KEM-768 keypair `{:ek <1184 B> :dk <2400 B>}`.")
  (mlkem768-encapsulate [provider ek-bytes]
    "Encapsulates to `ek-bytes` (1,184 B), returning `{:ct <1088 B> :ss <32 B>}`.")
  (mlkem768-decapsulate [provider dk-bytes ct-bytes]
    "Decapsulates `ct-bytes` (1,088 B) with `dk-bytes` (2,400 B), returning `{:ss <32 B>}`."))

#?(:cljs
   (defn make-noble-kem-provider
     "Returns an `IDtlsKemProvider` backed by the vendored zero-npm `@noble/post-quantum@0.8.0` `ml_kem768`."
     []
     (when-let [noble (aget js/globalThis "__BITECHO_NOBLE_MLKEM768__")]
       (reify IDtlsKemProvider
         (kem-name [_] :noble-mlkem768)
         (mlkem768-keypair [_]
           (let [kp (.keygen noble)]
             {:ek (js/Uint8Array. (.-publicKey kp))
              :dk (js/Uint8Array. (.-secretKey kp))}))
         (mlkem768-encapsulate [_ ek-bytes]
           (let [res (.encapsulate noble (js/Uint8Array. ek-bytes))]
             {:ct (js/Uint8Array. (.-cipherText res))
              :ss (js/Uint8Array. (.-sharedSecret res))}))
         (mlkem768-decapsulate [_ dk-bytes ct-bytes]
           {:ss (js/Uint8Array. (.decapsulate noble (js/Uint8Array. ct-bytes) (js/Uint8Array. dk-bytes)))})))))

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
