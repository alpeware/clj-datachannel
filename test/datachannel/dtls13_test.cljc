(ns datachannel.dtls13-test
  "BIP-047 Phase 3A Strict-TDD test suite for pure Sans-IO RFC 9147 DTLS 1.3 +
   X25519MLKEM768 (0x11EC) hybrid key exchange in `clj-datachannel`."
  (:require [clojure.test :refer [deftest is testing]]
            [clojure.test.check :as tc]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]
            [datachannel.buffer :as b]
            [datachannel.dtls13 :as dtls13]))

(defn- bytes=
  [a b-arr]
  (and (= (b/blength a) (b/blength b-arr))
       (every? true? (for [i (range (b/blength a))]
                       (= (b/bget-u8 a i) (b/bget-u8 b-arr i))))))

(defn- hex->bytes
  [hex-str]
  (let [n (quot (count hex-str) 2)
        out (b/alloc-bytes n)]
    (dotimes [i n]
      (let [hi (subs hex-str (* 2 i) (+ (* 2 i) 2))]
        (b/bset-u8! out i #?(:clj (Integer/parseInt hi 16)
                             :cljs (js/parseInt hi 16)))))
    out))

(deftest rfc5869-hkdf-sha256-kat-test
  (testing "RFC 5869 Test Case 1 (HKDF-SHA256 Extract & Expand)"
    (let [ikm (hex->bytes "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b")
          salt (hex->bytes "000102030405060708090a0b0c")
          info (hex->bytes "f0f1f2f3f4f5f6f7f8f9")
          prk (dtls13/hkdf-extract salt ikm)
          okm (dtls13/hkdf-expand prk info 42)]
      (is (= "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5"
             (b/bytes->hex prk)))
      (is (= "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
             (b/bytes->hex okm)))))

  (testing "Spec-derived RFC 9147 §4.2 / RFC 8446 §5.3 AEAD nonce vector: IV XOR (0x0000 || 48-bit seq_num), excluding epoch"
    (let [iv (hex->bytes "000102030405060708090a0b")
          n0 (dtls13/build-record-nonce iv 0)
          n1 (dtls13/build-record-nonce iv 0x010203040506)]
      (is (= "000102030405060708090a0b" (b/bytes->hex n0)))
      ;; Bytes 4..5 MUST stay unchanged (XORed with 0x0000, NOT epoch!), bytes 6..11 XORed with 010203040506
      (is (= "00010203040507050b0d0f0d" (b/bytes->hex n1)))))

  (testing "RFC 9147 §5.9 HKDF-Expand-Label MUST use 6-byte \"dtls13\" prefix (no trailing space), never \"tls13 \""
    (let [secret (hex->bytes "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5")
          ;; Expected HkdfLabel for length=16, label="dtls13sn" (len=8), context="" (len=0):
          ;; 0x00 0x10 || 0x08 || "dtls13sn" (64746c733133736e) || 0x00
          expected-info (hex->bytes "00100864746c733133736e00")
          expected-sn (dtls13/hkdf-expand secret expected-info 16)
          actual-sn (dtls13/hkdf-expand-label secret "sn" b/empty-bytes 16)
          ;; Also verify TLS 1.3 ("tls13 sn") produces a DIFFERENT key (cross-protocol separation)
          tls13-info (hex->bytes "001008746c73313320736e00")
          tls13-sn (dtls13/hkdf-expand secret tls13-info 16)]
      (is (= (b/bytes->hex expected-sn) (b/bytes->hex actual-sn)))
      (is (not= (b/bytes->hex tls13-sn) (b/bytes->hex actual-sn))))))

(deftest prop-dtls13-unified-record-roundtrip-and-tamper-fail-closed
  (testing "RFC 9147 unified record layer roundtrips with sn_key masking and fails closed on tamper"
    (let [res (tc/quick-check
               30
               (prop/for-all [epoch (gen/choose 2 3)
                              seq-num (gen/choose 0 65000)
                              ctype (gen/elements [dtls13/CONTENT-TYPE-HANDSHAKE
                                                   dtls13/CONTENT-TYPE-APP-DATA
                                                   dtls13/CONTENT-TYPE-ACK])
                              payload-vec (gen/vector (gen/choose 0 255) 1 256)
                              secret-vec (gen/vector (gen/choose 0 255) 32)]
                             (let [secret (b/bytes-from-seq secret-vec)
                                   keys-map (dtls13/derive-traffic-keys secret)
                                   plain (b/bytes-from-seq payload-vec)
                                   rec (dtls13/encode-unified-record {:epoch epoch
                                                                      :seq-num seq-num
                                                                      :key (:key keys-map)
                                                                      :iv (:iv keys-map)
                                                                      :sn-key (:sn-key keys-map)
                                                                      :content-type ctype
                                                                      :plaintext plain})
                                   dec-res (dtls13/decode-unified-record rec (assoc keys-map :epoch epoch))
                                   tampered (b/bslice rec 0 (b/blength rec))
                                   _ (b/bset-u8! tampered (dec (b/blength tampered))
                                                 (bit-xor (b/bget-u8 tampered (dec (b/blength tampered))) 0xFF))
                                   bad-res (dtls13/decode-unified-record tampered (assoc keys-map :epoch epoch))
                                   tampered-hdr (b/bslice rec 0 (b/blength rec))
                                   _ (b/bset-u8! tampered-hdr 0 (bit-xor (b/bget-u8 tampered-hdr 0) 0x01))
                                   bad-hdr-res (dtls13/decode-unified-record tampered-hdr (assoc keys-map :epoch epoch))]
                               (and
                                (= 16 (b/blength (:key keys-map)))
                                (= 12 (b/blength (:iv keys-map)))
                                (= 16 (b/blength (:sn-key keys-map)))
                                (true? (:ok? dec-res))
                                (= epoch (:epoch dec-res))
                                (= seq-num (:seq-num dec-res))
                                (= ctype (:content-type dec-res))
                                (bytes= plain (:plaintext dec-res))
                                (false? (:ok? bad-res))
                                (some? (:diagnose bad-res))
                                (false? (:ok? bad-hdr-res))
                                (some? (:diagnose bad-hdr-res))))))]
      (is (:result res) (pr-str res)))))

(deftest prop-dtls13-mtu-fragmentation-and-bounded-reassembly
  (testing "MTU-safe handshake fragmentation splits >1200 B messages and reassembles out-of-order within BIP-028 caps"
    (let [res (tc/quick-check
               20
               (prop/for-all [msg-seq (gen/choose 0 100)
                              body-len (gen/choose 1216 3200)]
                             (let [body (b/alloc-bytes body-len)
                                   _ (dotimes [i body-len] (b/bset-u8! body i (mod (+ i msg-seq) 256)))
                                   frags (dtls13/fragment-handshake-msg 1 msg-seq body dtls13/DEFAULT-MAX-DATAGRAM-BYTES)
                                   rev-frags (reverse frags)
                                   final (reduce (fn [{:keys [reassembler completed ok?]} frag]
                                                   (if-not ok?
                                                     {:ok? false :reassembler reassembler :completed completed}
                                                     (let [r (dtls13/ingest-handshake-fragment reassembler frag)]
                                                       {:ok? (:ok? r)
                                                        :reassembler (:reassembler r)
                                                        :completed (into completed (:completed r))})))
                                                 {:ok? true
                                                  :reassembler (dtls13/init-frag-reassembler)
                                                  :completed []}
                                                 rev-frags)]
                               (and
                                (> (count frags) 1)
                                ;; Both plaintext (+13 B) AND encrypted unified (+22 B) records stay <= 1,200 B!
                                (every? #(<= (+ 22 (b/blength %)) dtls13/DEFAULT-MAX-DATAGRAM-BYTES) frags)
                                (true? (:ok? final))
                                (= 1 (count (:completed final)))
                                (= msg-seq (:msg-seq (first (:completed final))))
                                (bytes= body (:body (first (:completed final))))))))]
      (is (:result res) (pr-str res)))))

(deftest bip028-bounded-frag-cache-and-hrr-cap-test
  (testing "BIP-028 bounded frag-cache rejects >MAX-HS-MSG-BYTES and >MAX-FRAG-CACHE-ENTRIES fail-closed"
    (let [r0 (dtls13/init-frag-reassembler)
          ;; Oversized handshake message (> 65536 B)
          oversized-frag (first (dtls13/fragment-handshake-msg 1 0 (b/alloc-bytes 70000) 1100))
          res-big (dtls13/ingest-handshake-fragment r0 oversized-frag)]
      (is (false? (:ok? res-big)))
      (is (= :hs-msg-too-large (:error res-big)))
      (is (= :hs-msg-too-large (get-in res-big [:diagnose :reason]))))
    ;; Exceeding 32 distinct incomplete msg-seqs in frag-cache
    (let [r-full (reduce (fn [r seq-i]
                           (let [frag (first (dtls13/fragment-handshake-msg 1 seq-i (b/alloc-bytes 2000) 500))]
                             (:reassembler (dtls13/ingest-handshake-fragment r frag))))
                         (dtls13/init-frag-reassembler)
                         (range dtls13/MAX-FRAG-CACHE-ENTRIES))
          extra-frag (first (dtls13/fragment-handshake-msg 1 999 (b/alloc-bytes 2000) 500))
          res-overflow (dtls13/ingest-handshake-fragment r-full extra-frag)]
      (is (false? (:ok? res-overflow)))
      (is (= :frag-cache-overflow (:error res-overflow)))
      (is (= :frag-cache-overflow (get-in res-overflow [:diagnose :reason])))))

  (testing "RFC 9147 HRR cap allows <=1 HRR and rejects 2nd HRR fail-closed"
    (let [s0 {:hrr-count 0}
          r1 (dtls13/track-hrr s0)
          r2 (dtls13/track-hrr (:state r1))]
      (is (true? (:ok? r1)))
      (is (= 1 (get-in r1 [:state :hrr-count])))
      (is (false? (:ok? r2)))
      (is (= :hrr-limit-exceeded (:error r2)))
      (is (= :hrr-limit-exceeded (get-in r2 [:diagnose :reason]))))))

(deftest prop-dtls13-ack-record-roundtrip
  (testing "RFC 9147 §7 ACK (ContentType 26) encode/decode roundtrip and malformed fail-closed"
    (let [res (tc/quick-check
               25
               (prop/for-all [pairs (gen/vector (gen/hash-map :epoch (gen/choose 0 3)
                                                              :seq (gen/choose 0 100000))
                                                1 8)]
                             (let [encoded (dtls13/encode-ack-record pairs)
                                   decoded (dtls13/decode-ack-record encoded)
                                   truncated (b/bslice encoded 0 (dec (b/blength encoded)))
                                   bad-dec (dtls13/decode-ack-record truncated)]
                               (and
                                (true? (:ok? decoded))
                                (= pairs (:record-numbers decoded))
                                (false? (:ok? bad-dec))
                                (= :malformed-ack-record (:error bad-dec))))))]
      (is (:result res) (pr-str res)))))

(deftest dtls13-three-outcome-negotiation-and-downgrade-sentinel-test
  (testing "Exact 3-outcome WebRTC interop matrix (BIP-047-PHASE-3 r2 Axiom M1)"
    (let [client-v [dtls13/DTLS-VERSION-1-3 dtls13/DTLS-VERSION-1-2]
          client-g [dtls13/GROUP-X25519MLKEM768 dtls13/GROUP-X25519 dtls13/GROUP-SECP256R1]
          ;; 1. Chrome >=149 / Firefox >=145/146 / clj-datachannel -> DTLS 1.3 + 0x11EC
          r-pqc (dtls13/negotiate-dtls-params client-v client-g
                                              [dtls13/DTLS-VERSION-1-3 dtls13/DTLS-VERSION-1-2]
                                              [dtls13/GROUP-X25519MLKEM768 dtls13/GROUP-X25519])
          ;; 2. Safari 27+ / field-trial-off libWebRTC -> DTLS 1.3 + x25519 (NEVER force 1.2!)
          r-safari (dtls13/negotiate-dtls-params client-v client-g
                                                 [dtls13/DTLS-VERSION-1-3 dtls13/DTLS-VERSION-1-2]
                                                 [dtls13/GROUP-X25519 dtls13/GROUP-SECP256R1])
          ;; 3. Legacy DTLS 1.2 peer -> DTLS 1.2 + x25519
          r-legacy (dtls13/negotiate-dtls-params client-v client-g
                                                 [dtls13/DTLS-VERSION-1-2]
                                                 [dtls13/GROUP-X25519])]
      (is (= {:ok? true :version dtls13/DTLS-VERSION-1-3 :group dtls13/GROUP-X25519MLKEM768} r-pqc))
      (is (= {:ok? true :version dtls13/DTLS-VERSION-1-3 :group dtls13/GROUP-X25519} r-safari))
      (is (= {:ok? true :version dtls13/DTLS-VERSION-1-2 :group dtls13/GROUP-X25519} r-legacy))))

  (testing "RFC 8446 §4.1.3 / RFC 9147 §5.3 DOWNGRD\\x01 anti-downgrade sentinel"
    (let [normal-random (b/alloc-bytes 32)
          downgrd-random (b/bconcat [(b/alloc-bytes 24) dtls13/DOWNGRD-TLS12-SENTINEL])]
      (is (true? (:ok? (dtls13/check-downgrade-sentinel normal-random dtls13/DTLS-VERSION-1-2))))
      (is (true? (:ok? (dtls13/check-downgrade-sentinel downgrd-random dtls13/DTLS-VERSION-1-3))))
      (let [bad (dtls13/check-downgrade-sentinel downgrd-random dtls13/DTLS-VERSION-1-2)]
        (is (false? (:ok? bad)))
        (is (= :dtls13-downgrade-detected (:error bad)))
        (is (= :dtls13-downgrade-detected (get-in bad [:diagnose :reason])))))))

(deftest dtls13-48bit-seq-num-wraparound-test
  (testing "RFC 9147 §4.2.2 48-bit sequence number reconstruction survives 16-bit wraparound (>= 65536)"
    (let [secret (b/bytes-from-seq (range 32))
          keys-map (dtls13/derive-traffic-keys secret)
          plain (b/utf8->bytes "dtls13-wraparound-ok")]
      (doseq [s [65535 65536 65537 131072 200000]]
        (let [rec (dtls13/encode-unified-record {:epoch 2
                                                 :seq-num s
                                                 :key (:key keys-map)
                                                 :iv (:iv keys-map)
                                                 :sn-key (:sn-key keys-map)
                                                 :content-type dtls13/CONTENT-TYPE-APP-DATA
                                                 :plaintext plain})
              dec-res (dtls13/decode-unified-record rec (assoc keys-map :epoch 2 :next-rx-seq s))]
          (is (true? (:ok? dec-res)))
          (is (= s (:seq-num dec-res)))
          (is (bytes= plain (:plaintext dec-res))))))))

(deftest x25519mlkem768-key-share-and-combiner-test
  (testing "X25519MLKEM768 (0x11EC) wire shares (1216 B client / 1120 B server) and 64 B IKM combiner"
    (let [ek (b/alloc-bytes dtls13/MLKEM768-EK-BYTES)
          ct (b/alloc-bytes dtls13/MLKEM768-CT-BYTES)
          x-pub (b/alloc-bytes dtls13/X25519-PUB-BYTES)
          _ (b/bset-u8! ek 0 0xAB)
          _ (b/bset-u8! ct 0 0xCD)
          _ (b/bset-u8! x-pub 0 0x42)
          c-share (dtls13/encode-x25519mlkem768-client-share ek x-pub)
          c-dec (dtls13/decode-x25519mlkem768-client-share c-share)
          s-share (dtls13/encode-x25519mlkem768-server-share ct x-pub)
          s-dec (dtls13/decode-x25519mlkem768-server-share s-share)
          ss-kem (b/bytes-from-seq (repeat 32 0x11))
          ss-x (b/bytes-from-seq (repeat 32 0x22))
          ikm (dtls13/combine-x25519mlkem768-secrets ss-kem ss-x)
          zero-x (b/alloc-bytes 32)
          bad-ikm (dtls13/combine-x25519mlkem768-secrets ss-kem zero-x)
          bad-kem (dtls13/combine-x25519mlkem768-secrets zero-x ss-x)]
      (is (= dtls13/X25519MLKEM768-CLIENT-SHARE-BYTES (b/blength c-share)))
      (is (true? (:ok? c-dec)))
      (is (bytes= ek (:mlkem768-ek c-dec)))
      (is (bytes= x-pub (:x25519-pub c-dec)))
      (is (= dtls13/X25519MLKEM768-SERVER-SHARE-BYTES (b/blength s-share)))
      (is (true? (:ok? s-dec)))
      (is (bytes= ct (:mlkem768-ct s-dec)))
      (is (bytes= x-pub (:x25519-pub s-dec)))
      (is (true? (:ok? ikm)))
      (is (= 64 (b/blength (:ikm ikm))))
      (is (false? (:ok? bad-ikm)))
      (is (= :degenerate-x25519-secret (:error bad-ikm)))
      (is (false? (:ok? bad-kem)))
      (is (= :degenerate-mlkem-secret (:error bad-kem)))))

  (testing "IDtlsKemProvider default provider roundtrip (when available on runtime)"
    (when-let [prov (dtls13/default-kem-provider)]
      (let [kp-res (dtls13/mlkem768-keypair prov)
            enc-res (dtls13/mlkem768-encapsulate prov (:ek kp-res))
            dec-res (dtls13/mlkem768-decapsulate prov (:dk kp-res) (:ct enc-res))]
        (is (= dtls13/MLKEM768-EK-BYTES (b/blength (:ek kp-res))))
        (if (= :jdk-native-mlkem768 (dtls13/kem-name prov))
          (is (pos? (b/blength (:dk kp-res))))
          (is (= dtls13/MLKEM768-DK-BYTES (b/blength (:dk kp-res)))))
        (is (= dtls13/MLKEM768-CT-BYTES (b/blength (:ct enc-res))))
        (is (= dtls13/MLKEM768-SS-BYTES (b/blength (:ss enc-res))))
        (is (bytes= (:ss enc-res) (:ss dec-res)))))))
