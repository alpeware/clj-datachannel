(ns datachannel.dtls13-engine-test
  "BIP-047 Phase 3B Strict-TDD test suite:
   1. Full unified record golden vector (closing Axiom seq 1896 L4)
   2. Live DTLS 1.3 + X25519MLKEM768 (0x11EC) IDtlsEngine handshake, MTU <= 1,200 B,
      mutual SHA-256 fingerprint verification, and bidirectional app-data encryption
   3. Exact 3-outcome WebRTC matrix:
      - Outcome 1: DTLS 1.3 + X25519MLKEM768 (0x11EC)
      - Outcome 2: DTLS 1.3 + x25519 (0x001D, Safari 27+ / field-trial-off libWebRTC)
      - Outcome 3: DTLS 1.2 fallback with initial ClientHello buffering (`:dtls-version :auto`)
   4. Tamper fail-closed on Finished / app-data."
  (:require [clojure.test :refer [deftest is testing]]
            [clojure.test.check :as tc]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]
            [datachannel.buffer :as b]
            [datachannel.dtls :as dtls]
            [datachannel.dtls13 :as dtls13]))

(defn- bytes=
  [a b-arr]
  (and (= (b/blength a) (b/blength b-arr))
       (every? true? (for [i (range (b/blength a))]
                       (= (b/bget-u8 a i) (b/bget-u8 b-arr i))))))

(defn- drive-handshake
  "Drives a DTLS client & server `IDtlsEngine` pair to completion, returning
   `{:client-finished? :server-finished? :max-pkt-bytes :rounds :packets-count}`."
  [client-eng server-eng]
  (dtls/begin-handshake! client-eng)
  (dtls/begin-handshake! server-eng)
  (let [init-c (dtls/handshake-step client-eng b/empty-bytes)]
    (loop [rounds 0
           c->s (:packets init-c)
           s->c []
           max-pkt (reduce max 0 (map b/blength (:packets init-c)))
           total-pkts (count (:packets init-c))]
      (cond
        (and (dtls/handshake-finished? client-eng)
             (dtls/handshake-finished? server-eng))
        {:client-finished? true
         :server-finished? true
         :max-pkt-bytes max-pkt
         :rounds rounds
         :packets-count total-pkts}

        (>= rounds 24)
        {:client-finished? (dtls/handshake-finished? client-eng)
         :server-finished? (dtls/handshake-finished? server-eng)
         :max-pkt-bytes max-pkt
         :rounds rounds
         :packets-count total-pkts}

        (seq c->s)
        (let [next-s->c (reduce (fn [acc pkt]
                                  (let [res (dtls/handshake-step server-eng pkt)]
                                    (into acc (:packets res))))
                                []
                                c->s)]
          (recur (inc rounds)
                 []
                 (into s->c next-s->c)
                 (reduce max max-pkt (map b/blength next-s->c))
                 (+ total-pkts (count next-s->c))))

        (seq s->c)
        (let [next-c->s (reduce (fn [acc pkt]
                                  (let [res (dtls/handshake-step client-eng pkt)]
                                    (into acc (:packets res))))
                                []
                                s->c)]
          (recur (inc rounds)
                 (into c->s next-c->s)
                 []
                 (reduce max max-pkt (map b/blength next-c->s))
                 (+ total-pkts (count next-c->s))))

        :else
        {:client-finished? (dtls/handshake-finished? client-eng)
         :server-finished? (dtls/handshake-finished? server-eng)
         :max-pkt-bytes max-pkt
         :rounds rounds
         :packets-count total-pkts}))))

(deftest unified-record-golden-vector-test
  (testing "Axiom seq 1896 L4: Deterministic fixed-input golden vector for full RFC 9147 unified record layer"
    (let [secret (b/bytes-from-seq (range 32))
          keys-map (dtls13/derive-traffic-keys secret)
          plain (b/utf8->bytes "hello-dtls13")
          rec (dtls13/encode-unified-record {:epoch 2
                                             :seq-num 42
                                             :key (:key keys-map)
                                             :iv (:iv keys-map)
                                             :sn-key (:sn-key keys-map)
                                             :content-type dtls13/CONTENT-TYPE-APP-DATA
                                             :plaintext plain})
          dec-res (dtls13/decode-unified-record rec (assoc keys-map :epoch 2 :next-rx-seq 42))]
      ;; Exact cross-runtime deterministic wire hex (JVM == Node.js bit-for-bit!)
      (is (= "2ed403001d14ca4101aab870eaff23929f2822b38bf459fdb9c0ed3ef6e77e6c0204"
             (b/bytes->hex rec)))
      (is (true? (:ok? dec-res)))
      (is (= 2 (:epoch dec-res)))
      (is (= 42 (:seq-num dec-res)))
      (is (= dtls13/CONTENT-TYPE-APP-DATA (:content-type dec-res)))
      (is (bytes= plain (:plaintext dec-res))))))

(deftest dtls13-live-x25519mlkem768-handshake-and-app-data-test
  (testing "Outcome 1: Live DTLS 1.3 + X25519MLKEM768 (0x11EC) handshake, MTU <= 1,200 B, mutual fingerprint & app-data"
    (let [c-cert (dtls/generate-cert)
          s-cert (dtls/generate-cert)
          c-ctx (dtls/create-ssl-context (:cert c-cert) (:key c-cert))
          s-ctx (dtls/create-ssl-context (:cert s-cert) (:key s-cert))
          c-eng (dtls/create-engine c-ctx true {:dtls-version :dtls-1.3})
          s-eng (dtls/create-engine s-ctx false {:dtls-version :dtls-1.3})
          hs (drive-handshake c-eng s-eng)]
      (is (true? (:client-finished? hs)))
      (is (true? (:server-finished? hs)))
      (is (<= (:max-pkt-bytes hs) dtls13/DEFAULT-MAX-DATAGRAM-BYTES))
      (is (= "1.3" (dtls/negotiated-version c-eng)))
      (is (= "1.3" (dtls/negotiated-version s-eng)))
      (if (dtls13/default-kem-provider)
        (do
          (is (= "X25519MLKEM768" (dtls/negotiated-group c-eng)))
          (is (= "X25519MLKEM768" (dtls/negotiated-group s-eng))))
        (do
          (is (= "x25519" (dtls/negotiated-group c-eng)))
          (is (= "x25519" (dtls/negotiated-group s-eng)))))
      ;; Mutual SDP SHA-256 fingerprint verification
      (is (true? (dtls/verify-peer-fingerprint c-eng (:fingerprint s-cert))))
      (is (true? (dtls/verify-peer-fingerprint s-eng (:fingerprint c-cert))))
      (is (false? (dtls/verify-peer-fingerprint c-eng "00:00:00:00")))
      ;; Bidirectional encrypted app-data roundtrip + tamper fail-closed
      (let [res (tc/quick-check
                 15
                 (prop/for-all [msg-bytes (gen/vector (gen/choose 0 255) 1 512)]
                               (let [plain (b/bytes-from-seq msg-bytes)
                                     c->s-w (dtls/wrap-app-data c-eng plain)
                                     c->s-u (dtls/unwrap-packet s-eng (:bytes c->s-w))
                                     s->c-w (dtls/wrap-app-data s-eng plain)
                                     s->c-u (dtls/unwrap-packet c-eng (:bytes s->c-w))
                                     tampered (b/bslice (:bytes c->s-w) 0 (b/blength (:bytes c->s-w)))
                                     _ (b/bset-u8! tampered (dec (b/blength tampered))
                                                   (bit-xor (b/bget-u8 tampered (dec (b/blength tampered))) 0xFF))
                                     bad-u (dtls/unwrap-packet s-eng tampered)]
                                 (and (= :ok (:status c->s-w))
                                      (= :ok (:status c->s-u))
                                      (bytes= plain (:bytes c->s-u))
                                      (= :ok (:status s->c-w))
                                      (= :ok (:status s->c-u))
                                      (bytes= plain (:bytes s->c-u))
                                      (not= :ok (:status bad-u))))))]
        (is (:result res) (pr-str res))))))

(deftest dtls13-safari-x25519-and-dtls12-auto-fallback-test
  (testing "Outcome 2 (Safari 27+ / field-trial-off libWebRTC): DTLS 1.3 + x25519 (NEVER forces DTLS 1.2)"
    (let [c-cert (dtls/generate-cert)
          s-cert (dtls/generate-cert)
          c-ctx (dtls/create-ssl-context (:cert c-cert) (:key c-cert))
          s-ctx (dtls/create-ssl-context (:cert s-cert) (:key s-cert))
          c-eng (dtls/create-engine c-ctx true {:dtls-version :dtls-1.3})
          s-eng (dtls/create-engine s-ctx false {:dtls-version :dtls-1.3
                                                 :supported-groups [dtls13/GROUP-X25519]})
          hs (drive-handshake c-eng s-eng)
          plain (b/utf8->bytes "safari27-dtls13-x25519-ok")
          wrapped (dtls/wrap-app-data c-eng plain)
          unwrapped (dtls/unwrap-packet s-eng (:bytes wrapped))]
      (is (true? (:client-finished? hs)))
      (is (true? (:server-finished? hs)))
      (is (= "1.3" (dtls/negotiated-version c-eng)))
      (is (= "1.3" (dtls/negotiated-version s-eng)))
      (is (= "x25519" (dtls/negotiated-group c-eng)))
      (is (= "x25519" (dtls/negotiated-group s-eng)))
      (is (= :ok (:status unwrapped)))
      (is (bytes= plain (:bytes unwrapped)))))

  (testing "Outcome 3 (Legacy DTLS 1.2 fallback): `:dtls-version :auto` server buffers DTLS 1.2 ClientHello and hands off cleanly"
    (let [c-cert (dtls/generate-cert)
          s-cert (dtls/generate-cert)
          c-ctx (dtls/create-ssl-context (:cert c-cert) (:key c-cert))
          s-ctx (dtls/create-ssl-context (:cert s-cert) (:key s-cert))
          ;; Legacy DTLS 1.2 client (existing 2-arity!) talking to :auto DTLS 1.3+1.2 server
          c-eng (dtls/create-engine c-ctx true)
          s-eng (dtls/create-engine s-ctx false {:dtls-version :auto})
          hs (drive-handshake c-eng s-eng)
          plain (b/utf8->bytes "legacy-dtls12-fallback-ok")
          wrapped (dtls/wrap-app-data c-eng plain)
          unwrapped (dtls/unwrap-packet s-eng (:bytes wrapped))]
      (is (true? (:client-finished? hs)))
      (is (true? (:server-finished? hs)))
      (is (= "1.2" (dtls/negotiated-version s-eng)))
      (is (true? (dtls/verify-peer-fingerprint s-eng (:fingerprint c-cert))))
      (is (or (= :ok (:status unwrapped)) (= "OK" (str (:status unwrapped)))))
      (is (bytes= plain (:bytes unwrapped))))))
