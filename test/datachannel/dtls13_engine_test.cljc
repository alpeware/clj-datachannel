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
            [datachannel.core :as core]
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
      ;; Exact cross-runtime deterministic RFC 9147 §5.9 ("dtls13") wire hex (JVM == Node.js bit-for-bit!)
      (is (= "2ed206001de90e6b5eb645c115744c53739db204839f4662924fc21aff4678908792"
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
      (is (not= "x25519" (dtls/negotiated-group s-eng)))
      (is (true? (dtls/verify-peer-fingerprint s-eng (:fingerprint c-cert))))
      (is (or (= :ok (:status unwrapped)) (= "OK" (str (:status unwrapped)))))
      (is (bytes= plain (:bytes unwrapped))))))

(deftest dtls13-unauthenticated-finished-fail-closed-test
  (testing "Lumen seq 390 H1: HS-FINISHED without Certificate + CertificateVerify fails closed with :unauthenticated-peer"
    (let [c-cert (dtls/generate-cert)
          s-cert (dtls/generate-cert)
          c-creds #?(:clj {:cert-der (.getEncoded ^java.security.cert.X509Certificate (:cert c-cert))
                           :priv-key (:key c-cert)}
                     :cljs (dtls/create-ssl-context (:cert c-cert) (:key c-cert)))
          s-creds #?(:clj {:cert-der (.getEncoded ^java.security.cert.X509Certificate (:cert s-cert))
                           :priv-key (:key s-cert)}
                     :cljs (dtls/create-ssl-context (:cert s-cert) (:key s-cert)))
          c0 (dtls13/init-dtls13-state (assoc c-creds :client-mode true))
          s0 (dtls13/init-dtls13-state (assoc s-creds :client-mode false))
          [c1 ch-pkts _] (dtls13/step-dtls13 c0 b/empty-bytes)
          [s1 s-flight _] (reduce (fn [[st pkts _] p]
                                    (let [[st' p' a'] (dtls13/step-dtls13 st p)]
                                      [st' (into pkts p') a']))
                                  [s0 [] b/empty-bytes]
                                  ch-pkts)
          ;; Feed ONLY plaintext ServerHello (epoch 0) to client, skipping EncryptedExtensions/Certificate/CertificateVerify
          sh-pkts (filterv #(= dtls13/CONTENT-TYPE-HANDSHAKE (b/bget-u8 % 0)) s-flight)
          [c2 _ _] (reduce (fn [[st pkts _] p]
                             (let [[st' p' a'] (dtls13/step-dtls13 st p)]
                               [st' (into pkts p') a']))
                           [c1 [] b/empty-bytes]
                           sh-pkts)
          ;; Craft a cryptographically valid Finished over current transcript (ClientHello + ServerHello)
          ;; WITHOUT ever sending Certificate or CertificateVerify
          th (b/sha256-bytes (b/bconcat (:transcript c2)))
          fin-body (dtls13/compute-finished-verify-data (get-in c2 [:schedule :server-hs-traffic-secret]) th)
          fin-frag (first (dtls13/fragment-handshake-msg dtls13/HS-FINISHED 1 fin-body dtls13/DEFAULT-MAX-DATAGRAM-BYTES))
          forged-fin-rec (dtls13/encode-unified-record {:epoch 2
                                                        :seq-num 0
                                                        :key (get-in s1 [:tx-hs-keys :key])
                                                        :iv (get-in s1 [:tx-hs-keys :iv])
                                                        :sn-key (get-in s1 [:tx-hs-keys :sn-key])
                                                        :content-type dtls13/CONTENT-TYPE-HANDSHAKE
                                                        :plaintext fin-frag})
          [c3 _ _] (dtls13/step-dtls13 c2 forged-fin-rec)]
      (is (= :failed (:phase c3)))
      (is (some #(= :unauthenticated-peer (:reason %)) (:diagnostics c3))))))

(deftest dtls13-client-auto-fallback-to-dtls12-server-test
  (testing "Lumen seq 390 M1: `:dtls-version :auto` client falls back cleanly against legacy 2-arity DTLS 1.2 server"
    (let [c-cert (dtls/generate-cert)
          s-cert (dtls/generate-cert)
          c-ctx (dtls/create-ssl-context (:cert c-cert) (:key c-cert))
          s-ctx (dtls/create-ssl-context (:cert s-cert) (:key s-cert))
          c-eng (dtls/create-engine c-ctx true {:dtls-version :auto})
          s-eng (dtls/create-engine s-ctx false)
          hs (drive-handshake c-eng s-eng)
          plain (b/utf8->bytes "auto-client-dtls12-server-ok")
          wrapped (dtls/wrap-app-data c-eng plain)
          unwrapped (dtls/unwrap-packet s-eng (:bytes wrapped))]
      (is (true? (:client-finished? hs)))
      (is (true? (:server-finished? hs)))
      (is (= "1.2" (dtls/negotiated-version c-eng)))
      (is (not= "x25519" (dtls/negotiated-group c-eng)))
      (is (true? (dtls/verify-peer-fingerprint c-eng (:fingerprint s-cert))))
      (is (true? (dtls/verify-peer-fingerprint s-eng (:fingerprint c-cert))))
      (is (or (= :ok (:status unwrapped)) (= "OK" (str (:status unwrapped)))))
      (is (bytes= plain (:bytes unwrapped))))))

(deftest dtls13-rfc8446-signature-algorithms-and-rsa-pss-test
  (testing "Lumen seq 390 M2: ClientHello advertises signature_algorithms (0x000D) and CertificateVerify uses RFC 8446 §4.2.3 rsa_pss_rsae_sha256 (0x0804) / ecdsa_secp256r1_sha256 (0x0403)"
    (let [ch-body (dtls13/encode-client-hello-body {:random (b/alloc-bytes 32)
                                                    :versions [dtls13/DTLS-VERSION-1-3 dtls13/DTLS-VERSION-1-2]
                                                    :groups [dtls13/GROUP-X25519MLKEM768 dtls13/GROUP-X25519]
                                                    :key-shares [{:group dtls13/GROUP-X25519
                                                                  :key-exchange (b/alloc-bytes 32)}]})
          parsed (dtls13/parse-client-hello-body ch-body)
          cert (dtls/generate-cert)
          cert-der #?(:clj (.getEncoded ^java.security.cert.X509Certificate (:cert cert))
                      :cljs (:cert cert))
          th (b/sha256-bytes (b/utf8->bytes "rfc8446-cv-test"))
          signed (dtls13/sign-certificate-verify (:key cert) true th)]
      (is (true? (:ok? parsed)))
      (is (= [dtls13/SIG-ECDSA-SECP256R1-SHA256 dtls13/SIG-RSA-PSS-RSAE-SHA256]
             (:signature-algorithms parsed)))
      (is (not= 0x0401 (:scheme signed)))
      (is (contains? #{dtls13/SIG-ECDSA-SECP256R1-SHA256 dtls13/SIG-RSA-PSS-RSAE-SHA256}
                     (:scheme signed)))
      (is (true? (dtls13/verify-certificate-verify cert-der true th (:scheme signed) (:sig signed))))
      ;; Forbidden TLS 1.2 PKCS#1 v1.5 scheme 0x0401 MUST be rejected
      (is (false? (dtls13/verify-certificate-verify cert-der true th 0x0401 (:sig signed)))))))

(deftest core-create-connection-dtls13-default-wiring-test
  (testing "Lumen seq 390 H2: datachannel.core/create-connection wires 3-arity DTLS 1.3 :auto by default"
    (let [conn-default (core/create-connection {:ice-role :controlling} true)
          conn-legacy (core/create-connection {:ice-role :controlling :dtls-version :dtls-1.2} true)]
      (is (satisfies? dtls/IDtlsNegotiationInfo (:dtls/engine conn-default)))
      (is (not (satisfies? dtls/IDtlsNegotiationInfo (:dtls/engine conn-legacy)))))))

(deftest dtls13-lossy-udp-retransmission-property-test
  (testing "Axiom seq 1901 M1: DTLS 1.3 flight retransmission via handle-timeout converges under dropped/reordered UDP flights"
    (let [res (tc/quick-check
               15
               (prop/for-all [drop-c1 (gen/choose 0 2)
                              drop-s1 (gen/choose 0 5)
                              drop-c2 (gen/choose 0 3)
                              reverse-s1? gen/boolean]
                             (let [c-cert (dtls/generate-cert)
                                   s-cert (dtls/generate-cert)
                                   c-ctx (dtls/create-ssl-context (:cert c-cert) (:key c-cert))
                                   s-ctx (dtls/create-ssl-context (:cert s-cert) (:key s-cert))
                                   c-eng (dtls/create-engine c-ctx true {:dtls-version :dtls-1.3})
                                   s-eng (dtls/create-engine s-ctx false {:dtls-version :dtls-1.3})
                                   _ (dtls/begin-handshake! c-eng)
                                   _ (dtls/begin-handshake! s-eng)
                                   drop-one (fn [pkts idx]
                                              (if (and (seq pkts) (< idx (count pkts)))
                                                (vec (concat (subvec (vec pkts) 0 idx)
                                                             (subvec (vec pkts) (inc idx))))
                                                (vec pkts)))
                                   c1-init (:packets (dtls/handshake-step c-eng b/empty-bytes))
                                   ;; Drop one packet from initial ClientHello flight
                                   c1-lossy (drop-one c1-init drop-c1)]
                               (loop [rounds 0
                                      c->s c1-lossy
                                      s->c []
                                      dropped-s1? false
                                      dropped-c2? false]
                                 (cond
                                   (and (dtls/handshake-finished? c-eng)
                                        (dtls/handshake-finished? s-eng))
                                   (let [plain (b/utf8->bytes "lossy-udp-retransmit-ok")
                                         w1 (dtls/wrap-app-data c-eng plain)
                                         u1 (dtls/unwrap-packet s-eng (:bytes w1))
                                         w2 (dtls/wrap-app-data s-eng plain)
                                         u2 (dtls/unwrap-packet c-eng (:bytes w2))]
                                     (and (= :ok (:status w1))
                                          (= :ok (:status u1))
                                          (bytes= plain (:bytes u1))
                                          (= :ok (:status w2))
                                          (= :ok (:status u2))
                                          (bytes= plain (:bytes u2))))

                                   (>= rounds 24)
                                   false

                                   (seq c->s)
                                   (let [raw-s (reduce (fn [acc p]
                                                         (into acc (:packets (dtls/handshake-step s-eng p))))
                                                       []
                                                       c->s)
                                         raw-s (if (and reverse-s1? (not dropped-s1?) (> (count raw-s) 1))
                                                 (vec (reverse raw-s))
                                                 raw-s)
                                         out-s (if (and (seq raw-s) (not dropped-s1?))
                                                 (drop-one raw-s (mod drop-s1 (count raw-s)))
                                                 raw-s)]
                                     (recur (inc rounds) [] (into s->c out-s) (or dropped-s1? (boolean (seq raw-s))) dropped-c2?))

                                   (seq s->c)
                                   (let [raw-c (reduce (fn [acc p]
                                                         (into acc (:packets (dtls/handshake-step c-eng p))))
                                                       []
                                                       s->c)
                                         out-c (if (and (seq raw-c) (not dropped-c2?))
                                                 (drop-one raw-c (mod drop-c2 (count raw-c)))
                                                 raw-c)]
                                     (recur (inc rounds) (into c->s out-c) [] dropped-s1? (or dropped-c2? (boolean (seq raw-c)))))

                                   ;; Stall detected due to dropped packet: trigger handle-timeout retransmission!
                                   :else
                                   (let [rc (:packets (dtls/handle-timeout c-eng (* rounds 1000)))
                                         rs (:packets (dtls/handle-timeout s-eng (* rounds 1000)))]
                                     (if (and (empty? rc) (empty? rs))
                                       false
                                       (recur (inc rounds) rc rs dropped-s1? dropped-c2?))))))))]
      (is (:result res) (pr-str res)))))

(deftest dtls13-axiom-l1-to-l4-closures-test
  (testing "Axiom seq 1901 L1: client :rx-acks records decoded {:epoch 2 :seq ...} from server ACK (not nil)"
    (let [c-cert (dtls/generate-cert)
          s-cert (dtls/generate-cert)
          c-creds #?(:clj {:cert-der (.getEncoded ^java.security.cert.X509Certificate (:cert c-cert))
                           :priv-key (:key c-cert)}
                     :cljs (dtls/create-ssl-context (:cert c-cert) (:key c-cert)))
          s-creds #?(:clj {:cert-der (.getEncoded ^java.security.cert.X509Certificate (:cert s-cert))
                           :priv-key (:key s-cert)}
                     :cljs (dtls/create-ssl-context (:cert s-cert) (:key s-cert)))
          c0 (dtls13/init-dtls13-state (assoc c-creds :client-mode true))
          s0 (dtls13/init-dtls13-state (assoc s-creds :client-mode false))
          [c1 ch-pkts _] (dtls13/step-dtls13 c0 b/empty-bytes)
          [s1 s-flight _] (reduce (fn [[st pkts _] p]
                                    (let [[st' p' a'] (dtls13/step-dtls13 st p)]
                                      [st' (into pkts p') a']))
                                  [s0 [] b/empty-bytes] ch-pkts)
          [c2 c-flight _] (reduce (fn [[st pkts _] p]
                                    (let [[st' p' a'] (dtls13/step-dtls13 st p)]
                                      [st' (into pkts p') a']))
                                  [c1 [] b/empty-bytes] s-flight)
          [_ s-ack _] (reduce (fn [[st pkts _] p]
                                (let [[st' p' a'] (dtls13/step-dtls13 st p)]
                                  [st' (into pkts p') a']))
                              [s1 [] b/empty-bytes] c-flight)
          [c3 _ _] (reduce (fn [[st pkts _] p]
                             (let [[st' p' a'] (dtls13/step-dtls13 st p)]
                               [st' (into pkts p') a']))
                           [c2 [] b/empty-bytes] s-ack)]
      (is (seq (:rx-acks c3)))
      (is (every? #(and (= 2 (:epoch %)) (integer? (:seq %))) (:rx-acks c3)))
      (is (empty? (:last-flight-items c3)))))

  (testing "Axiom seq 1901 L3: :dtls12-fallback wrap/unwrap normalize :status to :ok"
    (let [c-cert (dtls/generate-cert)
          s-cert (dtls/generate-cert)
          c-ctx (dtls/create-ssl-context (:cert c-cert) (:key c-cert))
          s-ctx (dtls/create-ssl-context (:cert s-cert) (:key s-cert))
          c-eng (dtls/create-engine c-ctx true)
          s-eng (dtls/create-engine s-ctx false {:dtls-version :auto})
          _ (drive-handshake c-eng s-eng)
          plain (b/utf8->bytes "fallback-status-ok")
          w (dtls/wrap-app-data s-eng plain)
          u (dtls/unwrap-packet s-eng (:bytes (dtls/wrap-app-data c-eng plain)))]
      (is (= :ok (:status w)))
      (is (= :ok (:status u)))
      (is (bytes= plain (:bytes u)))))

  (testing "Axiom seq 1901 L4: negotiation failure transitions cleanly to :phase :failed with counted :diagnostics"
    (let [s-cert (dtls/generate-cert)
          s-creds #?(:clj {:cert-der (.getEncoded ^java.security.cert.X509Certificate (:cert s-cert))
                           :priv-key (:key s-cert)}
                     :cljs (dtls/create-ssl-context (:cert s-cert) (:key s-cert)))
          s0 (dtls13/init-dtls13-state (assoc s-creds
                                              :client-mode false
                                              :supported-groups [dtls13/GROUP-X25519MLKEM768]))
          ch-body (dtls13/encode-client-hello-body {:random (b/alloc-bytes 32)
                                                    :versions [dtls13/DTLS-VERSION-1-3]
                                                    :groups [dtls13/GROUP-SECP256R1]
                                                    :key-shares []})
          ch-frag (first (dtls13/fragment-handshake-msg dtls13/HS-CLIENT-HELLO 0 ch-body dtls13/DEFAULT-MAX-DATAGRAM-BYTES))
          ch-rec (dtls13/wrap-plaintext-record dtls13/CONTENT-TYPE-HANDSHAKE 0 0 ch-frag)
          [s1 _ _] (dtls13/step-dtls13 s0 ch-rec)]
      (is (= :failed (:phase s1)))
      (is (seq (:diagnostics s1))))))

(deftest dtls13-unified-record-s0-and-l0-flags-test
  (testing "RFC 9147 §4.2.3: decode-unified-record supports S=0 (8-bit seq) and L=0 (omitted length) flags used by Chrome/BoringSSL"
    (let [secret (b/bytes-from-seq (range 32))
          keys-map (dtls13/derive-traffic-keys secret)
          plain (b/utf8->bytes "boringssl-s0-l0-ok")]
      (doseq [[s-flag l-flag seq-n] [[false true 7]
                                     [true false 42]
                                     [false false 255]
                                     [false true 260]]]
        (let [rec (dtls13/encode-unified-record {:epoch 2
                                                 :seq-num seq-n
                                                 :seq16? s-flag
                                                 :has-len? l-flag
                                                 :key (:key keys-map)
                                                 :iv (:iv keys-map)
                                                 :sn-key (:sn-key keys-map)
                                                 :content-type dtls13/CONTENT-TYPE-APP-DATA
                                                 :plaintext plain})
              dec-r (dtls13/decode-unified-record rec (assoc keys-map :epoch 2 :next-rx-seq seq-n))]
          (is (true? (:ok? dec-r)) (str "failed for s16=" s-flag " len=" l-flag " seq=" seq-n " res=" (pr-str dec-r)))
          (is (= seq-n (:seq-num dec-r)))
          (is (= dtls13/CONTENT-TYPE-APP-DATA (:content-type dec-r)))
          (is (bytes= plain (:plaintext dec-r))))))))

(deftest dtls13-boringssl-chrome155-wire-interop-test
  (testing "Phase 3B.3: Chrome 155 / BoringSSL interop — session-id echo, key_share fallback, CertificateRequest (13), coalesced fragments & S=0/L=0 multi-record datagram"
    (let [c-cert (dtls/generate-cert)
          s-cert (dtls/generate-cert)
          c-creds #?(:clj {:cert-der (.getEncoded ^java.security.cert.X509Certificate (:cert c-cert))
                           :priv-key (:key c-cert)}
                     :cljs (dtls/create-ssl-context (:cert c-cert) (:key c-cert)))
          s-creds #?(:clj {:cert-der (.getEncoded ^java.security.cert.X509Certificate (:cert s-cert))
                           :priv-key (:key s-cert)}
                     :cljs (dtls/create-ssl-context (:cert s-cert) (:key s-cert)))
          s0 (dtls13/init-dtls13-state (assoc s-creds :client-mode false))
          x-kp (dtls13/x25519-keypair)
          sid32 (b/bytes-from-seq (range 10 42))
          ;; Client advertises [X25519MLKEM768, X25519] but sends key_share ONLY for X25519 + 32-byte legacy_session_id
          ch-body (dtls13/encode-client-hello-body {:random (b/bytes-from-seq (range 32))
                                                    :session-id sid32
                                                    :versions [dtls13/DTLS-VERSION-1-3 dtls13/DTLS-VERSION-1-2]
                                                    :groups [dtls13/GROUP-X25519MLKEM768 dtls13/GROUP-X25519]
                                                    :key-shares [{:group dtls13/GROUP-X25519
                                                                  :key-exchange (:pub x-kp)}]})
          ch-frag (first (dtls13/fragment-handshake-msg dtls13/HS-CLIENT-HELLO 0 ch-body dtls13/DEFAULT-MAX-DATAGRAM-BYTES))
          ch-rec (dtls13/wrap-plaintext-record dtls13/CONTENT-TYPE-HANDSHAKE 0 0 ch-frag)
          [s1 s-flight _] (dtls13/step-dtls13 s0 ch-rec)
          ;; Server must negotiate x25519 in 1-RTT, echo sid32, and include HS-CERTIFICATE-REQUEST (13) in transcript!
          sh-pkt (first s-flight)
          sh-body (b/bslice sh-pkt 25 (b/blength sh-pkt))
          parsed-sh (dtls13/parse-server-hello-body sh-body)]
      (is (= :wait-client-finished (:phase s1)))
      (is (= dtls13/GROUP-X25519 (:negotiated-group s1)))
      (is (true? (:ok? parsed-sh)))
      (is (bytes= sid32 (:session-id parsed-sh)))
      ;; Verify HS-CERTIFICATE-REQUEST (13) is present in server's transcript (index 3: CH, SH, EE, CR, Cert, CV, Fin)
      (is (= dtls13/HS-CERTIFICATE-REQUEST (b/bget-u8 (nth (:transcript s1) 3) 0)))
      ;; Now drive a standard dtls13 client through s-flight? Even better: verify coalesced S=0/L=1 + S=0/L=0 datagram!
      (let [c0 (dtls13/init-dtls13-state (assoc c-creds :client-mode true))
            [c1 ch2 _] (dtls13/step-dtls13 c0 b/empty-bytes)
            s0b (dtls13/init-dtls13-state (assoc s-creds :client-mode false))
            [s1b s-fl2 _] (reduce (fn [[st pkts _] p]
                                    (let [[st' p' a'] (dtls13/step-dtls13 st p)]
                                      [st' (into pkts p') a']))
                                  [s0b [] b/empty-bytes] ch2)
            ;; Coalesce ALL server flight packets into ONE single UDP datagram and feed to client!
            [c2 c-fl2 _] (dtls13/step-dtls13 c1 (b/bconcat s-fl2))
            ;; Coalesce ALL client flight packets + an epoch-3 S=0/L=0 AppData record into ONE UDP datagram!
            sctp-init (b/utf8->bytes "chrome155-sctp-init")
            ep3-s0-l0 (dtls13/encode-unified-record {:epoch 3
                                                     :seq-num 0
                                                     :seq16? false
                                                     :has-len? false
                                                     :key (get-in c2 [:tx-app-keys :key])
                                                     :iv (get-in c2 [:tx-app-keys :iv])
                                                     :sn-key (get-in c2 [:tx-app-keys :sn-key])
                                                     :content-type dtls13/CONTENT-TYPE-APP-DATA
                                                     :plaintext sctp-init})
            [s2 _ app-got] (dtls13/step-dtls13 s1b (b/bconcat (conj c-fl2 ep3-s0-l0)))
            ;; Also test unwrap-dtls13-app-data with coalesced [epoch-2 ACK (S=0, L=1), epoch-3 AppData (S=0, L=0)]
            ack-rec (dtls13/encode-unified-record {:epoch 2
                                                   :seq-num 9
                                                   :seq16? false
                                                   :has-len? true
                                                   :key (get-in c2 [:tx-hs-keys :key])
                                                   :iv (get-in c2 [:tx-hs-keys :iv])
                                                   :sn-key (get-in c2 [:tx-hs-keys :sn-key])
                                                   :content-type dtls13/CONTENT-TYPE-ACK
                                                   :plaintext (dtls13/encode-ack-record [{:epoch 2 :seq 0}])})
            app2 (b/utf8->bytes "chrome155-sctp-data")
            ep3-2 (dtls13/encode-unified-record {:epoch 3
                                                 :seq-num 1
                                                 :seq16? false
                                                 :has-len? false
                                                 :key (get-in c2 [:tx-app-keys :key])
                                                 :iv (get-in c2 [:tx-app-keys :iv])
                                                 :sn-key (get-in c2 [:tx-app-keys :sn-key])
                                                 :content-type dtls13/CONTENT-TYPE-APP-DATA
                                                 :plaintext app2})
            [_ unw-res] (dtls13/unwrap-dtls13-app-data s2 (b/bconcat [ack-rec ep3-2]))]
        (is (= :finished (:phase c2)))
        (is (= :finished (:phase s2)))
        (is (bytes= sctp-init app-got))
        (is (= :ok (:status unw-res)))
        (is (bytes= app2 (:bytes unw-res)))))))
